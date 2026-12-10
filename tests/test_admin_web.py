"""
The server admin web page (DESIGN-ADMIN-WEB.md): its own listener, web
admins with passwords, sessions, CSRF and Origin checks, the network gate,
the login limit, every page and action, and the audit log.

Every test gets the real sync server and the real admin page, each on a free
port of 127.0.0.1. Most of them talk plain HTTP to the admin page, which the
server itself only ever serves over HTTPS (start_admin); one test does it
over TLS end to end. The privileged helper is a stand-in here; its own tests
are in test_admin_helper.py.
"""

import csv
import io
import json
import os
import re
import tarfile
import threading
import http.client
import urllib.parse

import pytest

# First: it puts server/ on the path, and brings the running-server fixture.
from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import Account, alice, session_for, signup  # noqa: F401
from test_server_v2_vaults import bob, made  # noqa: F401
from test_server_v2_sharing import put_member
import secretspace_server                                           # noqa: E402

ADMIN = "root-admin"
PASSWORD = "correct horse battery"
OTHER = "second-admin"
OTHER_PASSWORD = "another long password"


class FakeHelper:
    """Stands in for the privileged helper; records what it was asked."""

    def __init__(self):
        self.calls = []
        self.reply = {"ok": True, "message": "The helper did it."}

    def call(self, request):
        self.calls.append(request)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


class Browser:
    """A browser as far as the page cares: cookies, Host and Origin."""

    def __init__(self, port):
        self.port = port
        self.host = f"127.0.0.1:{port}"
        self.cookies = {}
        self.set_cookies = []
        self.csrf_token = None

    def request(self, method, path, form=None, origin=True, headers=None,
                content_type="application/x-www-form-urlencoded"):
        sent = {"Host": self.host}
        if self.cookies:
            sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form).encode("utf-8")
            sent["Content-Type"] = content_type
        if origin is True:
            sent["Origin"] = "https://" + self.host
        elif origin:
            sent["Origin"] = origin
        sent.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=sent)
            response = conn.getresponse()
            text = response.read().decode("utf-8", "replace")
        finally:
            conn.close()
        for line in response.headers.get_all("Set-Cookie") or []:
            self.set_cookies.append(line)
            name, _, rest = line.partition("=")
            value = rest.split(";", 1)[0]
            if "Max-Age=0" in line:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        found = re.search(r'name="csrf" value="([^"]+)"', text)
        if found and path != "/admin/login" and response.status == 200:
            self.csrf_token = found.group(1)
        return response.status, response.headers, text

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, form=None, origin=True, csrf=True):
        form = dict(form or {})
        if csrf is True:
            if self.csrf_token is None:
                self.get("/admin/status")
            form["csrf"] = self.csrf_token
        return self.request("POST", path, form, origin=origin)

    def login(self, name=ADMIN, password=PASSWORD):
        _, _, page = self.get("/admin/login")
        token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        return self.request("POST", "/admin/login",
                            {"csrf": token, "name": name, "password": password})


class Admin:
    """The running admin page beside the sync server."""

    def __init__(self, server, state, httpd, helper):
        self.server, self.state, self.httpd, self.helper = server, state, httpd, helper
        self.port = httpd.server_address[1]
        self.accounts = state.accounts

    def browser(self, login=True):
        browser = Browser(self.port)
        if login:
            status, _, _ = browser.login()
            assert status == 303
        return browser

    def events(self, limit=100):
        return self.accounts.login_log(limit)

    def last(self, event):
        found = [e for e in self.events() if e["event"] == event]
        return found[0] if found else None


@pytest.fixture
def admin(server, tmp_path):
    accounts = secretspace_server.AccountStore(server.store.root)
    server.httpd.accounts = accounts
    accounts.admin_users.set_password(ADMIN, PASSWORD)
    helper = FakeHelper()
    settings = tmp_path / "sync.env"
    settings.write_text("SECRETSPACE_HOST=0.0.0.0\nSECRETSPACE_PORT=8787\n"
                        "SECRETSPACE_ALLOW_FROM=192.168.0.1,10.20.0.0/24\n",
                        encoding="utf-8")
    state = secretspace_server.AdminState(
        server.httpd, 0, settings_path=str(settings), helper=helper,
        backup_dir=str(tmp_path / "backups"))
    httpd = secretspace_server.make_admin_server(server.httpd, "127.0.0.1", state)
    state.port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield Admin(server, state, httpd, helper)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


PAGES = ("/admin/status", "/admin/accounts", "/admin/vaults", "/admin/signup",
         "/admin/admins", "/admin/log", "/admin/log.csv", "/admin/network",
         "/admin/backups")
POSTS = ("/admin/logout", "/admin/status/check-update", "/admin/helper",
         "/admin/network/admin-networks",
         "/admin/accounts/disable", "/admin/accounts/enable",
         "/admin/accounts/delete", "/admin/vaults/remove-member",
         "/admin/vaults/label", "/admin/vaults/delete", "/admin/signup/new", "/admin/signup/close",
         "/admin/signup/token", "/admin/admins/set", "/admin/admins/remove",
         "/admin/backups/make", "/admin/backups/delete")


# --- every answer -----------------------------------------------------------------

def test_every_page_has_the_security_headers(admin):
    browser = admin.browser()
    for path in ("/admin/login", "/admin/style.css", "/admin/app.js",
                 *secretspace_server.ADMIN_ASSETS, "/admin/fonts/nowhere.ttf",
                 "/admin/nowhere", *PAGES):
        _, headers, _ = browser.get(path)
        assert headers["Cache-Control"] == "no-store", path
        assert headers["Content-Security-Policy"].startswith(
            "default-src 'self'; frame-ancestors 'none'"), path
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["X-Frame-Options"] == "DENY"
        # A real browser sends "Origin: null" on its own form under
        # no-referrer, which the Origin check refuses (5.1.0 bug).
        assert headers["Referrer-Policy"] == "same-origin"
        assert "Python" not in headers["Server"]


def test_no_external_assets_and_no_inline_script_or_style(admin):
    browser = admin.browser()
    for path in PAGES[:-3]:
        _, _, page = browser.get(path)
        assert "http://" not in page and "//cdn" not in page, path
        assert re.search(r"<script(?! src=\"/admin/app.js\")", page) is None
        assert "<style" not in page and " style=" not in page
        assert " on" + "click=" not in page


def test_static_files(admin):
    browser = Browser(admin.port)
    status, headers, css = browser.get("/admin/style.css")
    assert status == 200 and headers["Content-Type"].startswith("text/css")
    # The app's dark look, always (5.1.2): no light variant to fall into.
    assert "color-scheme:dark" in css and "prefers-color-scheme" not in css
    assert '@font-face{font-family:"Manrope"' in css
    status, headers, js = browser.get("/admin/app.js")
    assert status == 200 and "javascript" in headers["Content-Type"]
    assert "data-confirm" in js


# --- the look: the app's dark theme, its fonts -------------------------------------

#: The dark half of the app's theme.py tokens (SecretSpace-Client-Windows,
#: sourceFiles/theme.py; DESIGN-LOOK.md), by the custom property that
#: carries each in ADMIN_CSS. Change them together with the app.
THEME_DARK = {
    "--bg": "#15161A",            # BG
    "--bar": "#1A1C21",           # HEADER_BG
    "--card": "#1F2127",          # CARD
    "--hover": "#2A2D36",         # CARD_HOVER
    "--selected": "#1F3128",      # SELECTED
    "--input": "#191B20",         # INPUT_BG
    "--line": "#2E313A",          # BORDER
    "--fg": "#F0F1F4",            # TEXT
    "--muted": "#A2A8B3",         # MUTED
    "--green": "#56E39F",         # GREEN
    "--green-hover": "#3FCB87",   # GREEN_HOVER
    "--on-green": "#05230F",      # ON_ACCENT
    "--danger": "#F2766E",        # DANGER
    "--danger-hover": "#FF938A",  # DANGER_HOVER
    "--on-danger": "#2A0603",     # ON_DANGER
    "--warn": "#F2B955",          # WARN
}
#: The admin page's own tints (5.1.4), not in the app's theme: each is in
#: ADMIN_CONTRAST with the text drawn on it.
ADMIN_ONLY = {
    "--danger-bg": "#3A2523",     # the Disabled chip, under --danger
}


def css_colours():
    """The custom properties of ADMIN_CSS's :root, {"--bg": "#15161A"}."""
    root = re.search(r":root\{(.*?)\}", secretspace_server.ADMIN_CSS, re.S).group(1)
    return dict(re.findall(r"(--[\w-]+):\s*(#[0-9A-Fa-f]{6})", root))


def luminance(colour):
    def channel(c):
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(fg, bg):
    lighter, darker = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_contrast_helper_matches_known_values():
    assert round(contrast("#000000", "#FFFFFF"), 2) == 21.0
    assert round(contrast("#777777", "#FFFFFF"), 2) == 4.48


def test_the_colours_are_the_apps_dark_theme():
    assert css_colours() == {**THEME_DARK, **ADMIN_ONLY}


def test_every_text_colour_meets_wcag_aa_on_its_surfaces():
    colours = css_colours()
    low = []
    for fg, bg in secretspace_server.ADMIN_CONTRAST:
        ratio = contrast(colours[fg], colours[bg])
        if ratio < 4.5:
            low.append(f"{fg} on {bg}: {ratio:.2f}")
    assert low == []


def test_every_colour_pair_the_css_draws_is_checked():
    """Each rule that sets a text colour and a background: that pair is in
    ADMIN_CONTRAST; each text colour is checked on the page and its cards."""
    css = secretspace_server.ADMIN_CSS
    checked = set(secretspace_server.ADMIN_CONTRAST)
    for rule in re.findall(r"\{([^{}]*)\}", css):
        fg = re.search(r"(?<![-\w])color:var\((--[\w-]+)\)", rule)
        bg = re.search(r"background:var\((--[\w-]+)\)", rule)
        if fg and bg and bg.group(1) != "transparent":
            assert (fg.group(1), bg.group(1)) in checked, rule
        elif fg:
            assert (fg.group(1), "--card") in checked, rule
            assert (fg.group(1), "--bg") in checked, rule
    # A fill changed on hover keeps its rule's text colour.
    for fg, fill in (("--fg", "--line"), ("--on-green", "--green-hover"),
                     ("--on-danger", "--danger-hover")):
        assert (fg, fill) in checked


def test_no_colour_is_typed_outside_the_root():
    css = secretspace_server.ADMIN_CSS
    rest = re.sub(r":root\{.*?\}", "", css, count=1, flags=re.S)
    assert re.findall(r"#[0-9A-Fa-f]{3,8}\b|rgba?\(|hsla?\(", rest) == []
    used = set(re.findall(r"var\((--[\w-]+)\)", css))
    assert used <= set(css_colours()), used - set(css_colours())


def raw_get(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


def test_the_fonts_are_served_from_the_package(admin):
    folder = os.path.join(os.path.dirname(secretspace_server.__file__),
                          "admin_assets")
    # Before any login: the login page uses them too.
    for path, (name, kind) in secretspace_server.ADMIN_ASSETS.items():
        status, headers, body = raw_get(admin.port, path)
        assert status == 200, path
        assert headers["Content-Type"] == kind
        with open(os.path.join(folder, name), "rb") as f:
            assert body == f.read()
        assert headers["Cache-Control"] == "no-store"
        assert headers["X-Content-Type-Options"] == "nosniff"
    for name in ("Manrope-Regular.ttf", "Manrope-Bold.ttf"):
        assert secretspace_server.ADMIN_ASSETS[f"/admin/fonts/{name}"][1] == "font/ttf"
        assert raw_get(admin.port, f"/admin/fonts/{name}")[2][:4] == b"\x00\x01\x00\x00"
        assert f'url("/admin/fonts/{name}")' in secretspace_server.ADMIN_CSS
    assert "SIL OPEN FONT LICENSE" in raw_get(
        admin.port, "/admin/fonts/Manrope-OFL.txt")[2].decode("utf-8")


@pytest.mark.parametrize("path", [
    "/admin/fonts/Manrope-Light.ttf", "/admin/fonts/manrope-regular.ttf",
    "/admin/fonts/", "/admin/fonts", "/admin/fonts/../secretspace_server.py",
    "/admin/fonts/%2e%2e/version.py", "/admin/fonts/..%2fversion.py",
    "/admin/fonts/Manrope-Regular.ttf/", "/admin/admin_assets/Manrope-Bold.ttf",
    "/admin/fonts/secretspace_server.py", "/admin_assets/Manrope-Bold.ttf"])
def test_unknown_font_names_are_404(admin, path):
    status, _, body = raw_get(admin.port, path)
    assert status == 404, path
    assert b"\x00\x01\x00\x00" not in body and b"import" not in body


def test_only_the_listed_files_are_ever_read(monkeypatch):
    assert secretspace_server.admin_asset("../version.py") is None
    assert secretspace_server.admin_asset("secretspace_server.py") is None
    assert secretspace_server.admin_asset("Manrope-Bold.ttf")[:4] == b"\x00\x01\x00\x00"


def test_a_missing_font_is_404_and_the_page_still_works(admin, monkeypatch):
    monkeypatch.setattr(secretspace_server, "ADMIN_ASSET_DIR", "not-there")
    monkeypatch.setattr(secretspace_server, "_admin_asset_cache", {})
    assert raw_get(admin.port, "/admin/fonts/Manrope-Bold.ttf")[0] == 404
    assert raw_get(admin.port, "/admin/login")[0] == 200
    # The CSS falls back to the system's own sans-serif.
    assert re.search(r'font:[^;]*"Manrope",[^;]*sans-serif',
                     secretspace_server.ADMIN_CSS)


def test_one_green_button_per_page_at_most(admin, alice):
    browser = admin.browser()
    for path in ("/admin/login",) + tuple(p for p in PAGES if p != "/admin/log.csv"):
        _, _, page = browser.get(path)
        assert page.count("class=main") <= 1, path
    _, _, page = Browser(admin.port).get("/admin/login")
    assert "<button class=main>Log in</button>" in page


# --- the menu on the left (5.1.3) -------------------------------------------------

MENU = [("Overview", ["/admin/status", "/admin/log"]),
        ("People", ["/admin/accounts", "/admin/signup", "/admin/admins"]),
        ("Data", ["/admin/vaults", "/admin/backups"]),
        ("System", ["/admin/network"])]


def menu_of(page):
    """The menu's groups and links, and the links marked as the current page."""
    side = re.search(r'<aside class="side">(.*?)</aside>', page, re.S).group(1)
    groups = [(label, re.findall(r'<a href="([^"]+)"', links)) for label, links in
              re.findall(r'<div class="group"><p>([^<]*)</p>(.*?)</div>', side)]
    current = re.findall(r'<a href="([^"]+)"[^>]*aria-current="page"', side)
    return groups, current, side


def test_every_page_has_the_menu_on_the_left(admin):
    browser = admin.browser()
    for path in (p for p in PAGES if p != "/admin/log.csv"):
        _, _, page = browser.get(path)
        groups, current, side = menu_of(page)
        assert groups == MENU, path
        assert current == [path], path
        assert page.count('aria-current="page"') == 1, path
        assert f'<a href="{path}" class="on" aria-current="page">' in side
        assert "<strong>SecretSpace Server</strong>" in side
        assert f" · running · {secretspace_server.SERVER_VERSION}</span>" in side
        assert '<form method="post" action="/admin/logout">' in side
        assert 'name="csrf"' in side
        # The group's name above the title.
        group = next(g for g, links in MENU if path in links)
        assert f'<p class="over">{group}</p><h1>' in page


def test_the_menu_shows_the_host_the_browser_used(admin):
    browser = admin.browser()
    page = browser.get("/admin/status")[2]
    assert f'<span><i class="dot" aria-hidden="true"></i>127.0.0.1:{admin.port}' \
        " · running · " in page
    for host, shown in (("server.lan:443", "server.lan"),
                        ("[fd00::5]:443", "[fd00::5]"),
                        ("server.lan:8443", "server.lan:8443"),
                        ("x" * 101, "this server")):
        page = browser.request("GET", "/admin/status",
                               headers={"Host": host})[2]
        assert f'</i>{shown} · running · ' in page, host


def test_a_hostile_host_header_is_only_shown_escaped(admin):
    browser = admin.browser()
    hostile = '<script>alert(1)</script>"x'
    status, headers, page = browser.request("GET", "/admin/status",
                                            headers={"Host": hostile})
    assert status == 200
    assert "<script>alert" not in page and '"x ·' not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;&quot;x · running" in page
    # It is never trusted for anything else: every link and form stays on
    # this page's own paths, and the redirects are relative.
    assert set(re.findall(r'(?:href|action|src)="([^"]*)"', page)) <= {
        f"/admin/{p}" for p in ("style.css", "app.js", "logout", "status",
                                "log", "accounts", "signup", "admins",
                                "vaults", "backups", "network", "helper",
                                "status/check-update")}
    assert page.count("alert(1)") == 1
    status, headers, _ = browser.request("GET", "/admin", headers={"Host": hostile})
    assert status == 303 and headers["Location"] == "/admin/status"
    # A POST with that Host still needs this page's real Origin: a forged
    # pair is refused, never let through because the Host said so.
    status, _, _ = browser.request(
        "POST", "/admin/signup/new", {"csrf": browser.csrf_token},
        origin="https://evil.example", headers={"Host": "evil.example:443"})
    assert status == 403
    assert admin.accounts.signup() is None


def test_the_login_page_has_no_menu(admin):
    status, _, page = Browser(admin.port).get("/admin/login")
    assert status == 200
    assert '<aside' not in page and 'class="side"' not in page
    assert "aria-current" not in page and "/admin/logout" not in page
    # 5.1.4: the green lock, the server's name, the host it was reached at.
    assert '<main class="alone"><div class="brand"><div class="mark"><svg' in page
    assert "<h1>SecretSpace Server</h1>" in page
    assert f"<p>127.0.0.1:{admin.port} · admin page</p>" in page
    assert "<title>Log in - SecretSpace Server admin</title>" in page


def test_the_login_page_has_no_session_text(admin):
    page = Browser(admin.port).get("/admin/login")[2]
    assert "Sessions end" not in page and "30 minutes" not in page
    assert "8 hours" not in page


def test_the_login_page_shows_a_hostile_host_only_escaped(admin):
    page = Browser(admin.port).request(
        "GET", "/admin/login", headers={"Host": '<b>"x'})[2]
    assert "<b>" not in page.split("<body>", 1)[1]
    assert "<p>&lt;b&gt;&quot;x · admin page</p>" in page
    assert "<p>this server · admin page</p>" in Browser(admin.port).request(
        "GET", "/admin/login", headers={"Host": "x" * 101})[2]


# --- logging in -------------------------------------------------------------------

def test_every_page_needs_a_login(admin):
    browser = Browser(admin.port)
    for path in PAGES + ("/admin", "/admin/", "/"):
        status, headers, _ = browser.get(path)
        assert status == 303 and headers["Location"] == "/admin/login", path


def test_every_action_needs_a_login(admin, alice):
    browser = Browser(admin.port)
    for path in POSTS:
        status, _, text = browser.post(path, {"csrf": "x", "name": "alice"},
                                       csrf=False)
        assert status == 403 and "Log in first" in text, path
    assert not admin.accounts.account("alice")["disabled"]
    assert admin.helper.calls == []


def test_unknown_pages_and_actions(admin):
    browser = admin.browser()
    assert browser.get("/admin/secrets")[0] == 404
    assert browser.get("/v2/me")[0] == 404
    assert browser.post("/admin/secrets")[0] == 404


def test_the_login_page_sets_its_own_token_cookie(admin):
    browser = Browser(admin.port)
    status, _, page = browser.get("/admin/login")
    assert status == 200 and 'name="password"' in page
    [cookie] = browser.set_cookies
    assert cookie.startswith(secretspace_server.ADMIN_LOGIN_COOKIE + "=")
    for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
        assert flag in cookie
    assert "Domain" not in cookie        # __Host- cookies have none


def test_a_login(admin):
    browser = Browser(admin.port)
    status, headers, _ = browser.login()
    assert status == 303 and headers["Location"] == "/admin/status"
    session = [c for c in browser.set_cookies
               if c.startswith(secretspace_server.ADMIN_COOKIE + "=")]
    assert len(session) == 1
    for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/"):
        assert flag in session[0]
    assert "Max-Age" not in session[0] and "Expires" not in session[0]
    assert secretspace_server.ADMIN_COOKIE.startswith("__Host-")
    status, _, page = browser.get("/admin/status")
    # The menu on the left (5.1.3): the admin's name, then Log out.
    assert status == 200 and f'<div class="who"><span>{ADMIN}</span>' in page
    assert '<button class="link">Log out</button>' in page
    line = admin.last("admin_login")
    assert line["by"] == ADMIN and line["address"] == "127.0.0.1"


def test_a_wrong_password_or_name(admin):
    for name, password in ((ADMIN, "wrong password here"), ("nobody", PASSWORD),
                           ("", ""), ("<b>", PASSWORD)):
        browser = Browser(admin.port)
        status, _, page = browser.login(name, password)
        assert status == 401 and "Wrong name or password." in page
        assert secretspace_server.ADMIN_COOKIE not in browser.cookies
    failed = [e for e in admin.events() if e["event"] == "admin_login_failed"]
    assert [e["by"] for e in failed] == ["?", "?", "nobody", ADMIN]


def test_the_login_form_needs_its_token(admin):
    browser = Browser(admin.port)
    browser.get("/admin/login")
    status, _, _ = browser.request("POST", "/admin/login", {
        "csrf": "forged", "name": ADMIN, "password": PASSWORD})
    assert status == 403
    browser.cookies.clear()                 # no token cookie at all
    status, _, _ = browser.request("POST", "/admin/login", {
        "csrf": "", "name": ADMIN, "password": PASSWORD})
    assert status == 403
    assert admin.last("admin_login") is None


@pytest.mark.parametrize("origin", [None, "https://evil.example",
                                    "http://127.0.0.1", "null"])
def test_the_login_needs_this_pages_origin(admin, origin):
    browser = Browser(admin.port)
    _, _, page = browser.get("/admin/login")
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    status, _, text = browser.request(
        "POST", "/admin/login", {"csrf": token, "name": ADMIN,
                                 "password": PASSWORD},
        origin=origin if origin else False)
    assert status == 403 and "Origin" in text
    assert admin.last("admin_login") is None


def test_no_admin_yet_says_how_to_make_one(admin):
    admin.accounts.admin_users.remove(ADMIN)
    _, _, page = Browser(admin.port).get("/admin/login")
    assert "No web admin has a password yet" in page
    assert "admin password NAME" in page


def test_logout(admin):
    browser = admin.browser()
    status, headers, _ = browser.post("/admin/logout")
    assert status == 303 and headers["Location"] == "/admin/login"
    assert secretspace_server.ADMIN_COOKIE not in browser.cookies
    assert admin.last("admin_logout")["by"] == ADMIN
    browser.cookies[secretspace_server.ADMIN_COOKIE] = "old"
    assert browser.get("/admin/status")[0] == 303


def test_an_ended_session_cookie_is_useless(admin):
    browser = admin.browser()
    token = browser.cookies[secretspace_server.ADMIN_COOKIE]
    browser.post("/admin/logout")
    browser.cookies[secretspace_server.ADMIN_COOKIE] = token
    assert browser.get("/admin/status")[0] == 303


def test_a_session_works_only_from_its_address(admin):
    browser = admin.browser()
    [session] = admin.state.sessions._sessions.values()
    session["address"] = "10.0.0.9"
    assert browser.get("/admin/status")[0] == 303


def test_a_removed_admin_is_logged_out(admin):
    browser = admin.browser()
    admin.accounts.admin_users.remove(ADMIN)
    assert browser.get("/admin/status")[0] == 303


def test_a_restart_logs_everyone_out(admin):
    browser = admin.browser()
    admin.state.sessions = secretspace_server.AdminSessions()
    assert browser.get("/admin/status")[0] == 303


def test_sessions_end_after_30_minutes_idle_and_8_hours_in_all():
    now = [1000.0]
    sessions = secretspace_server.AdminSessions(clock=lambda: now[0])
    token = sessions.create("a", "127.0.0.1")
    now[0] += 29 * 60
    assert sessions.get(token) is not None        # a click keeps it alive
    now[0] += 29 * 60
    assert sessions.get(token) is not None
    now[0] += 30 * 60 + 1
    assert sessions.get(token) is None            # idle too long
    token = sessions.create("a", "127.0.0.1")
    for _ in range(16):                           # busy for 8 hours
        now[0] += 29 * 60
        assert sessions.get(token) is not None
    now[0] += 29 * 60
    assert sessions.get(token) is None            # 8 h is the most
    assert sessions.get("") is None and sessions.get("x" * 200) is None


def test_a_session_token_is_kept_only_as_a_hash():
    sessions = secretspace_server.AdminSessions()
    token = sessions.create("a", "127.0.0.1")
    assert token not in json.dumps(list(sessions._sessions))


# --- CSRF and Origin on every POST ---------------------------------------------------

@pytest.mark.parametrize("path", POSTS)
def test_every_action_needs_the_csrf_token(admin, alice, path):
    browser = admin.browser()
    for token in ("", "forged", None):
        form = {"name": "alice", "confirm": "alice", "password": PASSWORD,
                "action": "restart"}
        if token is not None:
            form["csrf"] = token
        status, _, text = browser.post(path, form, csrf=False)
        assert status == 403 and "security token" in text, (path, token)
    assert not admin.accounts.account("alice")["disabled"]
    assert admin.helper.calls == []
    assert browser.get("/admin/status")[0] == 200       # still logged in


@pytest.mark.parametrize("path", POSTS)
def test_every_action_needs_this_pages_origin(admin, alice, path):
    browser = admin.browser()
    browser.get("/admin/status")
    for origin in (False, "https://evil.example", "http://" + browser.host,
                   "https://" + browser.host + ".evil.example"):
        status, _, text = browser.post(path, {"name": "alice", "action": "restart",
                                              "password": PASSWORD},
                                       origin=origin)
        assert status == 403 and "Origin" in text, (path, origin)
    assert not admin.accounts.account("alice")["disabled"]
    assert admin.helper.calls == []


def test_a_post_must_be_a_form(admin):
    browser = admin.browser()
    browser.get("/admin/status")
    status, _, _ = browser.request("POST", "/admin/signup/new",
                                   {"csrf": browser.csrf_token},
                                   content_type="application/json")
    assert status == 400
    status, _, _ = browser.request(
        "POST", "/admin/signup/new", None,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Content-Length": str(secretspace_server.ADMIN_FORM_MAX + 1)})
    assert status == 400
    assert admin.accounts.signup() is None


# --- the network gate ---------------------------------------------------------------

def test_outside_admin_networks_everything_is_403(admin):
    browser = admin.browser()
    admin.state.networks = secretspace_server.parse_admin_networks("10.0.0.0/8")
    for path in ("/admin/login", "/admin/style.css", "/admin/status", "/"):
        status, _, text = browser.get(path)
        assert status == 403 and "admin_networks" in text, path
        assert "<form" not in text
    status, _, _ = browser.post("/admin/signup/new")
    assert status == 403
    assert admin.accounts.signup() is None
    admin.state.networks = secretspace_server.parse_admin_networks("127.0.0.1/32")
    assert browser.get("/admin/status")[0] == 200


@pytest.mark.parametrize("address, allowed", [
    ("127.0.0.1", True), ("::1", True), ("10.1.2.3", True),
    ("172.16.0.1", True), ("172.31.255.255", True), ("172.32.0.1", False),
    ("192.168.1.50", True), ("fd12::1", True), ("fe80::1%eth0", True),
    ("::ffff:192.168.1.5", True), ("::ffff:8.8.8.8", False),
    ("8.8.8.8", False), ("100.64.0.1", False), ("2001:db8::1", False),
    ("not an address", False), ("", False)])
def test_the_default_networks_are_loopback_and_the_private_ranges(address, allowed):
    networks = secretspace_server.parse_admin_networks("")
    assert secretspace_server.admin_address_allowed(address, networks) is allowed


def test_admin_networks_can_narrow_or_widen():
    narrow = secretspace_server.parse_admin_networks("192.168.1.0/24")
    assert secretspace_server.admin_address_allowed("192.168.1.9", narrow)
    assert not secretspace_server.admin_address_allowed("127.0.0.1", narrow)
    wide = secretspace_server.parse_admin_networks("100.64.0.0/10, default")
    assert secretspace_server.parse_admin_networks("DEFAULT") == \
        secretspace_server.parse_admin_networks("")
    assert secretspace_server.admin_address_allowed("100.64.0.1", wide)
    assert secretspace_server.admin_address_allowed("127.0.0.1", wide)
    wide = secretspace_server.parse_admin_networks("100.64.0.0/10,10.0.0.0/8")
    assert secretspace_server.admin_address_allowed("100.64.0.1", wide)
    assert not secretspace_server.admin_address_allowed("127.0.0.1", wide)
    with pytest.raises(ValueError):
        secretspace_server.parse_admin_networks("10.0.0.0/8,nonsense")


# --- the login limit ------------------------------------------------------------------

def test_five_failed_logins_pause_the_name_and_the_address(admin):
    for _ in range(5):
        assert Browser(admin.port).login(ADMIN, "wrong password here")[0] == 401
    status, _, page = Browser(admin.port).login()       # even the right one
    assert status == 429 and "Too many failed logins" in page
    assert admin.last("admin_login_paused")["by"] == ADMIN
    # Another name from the same address waits too.
    admin.accounts.admin_users.set_password(OTHER, OTHER_PASSWORD)
    assert Browser(admin.port).login(OTHER, OTHER_PASSWORD)[0] == 429
    assert admin.last("admin_login") is None


def test_the_backoff_doubles_and_the_window_forgets():
    now = [0.0]
    limiter = secretspace_server.AdminLimiter(clock=lambda: now[0])
    for _ in range(4):
        limiter.failed("10.0.0.1", "a")
    assert limiter.wait("10.0.0.1", "a") == 0
    limiter.failed("10.0.0.1", "a")
    assert 29 <= limiter.wait("10.0.0.1", "a") <= 31
    assert 29 <= limiter.wait("10.0.0.2", "A") <= 31     # the name, any case
    assert 29 <= limiter.wait("10.0.0.1", "b") <= 31     # the address
    assert limiter.wait("10.0.0.2", "b") == 0
    now[0] += 31
    assert limiter.wait("10.0.0.1", "a") == 0
    limiter.failed("10.0.0.1", "a")
    assert 59 <= limiter.wait("10.0.0.1", "a") <= 61     # doubled
    now[0] += 15 * 60 + 1
    assert limiter.wait("10.0.0.1", "a") == 0            # all forgotten
    limiter.failed("10.0.0.1", "a")
    assert limiter.wait("10.0.0.1", "a") == 0
    limiter.cleared("10.0.0.1", "a")
    assert limiter._failures.get(("address", "10.0.0.1")) is None


def test_a_good_login_clears_the_count(admin):
    for _ in range(4):
        Browser(admin.port).login(ADMIN, "wrong password here")
    assert Browser(admin.port).login()[0] == 303
    for _ in range(4):
        Browser(admin.port).login(ADMIN, "wrong password here")
    assert Browser(admin.port).login()[0] == 303


# --- Status ------------------------------------------------------------------------

def tiles(page):
    """The Status page's summary tiles: {label: (value, class, note)}."""
    return {label: (value, look, note) for label, look, value, note in re.findall(
        r'<div class="tile"><span>([^<]*)</span><strong(?: class="(\w+)")?>'
        r"([^<]*)</strong><small>([^<]*)</small></div>", page)}


def test_status(admin, alice):
    _, _, page = admin.browser().get("/admin/status")
    assert secretspace_server.SERVER_VERSION in page
    assert "Running since" in page and "free of" in page
    found = tiles(page)
    assert list(found) == ["Accounts", "Vaults", "Disk free", "Certificate"]
    assert found["Accounts"][0] == "1" and found["Vaults"][0] == "1"
    assert re.fullmatch(r"[\d.]+ (bytes|KB|MB|GB|TB)", found["Disk free"][0])
    assert found["Disk free"][2].startswith("free of ")
    assert found["Certificate"] == ("off", "", "HTTPS is off")
    assert f"sync {admin.server.port}, admin page {admin.port}" in page
    assert "windows 5.0.0" in page and "not checked" in page
    assert "<dt>HTTPS</dt><dd>off</dd>" in page
    # Both cards side by side, every value of before still there.
    assert '<div class="pair"><div class="card"><h2>This server</h2>' in page
    for label in ("Version", "Running since", "Platform", "Ports",
                  "Oldest apps served", "Store", "HTTPS"):
        assert f"<dt>{label}</dt>" in page, label
    assert "<h2>Update and restart</h2>" in page
    assert page.count('name="password"') == 2


def fake_certificate(admin, monkeypatch, days):
    monkeypatch.setattr(admin.server.httpd, "tls_cert", "fake.pem",
                        raising=False)
    at = secretspace_server.time.time() + days * 86400
    monkeypatch.setattr(secretspace_server, "certificate_facts", lambda path: {
        "sha256": "ab" * 32, "expires_at": at,
        "expires": secretspace_server.datetime.fromtimestamp(
            at, secretspace_server.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})


@pytest.mark.parametrize("days, shown, look", [
    (3653, "10 years", "good"), (250, "8 months", "good"),
    (31, "31 days", "good"), (30, "30 days", "bad"), (12, "12 days", "bad"),
    (0.5, "less than a day", "bad"), (-2, "expired", "bad")])
def test_the_certificate_tile_is_red_from_30_days(admin, monkeypatch, days,
                                                  shown, look):
    fake_certificate(admin, monkeypatch, days)
    page = admin.browser().get("/admin/status")[2]
    value, klass, note = tiles(page)["Certificate"]
    assert (value, klass) == (shown, look)
    assert note.startswith("on " if days < 0 else "until ")
    assert '<dt>Certificate SHA-256</dt><dd><code class="hash">' + "ab" * 32 in page
    assert "<dt>HTTPS</dt><dd>on; expires " in page


def test_time_left():
    left = secretspace_server._time_left
    day = 86400
    assert [left(n * day) for n in (730, 365, 364, 60, 59, 1)] == [
        "2 years", "1 year", "12 months", "2 months", "59 days", "1 day"]
    assert left(0) == "expired" and left(-day) == "expired"
    assert left(3600) == "less than a day"
    # A new certificate (3650 days), seen a minute later, is still 10 years.
    assert left(3650 * day - 60) == "10 years"
    assert left(11.5 * day) == "12 days"


def test_a_time_in_a_table_breaks_only_between_date_and_time():
    when = secretspace_server._when
    assert when("2026-12-09T13:53:40Z") == (
        '<span class="nw">2026-12-09</span><wbr><span class="nw">T13:53:40Z</span>')
    assert when("-") == "-"
    assert when("<b>") == "&lt;b&gt;"
    assert "<script>" not in when("2026-12-09T<script>")


def test_the_main_action_sits_in_the_page_header(admin):
    browser = admin.browser()
    for path, button in (("/admin/status", "Check for update"),
                         ("/admin/signup", "New code"),
                         ("/admin/backups", "Make a backup now")):
        page = browser.get(path)[2]
        head = re.search(r'<div class="head">(.*?)</div><(div|/main)', page).group(1)
        assert f"<button class=main>{button}</button>" in head, path


def test_check_for_update_only_when_asked(admin, monkeypatch):
    asked = []
    admin.state.latest_release = lambda platform: asked.append(platform) or \
        {"version": "9.9.9", "url": "https://example.invalid"}
    browser = admin.browser()
    browser.get("/admin/status")
    assert asked == []
    status, _, _ = browser.post("/admin/status/check-update")
    assert status == 303 and asked == [admin.state.platform]
    _, _, page = browser.get("/admin/status")
    assert "9.9.9 is out" in page
    admin.state.latest_release = lambda platform: {"version": "0.0.1", "url": ""}
    browser.post("/admin/status/check-update")
    assert "up to date" in browser.get("/admin/status")[2]

    def offline(platform):
        raise OSError("no network")
    admin.state.latest_release = offline
    browser.post("/admin/status/check-update")
    assert "could not check: no network" in browser.get("/admin/status")[2]
    assert admin.last("admin_update_check")["by"] == ADMIN


def test_version_order():
    assert secretspace_server.version_tuple("v5.10.0") > \
        secretspace_server.version_tuple("5.9.9")
    assert secretspace_server.version_tuple("nonsense") == ()


# --- the helper's actions: allow-list, password again, audit ----------------------------

def helper_post(browser, action, *args, password=PASSWORD):
    form = {"action": action, "password": password}
    for i, value in enumerate(args, 1):
        form[f"arg{i}"] = value
    return browser.post("/admin/helper", form)


@pytest.mark.parametrize("action, args, sent", [
    ("restart", (), []), ("update", (), []),
    ("set-port", ("sync", "9443"), ["sync", "9443"]),
    ("set-port", ("admin", "0"), ["admin", "0"]),
    ("firewall-allow", ("192.168.7.0/24",), ["192.168.7.0/24"]),
    ("firewall-remove", ("192.168.0.1/32",), ["192.168.0.1"]),
    ("tls-new", (), []), ("tls-new", ("Server.Example.lan",), ["server.example.lan"]),
])
def test_a_helper_action_asks_the_helper(admin, action, args, sent):
    browser = admin.browser()
    status, _, _ = helper_post(browser, action, *args)
    assert status == 303
    assert admin.helper.calls == [{"action": action, "args": sent,
                                   "admin": ADMIN, "address": "127.0.0.1"}]
    line = admin.last("admin_helper")
    assert (line["by"], line["action"], line["args"], line["ok"]) == \
        (ADMIN, action, sent, True)
    page = browser.get("/admin/status" if action in ("restart", "update")
                       else "/admin/network")[2]
    assert "The helper did it." in page
    assert "password" not in json.dumps(admin.helper.calls)


@pytest.mark.parametrize("action, args", [
    ("shell", ("rm -rf /",)), ("set-port", ("sync", "80")),
    ("set-port", ("sync", "9443; reboot")), ("set-port", ("ssh", "22")),
    ("firewall-allow", ("0.0.0.0/0",)), ("firewall-allow", ("10.0.0.1 -j ACCEPT",)),
    ("tls-new", ("-addext=bad",)), ("tls-new", ("a,b",)),
    ("restart", ("now",)), ("update", ("--allow-downgrades",)), ("", ()),
])
def test_anything_off_the_allow_list_never_reaches_the_helper(admin, action, args):
    browser = admin.browser()
    status, _, _ = helper_post(browser, action, *args)
    assert status == 303
    assert admin.helper.calls == []
    assert "Nothing was done" in browser.get("/admin/network")[2] + \
        browser.get("/admin/status")[2]


def test_a_helper_action_asks_for_the_password_again(admin):
    browser = admin.browser()
    for password in ("", "wrong password here"):
        helper_post(browser, "restart", password=password)
    assert admin.helper.calls == []
    assert "That is not your admin password" in browser.get("/admin/status")[2]
    assert len([e for e in admin.events()
                if e["event"] == "admin_reask_failed"]) == 2
    helper_post(browser, "restart")
    assert len(admin.helper.calls) == 1


def test_wrong_passwords_on_the_page_pause_it_too(admin):
    browser = admin.browser()
    for _ in range(5):
        helper_post(browser, "restart", password="wrong password here")
    helper_post(browser, "restart")                  # right, but paused
    assert admin.helper.calls == []
    assert "Too many wrong passwords" in browser.get("/admin/status")[2]


# --- Allowed networks (5.1.6) -------------------------------------------------------

def networks_post(browser, networks, password=PASSWORD, **kw):
    return browser.post("/admin/network/admin-networks",
                        {"networks": networks, "password": password}, **kw)


def test_the_network_page_has_the_allowed_networks_panel(admin):
    page = admin.browser().get("/admin/network")[2]
    assert '<summary class="btn">Allowed networks…</summary>' in page
    assert 'action="/admin/network/admin-networks"' in page
    # Prefilled with the list in use, the password asked again.
    assert 'class="wide" name="networks" required' in page
    assert ('value="127.0.0.0/8, ::1/128, 10.0.0.0/8, 172.16.0.0/12, '
            '192.168.0.0/16, fc00::/7, fe80::/10"') in page
    form = page[page.index('action="/admin/network/admin-networks"'):]
    form = form[:form.index("</form>")]
    assert 'name="password"' in form and 'name="csrf"' in form
    assert ">Save networks</button>" in form
    assert "Your address, <b>127.0.0.1</b>" in page
    assert "log in again in a minute" in page


def test_allowed_networks_asks_the_helper(admin):
    browser = admin.browser()
    status, _, _ = networks_post(browser, "127.0.0.1/8, 192.168.1.77/24 ,fd00::/8")
    assert status == 303
    sent = ["127.0.0.0/8,192.168.1.0/24,fd00::/8"]
    assert admin.helper.calls == [{"action": "set-admin-networks", "args": sent,
                                   "admin": ADMIN, "address": "127.0.0.1"}]
    assert admin.last("admin_networks_set")["networks"] == sent[0]
    assert admin.last("admin_networks_set")["by"] == ADMIN
    line = admin.last("admin_helper")
    assert (line["action"], line["args"], line["ok"]) == \
        ("set-admin-networks", sent, True)
    page = browser.get("/admin/network")[2]
    assert "The helper did it. The server restarts now: log in again in a " \
           "minute." in page
    assert "password" not in json.dumps(admin.helper.calls)


@pytest.mark.parametrize("networks, why", [
    ("192.168.1.0/24", "You would lock yourself out"),
    ("10.0.0.0/8,fd00::/8", "You would lock yourself out"),
    ("127.0.0.0/8,abc", "abc is not an IP network"),
    ("127.0.0.0/8,nonsense", "Type IP networks"),
    ("127.0.0.0/8,10.0.0.0/33", "is not an IP network"),
    (",".join(["127.0.0.0/8"] + [f"10.{i}.0.0/16" for i in range(16)]),
     "At most 16 networks"),
    ("127.0.0.0/8,0.0.0.0/0", "not on a LAN page"),
    ("127.0.0.0/8,::/0", "not on a LAN page"),
    ("0.0.0.0/0", "not on a LAN page"),
    ("", "Type IP networks"),
    ("127.0.0.0/8;rm -rf /", "Type IP networks"),
    ("127.0.0.0/8,,10.0.0.0/8", "is empty"),
])
def test_allowed_networks_refuses(admin, networks, why):
    browser = admin.browser()
    status, _, _ = networks_post(browser, networks)
    assert status == 303
    assert admin.helper.calls == []
    assert admin.last("admin_networks_set") is None
    page = browser.get("/admin/network")[2]
    assert why in page and "Nothing was done" in page


def test_allowed_networks_asks_for_the_password_again(admin):
    browser = admin.browser()
    networks_post(browser, "127.0.0.0/8", password="wrong password here")
    assert admin.helper.calls == []
    assert admin.last("admin_networks_set") is None
    assert "That is not your admin password" in browser.get("/admin/network")[2]
    assert admin.last("admin_reask_failed")["by"] == ADMIN


def test_allowed_networks_needs_the_csrf_token_and_the_origin(admin):
    browser = admin.browser()
    status, _, text = networks_post(browser, "127.0.0.0/8", csrf=False)
    assert status == 403 and "security token" in text
    status, _, text = networks_post(browser, "127.0.0.0/8", origin=False)
    assert status == 403 and "Origin" in text
    status, _, _ = networks_post(browser, "127.0.0.0/8",
                                 origin="https://evil.example")
    assert status == 403
    assert admin.helper.calls == []


def test_set_admin_networks_is_not_taken_on_the_plain_helper_route(admin):
    """It skips the lock-out check there, so only Allowed networks sends it."""
    browser = admin.browser()
    helper_post(browser, "set-admin-networks", "192.168.1.0/24")
    assert admin.helper.calls == []
    assert "Allowed networks" in browser.get("/admin/network")[2]


def test_allowed_networks_takes_effect_and_is_kept(admin, server, tmp_path,
                                                   monkeypatch):
    """Through the real helper dispatch (FakeSystem for every command): the
    list is written to sync.env, and the server started from that file
    answers only on it."""
    import secretspace_setup
    from test_server_setup import FakeSystem
    env = tmp_path / "sync.env"
    system = FakeSystem(active=True, ufw=True)
    monkeypatch.setattr(secretspace_setup.shutil, "which", lambda name: "/bin/x")

    class Helper:
        calls = []

        def call(self, request):
            self.calls.append(request)
            reply, then = secretspace_setup.helper_dispatch(
                request, str(tmp_path), "linux", system)
            if then:
                then()
            return reply
    admin.state.helper = Helper()
    browser = admin.browser()
    networks_post(browser, "127.0.0.0/8,192.168.1.0/24")
    assert secretspace_setup.read_settings(env)["ADMIN_NETWORKS"] == \
        "127.0.0.0/8,192.168.1.0/24"
    assert system.ran("ufw allow from 192.168.1.0/24 to any port")
    assert system.restarted
    # What the restarted server reads.
    port, networks = secretspace_server.resolve_admin(
        Args(), secretspace_setup.read_env(env))
    assert [str(n) for n in networks] == ["127.0.0.0/8", "192.168.1.0/24"]
    assert secretspace_server.admin_address_allowed("192.168.1.9", networks)
    assert not secretspace_server.admin_address_allowed("10.0.0.9", networks)


def test_a_helper_that_refuses_or_is_missing(admin):
    browser = admin.browser()
    admin.helper.reply = {"ok": False, "message": "ufw said no"}
    helper_post(browser, "firewall-allow", "10.9.0.0/16")
    assert "ufw said no" in browser.get("/admin/network")[2]
    assert admin.last("admin_helper")["ok"] is False
    admin.helper.reply = secretspace_server.HelperError("The admin helper is "
                                                        "not running")
    helper_post(browser, "restart")
    assert "not running" in browser.get("/admin/status")[2]


# --- Accounts ------------------------------------------------------------------------

def test_the_accounts_page(admin, alice, bob):
    session_for(admin.server, alice)
    _, _, page = admin.browser().get("/admin/accounts")
    for name in ("alice", "bob"):
        assert f'<strong>{name} <span class="chip">Active</span></strong>' in page
    assert '<span class="chip ok">Post-quantum</span>' in page
    assert "2 accounts · 2 active · 0 disabled" in page
    assert "last login <time datetime=" in page and "never logged in" in page
    rows = {a["username"]: a for a in admin.accounts.admin_accounts()}
    assert rows["alice"]["pq_keys"] is True
    assert rows["alice"]["last_login"].endswith("Z")
    assert set(rows["bob"]) == {"username", "created_at", "last_login", "vaults",
                                "bytes", "disabled", "pq_keys"}


def test_disable_and_enable(admin, alice):
    session = session_for(admin.server, alice)
    browser = admin.browser()
    assert browser.post("/admin/accounts/disable", {"name": "alice"})[0] == 303
    assert admin.accounts.account("alice")["disabled"]
    assert admin.server.request("GET", "/v2/me", token=session)[0] == 401
    assert admin.last("admin_disable")["account"] == "alice"
    assert admin.last("admin_disable")["by"] == ADMIN
    browser.post("/admin/accounts/enable", {"name": "alice"})
    assert not admin.accounts.account("alice")["disabled"]
    assert admin.last("admin_enable")["account"] == "alice"
    browser.post("/admin/accounts/disable", {"name": "nobody"})
    assert "There is no such account." in browser.get("/admin/accounts")[2]


def test_delete_needs_the_name_typed(admin, alice, bob):
    browser = admin.browser()
    browser.post("/admin/accounts/delete", {"name": "bob", "confirm": "Bob"})
    assert admin.accounts.account("bob") is not None
    assert "Type bob to delete it" in browser.get("/admin/accounts")[2]
    browser.post("/admin/accounts/delete", {"name": "bob", "confirm": "bob"})
    assert admin.accounts.account("bob") is None
    assert admin.last("admin_delete")["account"] == "bob"
    assert os.listdir(os.path.join(admin.server.store.root, "_v2", "deleted"))


def test_delete_keeps_the_safeguard_for_the_only_owner(admin, alice, bob):
    sb = session_for(admin.server, bob)
    view, _ = made(admin.server, sb)
    assert put_member(admin.server, sb, view["id"], "alice", "editor")[0] == 200
    browser = admin.browser()
    browser.post("/admin/accounts/delete", {"name": "bob", "confirm": "bob"})
    assert admin.accounts.account("bob") is not None
    assert "only owner of 1 shared vault" in browser.get("/admin/accounts")[2]
    assert admin.last("admin_delete") is None


# --- Vaults --------------------------------------------------------------------------

def test_the_vaults_page_shows_what_the_server_knows(admin, alice, bob):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    assert put_member(admin.server, sa, view["id"], "bob", "reader")[0] == 200
    _, _, page = admin.browser().get("/admin/vaults")
    assert view["id"][:8] in page and "personal" in page
    rows = {v["id"]: v for v in admin.accounts.admin_vaults()}
    shared = rows[view["id"]]
    assert shared["owners"] == ["alice"]
    assert [(m["username"], m["role"], m["wrap"]) for m in shared["members"]] == \
        [("alice", "owner", "pq"), ("bob", "reader", "pq")]
    assert shared["post_quantum"] == "yes" and shared["key_generation"] == 0
    assert shared["bytes"] > 0 and shared["revision"] == 0
    # The sealed name and the wrapped keys are not shown.
    assert view["name"] not in page and view["wrapped_key"][:40] not in page


def test_remove_a_member(admin, alice, bob):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    put_member(admin.server, sa, view["id"], "bob", "editor")
    browser = admin.browser()
    browser.post("/admin/vaults/remove-member", {"vault": view["id"],
                                                  "member": "bob"})
    members = admin.accounts.members(view["id"])["members"]
    assert [m["username"] for m in members] == ["alice"]
    assert view["id"] not in admin.accounts.account("bob").get("vaults", [])
    assert admin.last("admin_member_removed")["member"] == "bob"
    vault_log = admin.accounts.audit_lines(view["id"])["lines"]
    assert vault_log[-1]["event"] == "member_removed_by_admin"
    sb = session_for(admin.server, bob)
    assert admin.server.request("GET", f"/v2/vaults/{view['id']}",
                                token=sb)[0] == 404


def test_remove_member_refusals(admin, alice, bob):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    put_member(admin.server, sa, view["id"], "bob", "editor")
    browser = admin.browser()
    browser.post("/admin/vaults/remove-member", {"vault": view["id"],
                                                  "member": "alice"})
    assert "only owner" in browser.get("/admin/vaults")[2]
    personal = admin.accounts.account("alice")["personal_vault"]
    browser.post("/admin/vaults/remove-member", {"vault": personal,
                                                  "member": "alice"})
    assert "goes when the account is deleted" in browser.get("/admin/vaults")[2]
    browser.post("/admin/vaults/remove-member", {"vault": "0" * 32,
                                                  "member": "bob"})
    assert "There is no such vault." in browser.get("/admin/vaults")[2]
    browser.post("/admin/vaults/remove-member", {"vault": "../x", "member": "b"})
    assert len(admin.accounts.members(view["id"])["members"]) == 2
    own, _ = made(admin.server, sa)
    browser.post("/admin/vaults/remove-member", {"vault": own["id"],
                                                  "member": "alice"})
    assert "delete the vault instead" in browser.get("/admin/vaults")[2]
    assert admin.last("admin_member_removed") is None


def test_delete_a_vault(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    browser = admin.browser()
    browser.post("/admin/vaults/delete", {"vault": view["id"], "confirm": "nope"})
    assert os.path.isdir(os.path.join(admin.accounts.vaults.root, view["id"]))
    browser.post("/admin/vaults/delete", {"vault": view["id"],
                                          "confirm": view["id"][:8]})
    assert not os.path.isdir(os.path.join(admin.accounts.vaults.root, view["id"]))
    graveyard = os.listdir(os.path.join(admin.accounts.root, "deleted"))
    assert any(n.startswith(view["id"]) for n in graveyard)
    assert view["id"] not in admin.accounts.account("alice").get("vaults", [])
    assert admin.last("admin_vault_deleted")["vault"] == view["id"]


def test_a_personal_vault_is_not_deleted_here(admin, alice):
    personal = admin.accounts.account("alice")["personal_vault"]
    browser = admin.browser()
    browser.post("/admin/vaults/delete", {"vault": personal,
                                          "confirm": personal[:8]})
    assert os.path.isdir(os.path.join(admin.accounts.vaults.root, personal))
    assert "delete the account instead" in browser.get("/admin/vaults")[2]
    browser.post("/admin/vaults/delete", {"vault": "f" * 32, "confirm": "ffffffff"})
    assert "There is no such vault." in browser.get("/admin/vaults")[2]


# --- Vault labels (5.1.5) --------------------------------------------------------

def vault_card(page, vault_id):
    """The card of ``vault_id``, whole."""
    start = page.rindex('<section class="vault hold">', 0,
                        page.index(f'<code title="{vault_id}">'))
    return page[start:page.index("</section>", start) + len("</section>")]


def test_label_a_vault_set_show_change_and_clear(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    vid, short = view["id"], view["id"][:8]
    browser = admin.browser()
    page = browser.get("/admin/vaults")[2]
    assert "add your own label to tell vaults apart" in page
    assert "Names and contents are encrypted" in page
    # No label: the short id is the heading, and a quiet "No label".
    card = vault_card(page, vid)
    assert (f'<div class="name"><code title="{vid}">{short}</code>'
            '<span class="muted">No label</span></div>') in card
    assert '<summary class="btn">Label…</summary>' in card
    panel = panel_of(card, 3, "<div")
    assert 'action="/admin/vaults/label"' in panel
    assert f'name="csrf" value="{browser.csrf_token}"' in panel
    assert f'<input type="hidden" name="vault" value="{vid}">' in panel
    assert ('<input name="label" value="" maxlength="40" autocomplete="off" '
            f'placeholder="Label, e.g. Family" aria-label="Label for vault '
            f'{short}">') in panel
    assert "<button>Save label</button>" in panel
    assert "not sent to anyone's apps" in panel and short in panel
    assert 'href="/admin/vaults" data-close>Cancel</a>' in panel
    # Set: the label is the heading, the short id still beside it.
    browser.post("/admin/vaults/label", {"vault": vid, "label": "  Family  "})
    page = browser.get("/admin/vaults")[2]
    assert "Vault %s is now labelled “Family”." % short in page
    card = vault_card(page, vid)
    assert (f'<div class="name"><h2>Family</h2><code title="{vid}">{short}'
            "</code></div>") in card
    assert "No label" not in card and 'name="label" value="Family"' in card
    assert admin.accounts.admin_labels.all() == {vid: "Family"}
    event = admin.last("admin_vault_labelled")
    assert event["vault"] == vid and event["label"] == "Family"
    assert event["by"] == ADMIN
    # Change it.
    browser.post("/admin/vaults/label", {"vault": vid, "label": "Work"})
    card = vault_card(browser.get("/admin/vaults")[2], vid)
    assert "<h2>Work</h2>" in card and "<h2>Family" not in card
    # Exactly 40 is fine.
    browser.post("/admin/vaults/label", {"vault": vid, "label": "x" * 40})
    assert admin.accounts.admin_labels.all() == {vid: "x" * 40}
    # Clear it: an empty label takes the entry away.
    browser.post("/admin/vaults/label", {"vault": vid, "label": "   "})
    page = browser.get("/admin/vaults")[2]
    assert f"Vault {short} has no label now." in page
    assert '<span class="muted">No label</span>' in vault_card(page, vid)
    assert admin.accounts.admin_labels.all() == {}
    with open(os.path.join(admin.accounts.root, "admin_labels.json"),
              encoding="utf-8") as f:
        assert json.load(f) == {"labels": {}}
    assert admin.last("admin_vault_labelled")["label"] == ""


def test_a_personal_vault_can_have_a_label(admin, alice):
    personal = admin.accounts.account("alice")["personal_vault"]
    browser = admin.browser()
    browser.post("/admin/vaults/label", {"vault": personal, "label": "Alice's"})
    card = vault_card(browser.get("/admin/vaults")[2], personal)
    assert "<h2>Alice&#x27;s</h2>" in card
    assert '<span class="chip">Personal</span>' in card
    # Deleting the account takes its personal vault's label with it.
    browser.post("/admin/accounts/delete", {"name": "alice", "confirm": "alice"})
    assert admin.accounts.account("alice") is None
    assert admin.accounts.admin_labels.all() == {}


def test_label_refusals(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    vid = view["id"]
    browser = admin.browser()
    browser.post("/admin/vaults/label", {"vault": vid, "label": "Kept"})
    for form, why in (
            ({"vault": vid, "label": "y" * 41}, "at most 40 characters"),
            ({"vault": vid, "label": "a\x07b"}, "control characters"),
            ({"vault": vid, "label": "a\nb"}, "control characters"),
            ({"vault": vid, "label": "a\u202eb"}, "control characters"),
            ({"vault": "../x", "label": "Bad"}, "There is no such vault."),
            ({"vault": "0" * 32, "label": "Bad"}, "There is no such vault."),
            ({"vault": vid.upper(), "label": "Bad"}, "There is no such vault."),
            ({"label": "Bad"}, "There is no such vault.")):
        browser.post("/admin/vaults/label", form)
        page = browser.get("/admin/vaults")[2]
        assert why in page and "Nothing was changed." in page, form
    assert admin.accounts.admin_labels.all() == {vid: "Kept"}
    assert not os.path.exists(os.path.join(admin.accounts.vaults.root, "0" * 32))
    events = [e for e in admin.events() if e["event"] == "admin_vault_labelled"]
    assert len(events) == 1


def test_label_needs_the_csrf_token_and_origin(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    browser = admin.browser()
    browser.get("/admin/vaults")
    form = {"vault": view["id"], "label": "Forged"}
    status, _, text = browser.post("/admin/vaults/label", form, csrf=False)
    assert status == 403 and "security token" in text
    status, _, text = browser.post("/admin/vaults/label",
                                   dict(form, csrf="forged"), csrf=False)
    assert status == 403 and "security token" in text
    for origin in (False, "https://evil.example"):
        status, _, text = browser.post("/admin/vaults/label", form,
                                       origin=origin)
        assert status == 403 and "Origin" in text
    # Not logged in at all.
    status, _, _ = admin.browser(login=False).post(
        "/admin/vaults/label", dict(form, csrf="x"), csrf=False)
    assert status == 403
    assert admin.accounts.admin_labels.all() == {}
    assert admin.last("admin_vault_labelled") is None


def test_a_label_is_escaped(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    hostile = '<script>"&\'x'
    browser = admin.browser()
    browser.post("/admin/vaults/label", {"vault": view["id"], "label": hostile})
    assert admin.accounts.admin_labels.all() == {view["id"]: hostile}
    page = browser.get("/admin/vaults")[2]
    assert "<script>" not in page.replace(
        '<script src="/admin/app.js" defer></script>', "")
    assert "<h2>&lt;script&gt;&quot;&amp;&#x27;x</h2>" in page
    assert 'value="&lt;script&gt;&quot;&amp;&#x27;x"' in page


def test_deleting_a_vault_drops_its_label(admin, alice):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    other, _ = made(admin.server, sa)
    browser = admin.browser()
    browser.post("/admin/vaults/label", {"vault": view["id"], "label": "Gone"})
    browser.post("/admin/vaults/label", {"vault": other["id"], "label": "Stays"})
    browser.post("/admin/vaults/delete", {"vault": view["id"],
                                          "confirm": view["id"][:8]})
    assert admin.last("admin_vault_deleted")["vault"] == view["id"]
    assert admin.accounts.admin_labels.all() == {other["id"]: "Stays"}
    # A vault an owner deletes from a device loses its label too.
    assert admin.server.request("DELETE", f"/v2/vaults/{other['id']}",
                                token=sa)[0] == 200
    assert admin.accounts.admin_labels.all() == {}


def test_a_label_never_reaches_the_sync_api(admin, alice, bob):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    put_member(admin.server, sa, view["id"], "bob", "reader")
    personal = admin.accounts.account("alice")["personal_vault"]
    marker = "AdminOnlyMarker42"
    browser = admin.browser()
    browser.post("/admin/vaults/label", {"vault": view["id"], "label": marker})
    browser.post("/admin/vaults/label", {"vault": personal,
                                         "label": marker + "p"})
    assert len(admin.accounts.admin_labels.all()) == 2
    sb = session_for(admin.server, bob)
    for token, path in ((sa, "/v2/me"), (sb, "/v2/me"),
                        (sa, f"/v2/vaults/{view['id']}"),
                        (sb, f"/v2/vaults/{view['id']}"),
                        (sa, f"/v2/vaults/{personal}"),
                        (sa, f"/v2/vaults/{view['id']}/members"),
                        (sa, f"/v2/vaults/{view['id']}/log")):
        status, headers, body = admin.server.request("GET", path, token=token)
        assert status == 200, path
        assert marker not in json.dumps(body), path
        assert marker not in str(headers), path
    # Not in the vault's own log, which its members can read: the event is
    # in the server's log only.
    lines = admin.accounts.audit_lines(view["id"])["lines"]
    assert marker not in json.dumps(lines)


# --- Sign-up ---------------------------------------------------------------------------

def test_sign_up_new_code_and_close(admin):
    browser = admin.browser()
    page = browser.get("/admin/signup")[2]
    assert "token is the sign-up code" in page
    assert TOKEN not in page                       # shown only when asked
    browser.post("/admin/signup/new")
    code = admin.accounts.signup()["code"]
    assert code in browser.get("/admin/signup")[2]
    assert signup(admin.server, Account("dave"), token=code)[0] == 201
    assert admin.last("admin_signup_new")["by"] == ADMIN
    browser.post("/admin/signup/close")
    assert admin.accounts.signup() == {"open": False, "code": ""}
    assert signup(admin.server, Account("erin"), token=code)[0] == 403
    assert admin.last("admin_signup_off")["by"] == ADMIN


def test_show_the_token_needs_the_password(admin):
    browser = admin.browser()
    browser.post("/admin/signup/token", {"password": "wrong password here"})
    assert TOKEN not in browser.get("/admin/signup")[2]
    browser.post("/admin/signup/token", {"password": PASSWORD})
    assert TOKEN in browser.get("/admin/signup")[2]
    assert TOKEN not in browser.get("/admin/signup")[2]     # once
    assert admin.last("admin_token_shown")["by"] == ADMIN
    assert TOKEN not in json.dumps(admin.events())


# --- Web admins -----------------------------------------------------------------------------

def admin_row(page, name):
    """The Web admins page's row of ``name`` (and, for the last row, the
    rest of the page)."""
    found = [row for row in page.split('<div class="item hold">')[1:]
             if re.match(r'<span class="av"[^>]*>.</span><div class="info">'
                         r"<strong>" + re.escape(name) + r"[< ]", row)]
    assert len(found) == 1, name
    return found[0]


def set_admin(browser, name, new, again=None, password=PASSWORD):
    return browser.post("/admin/admins/set", {
        "name": name, "new": new, "again": new if again is None else again,
        "password": password})


def test_add_an_admin(admin):
    browser = admin.browser()
    set_admin(browser, OTHER, OTHER_PASSWORD)
    assert admin.accounts.admin_users.names() == [ADMIN, OTHER]
    assert admin.last("admin_web_admin_added")["admin"] == OTHER
    page = browser.get("/admin/admins")[2]
    assert f"<strong>{OTHER}</strong>" in page
    assert admin_row(page, OTHER).count("Never logged in") == 1
    assert "scrypt" not in page and "salt" not in page
    theirs = Browser(admin.port)
    assert theirs.login(OTHER, OTHER_PASSWORD)[0] == 303
    assert admin.last("admin_login")["by"] == OTHER
    row = admin_row(browser.get("/admin/admins")[2], OTHER)
    assert "Logged in now from 127.0.0.1" in row
    theirs.post("/admin/logout")
    row = admin_row(browser.get("/admin/admins")[2], OTHER)
    at = admin.last("admin_login")["at"]
    assert f'Last login <time datetime="{at}" title="{at}">' in row
    assert "from 127.0.0.1" in row and "password set <time" in row


@pytest.mark.parametrize("name, new, again, password, why", [
    (OTHER, "short", "short", PASSWORD, "at least 12"),
    (OTHER, OTHER_PASSWORD, "different password", PASSWORD, "not the same"),
    ("bad name!", OTHER_PASSWORD, OTHER_PASSWORD, PASSWORD, "letters, digits"),
    (ADMIN.upper(), OTHER_PASSWORD, OTHER_PASSWORD, PASSWORD, "letter case"),
    (OTHER, OTHER_PASSWORD, OTHER_PASSWORD, "wrong password here",
     "not your admin password"),
])
def test_add_admin_refusals(admin, name, new, again, password, why):
    browser = admin.browser()
    set_admin(browser, name, new, again, password)
    assert admin.accounts.admin_users.names() == [ADMIN]
    assert why in browser.get("/admin/admins")[2]
    assert admin.last("admin_web_admin_added") is None


def test_change_a_password_logs_that_admin_out_elsewhere(admin):
    admin.accounts.admin_users.set_password(OTHER, OTHER_PASSWORD)
    theirs = Browser(admin.port)
    theirs.login(OTHER, OTHER_PASSWORD)
    mine = admin.browser()
    set_admin(mine, OTHER, "a brand new password")
    assert theirs.get("/admin/status")[0] == 303
    assert Browser(admin.port).login(OTHER, OTHER_PASSWORD)[0] == 401
    assert Browser(admin.port).login(OTHER, "a brand new password")[0] == 303
    assert admin.last("admin_web_password_changed")["admin"] == OTHER
    set_admin(mine, ADMIN, "my own new password")   # my own: I stay in
    assert mine.get("/admin/status")[0] == 200


def test_remove_an_admin_but_not_yourself_or_the_last(admin):
    admin.accounts.admin_users.set_password(OTHER, OTHER_PASSWORD)
    theirs = Browser(admin.port)
    theirs.login(OTHER, OTHER_PASSWORD)
    mine = admin.browser()
    mine.post("/admin/admins/remove", {"name": ADMIN, "password": PASSWORD})
    assert "cannot remove yourself" in mine.get("/admin/admins")[2]
    mine.post("/admin/admins/remove", {"name": OTHER, "password": "wrong one!!"})
    assert admin.accounts.admin_users.names() == [ADMIN, OTHER]
    mine.post("/admin/admins/remove", {"name": OTHER, "password": PASSWORD})
    assert admin.accounts.admin_users.names() == [ADMIN]
    assert theirs.get("/admin/status")[0] == 303          # logged out
    assert admin.last("admin_web_admin_removed")["admin"] == OTHER


def test_web_admins_are_kept_as_scrypt_hashes(admin):
    with open(os.path.join(admin.accounts.root, "admin_web.json"),
              encoding="utf-8") as f:
        data = json.load(f)
    record = data["admins"][ADMIN]["scrypt"]
    assert (record["n"], record["r"], record["p"]) == (2 ** 15, 8, 1)
    assert len(secretspace_server.base64.b64decode(record["salt"])) == 16
    assert PASSWORD not in json.dumps(data)
    users = admin.accounts.admin_users
    assert users.verify(ADMIN, PASSWORD) and not users.verify(ADMIN, PASSWORD + "x")
    assert not users.verify("nobody", PASSWORD) and not users.verify(None, None)


# --- Log -------------------------------------------------------------------------------

def test_the_log_page_filters(admin, alice):
    session_for(admin.server, alice)
    browser = admin.browser()
    Browser(admin.port).login(ADMIN, "wrong password here")
    browser.post("/admin/signup/new")
    admin.server.request("GET", "/health?secret=1", token=None)
    page = browser.get("/admin/log")[2]
    for event in ("admin_login_failed", "admin_login", "admin_signup_new", "login"):
        assert event in log_events(page)
    assert "GET /health" in page and "secret=1" not in page
    events = log_events(browser.get("/admin/log?kind=failed")[2])
    assert "admin_login_failed" in events and "admin_signup_new" not in events
    events = log_events(browser.get("/admin/log?kind=admin")[2])
    assert "admin_signup_new" in events and "login" not in events
    events = log_events(browser.get("/admin/log?kind=logins")[2])
    assert "login" in events and "admin_signup_new" not in events
    events = log_events(browser.get("/admin/log?q=alice")[2])
    assert "login" in events and "admin_signup_new" not in events


def log_events(page):
    """The events the Log page lists, newest first."""
    return re.findall(r'<div class="ev" title="([^"]*)">', page)


def test_the_log_page_rows(admin, alice):
    session_for(admin.server, alice)
    Browser(admin.port).login(ADMIN, "wrong password here")
    browser = admin.browser()
    browser.post("/admin/accounts/disable", {"name": "alice"})
    page = browser.get("/admin/log")[2]
    rows = dict(re.findall(r'<div class="ev" title="([^"]*)">(.*?)</code></div>',
                           page))
    assert rows["admin_login_failed"].startswith("<i class=bad></i><time ")
    assert rows["admin_disable"].startswith("<i class=ok></i>")
    assert rows["login"].startswith("<i class=ok></i>")
    assert rows["account_created"].startswith("<i></i>")       # grey
    assert (f"<b>{ADMIN}</b> <span class=\"what\">disabled the account alice"
            "</span>") in rows["admin_disable"]
    assert "<b>alice</b> <span class=\"what\">logged in</span>" in rows["login"]
    assert rows["admin_disable"].endswith("<code>127.0.0.1")
    assert re.search(r">Today \d\d:\d\d</time>", rows["login"])


def test_the_log_filter_buttons_and_search(admin, alice):
    session_for(admin.server, alice)
    browser = admin.browser()
    Browser(admin.port).login(ADMIN, "wrong password here")
    browser.post("/admin/signup/new")
    page = browser.get("/admin/log?kind=failed&q=")[2]
    seg = re.search(r'<nav class="seg" aria-label="Show">(.*?)</nav>', page).group(1)
    assert re.findall(r">([^<]+)</a>", seg) == ["Everything", "Logins", "Failed",
                                                 "Admin actions"]
    assert '<a href="/admin/log?kind=failed" class="on" aria-current="true">' \
        "Failed</a>" in seg and seg.count('class="on"') == 1
    assert 'name="kind" value="failed"' in page          # the search keeps it
    # The search finds what a row says, not only its stored fields.
    assert log_events(browser.get("/admin/log?q=sign-up+code")[2]) == \
        ["admin_signup_new"]
    assert "admin_login" in log_events(browser.get("/admin/log?q=127.0.0.1")[2])
    assert log_events(browser.get("/admin/log?kind=admin&q=alice")[2]) == []
    # The buttons keep the search, the search box shows it, escaped.
    page = browser.get("/admin/log?q=" + urllib.parse.quote('<i>"x'))[2]
    assert "<i>\"x" not in page
    assert 'value="&lt;i&gt;&quot;x"' in page
    assert 'href="/admin/log?kind=logins&amp;q=%3Ci%3E%22x"' in page
    assert log_events(page) == []
    # An unknown kind is everything; a long search is cut at 64.
    page = browser.get("/admin/log?kind=nonsense&q=" + "a" * 500)[2]
    assert '<a href="/admin/log?kind=all&amp;q=' + "a" * 64 + '" class="on"' in page
    assert "a" * 65 not in page
    assert 'href="/admin/log.csv?kind=all&amp;q=' + "a" * 64 + '"' in page


def test_the_log_as_csv(admin):
    Browser(admin.port).login("=cmd|calc", "wrong password here")
    admin.accounts.audit(None, "login", "=HYPERLINK(1)", "-1+1")
    browser = admin.browser()
    status, headers, text = browser.get("/admin/log.csv")
    assert status == 200 and headers["Content-Type"].startswith("text/csv")
    assert "attachment" in headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["at", "event", "by", "address", "details"]
    cells = [c for row in rows[1:] for c in row]
    assert "'=HYPERLINK(1)" in cells and "'-1+1" in cells
    assert not any(c[:1] in "=+-@" for c in cells if c)
    assert admin.last("admin_log_downloaded")["by"] == ADMIN


# --- Network & HTTPS -----------------------------------------------------------------------

def test_the_network_page(admin):
    page = admin.browser().get("/admin/network")[2]
    for source in ("192.168.0.1", "10.20.0.0/24"):
        assert (f'<details class="src"><summary aria-label="Remove {source}…">'
                f'{source}<i aria-hidden="true">×</i></summary>') in page
    assert f"<span>Sync (apps)</span><strong>{admin.server.port}</strong>" in page
    assert f"<span>Admin page</span><strong>{admin.port}</strong>" in page
    assert "192.168.0.0/16" in page                   # admin_networks
    assert "HTTPS is off." in page
    assert "every device must then be given the new certificate" in page


def test_the_network_page_reads_the_settings_fresh(admin, tmp_path):
    browser = admin.browser()
    (tmp_path / "sync.env").write_text("SECRETSPACE_HOST=0.0.0.0\n"
                                       "SECRETSPACE_PORT=8787\n", encoding="utf-8")
    page = browser.get("/admin/network")[2]
    assert '<details class="src">' not in page and "192.168.0.1" not in page
    assert "no extra addresses" in page


# --- Backups ---------------------------------------------------------------------------------

def test_make_list_and_delete_a_backup(admin, alice):
    session_for(admin.server, alice)                 # a session file exists
    browser = admin.browser()
    browser.post("/admin/backups/make")
    [made_one] = secretspace_server.list_backups(admin.state.backup_dir)
    assert made_one["name"] in browser.get("/admin/backups")[2]
    assert admin.last("admin_backup_made")["backup"] == made_one["name"]
    path = os.path.join(admin.state.backup_dir, made_one["name"])
    with tarfile.open(path) as tar:
        names = tar.getnames()
    assert "store/_v2/accounts/alice.json" in names
    assert not any("/sessions" in n for n in names)
    if os.name != "nt":
        assert os.stat(path).st_mode & 0o777 == 0o600
    browser.post("/admin/backups/delete", {"name": made_one["name"]})
    assert secretspace_server.list_backups(admin.state.backup_dir) == []
    assert admin.last("admin_backup_deleted")["backup"] == made_one["name"]


@pytest.mark.parametrize("name", ["../sync.env", "secretspace-backup-x.tar.gz",
                                  "..\\store", "secretspace-backup-20260101T000000Z.tar.gz"])
def test_only_backups_can_be_deleted(admin, name, tmp_path):
    (tmp_path / "sync.env").touch()
    browser = admin.browser()
    browser.post("/admin/backups/delete", {"name": name})
    assert (tmp_path / "sync.env").exists()
    assert admin.last("admin_backup_deleted") is None


# --- the old admin API and /health ---------------------------------------------------------------

def test_the_old_admin_api_says_where_the_page_is(admin, alice):
    session = session_for(admin.server, alice)
    admin.server.httpd.admin_port = 443
    for token in (session, None, TOKEN):
        for method, path in (("GET", "/v2/admin/status"),
                             ("POST", "/v2/admin/accounts/bob/disable"),
                             ("DELETE", "/v2/admin/accounts/bob")):
            status, _, body = admin.server.request(method, path, token=token)
            assert status == 410, (method, path)
            assert body["error"] == ("Server admin moved to the web page: "
                                     "https://127.0.0.1/admin")
    admin.server.httpd.admin_port = 8443
    _, _, body = admin.server.request("GET", "/v2/admin/log", token=session)
    assert body["error"].endswith("https://127.0.0.1:8443/admin")
    admin.server.httpd.admin_port = 0
    _, _, body = admin.server.request("GET", "/v2/admin/log", token=session)
    assert "off on this server" in body["error"]


def test_the_moved_message_never_echoes_a_strange_host():
    message = secretspace_server.admin_moved_message
    assert message("[fd00::5]:8787", 443) == \
        "Server admin moved to the web page: https://[fd00::5]/admin"
    assert message("server.lan:8787", 444).endswith("https://server.lan:444/admin")
    assert "<server>" in message("<script>", 443)
    assert "<server>" in message("", 443)


def test_health_lists_the_admin_web_page(server):
    _, _, body = server.request("GET", "/health", token=None)
    assert "admin-web" in body["features"] and "admin" in body["features"]


def test_health_says_the_admin_port(server):
    """5.1.6: the apps build the admin page's link from it."""
    server.httpd.admin_port = 8443
    _, _, body = server.request("GET", "/health", token=None)
    assert body["admin_port"] == 8443 and type(body["admin_port"]) is int


def test_health_admin_port_is_0_when_the_page_is_off(server):
    secretspace_server.start_admin(server.httpd, Args(admin_port="0"))
    _, _, body = server.request("GET", "/health", token=None)
    assert body["admin_port"] == 0
    # Off because HTTPS is: asked for 8443, it is still 0.
    secretspace_server.start_admin(server.httpd, Args(admin_port="8443"))
    _, _, body = server.request("GET", "/health", token=None)
    assert body["admin_port"] == 0


def test_the_old_admin_list_is_gone():
    assert not hasattr(secretspace_server, "ADMINS_FILE")
    assert not hasattr(secretspace_server.AccountStore, "admins")
    assert not hasattr(secretspace_server.AccountStore, "set_admins")


# --- starting it ------------------------------------------------------------------------------------

class Args:
    def __init__(self, **kw):
        self.host = "127.0.0.1"
        self.admin_port = None
        self.admin_networks = None
        self.settings = None
        self.backup_dir = None
        self.__dict__.update(kw)


def test_resolve_admin():
    resolve = secretspace_server.resolve_admin
    assert resolve(Args(), {})[0] == 443
    assert resolve(Args(), {"SECRETSPACE_ADMIN_PORT": "8443"})[0] == 8443
    assert resolve(Args(admin_port="9443"), {"SECRETSPACE_ADMIN_PORT": "8443"})[0] == 9443
    assert resolve(Args(), {"SECRETSPACE_ADMIN_PORT": "0"})[0] == 0
    assert resolve(Args(), {"SECRETSPACE_ADMIN_PORT": "nonsense"}) == (0, [])
    assert resolve(Args(), {"SECRETSPACE_ADMIN_PORT": "70000"}) == (0, [])
    assert resolve(Args(), {"SECRETSPACE_ADMIN_NETWORKS": "bad"}) == (0, [])
    port, nets = resolve(Args(admin_networks="10.0.0.0/8"), {})
    assert [str(n) for n in nets] == ["10.0.0.0/8"]


def test_the_page_is_off_without_https(server, capsys):
    secretspace_server.start_admin(server.httpd, Args(admin_port="0"))
    assert server.httpd.admin_port == 0
    secretspace_server.start_admin(server.httpd, Args(admin_port="12345"))
    assert server.httpd.admin_port == 0
    assert "off until HTTPS is on" in capsys.readouterr().out
    assert getattr(server.httpd, "admin_httpd", None) is None


def https_pair(tmp_path):
    from test_server_tls import OPENSSL, make_pair
    if OPENSSL is None:
        pytest.skip("no openssl here")
    return make_pair(str(tmp_path))


def test_the_page_is_off_on_the_sync_port_or_a_taken_port(server, tmp_path, capsys):
    cert, key = https_pair(tmp_path)
    server.httpd.ssl_context = secretspace_server.tls_context(cert, key)
    secretspace_server.start_admin(server.httpd, Args(admin_port=str(server.port)))
    assert server.httpd.admin_port == 0 and "is the sync port" in capsys.readouterr().out
    import socket
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen(1)
    try:
        secretspace_server.start_admin(
            server.httpd, Args(admin_port=str(taken.getsockname()[1])))
    finally:
        taken.close()
    assert server.httpd.admin_port == 0
    assert "The sync server runs on." in capsys.readouterr().out


def test_over_https_end_to_end(server, tmp_path):
    """The real thing: start_admin with the sync port's certificate."""
    import ssl
    import socket
    cert, key = https_pair(tmp_path)
    server.httpd.ssl_context = secretspace_server.tls_context(cert, key)
    server.httpd.tls_cert = cert
    accounts = secretspace_server.AccountStore(server.store.root)
    server.httpd.accounts = accounts
    accounts.admin_users.set_password(ADMIN, PASSWORD)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    secretspace_server.start_admin(server.httpd, Args(admin_port=str(port)))
    admin_httpd = server.httpd.admin_httpd
    try:
        # /health (the sync port, now HTTPS) says the port the page runs
        # on: the configured one.
        sync = http.client.HTTPSConnection(
            "127.0.0.1", server.port, timeout=20,
            context=ssl.create_default_context(cafile=cert))
        try:
            sync.request("GET", "/health")
            health = json.loads(sync.getresponse().read().decode("utf-8"))
        finally:
            sync.close()
        assert health["admin_port"] == port
        context = ssl.create_default_context(cafile=cert)

        def ask(method, path, body=None, headers=None):
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=20,
                                               context=context)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                response = conn.getresponse()
                return response.status, response.headers, \
                    response.read().decode("utf-8")
            finally:
                conn.close()
        status, headers, page = ask("GET", "/admin/login")
        assert status == 200
        login_cookie = headers["Set-Cookie"].split(";")[0]
        token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        status, headers, _ = ask(
            "POST", "/admin/login",
            urllib.parse.urlencode({"csrf": token, "name": ADMIN,
                                    "password": PASSWORD}),
            {"Cookie": login_cookie, "Origin": f"https://127.0.0.1:{port}",
             "Content-Type": "application/x-www-form-urlencoded"})
        assert status == 303
        session = [c for c in headers.get_all("Set-Cookie")
                   if c.startswith("__Host-ssadmin=")][0].split(";")[0]
        status, _, page = ask("GET", "/admin/status", headers={"Cookie": session})
        assert status == 200 and "SHA-256" in page and "expires" in page
        sync = http.client.HTTPSConnection("127.0.0.1", server.port,
                                           timeout=20, context=context)
        sync.request("GET", "/v2/admin/status")
        moved = json.loads(sync.getresponse().read())["error"]
        sync.close()
        assert moved.endswith(f"https://127.0.0.1:{port}/admin")
        # Plain HTTP to the admin port gets nothing.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        with pytest.raises((ConnectionError, http.client.HTTPException, OSError)):
            conn.request("GET", "/admin/login")
            conn.getresponse()
        conn.close()
    finally:
        admin_httpd.shutdown()
        admin_httpd.server_close()


# --- kept from the old admin API's tests ------------------------------------------------------

def test_the_token_is_the_sign_up_code_until_a_code_is_set(admin):
    assert signup(admin.server, Account("dave"))[0] == 201       # the token
    admin.browser().post("/admin/signup/new")
    code = admin.accounts.signup()["code"]
    assert len(code) >= 16 and code != TOKEN
    assert signup(admin.server, Account("erin"))[0] == 401       # no longer
    assert signup(admin.server, Account("erin"), token=code)[0] == 201
    # The 2.x vault sync keeps the token.
    assert admin.server.request("GET", "/vault/someone/meta")[0] == 200


def test_certificate_facts(tmp_path):
    from test_server_tls import OPENSSL, make_pair
    if OPENSSL is None:
        pytest.skip("no openssl here")
    cert, _ = make_pair(str(tmp_path))
    facts = secretspace_server.certificate_facts(cert)
    assert len(facts["sha256"]) == 64
    assert facts["expires"].endswith("Z")
    assert secretspace_server.certificate_facts(str(tmp_path / "missing")) == {}


# --- 5.1.4: every page as lists and cards --------------------------------------

def test_relative_times():
    now = secretspace_server.datetime(2026, 12, 9, 15, 40, 0,
                                      tzinfo=secretspace_server.timezone.utc)
    ago = secretspace_server._ago
    assert ago("2026-12-09T15:39:30Z", now) == "just now"
    assert ago("2026-12-09T15:39:00Z", now) == "1 minute ago"
    assert ago("2026-12-09T15:05:00Z", now) == "35 minutes ago"
    assert ago("2026-12-09T13:30:00Z", now) == "2 hours ago"
    assert ago("2026-12-08T23:59:00Z", now) == "yesterday"
    assert ago("2026-12-03T10:00:00Z", now) == "3 Dec"
    assert ago("2025-12-03T10:00:00Z", now) == "3 Dec 2025"
    assert ago("2026-12-20T10:00:00Z", now) == "20 Dec"      # a clock ahead
    assert ago("", now) == "" and ago("soon", now) == "soon"
    stamp = secretspace_server._stamp
    assert stamp("2026-12-09T11:04:12Z", now) == "Today 11:04"
    assert stamp("2026-12-08T21:17:00Z", now) == "Yesterday 21:17"
    assert stamp("2026-12-01T18:55:47Z", now) == "1 Dec 18:55"
    when = secretspace_server._time("2026-12-01T18:55:47Z")
    assert when.startswith('<time datetime="2026-12-01T18:55:47Z" '
                           'title="2026-12-01T18:55:47Z">')
    assert secretspace_server._time("<b>") == "<time>&lt;b&gt;</time>"


def test_the_new_tints_meet_wcag_aa():
    colours = css_colours()
    checked = set(secretspace_server.ADMIN_CONTRAST)
    for pair in (("--danger", "--danger-bg"), ("--danger", "--hover"),
                 ("--danger", "--line"), ("--green", "--hover"),
                 ("--muted", "--line")):
        assert pair in checked, pair
        assert contrast(colours[pair[0]], colours[pair[1]]) >= 4.5, pair
    for token in ADMIN_ONLY:
        assert any(bg == token for _, bg in checked), token


def find_form(page, action):
    """The forms posting to ``action``, whole."""
    return re.findall(r'<form class="[^"]*" method="post" action="'
                      + re.escape(action) + r'".*?</form>', page, re.S)


def panel_of(page, n, after):
    """The panel ``n`` that follows the text ``after``."""
    rest = page[page.index(after):]
    return re.search(r'<div class="panel p%d">(.*?)</div>(?:</div>|</section>|'
                     r'<div class="panel)' % n, rest, re.S).group(1)


def test_accounts_rows_and_the_delete_panel(admin, alice, bob):
    browser = admin.browser()
    browser.post("/admin/accounts/disable", {"name": "bob"})
    page = browser.get("/admin/accounts")[2]
    assert "2 accounts · 1 active · 1 disabled" in page
    assert '<strong>bob <span class="chip bad">Disabled</span></strong>' in page
    assert '<span class="av" aria-hidden="true">A</span>' in page
    assert "1 vault · " in page and "never logged in" in page
    # Enable for bob, Disable for alice; Delete... opens a panel with the
    # real form: its CSRF token, the name to type, the red button.
    assert find_form(page, "/admin/accounts/enable")[0].count('value="bob"') == 1
    assert '<summary class="btn red">Delete…</summary>' in page
    panel = panel_of(page, 1, "<strong>alice ")
    assert "_v2/deleted" in panel and "only owner" in panel
    assert f'name="csrf" value="{browser.csrf_token}"' in panel
    assert '<input name="confirm" required' in panel and 'placeholder="alice"' in panel
    assert "<button class=danger>Delete alice</button>" in panel
    assert 'href="/admin/accounts" data-close>Cancel</a>' in panel
    # What the panel posts works as before.
    browser.post("/admin/accounts/delete", {"name": "alice", "confirm": "alice"})
    assert admin.accounts.account("alice") is None


def test_find_an_account(admin, alice, bob):
    browser = admin.browser()
    page = browser.get("/admin/accounts?q=AL")[2]
    assert "<strong>alice " in page and "<strong>bob " not in page
    assert "2 accounts · 2 active · 0 disabled · showing 1 with “AL”" in page
    assert 'name="q" value="AL" maxlength="64"' in page
    assert 'href="/admin/accounts?q=AL" data-close>Cancel</a>' in page
    page = browser.get("/admin/accounts?q=nobody")[2]
    assert "No account name has “nobody” in it." in page
    assert "<strong>alice " not in page
    hostile = '<script>"x'
    page = browser.get("/admin/accounts?q=" + urllib.parse.quote(hostile))[2]
    assert "<script>\"x" not in page and "&lt;script&gt;&quot;x" in page
    page = browser.get("/admin/accounts?q=" + "b" * 300)[2]
    assert "b" * 65 not in page and 'value="' + "b" * 64 + '"' in page
    # Without a search: everyone, no "showing".
    page = browser.get("/admin/accounts")[2]
    assert "showing" not in page and "<strong>bob " in page
    assert 'role="search"' in page and 'method="get" action="/admin/accounts"' in page


def test_vault_cards_show_members_and_roles(admin, alice, bob):
    sa = session_for(admin.server, alice)
    view, _ = made(admin.server, sa)
    put_member(admin.server, sa, view["id"], "bob", "reader")
    browser = admin.browser()
    page = browser.get("/admin/vaults")[2]
    assert "3 vaults · 1 shared. Names and contents are encrypted" in page
    card = page[page.index(f'<code title="{view["id"]}">{view["id"][:8]}</code>'):]
    card = card[:card.index("</section>") + len("</section>")]
    assert '<span class="chip ok">Shared</span>' in card
    assert '<span class="av">A</span><span class="av">B</span>' in card
    assert "<span>alice (owner) · bob (reader)</span>" in card
    assert "<span>Key</span><strong>Gen 0 · PQ</strong>" in card
    assert "<span>Size</span><strong>" in card and "revision 0" in card
    remove, delete = panel_of(card, 1, "<div"), panel_of(card, 2, "<div")
    assert f'name="csrf" value="{browser.csrf_token}"' in remove
    assert 'action="/admin/vaults/remove-member"' in remove
    assert '<option value="bob">bob (reader)</option>' in remove
    assert 'action="/admin/vaults/delete"' in delete
    assert f'name="csrf" value="{browser.csrf_token}"' in delete
    assert f'placeholder="{view["id"][:8]}"' in delete
    # A personal vault: its owner, no actions.
    personal = admin.accounts.account("bob")["personal_vault"]
    card = page[page.index(f'<code title="{personal}">'):]
    card = card[:card.index("</section>")]
    assert '<span class="chip">Personal</span>' in card and "<span>bob</span>" in card
    assert "goes with its" in card
    assert [re.search(r'action="([^"]+)"', f).group(1)
            for f in re.findall(r"<form.*?</form>", card, re.S)] == \
        ["/admin/vaults/label"]


def test_network_panels_hold_the_real_forms(admin):
    browser = admin.browser()
    page = browser.get("/admin/network")[2]
    ports = panel_of(page, 1, "<h2>Ports</h2>")
    assert ports.count('action="/admin/helper"') == 2
    assert ports.count('name="password"') == 2
    assert ports.count(f'name="csrf" value="{browser.csrf_token}"') == 2
    assert '<summary class="btn">Change a port…</summary>' in page
    cert = panel_of(page, 1, "<h2>HTTPS certificate</h2>")
    assert 'value="tls-new"' in cert and 'name="password"' in cert
    assert "every device must then be given the new certificate" in cert
    assert '<summary class="btn red">Make a new certificate…</summary>' in page
    # A source's x opens its own panel: the password is asked again.
    source = page[page.index('<details class="src"><summary aria-label="Remove '
                             '192.168.0.1'):]
    source = source[:source.index("</details>")]
    assert 'value="firewall-remove"' in source and 'name="password"' in source
    assert 'name="arg1" value="192.168.0.1"' in source
    assert f'name="csrf" value="{browser.csrf_token}"' in source
    assert "<button class=main>Allow</button>" in page
    assert '<strong class="bad">HTTPS is off</strong>' in page


@pytest.mark.parametrize("days, said, look", [
    (3653, "Valid · 10 years left", "good"), (31, "Valid · 31 days left", "good"),
    (30, "Expires soon · 30 days left", "bad"),
    (12, "Expires soon · 12 days left", "bad"), (-2, "Expired", "bad")])
def test_the_network_certificate_is_red_from_30_days(admin, monkeypatch, days,
                                                     said, look):
    fake_certificate(admin, monkeypatch, days)
    page = admin.browser().get("/admin/network")[2]
    assert (f'<h2>HTTPS certificate</h2><strong class="{look}">{said}</strong>'
            in page)
    assert "<span>SHA-256 (devices pin this)</span><div><code>" + "ab" * 32 in page
    assert "<code>fake.pem</code>" in page and " UTC</time>" in page


def test_sign_up_open_and_closed(admin):
    browser = admin.browser()
    page = browser.get("/admin/signup")[2]
    assert '<span class="state"><i class="dot" aria-hidden="true"></i>Sign-up ' \
        "is open</span>" in page and "data-copy" not in page
    assert "<button class=red>Close sign-up</button>" in page
    browser.post("/admin/signup/new")
    code = admin.accounts.signup()["code"]
    page = browser.get("/admin/signup")[2]
    assert f'<span class="code">{code}</span>' in page
    # Copy code: only with the script (hidden until app.js shows it).
    assert f'<button type="button" data-copy="{code}" hidden>Copy code</button>' \
        in page
    browser.post("/admin/signup/close")
    page = browser.get("/admin/signup")[2]
    assert "Sign-up is closed" in page and '<span class="state off">' in page
    assert code not in page and "data-copy" not in page
    assert "Close sign-up" not in page
    # Open sign-up makes a new code, as New code does.
    [opener] = [f for f in find_form(page, "/admin/signup/new")
                if "Open sign-up" in f]
    assert f'name="csrf" value="{browser.csrf_token}"' in opener
    browser.post("/admin/signup/new")
    assert admin.accounts.signup()["open"] is True
    assert admin.accounts.signup()["code"] != code
    page = browser.get("/admin/signup")[2]
    assert "<h2>Server token</h2>" in page and 'name="password"' in page


def test_the_script_copies_and_closes_panels(admin):
    js = Browser(admin.port).get("/admin/app.js")[2]
    assert "navigator.clipboard.writeText" in js and "button[data-copy]" in js
    assert "[data-close]" in js and "d.open = false" in js


def make_fake_backup(admin, stamp, size):
    os.makedirs(admin.state.backup_dir, exist_ok=True)
    name = f"secretspace-backup-{stamp}.tar.gz"
    with open(os.path.join(admin.state.backup_dir, name), "wb") as f:
        f.write(b"x" * size)
    return name


def test_backups_tiles(admin):
    browser = admin.browser()
    page = browser.get("/admin/backups")[2]
    assert '<div class="tile"><span>Last backup</span><strong>None yet</strong>' \
        in page
    assert "<span>Backups kept</span><strong>0</strong>" in page
    assert "<span>Space used</span><strong>0 bytes</strong>" in page
    assert "No backups yet." in page
    make_fake_backup(admin, "20251201T185547Z", 1000)
    newest = make_fake_backup(admin, "20251208T214001Z", 2072)
    page = browser.get("/admin/backups")[2]
    assert ('<span>Last backup</span><strong><time datetime="2025-12-08T21:40:01Z" '
            'title="2025-12-08T21:40:01Z">8 Dec 2025 21:40</time></strong>') in page
    assert "<span>Backups kept</span><strong>2</strong>" in page
    assert "<span>Space used</span><strong>3.0 KB</strong>" in page
    assert f"<code>{newest}</code>" in page and '<span class="size">2.0 KB</span>' in page
    assert page.count("<button class=red>Delete</button>") == 2
    assert f'data-confirm="Delete {newest}?"' in page
    assert f"<code>{admin.state.backup_dir}</code> on the server" in page
    assert page.index("Space used") < page.index(newest) < page.index('class="foot"')


def test_the_last_web_admin_cannot_be_removed(admin):
    browser = admin.browser()
    page = browser.get("/admin/admins")[2]
    row = admin_row(page, ADMIN)
    assert '<span class="chip ok">You</span>' in row
    assert "<button class=\"red\" disabled" in row
    assert find_form(page, "/admin/admins/remove") == []
    browser.post("/admin/admins/remove", {"name": ADMIN, "password": PASSWORD})
    assert admin.accounts.admin_users.names() == [ADMIN]
    # With a second admin: its row has Remove... and a panel with the
    # password field; mine still cannot.
    admin.accounts.admin_users.set_password(OTHER, OTHER_PASSWORD)
    page = browser.get("/admin/admins")[2]
    assert '<summary class="btn red">Remove…</summary>' in admin_row(page, OTHER)
    [form] = find_form(page, "/admin/admins/remove")
    assert f'value="{OTHER}"' in form and 'name="password"' in form
    assert f'name="csrf" value="{browser.csrf_token}"' in form
    assert "disabled" in admin_row(page, ADMIN).split("</strong>", 1)[1]
    assert "<button class=main>Save</button>" in page
    for field in ("name", "new", "again", "password"):
        assert f'name="{field}" required' in page or f'name="{field}"' in page
