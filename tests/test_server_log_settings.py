"""
What the logs keep (5.1.10, SEC-51): the addresses of the devices (in full,
shortened, not at all) and for how many days the audit lines stay. By
default everything is as before: addresses in full, no line removed.
"""

import argparse
import io
import json
import os
import re
import shutil
import threading
import time

import pytest

from test_admin_helper import dispatch, set_up  # noqa: F401  (fixture)
from test_admin_web import (ADMIN, PASSWORD, admin, helper_post,  # noqa: F401
                            Browser)
from test_server_http import server  # noqa: F401  (fixture)
from test_server_setup import (FakeSystem, run_setup,  # noqa: F401
                               systemctl_present, port_free)
from test_server_v2 import Account, alice, login  # noqa: F401  (fixture)
import secretspace_server                                           # noqa: E402
import secretspace_setup                                            # noqa: E402

NOW = 1_800_000_000
DAY = 86400
OUTSIDE = "203.0.113.77"


def at(days_ago, now=NOW):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - days_ago * DAY))


def line(days_ago, by="alice"):
    return json.dumps({"at": at(days_ago), "event": "login", "by": by,
                       "address": "192.0.2.1"}) + "\n"


def put(path, *lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("".join(lines))


def text(path):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


# --- the address as a log may hold it ------------------------------------------

@pytest.mark.parametrize("address, short", [
    ("192.168.1.57", "192.168.1.0"), ("203.0.113.255", "203.0.113.0"),
    ("2001:db8:1:2:3:4:5:6", "2001:db8:1::"), ("fe80::1%eth0", "fe80::"),
    ("::ffff:192.168.1.57", "192.168.1.0"), ("", ""), (None, ""),
    ("not an address", "")])
def test_an_address_shortened(address, short):
    assert secretspace_server.logged_address(address, "short") == short
    assert secretspace_server.logged_address(address, "off") == ""
    assert secretspace_server.logged_address(address, "full") == (address or "")


@pytest.fixture
def everywhere(admin, monkeypatch, capsys):  # noqa: F811
    """Do something for every kind of log line, from OUTSIDE, with the logs
    set to ``mode``; everything written anywhere, as one text."""
    def run(mode):
        monkeypatch.setattr(admin.server.httpd, "log_addresses", mode)
        monkeypatch.setattr(admin.httpd, "log_addresses", mode)
        monkeypatch.setattr(admin.accounts, "log_addresses", mode)
        admin.state.networks = secretspace_server.parse_admin_networks(
            "203.0.113.0/24,127.0.0.0/8")   # 127...: the real connection
        real = secretspace_server.SyncServer.finish_request
        monkeypatch.setattr(
            secretspace_server.SyncServer, "finish_request",
            lambda self, request, client: real(self, request,
                                               (OUTSIDE, client[1])))
        sync = admin.server
        person = Account("carol")
        assert sync.request("POST", "/v2/accounts", person.signup_body())[0] == 201
        login(sync, person, login_key=os.urandom(32))
        session = login(sync, person)[2]["session"]
        # A vault's own log, and a deleted one's.
        admin.accounts.audit(person.vault, "upload", "carol", OUTSIDE, revision=1)
        assert sync.request("GET", "/v2/me", token=session)[0] == 200
        # An address that is out of tries.
        monkeypatch.setattr(admin.accounts, "lookups",
                            secretspace_server.AddressLimit(1, 1))
        for _ in range(2):
            sync.request("GET", "/v2/prelogin/x", token=None)
        # The admin page: refused, logged in, and through the helper.
        browser = Browser(admin.port)
        browser.login(password="not the password")
        assert browser.login()[0] == 303
        helper_post(browser, "restart")
        # An error in a connection's thread.
        for httpd in (sync.httpd, admin.httpd):
            try:
                raise RuntimeError("went wrong")
            except RuntimeError:
                httpd.handle_error(None, (OUTSIDE, 1234))
        said = capsys.readouterr()
        assert "went wrong" in said.err
        secretspace_setup._log_helper(admin.helper.calls[-1], {"ok": True})
        files = ""
        for folder, _, names in os.walk(admin.accounts.root):
            files += "".join(text(os.path.join(folder, n)) for n in names
                             if n.endswith(".log"))
        assert '"upload"' in files and '"address_paused"' in files
        assert "carol" in "".join(sync.httpd.recent_log) + files
        return {"stderr": said.err, "stdout": said.out, "files": files,
                "helper": json.dumps(admin.helper.calls) +
                capsys.readouterr().out,
                "recent": "\n".join(sync.httpd.recent_log),
                "page": browser.get("/admin/log")[2],
                "csv": browser.get("/admin/log.csv")[2]}
    return run


def test_in_full_the_address_is_in_every_log_as_before(everywhere):
    for where, said in everywhere("full").items():
        assert OUTSIDE in said or where == "stdout", where


def test_shortened_no_log_anywhere_has_the_address(everywhere):
    for where, said in everywhere("short").items():
        assert OUTSIDE not in said, where
        assert "203.0.113.0" in said or where == "stdout", where


def test_off_no_log_anywhere_has_even_the_network(everywhere):
    for where, said in everywhere("off").items():
        assert "203.0.113" not in said, where


def test_the_limits_and_the_admin_login_still_use_the_real_address(
        admin, monkeypatch):  # noqa: F811
    monkeypatch.setattr(admin.accounts, "log_addresses", "off")
    monkeypatch.setattr(admin.server.httpd, "log_addresses", "off")
    admin.browser()
    assert admin.state.sessions.addresses(ADMIN) == ["127.0.0.1"]
    Browser(admin.port).login(password="not the password")
    assert ("address", "127.0.0.1") in admin.state.limiter._failures
    assert admin.last("admin_login")["address"] == ""


def test_an_app_still_gets_a_vaults_log_with_its_address_field(tmp_path):
    store = secretspace_server.AccountStore(str(tmp_path), "off")
    store.audit("ab" * 16, "upload", "alice", "192.0.2.1", revision=1)
    [only] = store.audit_lines("ab" * 16)["lines"]
    assert only["address"] == "" and only["by"] == "alice"


# --- days -------------------------------------------------------------------------

def store_with_old_lines(tmp_path, days):
    store = secretspace_server.AccountStore(str(tmp_path), log_days=days)
    vault = os.path.join(store.vaults.root, "ab" * 16)
    gone = os.path.join(store.root, "deleted", "cd" * 16 + "-20260101T000000Z")
    files = [os.path.join(store.root, "logins.log"),
             os.path.join(store.root, "attempts.log"),
             os.path.join(vault, "audit.log"), os.path.join(gone, "audit.log")]
    for path in files:
        put(path + ".1", line(400), line(100))
        put(path, line(50), line(31), line(29), line(0))
    return store, files


def test_by_default_no_line_is_ever_removed(tmp_path):
    store, files = store_with_old_lines(tmp_path, 0)
    before = [text(p + e) for p in files for e in ("", ".1")]
    assert secretspace_server.AccountStore(str(tmp_path)).log_days == 0
    assert store.prune_audit(NOW) == 0
    assert [text(p + e) for p in files for e in ("", ".1")] == before


def test_lines_older_than_the_days_go_from_every_log(tmp_path):
    store, files = store_with_old_lines(tmp_path, 30)
    assert store.prune_audit(NOW) == 4 * 4
    for path in files:
        assert text(path) == line(29) + line(0)
        assert not os.path.exists(path + ".1")   # nothing was left in it
        assert os.listdir(os.path.dirname(path)).count("audit.log") <= 1
    assert store.prune_audit(NOW) == 0


def test_a_dot_one_file_keeps_its_newer_lines(tmp_path):
    store, files = store_with_old_lines(tmp_path, 200)
    assert store.prune_audit(NOW) == 4
    for path in files:
        assert text(path + ".1") == line(100)
        assert text(path).count("\n") == 4


def test_a_line_exactly_on_the_limit_stays(tmp_path):
    store = secretspace_server.AccountStore(str(tmp_path), log_days=30)
    path = os.path.join(store.root, "logins.log")
    put(path, line(30 + 1 / DAY), line(30))
    assert store.prune_audit(NOW) == 1 and text(path) == line(30)


def test_a_line_that_cannot_be_read_goes_with_the_one_before(tmp_path):
    store = secretspace_server.AccountStore(str(tmp_path), log_days=30)
    path = os.path.join(store.root, "logins.log")
    put(path, "half a li\n", line(40), '{"at": 5}\n', "[]\n", line(1), "x\n")
    assert store.prune_audit(NOW) == 3
    assert text(path) == "half a li\n" + line(1) + "x\n"


def test_only_the_audit_logs_are_touched(tmp_path):
    store, files = store_with_old_lines(tmp_path, 30)
    others = [os.path.join(os.path.dirname(files[1]), "vault.enc"),
              os.path.join(store.root, "admins.log"),
              str(tmp_path / "bob" / "audit.log")]
    for path in others:
        put(path, line(400))
    store.prune_audit(NOW)
    assert [text(p) for p in others] == [line(400)] * 3


def test_a_crash_while_removing_leaves_the_file_as_it_was(tmp_path, monkeypatch):
    store, files = store_with_old_lines(tmp_path, 30)
    before = [text(p) for p in files]

    def no(*args):
        raise OSError("in use")
    monkeypatch.setattr(secretspace_server.os, "replace", no)
    store.prune_audit(NOW)
    assert [text(p) for p in files] == before
    for path in files:
        assert not [n for n in os.listdir(os.path.dirname(path))
                    if n.startswith(".tmp-")]


def test_nothing_is_lost_while_lines_are_added_and_read(tmp_path):
    """Under the locks: writers, readers and the clean-up at once."""
    store = secretspace_server.AccountStore(str(tmp_path), log_days=30)
    path = os.path.join(store.root, "logins.log")
    os.makedirs(store.root)
    stop, removed = threading.Event(), []

    def clean():
        while not stop.is_set():
            with store._audit_lock:
                with open(path, "a", encoding="utf-8", newline="") as f:
                    f.write(line(9999))
            removed.append(store.prune_audit())
            store.login_log(5)

    def write(who):
        for n in range(150):
            store.audit(None, "login", f"{who}-{n}")
    cleaner = threading.Thread(target=clean)
    cleaner.start()
    writers = [threading.Thread(target=write, args=(w,)) for w in "abc"]
    for thread in writers:
        thread.start()
    for thread in writers:
        thread.join()
    stop.set()
    cleaner.join()
    store.prune_audit()
    kept = [found["by"] for found in store.login_log(10000)]
    assert sorted(kept) == sorted(f"{w}-{n}" for w in "abc" for n in range(150))
    assert sum(removed) >= 1


def test_a_vault_can_be_deleted_while_its_log_is_cleaned(tmp_path):
    """The clean-up holds the store's lock: on Windows a folder with an open
    file in it cannot be moved."""
    store, files = store_with_old_lines(tmp_path, 30)
    with secretspace_server._lock:
        thread = threading.Thread(target=store.prune_audit, args=(NOW,))
        thread.start()
        time.sleep(0.2)
        assert thread.is_alive()
        shutil.rmtree(os.path.dirname(files[1]))
    thread.join(10)
    assert not os.path.exists(os.path.dirname(files[1]))


def test_old_lines_go_at_the_start_and_once_a_day(capsys):
    waits, ran = [], threading.Event()

    class Accounts:
        log_days = 30
        calls = 0

        def prune_audit(self):
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("a bad day")
            return 2

    def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            ran.set()
            threading.Event().wait()    # the end of the test, for the thread
    secretspace_server.start_pruning(Accounts(), sleep)
    assert ran.wait(5)
    assert waits == [24 * 3600] * 3     # it goes on after an error
    assert "Removed 2 audit log lines older than 30 days." in \
        capsys.readouterr().out


def test_without_days_nothing_runs(monkeypatch):
    monkeypatch.setattr(secretspace_server.threading, "Thread", None)
    secretspace_server.start_pruning(argparse.Namespace(log_days=0))


# --- the settings, as the server reads them ------------------------------------

def resolve(environ, **flags):
    return secretspace_server.resolve_log(argparse.Namespace(**flags), environ)


def test_with_nothing_set_the_logs_are_as_before():
    assert resolve({}) == ("full", 0)
    assert resolve({}, log_addresses=None, log_days=None) == ("full", 0)


def test_the_environment_and_the_flags_set_them():
    env = {"SECRETSPACE_LOG_ADDRESSES": "short", "SECRETSPACE_LOG_DAYS": "90"}
    assert resolve(env) == ("short", 90)
    assert resolve(env, log_addresses="off", log_days="7") == ("off", 7)


def test_a_bad_setting_writes_less_and_removes_nothing(capsys):
    assert resolve({"SECRETSPACE_LOG_ADDRESSES": "shrot",
                    "SECRETSPACE_LOG_DAYS": "-3"}) == ("off", 0)
    said = capsys.readouterr().out
    assert "'shrot'" in said and "the logs hold no addresses" in said
    assert "'-3'" in said and "no log lines are removed" in said


def test_the_server_starts_with_them(tmp_path, monkeypatch, capsys):
    """main: the settings reach the sync server, its audit logs and the
    clean-up."""
    started = {}

    class Started(secretspace_server.SyncServer):
        def serve_forever(self, *args):
            started["httpd"] = self
    monkeypatch.setattr(secretspace_server, "SyncServer", Started)
    monkeypatch.setattr(secretspace_server, "start_pruning",
                        lambda accounts: started.update(accounts=accounts))
    (tmp_path / "token").write_text("t" * 40)
    secretspace_server.main([
        "--port", str(free_port()), "--store", str(tmp_path / "store"),
        "--token-file", str(tmp_path / "token"), "--admin-port", "0",
        "--log-addresses", "short", "--log-days", "90"])
    httpd = started["httpd"]
    httpd.server_close()
    assert (httpd.log_addresses, httpd.log_days) == ("short", 90)
    assert httpd.accounts is started["accounts"]
    assert (httpd.accounts.log_addresses, httpd.accounts.log_days) == ("short", 90)
    assert "Logs: addresses short, audit log lines kept 90 days." in \
        capsys.readouterr().out


def free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- secretspace-setup log ---------------------------------------------------------

@pytest.fixture
def configured(tmp_path):
    run_setup(tmp_path, argv=["setup", "--host", "10.8.0.1", "--port", "9000"])
    return tmp_path


def saved(folder):
    return secretspace_setup.read_settings(folder / "sync.env")


def test_setup_log_shows_what_the_logs_keep(configured):
    before = (configured / "sync.env").read_bytes()
    out, system = run_setup(configured, argv=["log"],
                            system=FakeSystem(active=True))
    assert "Addresses in the logs: in full." in out and "no limit of days" in out
    assert (configured / "sync.env").read_bytes() == before
    assert not system.restarted


def test_setup_log_changes_one_or_both_and_restarts(configured):
    out, system = run_setup(configured, argv=["log", "--addresses", "short"],
                            system=FakeSystem(active=True))
    assert saved(configured)["LOG_ADDRESSES"] == "short"
    assert "LOG_DAYS" not in saved(configured) and system.restarted
    assert "older lines are not rewritten" in out
    out, _ = run_setup(configured, argv=["log", "--days", "90"])
    assert (saved(configured)["LOG_ADDRESSES"], saved(configured)["LOG_DAYS"]) == \
        ("short", "90")
    assert "kept 90 days" in out and "removed when the server starts" in out


def test_back_to_the_defaults_sync_env_is_what_it_was(configured):
    before = (configured / "sync.env").read_bytes()
    run_setup(configured, argv=["log", "--addresses", "off", "--days", "7"])
    assert (configured / "sync.env").read_bytes() != before
    run_setup(configured, argv=["log", "--addresses", "full", "--days", "0"])
    assert (configured / "sync.env").read_bytes() == before


def test_the_same_again_changes_nothing_and_does_not_restart(configured):
    run_setup(configured, argv=["log", "--days", "7"])
    out, system = run_setup(configured, argv=["log", "--days", "7"],
                            system=FakeSystem(active=True))
    assert "Nothing changed." in out and not system.restarted


@pytest.mark.parametrize("argv", [
    ["--addresses", "none"], ["--days", "-1"], ["--days", "3651"],
    ["--days", "1.5"], ["--days", "ten"], ["--addresses", "short", "--days", "x"]])
def test_setup_log_refuses_what_is_not_a_setting(configured, argv):
    before = (configured / "sync.env").read_bytes()
    with pytest.raises(SystemExit) as stop:
        run_setup(configured, argv=["log", *argv])
    assert "Nothing changed." in str(stop.value)
    assert (configured / "sync.env").read_bytes() == before


def test_other_setup_commands_keep_the_log_settings(configured):
    run_setup(configured, argv=["log", "--addresses", "off", "--days", "30"])
    for argv in (["setup", "--keep", "--port", "9100"],
                 ["admin", "port", "8443"], ["admin", "networks", "default"]):
        run_setup(configured, argv=argv)
        assert (saved(configured)["LOG_ADDRESSES"],
                saved(configured)["LOG_DAYS"]) == ("off", "30"), argv


def test_the_menu_asks_for_them(configured):
    out, _ = run_setup(configured, answers=["6", "short", "", "7"],
                       argv=["menu"])
    assert "6) What the logs keep (addresses, days)" in out
    assert saved(configured)["LOG_ADDRESSES"] == "short"
    assert "LOG_DAYS" not in saved(configured)


def test_on_windows_the_task_gets_them(tmp_path):
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787"],
              platform="windows")
    plain = secretspace_setup.task_arguments("C:\\x", "0.0.0.0", 8787)
    assert "--log" not in plain.replace("--log-file", "")
    asked = {"LOG_ADDRESSES": "short", "LOG_DAYS": "90"}
    given = secretspace_setup.task_arguments("C:\\x", "0.0.0.0", 8787,
                                             admin=asked)
    assert given.endswith("--log-addresses short --log-days 90")
    system = FakeSystem()
    run_setup(tmp_path, argv=["log", "--addresses", "short", "--days", "90"],
              platform="windows", system=system)
    assert system.ran("--log-addresses short --log-days 90")


# --- the admin page and its helper ------------------------------------------------

@pytest.mark.parametrize("args, clean", [
    (["short", "90"], ["short", "90"]), (["OFF", "0"], ["off", "0"]),
    (["full", "0030"], ["full", "30"]), (["full", "3650"], ["full", "3650"])])
def test_set_log_takes(args, clean):
    assert secretspace_server.check_helper_request("set-log", args) == clean


@pytest.mark.parametrize("args", [
    [], ["short"], ["short", ""], ["", "5"], ["no", "5"], ["short", "3651"],
    ["short", "-1"], ["short", "5;id"], ["--addresses", "5"],
    ["short", "5", "6"], ["short", 5], "short 5"])
def test_set_log_refuses(args):
    with pytest.raises(ValueError):
        secretspace_server.check_helper_request("set-log", args)


def test_the_helper_writes_sync_env_and_restarts_after(set_up):  # noqa: F811
    reply, then, system = dispatch(set_up, {"action": "set-log",
                                            "args": ["short", "90"]})
    assert reply["ok"] is True, reply
    settings = secretspace_setup.read_settings(
        os.path.join(str(set_up), "sync.env"))
    assert (settings["LOG_ADDRESSES"], settings["LOG_DAYS"]) == ("short", "90")
    assert not system.restarted and then is not None


def test_the_log_page_shows_and_changes_what_the_logs_keep(admin):  # noqa: F811
    browser = admin.browser()
    page = browser.get("/admin/log")[2]
    assert "<h2>What the logs keep</h2>" in page
    assert "<dd>In full</dd>" in page and "No limit of days" in page
    assert "Older lines are not rewritten." in page
    form = re.search(r'<form[^>]*action="/admin/helper".*?</form>', page,
                     re.S).group(0)
    assert 'value="set-log"' in form and 'name="csrf"' in form
    assert 'name="password"' in form and "data-confirm=" in form
    assert '<option value="full" selected>' in form
    assert helper_post(browser, "set-log", "short", "90")[1]["Location"] == \
        "/admin/log"
    assert admin.helper.calls == [{"action": "set-log", "args": ["short", "90"],
                                   "admin": ADMIN, "address": "127.0.0.1"}]
    page = browser.get("/admin/log")[2]
    assert "The server restarts now: log in again in a minute." in page
    assert "asked the admin helper to change what the logs keep" in page
    admin.accounts.log_addresses, admin.accounts.log_days = "short", 90
    page = browser.get("/admin/log")[2]
    assert "<dd>90 days</dd>" in page and '<option value="short" selected>' in page


def test_changing_them_needs_the_password_the_token_and_the_origin(admin):  # noqa: F811
    browser = admin.browser()
    helper_post(browser, "set-log", "off", "1", password="wrong password here")
    form = {"action": "set-log", "arg1": "off", "arg2": "1", "password": PASSWORD}
    assert browser.post("/admin/helper", form, csrf=False)[0] == 403
    assert browser.post("/admin/helper", form,
                        origin="https://evil.example")[0] == 403
    assert Browser(admin.port).request("POST", "/admin/helper", form)[0] == 403
    helper_post(browser, "set-log", "off", "-1")
    helper_post(browser, "set-log", "off", "")
    assert admin.helper.calls == []
    assert "Nothing was done." in browser.get("/admin/log")[2]
