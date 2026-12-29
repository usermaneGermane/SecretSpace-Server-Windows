"""
The addresses of a reverse proxy (6.0.0): the setup's `public-urls`, how the
setting reaches the server, and what the admin page shows. What the server does
with them is in test_login_signature.py.
"""

import pytest

from test_admin_web import admin  # noqa: F401  (fixture)
from test_server_http import server  # noqa: F401  (fixture)
from test_server_log_settings import configured, free_port, saved  # noqa: F401
from test_server_setup import (FakeSystem, port_free, run_setup,  # noqa: F401
                               systemctl_present)
from test_server_tls import OPENSSL, make_pair
import secretspace_server
import secretspace_setup

URL = "https://pass.example.com"


def test_without_a_value_it_only_shows(configured):  # noqa: F811
    before = (configured / "sync.env").read_bytes()
    out, system = run_setup(configured, argv=["public-urls"],
                            system=FakeSystem(active=True))
    assert "Public addresses: none." in out and not system.restarted
    assert (configured / "sync.env").read_bytes() == before


def test_it_is_written_shown_and_cleared(configured):  # noqa: F811
    before = (configured / "sync.env").read_bytes()
    out, system = run_setup(
        configured, argv=["public-urls", URL + ", http://10.8.0.1:9000/"],
        system=FakeSystem(active=True))
    assert saved(configured)["PUBLIC_URLS"] == \
        "https://pass.example.com:443,http://10.8.0.1:9000"
    assert system.restarted and "http:// is not encrypted" in out
    out, _ = run_setup(configured, argv=["public-urls"])
    assert "https://pass.example.com:443" in out
    out, system = run_setup(configured, argv=[
        "public-urls", "https://pass.example.com,http://10.8.0.1:9000"],
        system=FakeSystem(active=True))
    assert "Nothing changed." in out and not system.restarted
    run_setup(configured, argv=["public-urls", "none"])
    assert (configured / "sync.env").read_bytes() == before


@pytest.mark.parametrize("text", ["pass.example.com", "https://a/path", "ftp://a"])
def test_what_is_no_address_changes_nothing(configured, text):  # noqa: F811
    before = (configured / "sync.env").read_bytes()
    with pytest.raises(SystemExit) as stop:
        run_setup(configured, argv=["public-urls", text])
    assert "Nothing changed." in str(stop.value)
    assert (configured / "sync.env").read_bytes() == before


def test_it_needs_a_setup_first(tmp_path):
    with pytest.raises(SystemExit) as stop:
        run_setup(tmp_path, argv=["public-urls", URL])
    assert "Run the setup first" in str(stop.value)


def test_other_setup_commands_keep_it(configured):  # noqa: F811
    run_setup(configured, argv=["public-urls", URL])
    for argv in (["setup", "--keep", "--port", "9100"], ["log", "--days", "7"],
                 ["admin", "port", "8443"], ["admin", "networks", "default"]):
        run_setup(configured, argv=argv)
        assert saved(configured)["PUBLIC_URLS"] == URL + ":443", argv
    run_setup(configured, argv=["public-urls", "none"])
    assert saved(configured)["LOG_DAYS"] == "7"         # nor does it take others


def test_the_menu_has_it(configured):  # noqa: F811
    out, _ = run_setup(configured, answers=["7", "", "7", URL, "8"],
                       argv=["menu"])
    assert "7) Addresses behind a reverse proxy" in out
    assert saved(configured)["PUBLIC_URLS"] == URL + ":443"


def test_on_windows_the_task_gets_it(tmp_path):
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787"],
              platform="windows")
    assert "--public-urls" not in secretspace_setup.task_arguments(
        "C:\\x", "0.0.0.0", 8787)
    system = FakeSystem()
    run_setup(tmp_path, argv=["public-urls", URL], platform="windows",
              system=system)
    assert system.ran("--public-urls https://pass.example.com:443")


def start(tmp_path, monkeypatch, *flags):
    """What main() starts, without serving."""
    started = []

    class Started(secretspace_server.SyncServer):
        def serve_forever(self, *args):
            started.append(self)
    monkeypatch.setattr(secretspace_server, "SyncServer", Started)
    (tmp_path / "token").write_text("t" * 40)
    try:
        secretspace_server.main([
            "--port", str(free_port()), "--store", str(tmp_path / "store"),
            "--token-file", str(tmp_path / "token"), "--admin-port", "0", *flags])
        return started[0]
    finally:
        for httpd in started:
            httpd.server_close()


def test_the_server_starts_with_it(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECRETSPACE_PUBLIC_URLS", URL)
    httpd = start(tmp_path, monkeypatch)
    assert httpd.identity() == ("", (URL + ":443",))
    assert "Public addresses (reverse proxy): https://pass.example.com:443" in \
        capsys.readouterr().out


def test_a_bad_value_does_not_stop_it_and_opens_nothing(tmp_path, monkeypatch,
                                                        capsys):
    httpd = start(tmp_path, monkeypatch, "--public-urls", "pass.example.com")
    assert httpd.identity() == ("", ("",))
    assert "is not an address of a server" in capsys.readouterr().out


@pytest.mark.skipif(OPENSSL is None, reason="no openssl here")
def test_with_https_it_knows_its_certificate_from_the_start(tmp_path,
                                                            monkeypatch):
    # The real openssl, not the one systemctl_present makes up.
    monkeypatch.setattr(secretspace_setup.shutil, "which", lambda name: OPENSSL)
    cert, key = make_pair(str(tmp_path))
    httpd = start(tmp_path, monkeypatch, "--cert", cert, "--key", key)
    assert httpd.identity().certificate == \
        secretspace_server.certificate_facts(cert)["sha256"]


def test_the_network_page_shows_it(admin):  # noqa: F811
    browser = admin.browser()
    page = browser.get("/admin/network")[2]
    assert "<h2>Behind a reverse proxy</h2>" in page
    assert "No address is entered." in page
    assert "public-urls https://pass.example.com</code>" in page
    admin.server.httpd.public_urls = ("https://pass.example.com:443",)
    page = browser.get("/admin/network")[2]
    assert '<span class="chip">https://pass.example.com:443</span>' in page
    assert "No address is entered." not in page


def test_a_bad_value_is_no_address_on_the_page(admin):  # noqa: F811
    admin.server.httpd.public_urls = ("",)
    assert "No address is entered." in \
        admin.browser().get("/admin/network")[2]
