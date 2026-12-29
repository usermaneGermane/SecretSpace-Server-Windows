"""
The admin page's privileged helper (secretspace_setup.py, DESIGN-ADMIN-WEB.md):
its fixed allow-list, the checks on every argument, how each action is
carried out -- always as the setup's own commands with an argument list,
never a shell string -- and its two transports: a Unix socket on Linux and
request files on Windows.

Nothing here runs a system command: every `run` is FakeSystem, which records
what would have run.
"""

import hashlib
import json
import os
import re
import socket
import threading
import time

import pytest

# Also puts server/ on the path; the two autouse fixtures stand in for
# `which` and the port check, as in the setup's own tests.
from test_server_setup import (FakeSystem, run_setup,  # noqa: F401
                               systemctl_present, port_free)
import secretspace_server                                           # noqa: E402
import secretspace_setup                                            # noqa: E402

check = secretspace_server.check_helper_request


# --- the allow-list -------------------------------------------------------------------

@pytest.mark.parametrize("action, args, clean", [
    ("set-port", ["sync", "1024"], ["sync", "1024"]),
    ("set-port", ["sync", "65535"], ["sync", "65535"]),
    ("set-port", ["sync", "09443"], ["sync", "9443"]),
    ("set-port", ["admin", "443"], ["admin", "443"]),
    ("set-port", ["admin", "0"], ["admin", "0"]),
    ("firewall-allow", ["192.168.0.1"], ["192.168.0.1"]),
    ("firewall-allow", ["192.168.0.1/32"], ["192.168.0.1"]),
    ("firewall-allow", ["10.20.0.9/24"], ["10.20.0.0/24"]),
    ("firewall-remove", ["10.20.0.0/24"], ["10.20.0.0/24"]),
    ("tls-new", [], []),
    ("tls-new", ["10.0.0.5"], ["10.0.0.5"]),
    ("tls-new", ["fd00::5"], ["fd00::5"]),
    ("tls-new", ["Sync.Example.LAN"], ["sync.example.lan"]),
    ("update", [], []),
    ("restart", [], []),
])
def test_what_the_helper_takes(action, args, clean):
    assert check(action, args) == clean


@pytest.mark.parametrize("action, args", [
    ("reboot", []), ("shell", ["id"]), ("", []), (None, []), (["restart"], []),
    ("RESTART", []), ("restart ", []), ("set-port", ["sync"]),
    ("set-port", ["sync", "80"]), ("set-port", ["sync", "1023"]),
    ("set-port", ["sync", "65536"]), ("set-port", ["sync", "0"]),
    ("set-port", ["admin", "65536"]), ("set-port", ["ssh", "22"]),
    ("set-port", ["sync", "-1"]), ("set-port", ["sync", "9443;id"]),
    ("set-port", ["sync", "9443", "x"]), ("set-port", ["sync", " 9443"]),
    ("set-port", ["sync", 9443]), ("set-port", "sync 9443"),
    ("firewall-allow", []), ("firewall-allow", ["0.0.0.0/0"]),
    ("firewall-allow", ["10.0.0.0/0"]), ("firewall-allow", ["any"]),
    ("firewall-allow", ["10.0.0.1,10.0.0.2"]), ("firewall-allow", ["fd00::/8"]),
    ("firewall-allow", ["10.0.0.1 -j ACCEPT"]), ("firewall-allow", ["300.1.1.1"]),
    ("firewall-allow", ["10.0.0.1", "10.0.0.2"]), ("firewall-remove", ["-"]),
    ("tls-new", ["-subj"]), ("tls-new", ["a,DNS:evil"]), ("tls-new", ["a b"]),
    ("tls-new", ["fe80::1%eth0"]), ("tls-new", ["x" * 254]),
    ("tls-new", ["a", "b"]), ("tls-new", ["host_name"]), ("tls-new", [""]),
    ("update", ["--allow-downgrades"]), ("restart", ["now"]), ("update", None),
])
def test_everything_else_is_refused(action, args):
    with pytest.raises(ValueError):
        check(action, args)


def test_the_allow_list_is_exactly_the_designs():
    assert secretspace_server.HELPER_ACTIONS == (
        "set-port", "set-admin-networks", "set-log", "firewall-allow",
        "firewall-remove", "tls-new", "update", "restart")


# --- set-admin-networks (5.1.6) -----------------------------------------------------

@pytest.mark.parametrize("text, clean", [
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("192.168.1.0/24,10.8.0.0/24", "192.168.1.0/24,10.8.0.0/24"),
    ("192.168.1.77/24", "192.168.1.0/24"),           # strict=False
    ("10.0.0.5", "10.0.0.5/32"),
    ("fd00::/8,FE80::/10", "fd00::/8,fe80::/10"),
    ("10.0.0.0/8,10.0.0.0/8", "10.0.0.0/8"),          # each once
    (",".join(f"10.{i}.0.0/16" for i in range(16)),
     ",".join(f"10.{i}.0.0/16" for i in range(16))),
    (",".join(f"fd00:1234:5678:{i + 1:x}::/64" for i in range(16)),
     ",".join(f"fd00:1234:5678:{i + 1:x}::/64" for i in range(16))),
])
def test_set_admin_networks_takes(text, clean):
    assert check("set-admin-networks", [text]) == [clean]


@pytest.mark.parametrize("args", [
    [], ["10.0.0.0/8", "10.1.0.0/16"], ["10.0.0.0/8, 10.1.0.0/16"],
    [" 10.0.0.0/8"], ["10.0.0.0/8 "], ["0.0.0.0/0"], ["::/0"],
    ["10.0.0.0/8,0.0.0.0/0"], ["10.0.0.0/8,::/0"], ["10.0.0.0/8;rm"],
    ["10.0.0.0/8;rm -rf /"], ["-10.0.0.0/8"], ["--help"], ["-h"],
    ["10.0.0.0/8,-x"], ["10.0.0.0/8\n10.1.0.0/16"], ["10.0.0.0/8`id`"],
    ["10.0.0.0/8$(id)"], ["10.0.0.0/8|id"], ["10.0.0.0/8&id"],
    ["default"], ["any"], ["300.1.1.1/8"], ["10.0.0.0/33"], ["fe80::1%eth0"],
    ["10.0.0.0/8,,10.1.0.0/16"], [","], [""], ["abc"], ["dead:beef"],
    [",".join(f"10.{i}.0.0/16" for i in range(17))], ["1" * 1025],
    [10], "10.0.0.0/8", None,
])
def test_set_admin_networks_refuses(args):
    with pytest.raises(ValueError):
        check("set-admin-networks", args)


def test_set_admin_networks_writes_sync_env_and_restarts_after(set_up):
    reply, then, system = dispatch(set_up, {
        "action": "set-admin-networks",
        "args": ["192.168.1.0/24,10.8.0.0/24"]})
    assert reply["ok"] is True, reply
    assert settings(set_up)["ADMIN_NETWORKS"] == "192.168.1.0/24,10.8.0.0/24"
    assert settings(set_up)["PORT"] == "8787"
    # The ufw rules for the admin page (443), as `admin networks` adds them.
    assert system.ran("ufw allow from 192.168.1.0/24 to any port 443 proto tcp")
    assert system.ran("ufw allow from 10.8.0.0/24 to any port 443 proto tcp")
    assert "answers on: 192.168.1.0/24, 10.8.0.0/24" in reply["message"]
    assert not system.restarted                      # not yet
    then()
    assert system.restarted


def test_set_admin_networks_runs_the_setup_with_an_argument_list(set_up):
    seen = []

    def setup(argv, ask, say, run):
        seen.append(argv)
    reply, then, _ = dispatch(set_up, {"action": "set-admin-networks",
                                       "args": ["10.8.0.7/24"]}, setup=setup)
    assert reply["ok"] is True and then is not None
    assert seen == [["--config-dir", str(set_up), "--platform", "linux",
                     "--defer-restart", "admin", "networks", "10.8.0.0/24"]]


def test_set_admin_networks_on_windows_updates_the_task(tmp_path):
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787"],
              platform="windows")
    reply, then, system = dispatch(tmp_path, {
        "action": "set-admin-networks", "args": ["10.8.0.0/24"]},
        platform="windows")
    assert reply["ok"] is True, reply
    assert settings(tmp_path)["ADMIN_NETWORKS"] == "10.8.0.0/24"
    task = system.ran("Register-ScheduledTask")
    assert task and "--admin-networks 10.8.0.0/24" in task[-1]
    assert not system.ran("ufw")
    assert then is not None


@pytest.mark.parametrize("args", [["0.0.0.0/0"], ["10.0.0.0/8;rm"],
                                  ["-10.0.0.0/8"], ["10.0.0.0/8 10.1.0.0/16"]])
def test_a_bad_set_admin_networks_does_nothing(set_up, args):
    before = (set_up / "sync.env").read_text()
    reply, then, system = dispatch(set_up, {"action": "set-admin-networks",
                                            "args": args})
    assert reply["ok"] is False and then is None and system.calls == []
    assert (set_up / "sync.env").read_text() == before


# --- carrying it out ------------------------------------------------------------------

@pytest.fixture
def set_up(tmp_path):
    """A server set up as by the setup: 0.0.0.0:8787, one extra address."""
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787",
                              "--allow-from", "192.168.0.1"])
    return tmp_path


def dispatch(config_dir, request, platform="linux", system=None, **kw):
    system = system or FakeSystem(active=True, ufw=True)
    reply, then = secretspace_setup.helper_dispatch(
        request, str(config_dir), platform, system, **kw)
    return reply, then, system


def settings(config_dir):
    return secretspace_setup.read_settings(os.path.join(config_dir, "sync.env"))


@pytest.mark.parametrize("request_", [
    {"action": "restart", "args": [], "shell": "id"},
    {"action": "restart", "args": [], "password": "x"},
    ["restart"], "restart", None, {"action": "reboot", "args": []},
    {"action": "set-port", "args": ["sync", "22"]},
])
def test_a_bad_request_does_nothing(set_up, request_):
    before = (set_up / "sync.env").read_text()
    reply, then, system = dispatch(set_up, request_)
    assert reply["ok"] is False and reply["message"]
    assert then is None and system.calls == []
    assert (set_up / "sync.env").read_text() == before


def test_set_the_sync_port_restarts_only_after_the_answer(set_up):
    reply, then, system = dispatch(set_up, {"action": "set-port",
                                            "args": ["sync", "9443"]})
    assert reply["ok"] is True, reply
    assert settings(set_up)["PORT"] == "9443"
    assert settings(set_up)["ALLOW_FROM"] == "192.168.0.1"
    assert system.ran("ufw allow from 192.168.0.1 to any port 9443")
    assert not system.restarted                      # not yet
    then()
    assert system.restarted


def test_set_the_admin_port(set_up):
    reply, then, system = dispatch(set_up, {"action": "set-port",
                                            "args": ["admin", "8443"]})
    assert reply["ok"] is True
    assert settings(set_up)["ADMIN_PORT"] == "8443"
    assert not system.restarted
    then()
    assert system.restarted
    reply, _, _ = dispatch(set_up, {"action": "set-port",
                                    "args": ["admin", "8787"]})
    assert reply["ok"] is False and "sync port" in reply["message"]
    assert settings(set_up)["ADMIN_PORT"] == "8443"


def test_firewall_allow_and_remove(set_up):
    reply, then, system = dispatch(set_up, {"action": "firewall-allow",
                                            "args": ["10.20.0.0/24"]})
    assert reply["ok"] is True and then is None
    assert settings(set_up)["ALLOW_FROM"] == "192.168.0.1,10.20.0.0/24"
    assert system.ran("ufw allow from 10.20.0.0/24 to any port 8787")
    assert not system.restarted
    reply, _, _ = dispatch(set_up, {"action": "firewall-allow",
                                    "args": ["10.20.0.0/24"]})
    assert reply["ok"] is True and "already" in reply["message"]
    reply, _, system = dispatch(set_up, {"action": "firewall-remove",
                                         "args": ["192.168.0.1"]})
    assert reply["ok"] is True
    assert settings(set_up)["ALLOW_FROM"] == "10.20.0.0/24"
    assert system.ran("ufw delete allow from 192.168.0.1 to any port 8787")
    reply, _, _ = dispatch(set_up, {"action": "firewall-remove",
                                    "args": ["172.16.0.1"]})
    assert reply["ok"] is False and "not on the list" in reply["message"]
    dispatch(set_up, {"action": "firewall-remove", "args": ["10.20.0.0/24"]})
    assert "ALLOW_FROM" not in settings(set_up)


def test_firewall_before_the_setup(tmp_path):
    reply, _, system = dispatch(tmp_path, {"action": "firewall-allow",
                                           "args": ["10.0.0.1"]})
    assert reply["ok"] is False and "not set up" in reply["message"]
    assert system.calls == []


def test_a_new_certificate_with_an_extra_name(set_up):
    seen = []

    def setup(argv, ask, say, run):
        seen.append(argv)
        say("made it")
    reply, then, _ = dispatch(set_up, {"action": "tls-new",
                                       "args": ["sync.example.lan"]},
                              setup=setup)
    assert reply == {"ok": True, "message": "made it"}
    assert seen == [["--config-dir", str(set_up), "--platform", "linux",
                     "--defer-restart", "tls", "on", "--yes", "--add-name",
                     "sync.example.lan"]]
    assert then is not None
    reply, _, _ = dispatch(set_up, {"action": "tls-new", "args": []},
                           setup=setup)
    assert seen[-1][-3:] == ["tls", "on", "--yes"]


def test_a_setup_command_that_stops_is_reported(set_up):
    def setup(argv, ask, say, run):
        raise SystemExit("openssl is not installed.")
    reply, then, _ = dispatch(set_up, {"action": "tls-new", "args": []},
                              setup=setup)
    assert reply == {"ok": False, "message": "openssl is not installed."}
    assert then is None


def test_the_helper_never_asks_a_question(set_up):
    def setup(argv, ask, say, run):
        ask("Which network? ")
    reply, _, _ = dispatch(set_up, {"action": "set-port",
                                    "args": ["sync", "9000"]}, setup=setup)
    assert reply["ok"] is False and "cannot answer questions" in reply["message"]


def test_restart(set_up):
    reply, then, system = dispatch(set_up, {"action": "restart", "args": []})
    assert reply["ok"] is True and not system.calls
    then()
    assert system.calls == [["systemctl", "restart", "secretspace-sync"]]
    reply, then, system = dispatch(set_up, {"action": "restart", "args": []},
                                   platform="windows", system=FakeSystem())
    then()
    assert system.calls == [
        ["schtasks", "/End", "/TN", "SecretSpace Sync Server"],
        ["schtasks", "/Run", "/TN", "SecretSpace Sync Server"]]


def test_update_on_linux(set_up):
    reply, then, system = dispatch(set_up, {"action": "update", "args": []})
    assert reply["ok"] is True and then is None
    assert system.calls[0] == ["apt-get", "update", "-q"]
    run = system.calls[1]
    assert run[:2] == ["systemd-run", "--unit"]
    assert run[-6:] == ["/usr/bin/apt-get", "install", "--only-upgrade", "-y",
                        "-q", "secretspace-server"]
    reply, _, _ = dispatch(set_up, {"action": "update", "args": []},
                           system=FakeSystem(fail=("apt-get update",)))
    assert reply["ok"] is False and "apt-get update failed" in reply["message"]


def test_every_command_is_an_argument_list(set_up):
    """Never a shell string: each command the helper runs is a list of
    separate arguments (the Windows task's PowerShell comes from the setup
    and quotes what it is given)."""
    system = FakeSystem(active=True, ufw=True)
    for request in ({"action": "set-port", "args": ["sync", "9443"]},
                    {"action": "firewall-allow", "args": ["10.9.0.0/16"]},
                    {"action": "update", "args": []},
                    {"action": "restart", "args": []}):
        _, then, _ = dispatch(set_up, request, system=system)
        if then:
            then()
    assert system.calls
    assert all(isinstance(c, list) and all(isinstance(a, str) for a in c)
               for c in system.calls)


# --- Windows: the update ---------------------------------------------------------------------

REPO = secretspace_server.RELEASE_REPOS["windows"]
INSTALLER_BYTES = b"MZ pretend installer"


def release(version="9.0.0", digest=None, url_prefix=None):
    prefix = url_prefix or f"https://github.com/{REPO}/releases/download/v{version}/"
    digest = digest or hashlib.sha256(INSTALLER_BYTES).hexdigest()
    files = {
        f"https://api.github.com/repos/{REPO}/releases/latest": json.dumps({
            "tag_name": f"v{version}",
            "assets": [{"name": "SecretSpace-Server-Installer.exe",
                        "browser_download_url": prefix + "SecretSpace-Server-Installer.exe"},
                       {"name": "SHA256SUMS.txt",
                        "browser_download_url": prefix + "SHA256SUMS.txt"}]}).encode(),
        prefix + "SHA256SUMS.txt":
            f"{digest}  SecretSpace-Server-Installer.exe\n".encode(),
        prefix + "SecretSpace-Server-Installer.exe": INSTALLER_BYTES}

    def fetch(url, limit=1_000_000):
        return files[url]
    return fetch


def test_windows_update_checks_the_hash_then_runs_the_installer(tmp_path, security):
    launched, system = [], FakeSystem()
    done, message = secretspace_setup.update_windows(
        system, str(tmp_path), fetch=release(), launch=launched.append,
        current="5.1.0")
    assert done and "Installing SecretSpace Server 9.0.0" in message
    [argv] = launched
    assert argv[1:] == ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
    folder = os.path.dirname(argv[0])
    assert os.path.dirname(folder) == str(tmp_path)
    assert re.fullmatch(r"update-[0-9a-f]{32}", os.path.basename(folder))
    with open(argv[0], "rb") as f:
        assert f.read() == INSTALLER_BYTES
    # Rights of its own, and none for the server (LOCAL SERVICE).
    assert security.rights(folder) == (None, "own")


def test_windows_update_refuses_a_wrong_hash(tmp_path):
    launched = []
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path), fetch=release(digest="0" * 64),
        launch=launched.append, current="5.1.0")
    assert not done and "does not match" in message and launched == []


def test_windows_update_refuses_files_from_elsewhere(tmp_path):
    launched = []
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path),
        fetch=release(url_prefix="https://evil.example/"),
        launch=launched.append, current="5.1.0")
    assert not done and launched == []


def test_windows_update_when_up_to_date(tmp_path):
    launched = []
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path), fetch=release("5.1.0"),
        launch=launched.append, current="5.1.0")
    assert done and "Up to date" in message and launched == []


@pytest.mark.parametrize("newest, current, runs", [
    ("5.1.10", "5.1.9", True), ("5.1.9", "5.1.10", False),
    ("5.1.10", "5.1.10", False), ("5.2.0", "5.1.10", True)])
def test_windows_update_compares_versions_as_numbers(tmp_path, newest, current,
                                                     runs):
    launched = []
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path), fetch=release(newest),
        launch=launched.append, current=current)
    assert done and bool(launched) is runs
    assert ("Up to date" in message) is not runs


def test_windows_update_offline(tmp_path):
    def fetch(url, limit=0):
        raise OSError("no network")
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path), fetch=fetch, launch=None, current="5.1.0")
    assert not done and "no network" in message


# --- Linux: the socket -------------------------------------------------------------------------

class FakeConn:
    def __init__(self, data, uid=1001):
        self.data, self.uid, self.sent = data, uid, b""

    def settimeout(self, seconds):
        pass

    def recv(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    def sendall(self, data):
        self.sent += data


def connection(data, uid=1001, allowed=(0, 1001)):
    asked = []

    def fake_dispatch(request, config_dir, platform, run):
        asked.append((request, platform))
        return {"ok": True, "message": "ok"}, "THEN"
    conn = FakeConn(data, uid)
    then = secretspace_setup.helper_connection(
        conn, set(allowed), "/etc/secretspace", FakeSystem(),
        dispatch=fake_dispatch, uid_of=lambda c: c.uid)
    return json.loads(conn.sent), then, asked


def test_the_socket_takes_requests_from_the_service_account_and_root():
    request = {"action": "restart", "args": []}
    for uid in (0, 1001):
        reply, then, asked = connection(json.dumps(request).encode() + b"\n", uid)
        assert reply["ok"] and then == "THEN" and asked == [(request, "linux")]


def test_the_socket_refuses_anyone_else():
    reply, then, asked = connection(b'{"action": "restart", "args": []}\n',
                                    uid=1002)
    assert reply == {"ok": False, "message": "Not allowed."}
    assert then is None and asked == []


def test_the_socket_refuses_what_is_not_a_request():
    for data in (b"", b"not json\n", b"\xff\xfe\n",
                 b"x" * (secretspace_server.HELPER_MESSAGE_MAX + 10)):
        reply, then, asked = connection(data)
        assert reply["ok"] is False and then is None and asked == []


def test_peer_uid_reads_the_kernels_answer():
    import struct

    class Conn:
        def getsockopt(self, level, option, size):
            assert size == struct.calcsize("3i")
            return struct.pack("3i", 1234, 1001, 1001)
    if not hasattr(socket, "SO_PEERCRED"):
        pytest.skip("no SO_PEERCRED here")
    assert secretspace_setup.peer_uid(Conn()) == 1001


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or os.name == "nt",
                    reason="Unix sockets")
def test_socket_helper_end_to_end(tmp_path):
    """The server's SocketHelper and the helper's helper_connection, on a
    real Unix socket (as the same user, which the helper lets in here)."""
    path = str(tmp_path / "helper.sock")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    asked = []

    def serve():
        conn, _ = listener.accept()
        with conn:
            secretspace_setup.helper_connection(
                conn, {os.getuid()}, str(tmp_path), FakeSystem(),
                dispatch=lambda r, c, p, run: (asked.append(r) or
                                               ({"ok": True, "message": "hi"}, None)))
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    reply = secretspace_server.SocketHelper(path, timeout=10).call(
        {"action": "restart", "args": []})
    thread.join(5)
    listener.close()
    assert reply == {"ok": True, "message": "hi"}
    assert asked == [{"action": "restart", "args": []}]


def test_socket_helper_says_when_the_helper_is_not_running(tmp_path):
    helper = secretspace_server.SocketHelper(str(tmp_path / "nothing.sock"), 2)
    with pytest.raises(secretspace_server.HelperError) as e:
        helper.call({"action": "restart", "args": []})
    assert "not running" in str(e.value) or "Unix sockets" in str(e.value)


# --- Windows: request files ------------------------------------------------------------------------

def folders(tmp_path):
    requests = tmp_path / secretspace_server.HELPER_REQUESTS
    replies = tmp_path / secretspace_server.HELPER_REPLIES
    requests.mkdir()
    replies.mkdir()
    return requests, replies


def test_request_files_are_answered_and_removed(tmp_path):
    requests, replies = folders(tmp_path)
    rid = "a" * 32
    (requests / f"{rid}.json").write_text(json.dumps(
        {"action": "restart", "args": []}))
    (requests / "evil.json").write_text("{}")
    (requests / f"{'c' * 32}.json").write_text("not json")
    afterwards = []
    count = secretspace_setup.process_helper_requests(
        str(tmp_path), FakeSystem(),
        dispatch=lambda r, c, p, run: ({"ok": True, "message": p},
                                       lambda: afterwards.append(r)),
        sleep=lambda s: None)
    assert count == 2
    assert os.listdir(requests) == []                 # all taken, the odd one too
    assert json.loads((replies / f"{rid}.json").read_text()) == \
        {"ok": True, "message": "windows"}
    assert json.loads((replies / f"{'c' * 32}.json").read_text())["ok"] is False
    assert afterwards == [{"action": "restart", "args": []}]


def test_a_request_being_written_waits(tmp_path):
    requests, _ = folders(tmp_path)
    (requests / f"{'a' * 32}.part").write_text("{")
    assert secretspace_setup.process_helper_requests(str(tmp_path), FakeSystem()) == 0
    assert os.listdir(requests) == [f"{'a' * 32}.part"]
    assert secretspace_setup.process_helper_requests(
        str(tmp_path), FakeSystem(), clock=lambda: time.time() + 120) == 0
    assert os.listdir(requests) == []


def test_file_helper_end_to_end(tmp_path):
    """The server's FileHelper and the helper's request loop, on real
    folders; the real dispatch, so the allow-list is the real one."""
    folders(tmp_path)
    stop = threading.Event()
    system = FakeSystem()

    def loop():
        while not stop.is_set():
            secretspace_setup.process_helper_requests(str(tmp_path), system,
                                                      sleep=lambda s: None)
            time.sleep(0.05)
    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    helper = secretspace_server.FileHelper(
        str(tmp_path / secretspace_server.HELPER_REQUESTS),
        str(tmp_path / secretspace_server.HELPER_REPLIES), timeout=10, poll=0.05)
    try:
        assert helper.call({"action": "reboot", "args": []})["ok"] is False
        reply = helper.call({"action": "restart", "args": []})
        assert reply["ok"] is True
    finally:
        stop.set()
        thread.join(5)
    assert ["schtasks", "/Run", "/TN", "SecretSpace Sync Server"] in system.calls


def test_file_helper_without_the_helper(tmp_path):
    with pytest.raises(secretspace_server.HelperError) as e:
        secretspace_server.FileHelper(str(tmp_path / "x"), str(tmp_path / "y")
                                      ).call({"action": "restart", "args": []})
    assert "Installer.exe again" in str(e.value)
    requests, replies = folders(tmp_path)
    now = [0.0]
    helper = secretspace_server.FileHelper(
        str(requests), str(replies), timeout=5, sleep=lambda s: now.__setitem__(
            0, now[0] + 1), clock=lambda: now[0])
    with pytest.raises(secretspace_server.HelperError) as e:
        helper.call({"action": "restart", "args": []})
    assert "did not answer" in str(e.value)
    assert os.listdir(requests) == []                 # its request taken back


def test_the_folders_let_the_server_write_requests_and_read_replies(tmp_path, security):
    secretspace_setup.helper_folders(FakeSystem(), str(tmp_path))
    assert security.rights(tmp_path / secretspace_server.HELPER_REQUESTS) == (
        secretspace_setup.MODIFIES, "own")
    assert security.rights(tmp_path / secretspace_server.HELPER_REPLIES) == (
        secretspace_setup.READS, "own")
