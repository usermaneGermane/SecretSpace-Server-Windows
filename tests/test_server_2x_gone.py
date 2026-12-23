"""
The routes of SecretSpace 2.x are gone (5.1.9, SEC-50).

/vault/<name> answers 410 to everyone alike: with the server's token, a wrong
one or none, whatever the method, and whether or not a vault of that name is
in the store. The files 2.x stored, and the token, stay where they are.
"""

import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tarfile
import time

import pytest

from test_server_http import TOKEN, VAULT_1, server  # noqa: F401  (fixture)
from test_server_v2 import Account, session_for, signup
import secretspace_server                                           # noqa: E402

GONE = {"error": secretspace_server.GONE_2X}
METHODS = ["GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS", "TRACE",
           "PROPFIND"]
SERVER_PY = os.path.abspath(secretspace_server.__file__)


def old_vault(root, name="alice"):
    """What a 2.x app left in the store: vault, metadata, history."""
    folder = os.path.join(str(root), name)
    os.makedirs(os.path.join(folder, "history"))
    for path, text in (("vault.enc", VAULT_1),
                       ("meta.json", json.dumps({"revision": 7})),
                       (os.path.join("history", "00000006.enc"), "older")):
        with open(os.path.join(folder, path), "w", encoding="utf-8") as f:
            f.write(text)


def tree(root) -> dict:
    """Every file under ``root``: its SHA-256 and its time."""
    found = {}
    for folder, _, files in os.walk(str(root)):
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "rb") as f:
                found[os.path.relpath(path, str(root))] = (
                    hashlib.sha256(f.read()).hexdigest(),
                    os.stat(path).st_mtime_ns)
    return found


# --- one answer for everyone --------------------------------------------------

def test_the_answer_says_what_to_do():
    text = secretspace_server.GONE_2X
    assert "2.x" in text and "SecretSpace 3 or newer" in text
    # 3 and 4 are refused too, so it names the version that works.
    assert f"Install SecretSpace {secretspace_server.MIN_CLIENT['windows']}" \
        in text


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("path", [
    "/vault/alice", "/vault/alice/meta", "/vault/nobody", "/vault/nobody/meta",
    "/vault", "/vault/", "/vault/alice?x=1", "//vault//alice",
    "/vault/../alice", "/vault/_v2", "/vault/a/b/c"])
def test_every_request_gets_the_same_410(server, method, path):
    old_vault(server.store.root)
    before = tree(server.store.root)
    body = {"blob": VAULT_1} if method in ("PUT", "POST", "PATCH") else None
    seen = set()
    for headers in ({}, {"Authorization": f"Bearer {TOKEN}"},
                    {"Authorization": "Bearer wrong-token-of-a-decent-length"},
                    {"Authorization": f"Bearer {TOKEN}", "If-Match": "*",
                     "X-SecretSpace-Drop-History": "1"},
                    {secretspace_server.HEADER_CLIENT: "windows/4.7.0"},
                    {secretspace_server.HEADER_CLIENT: "windows/5.3.6"}):
        status, got, payload = server.request(method, path, body, headers,
                                              token=None)
        assert (status, payload) == (410, GONE)
        seen.add(tuple(sorted((k, v) for k, v in got.items() if k != "Date")))
    assert len(seen) == 1                       # the headers too
    assert tree(server.store.root) == before


def test_a_vault_that_is_there_and_one_that_is_not_answer_alike(server):
    old_vault(server.store.root)
    there = server.request("GET", "/vault/alice")
    missing = server.request("GET", "/vault/nobody")
    for answer in (there, missing):
        del answer[1]["Date"]
    assert there[0] == missing[0] and there[2] == missing[2]
    assert there[1].items() == missing[1].items()


def test_a_session_gets_it_too(server):
    alice = Account("alice")
    assert signup(server, alice)[0] == 201
    session = session_for(server, alice)
    assert server.request("GET", "/vault/alice", token=session)[0] == 410


def test_neither_the_token_nor_the_store_is_looked_at(server, monkeypatch):
    def looked(*_):
        raise AssertionError("looked")
    monkeypatch.setattr(secretspace_server.Handler, "_has_token", looked)
    for name in ("meta", "read", "exists", "write"):
        monkeypatch.setattr(secretspace_server.Store, name, looked)
    for method in METHODS:
        assert server.request(method, "/vault/alice")[0] == 410


def test_head_has_no_body_and_the_connection_carries_on(server):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        conn.request("HEAD", "/vault/alice")
        answer = conn.getresponse()
        assert answer.status == 410 and answer.read() == b""
        sock = conn.sock
        # A body sent after it would be read as the next answer.
        conn.request("GET", "/health")
        answer = conn.getresponse()
        assert answer.status == 200 and json.loads(answer.read())["ok"]
        assert conn.sock is sock
    finally:
        conn.close()


def test_nothing_else_is_taken_for_the_old_route(server):
    for path in ("/vaults", "/vaultx/alice", "/v2/vault", "/x/vault/alice",
                 "/?/vault/alice"):
        assert server.request("GET", path)[0] != 410
    assert server.request("GET", "/health?/vault/alice")[0] == 200


# --- an update keeps everything -------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_an_updated_server_keeps_the_old_vaults_and_the_token(tmp_path):
    """The program itself, started on a data folder that 2.x apps synced to."""
    old_vault(tmp_path / "store")
    old_vault(tmp_path / "store", "bob smith")
    (tmp_path / "token").write_text(TOKEN + "\n")
    before = tree(tmp_path)
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-B", SERVER_PY, "--host", "127.0.0.1",
         "--port", str(port), "--admin-port", "0",
         "--store", str(tmp_path / "store"),
         "--token-file", str(tmp_path / "token")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def ask(method, path, body=None, token=TOKEN):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                conn.request(method, path,
                             body=json.dumps(body) if body else None,
                             headers={"Authorization": f"Bearer {token}"})
                answer = conn.getresponse()
                return answer.status, json.loads(answer.read())
            finally:
                conn.close()

        for _ in range(100):
            try:
                assert ask("GET", "/health")[1]["api"] == [2]
                break
            except OSError:
                time.sleep(0.1)
        for method in ("GET", "PUT", "DELETE"):
            assert ask(method, "/vault/alice", {"blob": VAULT_1}) == (410, GONE)
        # The token still is the sign-up code, and an account that has the
        # old vault's name leaves the old vault alone.
        assert ask("POST", "/v2/accounts",
                   Account("alice").signup_body())[0] == 201
    finally:
        process.terminate()
        process.wait(timeout=10)
    after = tree(tmp_path)
    assert {k: after.get(k) for k in before} == before
    new = set(after) - set(before)
    assert new and all(k.startswith(os.path.join("store", "_v2")) for k in new)


def test_a_backup_still_holds_the_old_vaults(tmp_path):
    old_vault(tmp_path / "store")
    os.makedirs(tmp_path / "store" / "_v2")
    name = secretspace_server.make_backup(str(tmp_path / "store"),
                                          str(tmp_path / "backups"))
    with tarfile.open(tmp_path / "backups" / os.path.basename(name)) as tar:
        names = tar.getnames()
    assert any(n.endswith("alice/vault.enc") for n in names)
    assert any(n.endswith("alice/history/00000006.enc") for n in names)
