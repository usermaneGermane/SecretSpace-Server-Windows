"""
Rights are looked at when a change is made, not only when its request
arrived (5.4.0). A client can send the head of a request, keep back the last
byte of the body for as long as it likes, and finish it after an owner has
taken its rights away.
"""

import json
import os
import socket
import threading

import pytest

from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (Account, alice, b64, hybrid_wrap,  # noqa: F401
                            key_sig, key_sig_pq, keyset_blob, login,
                            pq_fields, put_vault, session_for, signup,
                            vault_blob)
from test_server_v2_sharing import (carol, members, post_rotate,  # noqa: F401
                                    put_member, rotate_body, state, team,
                                    team_up)
from test_server_v2_vaults import (bob, create_body, me, sealed_name,  # noqa: F401
                                   vault_dir)
from signed_login import (keyset_body, login_key_body,  # noqa: E402
                          sign_recovery)
import secretspace_server                                           # noqa: E402


class Held:
    """A request whose last byte is not sent yet."""

    def __init__(self, server, method, path, body, token, **headers):
        data = json.dumps(body).encode()
        head = "".join(f"{k.replace('_', '-')}: {v}\r\n"
                       for k, v in headers.items())
        self.server, self.last = server, data[-1:]
        self.sock = socket.create_connection(("127.0.0.1", server.port),
                                             timeout=20)
        seen, read = threading.Event(), secretspace_server.Handler._read_body

        def reading(handler, *a):
            seen.set()
            return read(handler, *a)
        secretspace_server.Handler._read_body = reading
        try:
            self.sock.sendall(
                (f"{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: "
                 f"Bearer {token}\r\n{head}Content-Length: {len(data)}\r\n\r\n"
                 ).encode() + data[:-1])
            assert seen.wait(10), "the server did not get as far as the body"
        finally:
            secretspace_server.Handler._read_body = read

    def finish(self):
        """Send the rest; (status, error)."""
        self.sock.sendall(self.last)
        got = b""
        while b"\r\n\r\n" not in got or not got.endswith(b"}"):
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            got += chunk
        self.sock.close()
        head, _, body = got.partition(b"\r\n\r\n")
        return int(head.split()[1]), json.loads(body).get("error", "")


@pytest.fixture
def owners(server, team_up):
    """bob is an owner too: whoever is removed had every right before."""
    assert put_member(server, team_up.sa, team_up.vid, "bob", "owner",
                      wrapped=None)[0] == 200
    return team_up


def remove_bob(server, t):
    assert post_rotate(server, t.sa, t.vid, rotate_body(
        t.vid, ["alice", "Carol"], ["bob"]))[0] == 200


def add_body(role="owner"):
    return {"role": role, "wrapped_key": hybrid_wrap(), "key_sig": key_sig(),
            "key_sig_pq": key_sig_pq()}


HELD_VAULT_CALLS = {
    "come back": lambda t: ("PUT", f"/v2/vaults/{t.vid}/members/bob", add_body()),
    "add another": lambda t: ("PUT", f"/v2/vaults/{t.vid}/members/dora",
                              add_body()),
    "demote": lambda t: ("PUT", f"/v2/vaults/{t.vid}/members/Carol",
                         {"role": "owner"}),
    "upload": lambda t: ("PUT", f"/v2/vaults/{t.vid}",
                         {"blob": vault_blob(t.vid, 0)}),
    "upload, new key": lambda t: ("PUT", f"/v2/vaults/{t.vid}",
                                  {"blob": vault_blob(t.vid, 1)}),
    "rename": lambda t: ("PUT", f"/v2/vaults/{t.vid}/name",
                         {"name": sealed_name()}),
    "rotate": lambda t: ("POST", f"/v2/vaults/{t.vid}/rotate", rotate_body(
        t.vid, ["alice", "Carol"], generation=2, revision=4)),
    "sign": lambda t: ("PUT", f"/v2/vaults/{t.vid}/key-sig",
                       {"key_sig": key_sig(), "key_sig_pq": key_sig_pq()}),
    "sign pq": lambda t: ("POST", f"/v2/vaults/{t.vid}/key-sig-pq",
                          {"member": "Carol", "key_sig_pq": key_sig_pq()}),
}


@pytest.mark.parametrize("what", HELD_VAULT_CALLS)
def test_a_removed_owner_changes_nothing_with_a_request_from_before(
        server, owners, what):
    assert signup(server, Account("dora"))[0] == 201
    method, path, body = HELD_VAULT_CALLS[what](owners)
    held = Held(server, method, path, body, owners.sb, If_Match="*",
                X_SecretSpace_Drop_History="1")
    remove_bob(server, owners)
    before = state(server, owners.vid, "alice", "bob", "Carol", "dora")
    assert held.finish() == (404, "No such vault.")
    assert state(server, owners.vid, "alice", "bob", "Carol", "dora") == before


def test_a_demoted_owner_and_a_demoted_editor_are_refused(server, owners):
    path = f"/v2/vaults/{owners.vid}"
    member = Held(server, "PUT", path + "/members/bob", {"role": "owner"},
                  owners.sb)
    upload = Held(server, "PUT", path, {"blob": vault_blob(owners.vid)},
                  owners.sb, If_Match="*")
    assert put_member(server, owners.sa, owners.vid, "bob", "reader",
                      wrapped=None)[0] == 200
    before = state(server, owners.vid, "bob")
    assert member.finish()[0] == 403
    assert upload.finish() == (403, "You can read this vault but not change it.")
    assert state(server, owners.vid, "bob") == before


@pytest.mark.parametrize("what", ["upload", "add another", "rename"])
def test_what_was_made_for_the_old_key_is_refused_from_a_member_who_stays(
        server, owners, what):
    """The copy would put back what the removed member can read; the wrapped
    key and the name would be under a key the vault no longer has."""
    assert signup(server, Account("dora"))[0] == 201
    method, path, body = HELD_VAULT_CALLS[what](owners)
    held = Held(server, method, path, body, owners.sb, If_Match="*")
    assert post_rotate(server, owners.sa, owners.vid, rotate_body(
        owners.vid, ["alice", "bob", "Carol"]))[0] == 200
    before = state(server, owners.vid, "alice", "bob", "Carol", "dora")
    status, error = held.finish()
    assert status == 409 and "key was changed" in error
    assert state(server, owners.vid, "alice", "bob", "Carol", "dora") == before


def test_an_upload_to_a_deleted_vault_does_not_bring_its_folder_back(server, owners):
    held = Held(server, "PUT", f"/v2/vaults/{owners.vid}",
                {"blob": vault_blob(owners.vid)}, owners.sb, If_Match="*")
    assert server.request("DELETE", f"/v2/vaults/{owners.vid}",
                          token=owners.sa)[0] == 200
    assert held.finish()[0] == 404
    assert not os.path.exists(vault_dir(server, owners.vid))


def change_password(server, session, account):
    key = os.urandom(32)
    assert server.request("PUT", "/v2/me/keyset", keyset_body(
        server, account, key, keyset_blob()), token=session)[0] == 200
    return key


def account_file(server, name):
    with open(os.path.join(server.store.root, "_v2", "accounts",
                           name + ".json"), encoding="utf-8") as f:
        return json.load(f)


ACCOUNT_CALLS = {
    "keyset": lambda s, a: ("PUT", "/v2/me/keyset", keyset_body(
        s, a, bytes(32), keyset_blob())),
    "login key": lambda s, a: ("PUT", "/v2/me/login-key", login_key_body(s, a)),
    "signing key": lambda s, a: ("PUT", "/v2/me/signing-key",
                            {"signing_key": b64(os.urandom(32))}),
    "pq keys": lambda s, a: ("PUT", "/v2/me/pq-keys", pq_fields()),
    "proof": lambda s, a: ("PUT", "/v2/me/recovery-proof",
                      {"recovery_proof": b64(os.urandom(32))}),
    "phrase": lambda s, a: ("PUT", "/v2/me/recovery", {
        "recovery": keyset_blob(bytes(16), 0, 0, 0, 0)}),
    "vault": lambda s, a: ("POST", "/v2/vaults", create_body()),
}


@pytest.mark.parametrize("what", ACCOUNT_CALLS)
def test_a_session_that_ended_meanwhile_changes_nothing(server, alice, what):
    """The owner changes the password because it leaked: the request someone
    else holds open must not set another one afterwards."""
    stolen, mine = session_for(server, alice), session_for(server, alice)
    held = Held(server, *ACCOUNT_CALLS[what](server, alice), stolen)
    key = change_password(server, mine, alice)
    before = account_file(server, "alice")
    assert held.finish()[0] == 401
    assert account_file(server, "alice") == before
    assert login(server, alice, login_key=key)[0] == 200


@pytest.mark.parametrize("end", ["disabled", "deleted"])
def test_an_account_an_admin_turned_off_changes_nothing(server, alice, end):
    accounts = secretspace_server.accounts_of(server.httpd)
    held = Held(server, *ACCOUNT_CALLS["vault"](server, alice),
                session_for(server, alice))
    if end == "disabled":
        accounts.set_disabled("alice", True)
    else:
        accounts.delete_account("alice")
    vaults = accounts.vault_count()
    assert held.finish()[0] == 401 and accounts.vault_count() == vaults


def test_sign_up_closed_meanwhile_makes_no_account(server):
    held = Held(server, "POST", "/v2/accounts", Account("eve").signup_body(),
                TOKEN)
    secretspace_server.accounts_of(server.httpd).close_signup()
    assert held.finish()[0] == 403
    assert login(server, Account("eve"))[0] == 401
    assert secretspace_server.accounts_of(server.httpd).usernames() == []


@pytest.mark.parametrize("call", ["login", "recovery"])
def test_a_check_that_was_right_before_a_change_opens_nothing_after_it(
        server, monkeypatch, call):
    """scrypt takes a while. A password changed in that time ends every
    session: the old one must not get a new session a moment later."""
    alice, proof = Account("alice"), os.urandom(32)
    assert signup(server, alice, recovery_proof=b64(proof))[0] == 201
    accounts = secretspace_server.accounts_of(server.httpd)
    real = secretspace_server.login_key_matches
    session = session_for(server, alice)
    change = keyset_body(server, alice, bytes(32), keyset_blob())
    recovery = sign_recovery(server, alice, {
        "username": "alice", "recovery_proof": b64(proof),
        "login_key": b64(bytes(32)), "keyset": alice.keyset,
        "recovery": alice.recovery})

    def slow(key, stored):
        done = real(key, stored)
        if call == "login":
            assert server.request("PUT", "/v2/me/keyset", change,
                                  token=session)[0] == 200
            assert server.request("POST", "/v2/logout", {},
                                  token=session)[0] == 200
        else:
            accounts.set_disabled("alice", True)
        return done
    monkeypatch.setattr(secretspace_server, "login_key_matches", slow)
    if call == "login":
        assert login(server, alice)[0] == 401
    else:
        assert server.request("POST", "/v2/recovery", recovery,
                              token=None)[0] == 401
    assert os.listdir(os.path.join(accounts.root, "sessions")) == [] \
        if os.path.isdir(os.path.join(accounts.root, "sessions")) else True


def test_a_slow_reader_does_not_hold_the_lock(server, alice, monkeypatch):
    """The answer is sent after the change, not inside it."""
    held = []
    real = secretspace_server.Handler._send

    def send(self, status, payload):
        got = []
        other = threading.Thread(target=lambda: got.append(
            secretspace_server._lock.acquire(timeout=5) and
            (secretspace_server._lock.release() or True)))
        other.start()
        other.join()
        held.append(not got[0])
        return real(self, status, payload)
    session = session_for(server, alice)
    monkeypatch.setattr(secretspace_server.Handler, "_send", send)
    assert put_vault(server, session, alice.vault, vault_blob(alice.vault))[0] == 200
    change_password(server, session, alice)
    assert held and not any(held)


# --- the recovery copy's signature ------------------------------------------------

SIG = b64(os.urandom(64))


def recovery_copy():
    return keyset_blob(bytes(16), 0, 0, 0, 0)


def test_the_recovery_copys_signature_is_kept_and_returned(server):
    alice, proof = Account("alice"), os.urandom(32)
    assert signup(server, alice, recovery_sig=SIG,
                  recovery_proof=b64(proof))[0] == 201
    session = session_for(server, alice)
    assert me(server, session)["recovery_sig"] == SIG
    other = b64(os.urandom(64 + 3309))
    assert server.request("PUT", "/v2/me/recovery", {
        "recovery": recovery_copy(), "recovery_sig": other},
        token=session)[0] == 200
    assert me(server, session)["recovery_sig"] == other
    assert server.request("POST", "/v2/recovery", sign_recovery(server, alice, {
        "username": "alice", "recovery_proof": b64(proof),
        "login_key": b64(alice.login_key), "keyset": alice.keyset,
        "recovery": recovery_copy(), "recovery_sig": SIG}), token=None)[0] == 200
    assert me(server, session_for(server, alice))["recovery_sig"] == SIG


def test_a_copy_without_a_signature_takes_the_old_one_away(server):
    """What an app before 5.4.0 sends: the signature was of another copy."""
    alice = Account("alice")
    assert signup(server, alice, recovery_sig=SIG)[0] == 201
    session = session_for(server, alice)
    assert server.request("PUT", "/v2/me/recovery",
                          {"recovery": recovery_copy()}, token=session)[0] == 200
    assert me(server, session)["recovery_sig"] == ""


def test_a_password_change_keeps_it(server):
    alice = Account("alice")
    assert signup(server, alice, recovery_sig=SIG)[0] == 201
    session = session_for(server, alice)
    change_password(server, session, alice)
    assert me(server, session)["recovery_sig"] == SIG


@pytest.mark.parametrize("sig", ["not base64!", 7, ["x"], "A" * 8196])
def test_a_signature_that_cannot_be_one_is_refused(server, sig):
    alice = Account("alice")
    assert signup(server, alice, recovery_sig=sig)[0] == 400
    assert signup(server, alice)[0] == 201
    session = session_for(server, alice)
    before = me(server, session)["recovery"]
    assert server.request("PUT", "/v2/me/recovery", {
        "recovery": recovery_copy(), "recovery_sig": sig}, token=session)[0] == 400
    assert me(server, session)["recovery"] == before


def test_the_open_recovery_call_does_not_give_the_signature(server):
    """It would tell which names have an account."""
    assert signup(server, Account("alice"), recovery_sig=SIG)[0] == 201
    for name in ("alice", "nobody"):
        body = server.request("GET", f"/v2/recovery/{name}", token=None)[2]
        assert set(body) == {"username", "recovery"}
