"""
A login that is worth nothing anywhere else (6.0.0, DESIGN-SEC-6.0.md): what
works, and what someone with half of what it takes gets -- a dishonest server
that passes on what an app sent it, a stolen Login Key, a stolen recovery
proof, a session of an account that has no login signature yet.
"""

import base64
import http.client
import json
import os
import re
import threading

import pytest

from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (Account, account_path, alice, b64,  # noqa: F401
                            edit_account, keyset_blob, login, put_vault,
                            session_for, signup, vault_blob)
from test_server_held_requests import Held
from test_server_names import OUTSIDE, from_address, limits  # noqa: F401
from test_server_tls import https_server, make_pair, needs_openssl  # noqa: F401
from signed_login import (challenge, key_from, keyset_body, login_body,
                          login_key_body, login_pair, message, public_of,
                          sign_recovery, signed)
import secretspace_server                                           # noqa: E402

WRONG = "Wrong username, master password or Secret Key."
EVIL = {"certificate": "ab" * 32, "origin": "https://evil.example:443"}
PROXY = "https://pass.example.com:443"


def accounts_of(server):
    return secretspace_server.accounts_of(server.httpd)


def stored(server, name="alice"):
    with open(account_path(server, name), encoding="utf-8") as f:
        return json.load(f)


def post_login(server, body):
    return server.request("POST", "/v2/login", body, token=None)


def put(server, what, body, session):
    return server.request("PUT", f"/v2/me/{what}", body, token=session)


def me(server, session):
    return server.request("GET", "/v2/me", token=session)


def refused(answer, status, said):
    assert answer[0] == status and said in answer[2]["error"], answer
    return True


def old_account(server, name="alice", signing_key=True):
    """An account as 5.x left it: no public key of its login."""
    account = Account(name)
    account.proof = os.urandom(32)
    assert signup(server, account, recovery_proof=b64(account.proof))[0] == 201
    edit_account(server, name, login_public=None,
                 **({} if signing_key else {"signing_key": None}))
    return account


@pytest.fixture
def old(server):
    return old_account(server)


@pytest.fixture
def clock(server):
    """The one-time numbers' clock, moved by the test."""
    now = {"at": 1000.0}
    accounts_of(server).challenges = secretspace_server.Challenges(
        clock=lambda: now["at"])
    return now


# --- the one-time number --------------------------------------------------------------

def test_a_challenge_needs_no_login_and_is_new_every_time(server):
    given = {challenge(server) for _ in range(20)}
    assert len(given) == 20
    assert not accounts_of(server).challenges._used      # nothing is kept


def test_a_login_with_a_number_used_before_is_refused(server, alice):
    body = login_body(server, "alice", alice.login_key)
    assert post_login(server, body)[0] == 200
    refused(post_login(server, body), 412, "one-time number")
    # Another signature with it, or for something else, is no way round.
    again = login_body(server, "alice", alice.login_key, nonce=body["nonce"])
    refused(post_login(server, again), 412, "one-time number")
    session = session_for(server, alice)
    refused(put(server, "keyset", keyset_body(
        server, alice, os.urandom(32), keyset_blob(), nonce=body["nonce"]),
        session), 412, "one-time number")
    assert login(server, alice)[0] == 200


def test_one_number_used_twice_at_once_opens_one_session(server, alice):
    body = login_body(server, "alice", alice.login_key)
    gate, said = threading.Barrier(6), []

    def go():
        gate.wait()
        said.append(post_login(server, body)[0])
    threads = [threading.Thread(target=go) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(said) == [200] + [412] * 5
    assert len(os.listdir(os.path.join(accounts_of(server).root,
                                       "sessions"))) == 1


def test_a_number_lasts_two_minutes(server, alice, clock):
    body = login_body(server, "alice", alice.login_key)
    late = login_body(server, "alice", alice.login_key)
    clock["at"] += 119
    assert post_login(server, body)[0] == 200
    clock["at"] += 2
    refused(post_login(server, late), 412, "too old")


def test_a_used_number_is_forgotten_only_once_it_is_too_old(server, alice, clock):
    used = accounts_of(server).challenges._used
    first = login_body(server, "alice", alice.login_key)
    assert post_login(server, first)[0] == 200
    clock["at"] += 119
    assert login(server, alice)[0] == 200 and len(used) == 2
    clock["at"] += 2
    assert login(server, alice)[0] == 200 and first["nonce"] not in used
    refused(post_login(server, first), 412, "too old")


def forged(server):
    """Numbers that are not this server's as it gave them out."""
    real = challenge(server)
    raw = base64.b64decode(real)
    other = secretspace_server.Challenges()     # another server, or this one
    #                                             before it was restarted
    later = (int.from_bytes(raw[:8], "big") + 10 ** 6).to_bytes(8, "big")
    return [other.new(), b64(later + raw[8:]), b64(raw[:-1] + b"\0"),
            b64(raw[:24]), b64(raw + b"\0"), b64(bytes(56)), real + "\n",
            " " + real, real.rstrip("=") + "=" * 5, "", "x", "\u00e9"]


def test_a_forged_number_is_refused_before_the_name_is_looked_at(
        server, alice, monkeypatch):
    asked = []
    monkeypatch.setattr(accounts_of(server), "_count_try",
                        lambda *a: asked.append(a))
    for nonce in forged(server):
        for name in ("alice", "nobody"):
            refused(post_login(server, login_body(
                server, name, alice.login_key, nonce=nonce)), 412,
                "one-time number")
    assert asked == []


def test_what_strangers_send_is_not_remembered(server, alice):
    for _ in range(5):
        login(server, alice, login_key=os.urandom(32))
        login(server, Account("nobody"))
        post_login(server, login_body(server, "alice", alice.login_key,
                                      key=key_from(os.urandom(32))))
    assert accounts_of(server).challenges._used == {}


def test_the_memory_for_used_numbers_has_an_end(server, alice, monkeypatch):
    """Full means nobody new, never an old number again."""
    monkeypatch.setattr(secretspace_server, "MAX_USED_CHALLENGES", 2)
    first = login_body(server, "alice", alice.login_key)
    assert [post_login(server, first)[0], login(server, alice)[0],
            login(server, alice)[0]] == [200, 200, 429]
    assert post_login(server, first)[0] == 412


def test_challenges_run_out_for_an_address_that_only_asks(server, from_address,
                                                         monkeypatch):
    clock = {"now": 0.0}
    monkeypatch.setattr(accounts_of(server), "asked",
                        secretspace_server.AddressLimit(
                            3, 6, clock=lambda: clock["now"]))
    said = [server.request("GET", "/v2/challenge", token=None)[0]
            for _ in range(5)]
    assert said == [200] * 3 + [429] * 2
    clock["now"] = 10
    assert server.request("GET", "/v2/challenge", token=None)[0] == 200


def test_but_not_for_devices_that_use_them(server, alice, from_address,
                                           monkeypatch):
    monkeypatch.setattr(accounts_of(server), "asked",
                        secretspace_server.AddressLimit(1, 0.001))
    for _ in range(4):
        session = session_for(server, alice)
        assert put(server, "keyset", keyset_body(
            server, alice, alice.login_key, keyset_blob()), session)[0] == 200


# --- a server that passes on what it was sent ---------------------------------------------

def relayed(server, body):
    """What a dishonest server has from an app that is connected to it: the
    real server's number, signed for the certificate the app saw."""
    return [
        {**body(**EVIL)},
        # ... and with the real server's names put in afterwards.
        {**body(**EVIL), "certificate": "-",
         "origin": f"http://127.0.0.1:{server.port}"},
    ]


def test_a_login_made_for_another_server_opens_nothing_here(server, alice):
    server.httpd.public_urls = (PROXY,)
    as_seen, put_right = relayed(server, lambda **how: login_body(
        server, "alice", alice.login_key, **how))
    refused(post_login(server, as_seen), 421, "does not know the address")
    refused(post_login(server, put_right), 401, WRONG)
    refused(post_login(server, {**as_seen, "origin": PROXY}), 401, WRONG)
    assert not os.path.exists(os.path.join(accounts_of(server).root, "sessions"))


def test_nor_does_a_password_change_or_a_recovery(server):
    alice = Account("alice")
    alice.proof = os.urandom(32)
    assert signup(server, alice, recovery_proof=b64(alice.proof))[0] == 201
    session, before = session_for(server, alice), stored(server)
    for body in relayed(server, lambda **how: keyset_body(
            server, alice, os.urandom(32), keyset_blob(), **how)):
        assert put(server, "keyset", body, session)[0] in (421, 403)
    for body in relayed(server, lambda **how: sign_recovery(
            server, alice, recovery_body(alice), **how)):
        assert server.request("POST", "/v2/recovery", body,
                              token=None)[0] in (421, 401)
    assert stored(server) == before


class Https:
    """The HTTPS server of test_server_tls as the other tests use a server."""

    def __init__(self, httpd):
        self.httpd, self.port, self.store = httpd, httpd.port, httpd.store
        with open(httpd.cert, encoding="ascii") as f:
            der = secretspace_server.ssl.PEM_cert_to_DER_cert(f.read())
        self.seen = (secretspace_server.hashlib.sha256(der).hexdigest(),
                     f"https://127.0.0.1:{self.port}")

    def request(self, method, path, body=None, headers=None, token=TOKEN):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", self.port, timeout=20,
            context=secretspace_server.ssl.create_default_context(
                cafile=self.httpd.cert))
        try:
            # What the app sees on this connection is what it signs.
            conn.connect()
            assert secretspace_server.hashlib.sha256(
                conn.sock.getpeercert(True)).hexdigest() == self.seen[0]
            conn.request(method, path, json.dumps(body) if body is not None
                         else None, {"Authorization": f"Bearer {token}"}
                         if token else {})
            reply = conn.getresponse()
            return reply.status, reply.headers, json.loads(reply.read())
        finally:
            conn.close()


@pytest.fixture
def https(https_server):
    return Https(https_server)


def recovery_body(account):
    return {"username": account.username, "recovery_proof": b64(account.proof),
            "login_key": b64(os.urandom(32)), "keyset": keyset_blob(),
            "recovery": keyset_blob(bytes(16), 0, 0, 0, 0)}


def test_with_https_the_certificate_decides(https):
    alice = Account("alice")
    assert signup(https, alice, token=https.httpd.token)[0] == 201
    assert login(https, alice)[0] == 200
    # Its address does not matter: a name, another network, a port forward.
    assert post_login(https, login_body(
        https, "alice", alice.login_key,
        origin="https://home.example:9999"))[0] == 200
    for how in ({"certificate": "cd" * 32}, EVIL,
                {"certificate": "-", "origin": f"http://127.0.0.1:{https.port}"}):
        refused(post_login(https, login_body(https, "alice", alice.login_key,
                                             **how)), 421, "public-urls")


def test_with_https_and_a_proxy_either_is_enough(https):
    alice = Account("alice")
    assert signup(https, alice, token=https.httpd.token)[0] == 201
    https.httpd.public_urls = (PROXY,)
    how = {"certificate": "cd" * 32}
    assert login(https, alice)[0] == 200
    assert post_login(https, login_body(
        https, "alice", alice.login_key, origin=PROXY, **how))[0] == 200
    assert post_login(https, login_body(
        https, "alice", alice.login_key, origin=PROXY + "0", **how))[0] == 421


@needs_openssl
def test_the_certificate_is_the_one_shown_not_the_file(https, tmp_path):
    """A chain in the file, or a new certificate that is not loaded yet."""
    before = https.httpd.identity()
    assert before.certificate == https.seen[0]
    folder = tmp_path / "new"
    folder.mkdir()
    cert, key = make_pair(str(folder))
    os.replace(cert, https.httpd.cert)
    assert https.httpd.identity() == before
    other = tmp_path / "other"
    other.mkdir()
    cert, key2 = make_pair(str(other))
    with open(https.httpd.cert, encoding="ascii") as f:
        first = f.read()
    with open(cert, encoding="ascii") as f:
        chain = "Subject: something before it\n" + first + f.read()
    with open(cert, "w", encoding="ascii") as f:
        f.write(chain)
    https.httpd.ssl_context = secretspace_server.tls_context(cert, key)
    assert https.httpd.identity().certificate == \
        secretspace_server.hashlib.sha256(
            secretspace_server.ssl.PEM_cert_to_DER_cert(first)).hexdigest()


def test_behind_a_proxy_only_its_addresses_count(server, alice):
    server.httpd.public_urls = tuple(secretspace_server.check_public_urls(
        "https://pass.example.com, https://[2001:DB8:0::7]:8443"))

    def at(certificate, origin):
        return post_login(server, login_body(
            server, "alice", alice.login_key, certificate=certificate,
            origin=origin))[0]
    seen = "cd" * 32                    # the proxy's: this server cannot tell
    assert at(seen, PROXY) == 200
    assert at(seen, "https://[2001:db8::7]:8443") == 200
    assert at(seen, "https://[2001:db8:0:0::7]:8443") == 200
    assert at(seen, "https://pass.example.com:444") == 421
    assert at(seen, "https://pass.example.com.evil.example:443") == 421
    assert at("-", "http://pass.example.com:443") == 421
    assert at("-", f"http://127.0.0.1:{server.port}") == 421


def test_without_https_and_addresses_only_plain_http_is_taken(server, alice):
    assert post_login(server, login_body(
        server, "alice", alice.login_key, origin="http://nas.lan:8787"))[0] == 200
    answer = post_login(server, login_body(
        server, "alice", alice.login_key, certificate="cd" * 32, origin=PROXY))
    refused(answer, 421, "This server does not know the address you use "
                         f"({PROXY})")
    assert f"public-urls {PROXY}" in answer[2]["error"]


def test_a_setting_that_is_wrong_lets_nobody_in_by_mistake(server, alice, capsys):
    args = type("Args", (), {"public_urls": "pass.example.com"})
    server.httpd.public_urls = secretspace_server.resolve_public_urls(args, {})
    assert "'pass.example.com' is not an address" in capsys.readouterr().out
    assert login(server, alice)[0] == 421


def test_an_unknown_address_is_no_wrong_password(server, alice, from_address,
                                                 monkeypatch):
    """The admin still has to set the address up: every device would run into
    the pause, and be told something else."""
    limits(server, monkeypatch, tries=3)
    names = accounts_of(server).names
    for _ in range(secretspace_server.MAX_LOGIN_FAILURES + 5):
        assert post_login(server, login_body(
            server, "alice", alice.login_key, **EVIL))[0] == 421
    assert login(server, alice)[0] == 200
    assert names._used["alice"][0] < 1
    lines = [x for x in accounts_of(server).login_log(100)
             if x["event"] == "login_failed"]
    assert {x["status"] for x in lines} == {421}


# --- half of what it takes ------------------------------------------------------------------

def test_the_login_key_alone_opens_nothing(server, alice):
    good = login_body(server, "alice", alice.login_key)
    for key in (key_from(os.urandom(32)), alice.signing):
        refused(post_login(server, login_body(
            server, "alice", alice.login_key, key=key)), 401, WRONG)
    refused(post_login(server, {**good, "signature": b64(bytes(64))}), 401,
            WRONG)
    refused(post_login(server, {k: good[k] for k in ("username", "login_key")}),
            400, "6.0.0 or newer")
    # ... and with an unknown address it gets no other answer.
    refused(post_login(server, login_body(
        server, "alice", alice.login_key, key=key_from(os.urandom(32)), **EVIL)),
        401, WRONG)


def test_the_signature_alone_opens_nothing(server, alice):
    refused(post_login(server, login_body(
        server, "alice", os.urandom(32), key=login_pair(alice.login_key))),
        401, WRONG)


@pytest.mark.parametrize("change", [
    {"nonce": None}, {"nonce": 7}, {"nonce": "A" * 201},
    {"certificate": None}, {"certificate": "AB" * 32}, {"certificate": "ab" * 31},
    {"certificate": "ab" * 32 + "\n"}, {"certificate": ["-"]},
    {"certificate": "ab" * 32},                 # with http://
    {"origin": None}, {"origin": 5}, {"origin": "http://a"},
    {"origin": "HTTP://a:1"}, {"origin": "http://A:1"}, {"origin": "http://a:1/"},
    {"origin": "http://a:0"}, {"origin": "http://a:01"},
    {"origin": "http://a:65536"}, {"origin": "http://a:1\n"},
    {"origin": "http://u@a:1"}, {"origin": "ftp://a:1"},
    {"origin": "https://a:1"},                  # with "-"
    {"origin": "http://::1:1"}, {"origin": "http://\u00e4:1"},
    {"signature": None}, {"signature": "x"}, {"signature": b64(bytes(63))}])
def test_a_field_in_another_form_is_refused_for_every_name(server, alice, change):
    body = {**login_body(server, "alice", alice.login_key), **change}
    body = {k: v for k, v in body.items() if v is not None}
    status, _, said = post_login(server, body)
    assert status == 400
    nobody = post_login(server, {**body, "username": "nobody"})
    assert (nobody[0], nobody[2]) == (status, said)


def test_the_answers_about_a_name_are_the_same_with_the_new_fields(server, alice,
                                                                  old_bob):
    """A wrong key, a wrong signature, no such account, a disabled one, one
    from before 6.0: byte for byte."""
    assert signup(server, Account("gone"))[0] == 201
    accounts_of(server).set_disabled("gone", True)
    said = {json.dumps([a[0], a[2]]) for a in (
        login(server, alice, login_key=os.urandom(32)),
        post_login(server, login_body(server, "alice", alice.login_key,
                                      key=key_from(os.urandom(32)))),
        login(server, Account("nobody")), login(server, Account("gone")),
        login(server, Account("bob")), login(server, alice, username="ALICE"))}
    assert len(said) == 1


@pytest.fixture
def old_bob(server):
    return old_account(server, "bob")


def test_every_name_costs_one_hash_and_one_signature(server, alice, old_bob,
                                                     monkeypatch):
    done = []
    scrypt = secretspace_server.hashlib.scrypt
    verify = secretspace_server.ed25519_verify
    monkeypatch.setattr(secretspace_server.hashlib, "scrypt",
                        lambda *a, **k: done.append("hash") or scrypt(*a, **k))
    monkeypatch.setattr(secretspace_server, "ed25519_verify",
                        lambda *a: done.append("signature") or verify(*a))
    for name in ("alice", "bob", "nobody", "ALICE"):
        done.clear()
        assert login(server, Account(name))[0] == 401
        assert done == ["hash", "signature"], name
        done.clear()
        other = Account(name)
        other.proof = os.urandom(32)
        assert server.request("POST", "/v2/recovery", sign_recovery(
            server, other, recovery_body(other)), token=None)[0] == 401
        assert done == ["hash", "signature"], name


# --- a signature for one thing is not one for another ----------------------------------------

def test_a_login_signature_does_not_change_the_login(server, alice):
    session, before = session_for(server, alice), stored(server)
    public = public_of(login_pair(b"n" * 32))
    for what, key in (("login", alice.signing), ("recover", alice.signing),
                      ("login", login_pair(alice.login_key)),
                      ("login key", login_pair(alice.login_key))):
        fields = signed(server, key, what, "alice", public)
        refused(put(server, "login-key", {"login_public": public, **fields},
                    session), 403, "signature is missing or wrong")
        refused(put(server, "keyset", {
            "login_key": b64(b"n" * 32), "keyset": keyset_blob(),
            "login_public": public, **fields}, session), 403, "signature")
    assert stored(server) == before


@pytest.mark.parametrize("what", ["login key", "recover"])
def test_a_signature_for_something_else_logs_nobody_in(server, alice, what):
    refused(post_login(server, {
        "username": "alice", "login_key": b64(alice.login_key),
        **signed(server, login_pair(alice.login_key), what, "alice")}), 401, WRONG)


@pytest.fixture
def proved(server):
    account = Account("alice")
    account.proof = os.urandom(32)
    assert signup(server, account, recovery_proof=b64(account.proof))[0] == 201
    return account


@pytest.mark.parametrize("what", ["login", "login key"])
def test_a_signature_for_something_else_recovers_nothing(server, proved, what):
    before = stored(server)
    body = sign_recovery(server, proved, recovery_body(proved))
    extra = " ".join((body["login_public"],
                      secretspace_server._text_hash(body["keyset"]),
                      secretspace_server._text_hash(body["recovery"])))
    body.update(signed(server, proved.signing, what, "alice", extra))
    refused(server.request("POST", "/v2/recovery", body, token=None), 401,
            "recovery phrase")
    assert stored(server) == before


def test_the_name_and_the_public_key_are_part_of_what_is_signed(server, alice):
    bob = Account("bob")
    bob.signing = alice.signing
    assert signup(server, bob)[0] == 201
    session = session_for(server, bob)
    refused(put(server, "keyset", keyset_body(
        server, alice, os.urandom(32), keyset_blob()), session), 403, "signature")
    mine = keyset_body(server, bob, os.urandom(32), keyset_blob())
    mine["login_public"] = public_of(key_from(os.urandom(32)))
    refused(put(server, "keyset", mine, session), 403, "signature")


# --- a stolen recovery proof ------------------------------------------------------------------

def test_the_recovery_proof_alone_recovers_nothing(server, proved):
    session, before = session_for(server, proved), stored(server)
    for key in (key_from(os.urandom(32)), login_pair(proved.login_key)):
        refused(server.request("POST", "/v2/recovery", sign_recovery(
            server, proved, recovery_body(proved), key=key), token=None),
            401, "recovery phrase")
    refused(server.request("POST", "/v2/recovery", recovery_body(proved),
                           token=None), 400, "6.0.0 or newer")
    assert stored(server) == before and me(server, session)[0] == 200


@pytest.mark.parametrize("field", ["login_public", "keyset", "recovery"])
def test_what_a_recovery_stores_cannot_be_swapped(server, proved, field):
    body = sign_recovery(server, proved, recovery_body(proved))
    body[field] = {"login_public": public_of(key_from(os.urandom(32))),
                   "keyset": keyset_blob(),
                   "recovery": recovery_body(proved)["recovery"]}[field]
    before = stored(server)
    assert server.request("POST", "/v2/recovery", body, token=None)[0] == 401
    assert stored(server) == before


def test_a_recovery_is_used_once_and_gives_the_new_login(server, proved):
    body = sign_recovery(server, proved, recovery_body(proved))
    new = base64.b64decode(body["login_key"])
    assert server.request("POST", "/v2/recovery", body, token=None)[0] == 200
    assert login(server, proved)[0] == 401
    session = login(server, proved, login_key=new)[2]["session"]
    assert me(server, session)[2]["login_public"] == body["login_public"]
    refused(server.request("POST", "/v2/recovery", body, token=None), 412,
            "one-time number")


def test_an_account_from_before_can_be_recovered(server, old):
    body = sign_recovery(server, old, recovery_body(old))
    assert server.request("POST", "/v2/recovery", body, token=None)[0] == 200
    answer = login(server, old, login_key=base64.b64decode(body["login_key"]))
    assert answer[0] == 200 and answer[2]["enrol"] is False


def test_not_one_that_never_sent_its_signing_key(server):
    old = old_account(server, signing_key=False)
    refused(server.request("POST", "/v2/recovery", sign_recovery(
        server, old, recovery_body(old)), token=None), 401, "sync it once")


# --- an account from before 6.0 ---------------------------------------------------------------

def test_a_login_says_whether_the_account_still_needs_its_signature(server, alice,
                                                                   old_bob):
    assert login(server, alice)[2]["enrol"] is False
    status, _, body = login(server, old_bob)
    assert status == 200 and body["enrol"] is True
    assert set(body) == {"session", "username", "expires_in", "enrol"}


def test_an_account_from_before_hands_in_its_key_and_goes_on(server, old):
    session = login(server, old)[2]["session"]
    status, _, cut = me(server, session)
    assert status == 200
    assert cut == {"username": "alice", "keyset": old.keyset, "format": 1,
                   "kdf": stored(server)["kdf"], "personal_vault": old.vault,
                   "login_public": ""}
    body = login_key_body(server, old)
    assert put(server, "login-key", body, session)[0] == 200
    whole = me(server, session)[2]
    assert whole["login_public"] == body["login_public"]
    assert whole["vaults"] and whole["signing_key"] == public_of(old.signing)
    assert put_vault(server, session, old.vault, vault_blob(old.vault))[0] == 200
    # From now on the Login Key alone is not enough.
    assert login(server, old)[2]["enrol"] is False
    assert post_login(server, login_body(
        server, "alice", old.login_key, key=key_from(os.urandom(32))))[0] == 401
    assert "login_key_added" in [
        x["event"] for x in accounts_of(server).login_log(10)]


def test_a_new_password_does_it_too(server, old):
    session, other = (login(server, old)[2]["session"] for _ in range(2))
    new = os.urandom(32)
    assert put(server, "keyset", keyset_body(server, old, new, keyset_blob()),
               session)[0] == 200
    assert "vaults" in me(server, session)[2]
    assert me(server, other)[0] == 401
    assert login(server, old, login_key=new)[2]["enrol"] is False


def test_two_devices_hand_in_the_same_key(server, old):
    first, second = (login(server, old)[2]["session"] for _ in range(2))
    assert put(server, "login-key", login_key_body(server, old), first)[0] == 200
    assert "vaults" not in me(server, second)[2]        # not by the other's
    assert put(server, "login-key", login_key_body(server, old), second)[0] == 200
    assert "vaults" in me(server, second)[2]
    added = [x for x in accounts_of(server).login_log(20)
             if x["event"] == "login_key_added"]
    assert len(added) == 1


def test_a_stolen_login_key_of_such_an_account_changes_nothing(server, old):
    """All it gets is the sealed keyset, as before."""
    session, before = login(server, old)[2]["session"], stored(server)
    mine = key_from(os.urandom(32))
    for body in (login_key_body(server, old, key=mine),
                 {**login_key_body(server, old, key=mine),
                  "signing_key": public_of(mine)}):
        assert put(server, "login-key", body, session)[0] in (403, 409)
    refused(put(server, "keyset", keyset_body(
        server, old, os.urandom(32), keyset_blob(), key=mine), session), 403,
        "signature")
    assert stored(server) == before
    assert "vaults" not in me(server, session)[2]


#: Every call there is, but those that take no session at all.
def every_route(vault, member="bob", device="0f" * 16):
    v, d = f"/v2/vaults/{vault}", f"/v2/me/devices/{device}"
    return [
        ("GET", "/v2/me/devices"), ("PUT", "/v2/me/device"),
        ("DELETE", "/v2/me/device"), ("PUT", d + "/name"),
        ("POST", d + "/remove"),
        ("PUT", "/v2/me/signing-key"), ("PUT", "/v2/me/pq-keys"),
        ("PUT", "/v2/me/recovery-proof"), ("PUT", "/v2/me/recovery"),
        ("GET", f"/v2/accounts/{member}/public-key"), ("POST", "/v2/vaults"),
        ("GET", v), ("PUT", v), ("DELETE", v), ("GET", v + "/meta"),
        ("PUT", v + "/name"), ("GET", v + "/members"),
        ("PUT", v + f"/members/{member}"), ("DELETE", v + f"/members/{member}"),
        ("DELETE", v + "/members/alice"), ("POST", v + "/rotate"),
        ("GET", v + "/log"), ("PUT", v + "/key-sig"),
        ("POST", v + "/key-sig-pq")]


#: What needs no session, or is what such a session is for.
OPEN = {("GET", "/health"), ("GET", "/v2/prelogin/<user>"),
        ("POST", "/v2/accounts"), ("POST", "/v2/login"),
        ("GET", "/v2/recovery/<user>"), ("POST", "/v2/recovery"),
        ("GET", "/v2/challenge"), ("POST", "/v2/device-status"),
        ("POST", "/v2/device-removed")}
ENROL = {("GET", "/v2/me"), ("PUT", "/v2/me/keyset"),
         ("PUT", "/v2/me/login-key"), ("POST", "/v2/logout")}


def documented():
    """The calls of the README's table."""
    path = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "README.md")
    with open(path, encoding="utf-8") as f:
        rows = re.findall(r"^\| `(/v2/[^`]*|/health)` \| ([A-Z /]+) \|", f.read(),
                          re.M)
    return {(method.strip(), call) for call, methods in rows
            for method in methods.split("/")}


def test_the_calls_tried_below_are_all_there_are():
    named = {(m, p.replace("VAULT", "<id>").replace("/members/alice",
                                                    "/members/<user>")
              .replace("/members/bob", "/members/<user>")
              .replace("accounts/bob", "accounts/<user>")
              .replace("0f" * 16, "<device>"))
             for m, p in every_route("VAULT")}
    assert named | OPEN | ENROL == documented()
    assert {(m, tuple(p.split("/")[2:])) for m, p in ENROL} == {
        (r[0], r[1:]) for r in secretspace_server.ENROL_ROUTES}


def test_a_session_without_a_signature_gets_no_further(server, old, old_bob):
    session = login(server, old)[2]["session"]
    before = {name: stored(server, name) for name in ("alice", "bob")}
    more = [("GET", "/v2/me/keyset"), ("GET", "/v2/me/login-key"),
            ("POST", "/v2/me"), ("DELETE", "/v2/me"), ("GET", "/v2/"),
            ("GET", "/v2/logout"), ("GET", "/v2/nothing"),
            ("GET", f"/v2/me%2F..%2Fvaults/{old.vault}"),
            ("PUT", "/v2/me/keyset/x"), ("GET", "/v2/ME")]
    for method, path in every_route(old.vault) + more:
        refused(server.request(method, path, {} if method in ("PUT", "POST")
                               else None, token=session), 403, "not complete")
    assert before == {name: stored(server, name) for name in before}
    assert me(server, session)[0] == 200
    assert server.request("POST", "/v2/logout", {}, token=session)[0] == 200
    assert me(server, session)[0] == 401


def test_a_session_of_5_x_is_ended_by_the_update(server, alice):
    """It was opened without a signature, and would last twelve hours."""
    session = session_for(server, alice)
    accounts = accounts_of(server)
    path = accounts._session_path(session)
    data = accounts._read_json(path)
    for how in (None, "", "full", True):
        accounts._write_json(path, {**data, "login": how})
        assert me(server, session)[0] == 401
    del data["login"]
    accounts._write_json(path, data)
    assert me(server, session)[0] == 401


def test_an_account_without_a_signing_key_sends_it_along(server):
    old = old_account(server, signing_key=False)
    session = login(server, old)[2]["session"]
    refused(put(server, "keyset", keyset_body(
        server, old, os.urandom(32), keyset_blob()), session), 409, "signing key")
    refused(put(server, "login-key", login_key_body(server, old), session), 409,
            "signing key")
    refused(put(server, "login-key", {**login_key_body(server, old),
                                      "signing_key": b64(bytes(32))}, session),
            400, "not a public key")
    other = {**login_key_body(server, old),
             "signing_key": public_of(key_from(os.urandom(32)))}
    refused(put(server, "login-key", other, session), 403, "signature")
    assert "signing_key" not in stored(server)
    assert put(server, "login-key", {
        **login_key_body(server, old), "signing_key": public_of(old.signing)},
        session)[0] == 200
    whole = me(server, session)[2]
    assert whole["signing_key"] == public_of(old.signing)


def test_a_signing_key_sent_along_never_replaces_the_one_there_is(server, old):
    session, mine = login(server, old)[2]["session"], key_from(os.urandom(32))
    refused(put(server, "login-key", {
        **login_key_body(server, old, key=mine), "signing_key": public_of(mine)},
        session), 409, "cannot be replaced")
    # The same one is fine: an app need not know whether it is there.
    assert put(server, "login-key", {
        **login_key_body(server, old), "signing_key": public_of(old.signing)},
        session)[0] == 200


def test_the_login_key_can_be_handed_in_once(server, alice):
    session = session_for(server, alice)
    assert put(server, "login-key", login_key_body(server, alice),
               session)[0] == 200                       # the same: fine
    refused(put(server, "login-key", login_key_body(
        server, alice, public_of(key_from(os.urandom(32)))), session), 409,
        "changed on another device")
    assert login(server, alice)[0] == 200


def test_the_logins_public_key_is_the_accounts_own_business(server, alice):
    session = session_for(server, alice)
    assert me(server, session)[2]["login_public"] == \
        public_of(login_pair(alice.login_key))
    for name in ("alice", "nobody"):
        for path in (f"/v2/accounts/{name}/public-key", f"/v2/prelogin/{name}",
                     f"/v2/recovery/{name}"):
            assert "login_public" not in json.dumps(
                server.request("GET", path, token=session)[2])


# --- at the same time as a password change ----------------------------------------------------

def test_an_enrolment_held_back_does_not_put_the_old_login_back(server, old):
    """The same session changes the password while an earlier request of it
    is still on its way."""
    session, new = login(server, old)[2]["session"], os.urandom(32)
    held = Held(server, "PUT", "/v2/me/login-key", login_key_body(server, old),
                session)
    assert put(server, "keyset", keyset_body(server, old, new, keyset_blob()),
               session)[0] == 200
    after = stored(server)
    assert held.finish()[0] == 409
    assert stored(server) == after
    assert login(server, old, login_key=new)[0] == 200


def test_an_enrolment_from_a_session_that_ended_changes_nothing(server, old):
    thief, mine = (login(server, old)[2]["session"] for _ in range(2))
    held = Held(server, "PUT", "/v2/me/login-key", login_key_body(server, old),
                thief)
    assert put(server, "keyset", keyset_body(
        server, old, os.urandom(32), keyset_blob()), mine)[0] == 200
    after = stored(server)
    assert held.finish()[0] == 401
    assert stored(server) == after


@pytest.mark.parametrize("change", [
    {"login_public": public_of(key_from(b"o" * 32))},
    {"signing_key": public_of(key_from(b"o" * 32))},
    {"login_public": None}, {"disabled": True}])
@pytest.mark.parametrize("call", ["login", "recovery"])
def test_what_was_checked_is_looked_at_again(server, proved, monkeypatch, call,
                                             change):
    """The account changes while the signature is being checked."""
    body = login_body(server, "alice", proved.login_key) if call == "login" \
        else sign_recovery(server, proved, recovery_body(proved))
    verify = secretspace_server.ed25519_verify

    def slow(*a):
        done = verify(*a)
        edit_account(server, "alice", **change)
        return done
    monkeypatch.setattr(secretspace_server, "ed25519_verify", slow)
    assert server.request("POST", f"/v2/{call}", body, token=None)[0] == 401
    assert not os.path.exists(os.path.join(accounts_of(server).root, "sessions"))
    assert "recovered_at" not in stored(server)


def test_an_enrolment_checked_before_the_signing_key_came_is_refused(
        server, monkeypatch):
    """Two set it at the same time: the first one stays."""
    old = old_account(server, signing_key=False)
    session = login(server, old)[2]["session"]
    mine = key_from(os.urandom(32))
    body = {**login_key_body(server, old, key=mine),
            "signing_key": public_of(mine)}
    verify = secretspace_server.ed25519_verify

    def slow(*a):
        done = verify(*a)
        edit_account(server, "alice", signing_key=public_of(old.signing))
        return done
    monkeypatch.setattr(secretspace_server, "ed25519_verify", slow)
    refused(put(server, "login-key", body, session), 409, "cannot be replaced")
    assert "login_public" not in stored(server)


# --- the setting ------------------------------------------------------------------------------

@pytest.mark.parametrize("text, found", [
    ("", []), (None, []), ("https://pass.example.com", [PROXY]),
    ("https://Pass.Example.com/", [PROXY]),
    ("https://pass.example.com:443,https://pass.example.com", [PROXY]),
    ("http://nas.lan, https://a-b.example:8443",
     ["http://nas.lan:80", "https://a-b.example:8443"]),
    ("https://[2001:DB8::0:7]", ["https://[2001:db8::7]:443"]),
    ("https://xn--bcher-kva.example", ["https://xn--bcher-kva.example:443"])])
def test_the_addresses_of_a_proxy(text, found):
    assert secretspace_server.check_public_urls(text) == found


@pytest.mark.parametrize("text", [
    "pass.example.com", "https://", "https://a/b", "https://a?x", "ftp://a",
    "https://u:p@a", "https://a:0", "https://a:70000", "https://a:x",
    "https://[2001:db8::7", "https://[zz]", "https://2001:db8::7",
    "https://b\u00fccher.example", "https://a\nSECRETSPACE_PORT=1", "*",
    ",".join(f"https://a{n}" for n in range(17))])
def test_what_is_no_address_of_a_server(text):
    with pytest.raises(ValueError):
        secretspace_server.check_public_urls(text)


def test_the_flag_wins_over_the_environment():
    def got(flag, **environ):
        return secretspace_server.resolve_public_urls(
            type("Args", (), {"public_urls": flag}), environ)
    env = {"SECRETSPACE_PUBLIC_URLS": "https://b"}
    assert got(None) == []
    assert got(None, **env) == ["https://b:443"]
    assert got("https://a", **env) == ["https://a:443"]
    assert got("", **env) == []


def test_the_message_is_put_together_as_the_design_says():
    fields = ("alice", "NONCE", "-", "http://a:1", "-")
    assert secretspace_server.signed_message("login", *fields) == \
        message("login", *fields) == \
        b"SecretSpace 6 login\nalice\nNONCE\n-\nhttp://a:1\n-"


# --- the name ----------------------------------------------------------------

def test_the_name_signed_is_the_account_s_own_spelling(server):
    """An account answers to its own spelling only, so the name sent, the
    name signed and the name stored are one."""
    account = Account("McAlice")
    assert signup(server, account)[0] == 201
    key = login_pair(account.login_key)
    for sent, in_message, status in (
            ("McAlice", "McAlice", 200), ("McAlice", "mcalice", 401),
            ("mcalice", "McAlice", 401), ("mcalice", "mcalice", 401)):
        assert server.request("POST", "/v2/login", {
            "username": sent, "login_key": b64(account.login_key),
            **signed(server, key, "login", in_message)}, token=None)[0] == status
