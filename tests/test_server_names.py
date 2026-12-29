"""
What someone without a login can learn and try (5.1.10, SEC-52).

GET /v2/prelogin and /v2/recovery, POST /v2/login, /v2/recovery and
/v2/accounts take calls from anyone who reaches the port. They must not say
which account names exist, and one address may only try so often -- without
ever being in the way of many devices behind one address.
"""

import base64
import json
import os
import re

import pytest

from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (Account, account_path, alice, b64,  # noqa: F401
                            login, session_for, signup)
from test_server_v2_recovery import client_sized_recovery
from signed_login import sign_recovery
import secretspace_server                                           # noqa: E402

OUTSIDE = "203.0.113.7"


def ask(server, path):
    return server.request("GET", path, token=None)


def attempt(server, name, proof=None, account=None):
    """A recovery of ``name`` with a proof that is not its own (signed by
    ``account``, or by a key that is not its own either)."""
    other = account or Account(name)
    return server.request("POST", "/v2/recovery", sign_recovery(server, other, {
        "username": name, "recovery_proof": b64(proof or os.urandom(32)),
        "login_key": b64(other.login_key), "keyset": other.keyset,
        "recovery": other.recovery}), token=None)


def disable(server, name):
    secretspace_server.accounts_of(server.httpd).set_disabled(name, True)


@pytest.fixture
def people(server):
    """An account made as 5.x makes it, one that never sent its recovery
    proof, and a disabled one."""
    for name in ("alice", "noproof", "gone"):
        account = Account(name)
        account.recovery = b64(client_sized_recovery())
        proof = {} if name == "noproof" else {
            "recovery_proof": b64(os.urandom(32))}
        assert signup(server, account, **proof)[0] == 201
    disable(server, "gone")
    return ("alice", "noproof", "gone")


@pytest.fixture
def from_address(server, monkeypatch):
    """Requests seem to come from another machine (127.0.0.1 has no limit)."""
    real = secretspace_server.SyncServer.finish_request
    now = {"address": OUTSIDE}
    monkeypatch.setattr(
        secretspace_server.SyncServer, "finish_request",
        lambda self, request, client: real(self, request,
                                           (now["address"], client[1])))
    return lambda address: now.update(address=address)


def limits(server, monkeypatch, lookups=1000, tries=1000):
    """Small limits, and a clock the test moves."""
    clock = {"now": 0.0}
    accounts = secretspace_server.accounts_of(server.httpd)
    for name, size in (("lookups", lookups), ("tries", tries)):
        monkeypatch.setattr(accounts, name, secretspace_server.AddressLimit(
            size, 6, clock=lambda: clock["now"]))
    return clock


def shape(answer):
    """A JSON answer with every base64 text as its length only, in the order
    it was written."""
    status, _, body = answer
    text = json.dumps(body)
    return status, re.sub(r'"([A-Za-z0-9+/=]{20,})"',
                          lambda m: str(len(m.group(1))), text)


# --- which names exist ---------------------------------------------------------

@pytest.mark.parametrize("path", ["/v2/prelogin/", "/v2/recovery/"])
def test_an_answer_about_a_name_is_shaped_the_same_with_or_without_an_account(
        server, people, path):
    """Byte for byte but the name and the random parts: up to 5.1.9 the
    fields of a real pre-login came in another order."""
    shapes = set()
    for name in (*people, "nobody"):
        status, text = shape(ask(server, path + name))
        shapes.add((status, re.sub(name, "NAME", text, flags=re.I)))
    assert len(shapes) == 1, shapes


@pytest.mark.parametrize("path", ["/v2/prelogin/", "/v2/recovery/"])
def test_the_spelling_does_not_follow_what_was_typed(server, people, path):
    """A real account answers with its own spelling (the apps need it), so a
    name typed back as it came would say that nobody has it."""
    for name in (*people, "nobody", "mallory"):
        typed = [name, name.upper(), name[:1] + name[1:].upper()]
        answers = [ask(server, path + t)[2] for t in typed]
        assert answers[0] == answers[1] == answers[2], name
        assert answers[0]["username"].lower() == name


def test_made_up_names_are_spelled_in_both_usual_ways(server):
    """Were every made-up one in small letters, "Alice" would tell."""
    given = [ask(server, f"/v2/prelogin/user{n}")[2]["username"]
             for n in range(60)]
    small = [g for g in given if g.islower()]
    assert 0 < len(small) < len(given)
    assert all(g in (f"user{n}", f"User{n}") for n, g in enumerate(given))


def test_both_answers_about_one_name_agree_on_its_spelling(server):
    account = Account("gOnE")       # never the spelling of a made-up name
    assert signup(server, account)[0] == 201
    disable(server, "gOnE")
    for name in ("gone", *(f"user{n}" for n in range(20))):
        assert ask(server, "/v2/prelogin/" + name)[2]["username"] == \
            ask(server, "/v2/recovery/" + name)[2]["username"], name
    assert ask(server, "/v2/recovery/gone")[2]["username"] == "gOnE"


def test_a_failed_recovery_says_the_same_about_every_name(server, people):
    """An account that never sent its recovery proof answered 409 up to
    5.1.9: anyone could ask."""
    answers = [attempt(server, name) for name in (*people, "nobody", "ALICE")]
    assert {status for status, _, _ in answers} == {401}
    assert len({body["error"] for _, _, body in answers}) == 1


def test_a_failed_login_and_the_pause_are_the_same_for_every_name(
        server, people, monkeypatch):
    monkeypatch.setattr(secretspace_server, "MAX_LOGIN_FAILURES", 2)
    seen = set()
    for name in (*people, "nobody"):
        seen.add(tuple((status, body["error"]) for status, _, body in
                       (login(server, Account(name)) for _ in range(3))))
    assert len(seen) == 1
    assert [status for status, _ in seen.pop()] == [401, 401, 429]


@pytest.mark.parametrize("call", [
    lambda s, name: login(s, Account(name)), attempt])
def test_a_name_without_an_account_costs_one_hash_like_any_other(
        server, people, call, monkeypatch):
    """scrypt is what takes the time: up to 5.1.9 an unknown name took two,
    twice as long as a real one."""
    real, count = secretspace_server.hashlib.scrypt, []
    monkeypatch.setattr(secretspace_server.hashlib, "scrypt",
                        lambda *a, **k: count.append(1) or real(*a, **k))
    for name in (*people, "nobody", "ALICE"):
        count.clear()
        assert call(server, name)[0] == 401
        assert len(count) == 1, name


def test_no_key_opens_a_name_without_an_account(server, people):
    for key in (bytes(32), os.urandom(32)):
        assert login(server, Account("nobody"), login_key=key)[0] == 401
        assert attempt(server, "noproof", proof=key)[0] == 401


def test_sign_up_says_a_name_is_taken_only_with_the_code(server, people):
    assert signup(server, Account("alice"), token="not-the-sign-up-code")[0] == 401
    assert signup(server, Account("alice"), token=TOKEN)[0] == 409


# --- how often one address may try ----------------------------------------------

def test_asking_about_names_runs_out_and_comes_back(server, from_address,
                                                    monkeypatch):
    clock = limits(server, monkeypatch, lookups=4)
    for n in range(2):
        assert ask(server, f"/v2/prelogin/user{n}")[0] == 200
        assert ask(server, f"/v2/recovery/user{n}")[0] == 200
    for path in ("/v2/prelogin/x", "/v2/recovery/x"):
        status, _, body = ask(server, path)
        assert status == 429
        assert body == {"error": "Too many attempts from this address. Wait a "
                                 "minute, then try again."}
    clock["now"] = 10                   # 6 a minute: one is back
    assert [ask(server, "/v2/prelogin/x")[0] for _ in range(2)] == [200, 429]


@pytest.mark.parametrize("call", [
    lambda s, n: login(s, Account(f"user{n}")),
    lambda s, n: attempt(s, f"user{n}"),
    lambda s, n: signup(s, Account(f"user{n}"), token="a-guessed-sign-up-code"),
], ids=["login", "recovery", "sign-up"])
def test_failed_tries_run_out_whatever_the_name(server, from_address,
                                                monkeypatch, call):
    limits(server, monkeypatch, tries=3)
    assert [call(server, n)[0] for n in range(5)] == [401] * 3 + [429] * 2


def test_devices_that_sync_never_run_out(server, alice, from_address,
                                         monkeypatch):
    """A household or an office: any number of good logins from one address."""
    limits(server, monkeypatch, lookups=2, tries=2)
    for _ in range(12):
        session = session_for(server, alice)
        assert server.request("GET", "/v2/me", token=session)[0] == 200


def test_syncing_goes_on_when_asking_about_names_ran_out(
        server, alice, from_address, monkeypatch):
    limits(server, monkeypatch, lookups=1)
    assert [ask(server, "/v2/prelogin/x")[0] for _ in range(2)] == [200, 429]
    session = session_for(server, alice)
    assert server.request("GET", "/v2/me", token=session)[0] == 200


def test_a_paused_name_does_not_use_up_its_address(server, alice, from_address,
                                                   monkeypatch):
    """One device with an old password keeps trying: the others sync on."""
    monkeypatch.setattr(secretspace_server, "MAX_LOGIN_FAILURES", 2)
    limits(server, monkeypatch, tries=4)
    bob = Account("bob")
    assert signup(server, bob)[0] == 201
    said = [login(server, alice, login_key=os.urandom(32))[0]
            for _ in range(20)]
    assert said == [401] * 2 + [429] * 18
    assert login(server, bob)[0] == 200


def test_good_recoveries_and_sign_ups_do_not_count(server, from_address,
                                                   monkeypatch):
    limits(server, monkeypatch, tries=1)
    for n in range(4):
        account, proof = Account(f"user{n}"), os.urandom(32)
        assert signup(server, account, recovery_proof=b64(proof))[0] == 201
        assert attempt(server, account.username, proof, account)[0] == 200


def test_one_address_does_not_stop_another(server, alice, from_address,
                                           monkeypatch):
    limits(server, monkeypatch, lookups=1, tries=1)
    for _ in range(3):
        ask(server, "/v2/prelogin/x")
        login(server, Account("x"))
    assert login(server, alice)[0] == 429
    from_address("203.0.113.8")
    assert login(server, alice)[0] == 200
    assert ask(server, "/v2/prelogin/x")[0] == 200


def test_this_machine_has_no_limit(server, monkeypatch):
    """A reverse proxy on the server: everyone comes from 127.0.0.1."""
    limits(server, monkeypatch, lookups=1, tries=1)
    assert [ask(server, "/v2/prelogin/x")[0] for _ in range(4)] == [200] * 4
    assert [login(server, Account(f"u{n}"))[0] for n in range(4)] == [401] * 4


def test_the_log_says_once_that_an_address_has_to_wait(server, from_address,
                                                       monkeypatch):
    clock = limits(server, monkeypatch, lookups=1)
    accounts = secretspace_server.accounts_of(server.httpd)

    def paused():
        return [line for line in accounts.login_log(100)
                if line["event"] == "address_paused"]
    for _ in range(6):
        ask(server, "/v2/prelogin/x")
    assert [(line["by"], line["address"]) for line in paused()] == [
        ("", OUTSIDE)]
    clock["now"] = 60                   # quiet since, then again
    for _ in range(3):
        ask(server, "/v2/prelogin/x")
    assert len(paused()) == 2


# --- the count itself ------------------------------------------------------------

def test_the_real_limits_leave_room_for_an_office():
    """Fifty people setting up a device in the same quarter of an hour, and
    twenty whose password was changed elsewhere (10 tries, then 1 a minute
    per name: the name's own pause)."""
    size, per_minute = secretspace_server.ADDRESS_LOOKUPS
    assert size + 15 * per_minute >= 50 * 4
    size, per_minute = secretspace_server.ADDRESS_FAILURES
    assert size >= 20 * secretspace_server.MAX_LOGIN_FAILURES
    assert per_minute >= 20


def test_one_ipv6_network_is_one_address():
    limit = secretspace_server.AddressLimit(1, 1)
    assert limit.take("2001:db8:1:2::1")
    assert not limit.take("2001:db8:1:2:ffff::9")
    assert limit.take("2001:db8:1:3::1")
    assert limit.take("192.0.2.1") and not limit.take("::ffff:192.0.2.1")


@pytest.mark.parametrize("address", ["127.0.0.1", "127.8.9.1", "::1",
                                     "::ffff:127.0.0.1"])
def test_loopback_is_not_counted(address):
    limit = secretspace_server.AddressLimit(1, 1)
    assert all(limit.take(address) for _ in range(5))
    limit.give_back(address)
    assert not limit._used


def test_addresses_do_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(secretspace_server, "MAX_ADDRESSES_COUNTED", 5)
    limit = secretspace_server.AddressLimit(1, 1)
    for n in range(50):
        limit.take(f"192.0.2.{n}")
    assert list(limit._used) == [f"192.0.2.{n}" for n in range(45, 50)]


def test_names_do_not_fill_the_memory(server, monkeypatch):
    monkeypatch.setattr(secretspace_server, "MAX_NAMES_COUNTED", 5)
    accounts = secretspace_server.accounts_of(server.httpd)
    for n in range(12):
        accounts._count_try(f"user{n}", "192.0.2.1")
    assert list(accounts._failures) == [(f"user{n}", "192.0.2.1")
                                        for n in range(7, 12)]
    for n in range(12):
        accounts._try_worked(f"user{n}", "192.0.2.1")
    assert not accounts._failures and len(accounts._known) == 5
