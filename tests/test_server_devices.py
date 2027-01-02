"""
"My devices" (6.1.0, PROTOCOL-6.1.0.md): the list of an account's devices,
removing one, and what a removed device, an old app and a stranger get.

The messages are signed here with ``cryptography`` and put together by
make_device_vectors.py, written from the protocol and not from the server.
"""

import base64
import json
import os
import re
import tarfile
import threading
import time

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import make_device_vectors
import secretspace_server
from test_admin_web import admin  # noqa: F401  (fixture)
from test_server_http import server  # noqa: F401  (fixture)
from test_server_v2 import (Account, alice, b64, keyset_blob,  # noqa: F401
                            login, put_vault, session_for, signup,
                            vault_blob)
from test_server_held_requests import Held
from test_server_names import OUTSIDE, from_address  # noqa: F401
from test_login_signature import old_account
from test_server_v2_recovery import recover, recover_body
from signed_login import key_from, keyset_body, login_body, login_key_body

AT = "2027-01-02T15:30:00Z"


def number() -> str:
    return os.urandom(16).hex()


def sealed(size=40) -> str:
    return b64(os.urandom(size))


def accounts_of(server):
    return secretspace_server.accounts_of(server.httpd)


def devices_path(server, name="alice"):
    return os.path.join(server.store.root, "_v2", "devices", name + ".json")


def kept(server, name="alice"):
    with open(devices_path(server, name), encoding="utf-8") as f:
        return json.load(f)


def login_as(server, account, device, login_key=None, **how):
    """A login of this device (None: an app that does not say)."""
    body = login_body(server, account.username, login_key or account.login_key,
                      **how)
    if device is not None:
        body["device"] = device
    return server.request("POST", "/v2/login", body, token=None)


def session_as(server, account, device) -> str:
    status, _, body = login_as(server, account, device)
    assert status == 200, body
    return body["session"]


def listed(server, session) -> dict:
    status, _, body = server.request("GET", "/v2/me/devices", token=session)
    assert status == 200, body
    return body


def numbers(server, session) -> set:
    return {one["device"] for one in listed(server, session)["devices"]}


def put(server, session, path, body):
    return server.request("PUT", "/v2/me/" + path, body, token=session)


def order_for(account, device, at=AT, key=None, username=None) -> dict:
    text = make_device_vectors.message(username or account.username, device, at)
    return {"removed_at": at,
            "signature": b64((key or account.signing).sign(text.encode()))}


def remove(server, session, account, device, **how):
    return server.request("POST", f"/v2/me/devices/{device}/remove",
                          order_for(account, device, **how), token=session)


def ask(server, username, device, what="device-status"):
    return server.request("POST", "/v2/" + what,
                          {"username": username, "device": device}, token=None)


def events(server, *names):
    return [line for line in accounts_of(server).login_log(1000)
            if line["event"] in names]


class Two:
    """alice on two devices: the one in use and a lost one."""

    def __init__(self, server, account):
        self.account, self.mine, self.lost = account, number(), number()
        self.session = session_as(server, account, self.mine)
        self.lost_session = session_as(server, account, self.lost)


@pytest.fixture
def two(server, alice):
    return Two(server, alice)


@pytest.fixture
def removed(server, two):
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    return two


@pytest.fixture
def now(monkeypatch):
    """The times the server writes, moved by the test."""
    at = {"n": 0}

    def utc_now():
        return f"2027-02-01T{at['n'] // 60:02}:{at['n'] % 60:02}:00Z"
    monkeypatch.setattr(secretspace_server, "utc_now", utc_now)
    return at


# --- the vectors --------------------------------------------------------------------

def vectors():
    with open(make_device_vectors.PATH, encoding="utf-8") as f:
        return json.load(f)


def test_the_vectors_are_what_the_script_writes():
    with open(make_device_vectors.PATH, encoding="utf-8") as f:
        assert f.read() == make_device_vectors.text()


def signed_right(order, username, key):
    """What a device checks, with the server's own two functions."""
    return secretspace_server.ed25519_verify(
        base64.b64decode(key), secretspace_server.removal_message(
            username, order["device"], order["removed_at"]),
        base64.b64decode(order["signature"]))


def test_the_server_reads_the_orders_as_the_apps_do():
    data = vectors()
    for case in data["cases"]:
        assert secretspace_server.removal_message(
            case["username"], case["device"], case["order"]["removed_at"]
        ).hex() == case["message_hex"]
        assert signed_right(case["order"], case["username"],
                            data["signing_key"])
        assert not signed_right(case["order"], case["username"],
                                data["other_signing_key"])


@pytest.mark.parametrize("bad", vectors()["bad_orders"],
                         ids=lambda bad: bad["why"])
def test_a_bad_order_of_the_vectors_is_not_obeyed(bad):
    data = vectors()
    mine = data["this_device"]
    assert bad["order"]["device"] != mine["device"] or not signed_right(
        bad["order"], mine["username"], data["signing_key"])


def test_the_sealed_texts_of_the_vectors():
    data = vectors()
    key = AESGCM(bytes.fromhex(data["text_key"]))
    for case in data["cases"]:
        for part, longest in (("name", 400), ("about", 600)):
            text = case[part]
            raw = base64.b64decode(text["sealed"])
            assert raw[:12].hex() == text["nonce"]
            assert key.decrypt(raw[:12], raw[12:], bytes.fromhex(
                text["aad"])).decode() == text["plain"]
            assert secretspace_server._sealed_text(
                {part: text["sealed"]}, part, longest) == text["sealed"]
    for bad in data["bad_texts"]:
        raw = base64.b64decode(bad["sealed"])
        aad = make_device_vectors.aad(bad["part"], data["this_device"]["device"],
                                      data["this_device"]["username"])
        with pytest.raises((InvalidTag, ValueError)):
            key.decrypt(raw[:12], raw[12:], aad)


def test_the_longest_name_an_app_may_seal_fits():
    for name in vectors()["names"]:
        plain = name["plain"].encode()
        if name["allowed"]:
            assert secretspace_server._sealed_text(
                {"name": sealed(12 + len(plain) + 16)}, "name", 400)


# --- a login notes its device ---------------------------------------------------------

def test_health_lists_it_and_still_serves_6_0(server):
    _, _, body = server.request("GET", "/health", token=None)
    assert "devices" in body["features"]
    assert set(body["min_client"].values()) == {"6.0.0"}


def test_a_login_puts_the_device_on_the_list(server, alice, now):
    device = number()
    session = session_as(server, alice, device)
    blank = {"device": device, "added": "2027-02-01T00:00:00Z",
             "last_login": "2027-02-01T00:00:00Z", "last_sync": "",
             "name": "", "about": ""}
    assert listed(server, session) == {
        "this": device, "devices": [blank], "removed": [], "older_app_at": ""}
    now["n"] = 5
    session = session_as(server, alice, device)
    assert listed(server, session)["devices"] == [
        {**blank, "last_login": "2027-02-01T00:05:00Z"}]
    assert [(e["by"], e["device"]) for e in events(server, "device_added")] \
        == [("alice", device[:8])]


@pytest.mark.parametrize("device", [
    "", "ab" * 15, "ab" * 17, "AB" * 16, "zz" * 16, "ab" * 16 + "\n", 5,
    ["ab" * 16], True, False])
def test_a_number_in_another_form_is_400(server, alice, device):
    for name in ("alice", "nobody"):
        account = alice if name == "alice" else Account(name)
        status, _, body = login_as(server, account, device)
        assert status == 400 and "device's number" in body["error"]
        assert ask(server, name, device)[0] == 400
        assert ask(server, name, device, "device-removed")[0] == 400
    assert not os.path.exists(devices_path(server))


def test_a_refused_login_notes_nothing(server, alice):
    assert login_as(server, alice, number(), os.urandom(32))[0] == 401
    assert login_as(server, alice, number(), key=key_from(b"x" * 32))[0] == 401
    assert login_as(server, alice, None, os.urandom(32))[0] == 401
    assert not os.path.exists(os.path.dirname(devices_path(server)))


def test_an_app_older_than_6_1_works_as_before(server, alice, now):
    session = session_for(server, alice)
    assert put_vault(server, session, alice.vault,
                     vault_blob(alice.vault))[0] == 200
    assert server.request("GET", "/v2/me", token=session)[0] == 200
    assert listed(server, session) == {
        "this": "", "devices": [], "removed": [],
        "older_app_at": "2027-02-01T00:00:00Z"}
    status, _, body = put(server, session, "device", {"synced": True})
    assert status == 409 and "6.1.0" in body["error"]
    assert server.request("DELETE", "/v2/me/device", token=session)[0] == 200
    assert listed(server, session_as(server, alice, number()))[
        "older_app_at"] == "2027-02-01T00:00:00Z"


def test_the_list_of_one_account_is_not_another_s(server, two):
    bob = Account("bob")
    assert signup(server, bob)[0] == 201
    session = session_as(server, bob, two.mine)         # the same number
    assert numbers(server, session) == {two.mine}
    assert remove(server, session, bob, two.lost)[0] == 404
    assert remove(server, session, two.account, two.lost)[0] == 404
    assert ask(server, "alice", two.lost)[2] == {"removed": None}
    other = session_as(server, bob, two.lost)
    assert remove(server, session, bob, two.lost)[0] == 200
    assert server.request("GET", "/v2/me", token=other)[0] == 401
    # alice's device of that number goes on.
    assert server.request("GET", "/v2/me", token=two.lost_session)[0] == 200
    assert login_as(server, two.account, two.lost)[0] == 200


# --- an account from before 6.0 ---------------------------------------------------------

@pytest.mark.parametrize("how", ["login-key", "keyset"])
@pytest.mark.parametrize("says", [True, False])
def test_an_enrol_session_notes_its_device_once_it_is_a_full_one(
        server, how, says):
    account, device = old_account(server), number()
    status, _, body = login_as(server, account, device if says else None)
    assert status == 200 and body["enrol"]
    session = body["session"]
    assert not os.path.exists(devices_path(server))
    assert server.request("GET", "/v2/me/devices", token=session)[0] == 403
    made = login_key_body(server, account) if how == "login-key" else \
        keyset_body(server, account, os.urandom(32), keyset_blob())
    assert put(server, session, how, made)[0] == 200
    found = listed(server, session)
    assert found["this"] == (device if says else "")
    assert [one["device"] for one in found["devices"]] == [device] * says
    assert bool(found["older_app_at"]) is not says
    assert len(events(server, "device_added")) == says
    if says:
        assert put(server, session, "device", {"synced": True})[0] == 200


# --- what a device says about itself ------------------------------------------------------

def test_the_name_is_taken_once_and_the_rest_every_time(server, two, now):
    first, about, later = sealed(), sealed(), sealed()
    assert put(server, two.session, "device", {})[2] == {"name": ""}
    status, _, body = put(server, two.session, "device",
                          {"name": first, "about": about})
    assert status == 200 and body == {"name": first}
    now["n"] = 7
    status, _, body = put(server, two.session, "device", {
        "name": sealed(), "about": later, "synced": True})
    assert status == 200 and body == {"name": first}
    mine = {one["device"]: one for one in
            listed(server, two.session)["devices"]}[two.mine]
    assert (mine["name"], mine["about"], mine["last_sync"]) == (
        first, later, "2027-02-01T00:07:00Z")
    # A login changes none of it, and the other device has nothing yet.
    session_as(server, two.account, two.mine)
    found = {one["device"]: one for one in
             listed(server, two.session)["devices"]}
    assert found[two.mine]["name"] == first
    assert found[two.mine]["last_sync"] == mine["last_sync"]
    assert found[two.lost]["last_sync"] == found[two.lost]["name"] == ""


@pytest.mark.parametrize("body", [
    {"name": ""}, {"name": "not base64!"}, {"name": 5}, {"name": sealed(28)},
    {"name": sealed(301)}, {"about": sealed(451)}, {"about": ""},
    {"synced": "true"}, {"synced": 1}])
def test_what_is_no_sealed_text_is_refused(server, two, body):
    before = kept(server)
    assert put(server, two.session, "device", body)[0] == 400
    if "name" in body:
        assert put(server, two.session, f"devices/{two.lost}/name", body)[0] \
            == 400
    assert kept(server) == before


def test_the_longest_texts_are_taken(server, two):
    assert put(server, two.session, "device", {
        "name": sealed(300), "about": sealed(450)})[0] == 200


def test_any_live_device_can_be_renamed(server, two):
    for device in (two.mine, two.lost):
        name = sealed()
        assert put(server, two.session, f"devices/{device}/name",
                   {"name": name})[0] == 200
        found = {one["device"]: one["name"] for one in
                 listed(server, two.session)["devices"]}
        assert found[device] == name
    assert put(server, two.session, f"devices/{two.mine}/name", {})[0] == 400
    for other in (number(), "x", "AB" * 16):
        assert put(server, two.session, f"devices/{other}/name",
                   {"name": sealed()})[0] == 404
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    assert put(server, two.session, f"devices/{two.lost}/name",
               {"name": sealed()})[0] == 404


def test_logging_out_takes_the_device_off_the_list(server, two):
    for _ in range(2):
        assert server.request("DELETE", "/v2/me/device",
                              token=two.lost_session)[0] == 200
    assert numbers(server, two.session) == {two.mine}
    assert listed(server, two.session)["removed"] == []
    assert put(server, two.lost_session, "device", {"synced": True})[0] == 409
    assert numbers(server, two.session) == {two.mine}
    # It was not removed: the same number may come back.
    assert login_as(server, two.account, two.lost)[0] == 200


# --- removing one -------------------------------------------------------------------------

def test_removing_a_device(server, two, now):
    name, about = sealed(), sealed()
    assert put(server, two.lost_session, "device", {
        "name": name, "about": about, "synced": True})[0] == 200
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    found = listed(server, two.session)
    assert [one["device"] for one in found["devices"]] == [two.mine]
    assert found["removed"] == [{
        "device": two.lost, "last_sync": "2027-02-01T00:00:00Z",
        "added": found["removed"][0]["added"], "name": name, "about": about,
        "removed_at": AT, "done_at": ""}]
    assert [(e["by"], e["device"]) for e in events(server, "device_removed")] \
        == [("alice", two.lost[:8])]


def test_its_sessions_end_and_the_others_go_on(server, two):
    second = session_as(server, two.account, two.lost)
    older = session_for(server, two.account)
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    for session in (two.lost_session, second):
        assert server.request("GET", "/v2/me", token=session)[0] == 401
        assert put_vault(server, session, two.account.vault,
                         vault_blob(two.account.vault))[0] == 401
    for session in (two.session, older):
        assert server.request("GET", "/v2/me", token=session)[0] == 200


HELD = {
    "upload": lambda server, t: (
        "PUT", f"/v2/vaults/{t.account.vault}",
        {"blob": vault_blob(t.account.vault)}),
    "new password": lambda server, t: (
        "PUT", "/v2/me/keyset",
        keyset_body(server, t.account, os.urandom(32), keyset_blob())),
    "own device": lambda server, t: (
        "PUT", "/v2/me/device", {"synced": True}),
    "rename": lambda server, t: (
        "PUT", f"/v2/me/devices/{t.mine}/name", {"name": sealed()}),
    "remove": lambda server, t: (
        "POST", f"/v2/me/devices/{t.mine}/remove",
        order_for(t.account, t.mine)),
}


@pytest.mark.parametrize("what", HELD)
def test_a_request_of_it_already_under_way_changes_nothing(server, two, what):
    method, path, body = HELD[what](server, two)
    held = Held(server, method, path, body, two.lost_session)
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    before = kept(server)
    assert held.finish()[0] == 401
    assert kept(server) == before
    assert accounts_of(server).vaults.meta(two.account.vault)["revision"] == 0
    assert login_as(server, two.account, two.mine)[0] == 200


def test_a_login_already_under_way_is_refused_too(server, two, monkeypatch):
    """It was let past the first look; the removal comes while its password
    is checked."""
    real, went = secretspace_server.login_key_matches, []

    def slow(*a):
        if not went:
            went.append(1)
            assert remove(server, two.session, two.account, two.lost)[0] == 200
        return real(*a)
    monkeypatch.setattr(secretspace_server, "login_key_matches", slow)
    status, _, body = login_as(server, two.account, two.lost)
    assert status == 410 and body["removed"]["device"] == two.lost
    assert server.request("GET", "/v2/me", token=two.lost_session)[0] == 401
    assert numbers(server, two.session) == {two.mine}


@pytest.mark.parametrize("how", [
    {"key": key_from(b"k" * 32)}, {"username": "Alice"}, {"username": "bob"}])
def test_only_the_account_s_signature_removes(server, two, how):
    before = kept(server)
    assert remove(server, two.session, two.account, two.lost, **how)[0] == 403
    assert kept(server) == before
    assert server.request("GET", "/v2/me", token=two.lost_session)[0] == 200


def test_the_signature_is_for_one_device_and_one_time(server, two):
    path = f"/v2/me/devices/{two.lost}/remove"
    good = order_for(two.account, two.lost)
    for bad in (order_for(two.account, two.mine),
                {**good, "removed_at": "2027-01-02T15:30:01Z"}):
        assert server.request("POST", path, bad, token=two.session)[0] == 403
    for bad in ({}, {**good, "signature": None}, {**good, "signature": "x"},
                {**good, "signature": b64(bytes(63))},
                *({**good, "removed_at": at} for at in (
                    None, "", 5, "2027-01-02 15:30:00", "2027-1-2T15:30:00Z",
                    "2027-02-30T15:30:00Z", AT + "\n", AT[:-1] + "+00:00",
                    "\u0662027-01-02T15:30:00Z"))):
        assert server.request("POST", path, bad, token=two.session)[0] == 400
    assert kept(server)["removed"] == []


def test_the_own_device_an_unknown_and_a_removed_one(server, two):
    status, _, body = remove(server, two.session, two.account, two.mine)
    assert status == 400 and "Log out" in body["error"]
    for other in (number(), "x", "AB" * 16):
        assert remove(server, two.session, two.account, other)[0] == 404
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    before = kept(server)
    assert remove(server, two.session, two.account, two.lost,
                  at="2027-01-09T00:00:00Z")[0] == 200
    assert kept(server) == before
    assert len(events(server, "device_removed")) == 1


def test_a_session_file_that_is_being_read_still_ends(server, two, monkeypatch):
    """Windows does not remove a file somebody reads just then."""
    real, tries = os.remove, []

    def busy(path, *a, **k):
        if os.path.basename(os.path.dirname(str(path))) == "sessions":
            tries.append(path)
            if len(tries) < 4:
                raise PermissionError(13, "in use", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(secretspace_server.os, "remove", busy)
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    assert len(tries) == 4
    assert server.request("GET", "/v2/me", token=two.lost_session)[0] == 401


# --- the removed device ---------------------------------------------------------------------

@pytest.mark.parametrize("password", ["right", "wrong"])
def test_a_removed_number_gets_the_order_whatever_its_password(
        server, removed, password):
    key = removed.account.login_key if password == "right" else os.urandom(32)
    status, _, body = login_as(server, removed.account, removed.lost, key)
    assert status == 410 and set(body) == {"error", "removed"}
    assert body["removed"] == {"device": removed.lost,
                               **order_for(removed.account, removed.lost)}
    assert signed_right(body["removed"], "alice", b64(
        removed.account.signing.public_key().public_bytes_raw()))


def test_it_uses_up_no_tries_and_no_scrypt(server, removed, from_address,
                                           monkeypatch):
    accounts = accounts_of(server)
    from_address(OUTSIDE)
    monkeypatch.setattr(accounts, "tries",
                        secretspace_server.AddressLimit(3, 0))
    monkeypatch.setattr(accounts, "names", secretspace_server.NameLimit(3, 0))
    hashed = []
    real = secretspace_server.login_key_matches
    monkeypatch.setattr(secretspace_server, "login_key_matches",
                        lambda *a: hashed.append(1) or real(*a))
    for _ in range(secretspace_server.MAX_LOGIN_FAILURES + 5):
        assert login_as(server, removed.account, removed.lost,
                        os.urandom(32))[0] == 410
    assert not hashed and not accounts._failures
    assert login_as(server, removed.account, removed.mine)[0] == 200
    # One line, not one per try.
    assert [e["status"] for e in events(server, "login_failed")] == [410]


def test_it_is_told_before_anything_else_is_looked_at(server, removed):
    """Also when the name is paused, the account turned off, or the one-time
    number too old; but a request in a wrong form is 400."""
    for _ in range(secretspace_server.MAX_LOGIN_FAILURES):
        login(server, removed.account, os.urandom(32))
    assert login(server, removed.account)[0] == 429
    assert login_as(server, removed.account, removed.lost)[0] == 410
    accounts_of(server).set_disabled("alice", True)
    assert login_as(server, removed.account, removed.lost)[0] == 410
    assert login_as(server, removed.account, removed.lost,
                    nonce=b64(bytes(56)))[0] == 410
    body = login_body(server, "alice", removed.account.login_key)
    assert server.request("POST", "/v2/login", {
        **body, "device": removed.lost, "login_key": "x"}, token=None)[0] == 400
    assert ask(server, "alice", removed.lost)[2]["removed"]["device"] == \
        removed.lost


def test_it_asks_without_a_login(server, removed):
    status, _, body = ask(server, "alice", removed.lost)
    assert status == 200 and body == {"removed": {
        "device": removed.lost, **order_for(removed.account, removed.lost)}}


def test_everyone_else_gets_one_answer(server, removed):
    answers = [ask(server, *who) for who in (
        ("alice", removed.mine), ("alice", number()), ("nobody", number()),
        ("nobody", removed.lost), ("ALICE", removed.lost))]
    for answer in answers:
        assert answer[0] == 200 and answer[2] == {"removed": None}
    before = kept(server)
    for who in (("alice", removed.mine), ("alice", number()),
                ("nobody", removed.lost)):
        answer = ask(server, *who, "device-removed")
        assert answer[0] == 200 and answer[2] == {}
    assert kept(server) == before
    assert ask(server, "../x", number())[0] == 400
    assert ask(server, None, number())[0] == 400


def test_an_answer_takes_its_time_for_every_name(server, removed, monkeypatch):
    monkeypatch.setattr(secretspace_server, "DEVICE_ASK_SECONDS", 0.2)
    for who in (("alice", removed.lost), ("alice", removed.mine),
                ("alice", number()), ("nobody", number())):
        for what in ("device-status", "device-removed"):
            began = time.perf_counter()
            assert ask(server, *who, what)[0] == 200
            assert time.perf_counter() - began > 0.18


def test_asking_has_a_limit_of_its_own(server, removed, from_address,
                                       monkeypatch):
    accounts = accounts_of(server)
    from_address(OUTSIDE)
    monkeypatch.setattr(accounts, "device_asks",
                        secretspace_server.AddressLimit(3, 0))
    assert [ask(server, "alice", number(), what)[0] for what in (
        "device-status", "device-removed", "device-status", "device-status",
        "device-removed")] == [200, 200, 200, 429, 429]
    assert login_as(server, removed.account, removed.mine)[0] == 200
    assert server.request("GET", "/v2/prelogin/alice", token=None)[0] == 200
    assert len(events(server, "address_paused")) == 1


def test_it_says_once_that_it_obeyed(server, removed, now):
    assert ask(server, "alice", removed.lost, "device-removed")[2] == {}
    now["n"] = 9
    assert ask(server, "alice", removed.lost, "device-removed")[2] == {}
    assert listed(server, removed.session)["removed"][0]["done_at"] == \
        "2027-02-01T00:00:00Z"
    assert [e["device"] for e in events(server, "device_wiped")] == [
        removed.lost[:8]]
    # It stays refused, and still gets its order.
    assert login_as(server, removed.account, removed.lost)[0] == 410
    assert ask(server, "alice", removed.lost)[2]["removed"]


def test_a_removed_device_signs_in_again_as_a_new_one(server, removed):
    new = number()
    assert numbers(server, session_as(server, removed.account, new)) == {
        removed.mine, new}


def test_a_new_password_and_a_recovery_keep_the_devices(server):
    account = Account("alice")
    account.proof = os.urandom(32)
    assert signup(server, account, recovery_proof=b64(account.proof))[0] == 201
    two = Two(server, account)
    assert put(server, two.session, "device", {"name": sealed()})[0] == 200
    assert remove(server, two.session, account, two.lost)[0] == 200
    before, new = kept(server), os.urandom(32)
    assert put(server, two.session, "keyset", keyset_body(
        server, account, new, keyset_blob()))[0] == 200
    assert kept(server) == before
    assert login_as(server, account, two.lost, new)[0] == 410
    body = recover_body(account, account.proof)
    assert recover(server, body)[0] == 200
    assert kept(server) == before
    assert login_as(server, account, two.lost)[0] == 410


# --- how many ---------------------------------------------------------------------------------

def test_the_51st_device_pushes_out_the_one_quiet_for_longest(server, two):
    accounts = accounts_of(server)
    more = [number() for _ in range(49)]
    with secretspace_server._lock:
        for device in more[:48]:
            accounts._note_login("alice", device, "")
    session_as(server, two.account, two.mine)           # now the newest
    assert len(numbers(server, two.session)) == 50
    session_as(server, two.account, more[48])
    assert numbers(server, two.session) == {two.mine, *more}
    # Forgotten, not removed: it is let in and is on the list again.
    assert listed(server, two.session)["removed"] == []
    assert login_as(server, two.account, two.lost)[0] == 200
    assert two.lost in numbers(server, two.session)
    assert len(numbers(server, two.session)) == 50


def test_500_removed_ones_are_remembered(server, two):
    accounts = accounts_of(server)
    good = {"removed_at": AT, "signature": sealed(64), "good": True}
    gone = [number() for _ in range(500)]
    data = kept(server)
    entry = {"added": AT, "last_sync": "", "name": "", "about": "",
             "removed_at": AT, "signature": sealed(64), "done_at": ""}
    data["removed"] = [{**entry, "device": d} for d in gone]
    data["removed"][7]["done_at"] = data["removed"][9]["done_at"] = AT
    accounts._write_json(devices_path(server), data)

    def remembered():
        return {one["device"] for one in kept(server)["removed"]}
    for forgotten in (gone[7], gone[9], gone[0], gone[1]):
        device = number()
        with secretspace_server._lock:
            accounts._note_login("alice", device, "")
        accounts.remove_device("alice", device, good)
        assert len(remembered()) == 500
        assert device in remembered() and forgotten not in remembered()
        gone.append(device)


# --- a file that is missing or damaged ------------------------------------------------------------

DAMAGED = {
    "cut off": lambda raw: raw[:len(raw) // 2], "empty": lambda raw: b"",
    "zeros": lambda raw: bytes(len(raw)), "null": lambda raw: b"null",
    "a list": lambda raw: b"[]", "no list in it": lambda raw: b"{}",
    "not text": lambda raw: b"\xff\xfe" + raw,
    "deep": lambda raw: b"[" * 200000,
    "an entry without its number":
        lambda raw: raw.replace(b'"device"', b'"devise"', 1),
    "a number that is none": lambda raw: re.sub(
        rb'"device": "..', b'"device": "zz', raw, count=1),
    "a name that is no text":
        lambda raw: raw.replace(b'"name": ""', b'"name": 5', 1),
}


@pytest.mark.parametrize("how", DAMAGED)
def test_a_damaged_list_stops_no_login_and_is_kept(server, removed, how, capfd):
    path = devices_path(server)
    with open(path, "rb") as f:
        good = f.read()
    bad = DAMAGED[how](good)
    with open(path, "wb") as f:
        f.write(bad)
    capfd.readouterr()
    account = removed.account
    for device in (removed.mine, number(), None):
        assert login_as(server, account, device)[0] == 200
    assert login_as(server, account, removed.mine, os.urandom(32))[0] == 401
    session = session_as(server, account, removed.mine)
    assert put_vault(server, session, account.vault,
                     vault_blob(account.vault))[0] == 200
    for method, call, body in (
            ("GET", "devices", None), ("DELETE", "device", None),
            ("PUT", "device", {"synced": True}),
            ("PUT", f"devices/{removed.mine}/name", {"name": sealed()}),
            ("POST", f"devices/{removed.lost}/remove",
             order_for(account, removed.lost))):
        assert server.request(method, "/v2/me/" + call, body,
                              token=session)[0] == 503, call
    # Nobody is told to delete anything, and a stranger sees no difference.
    assert ask(server, "alice", removed.lost)[2] == {"removed": None}
    assert ask(server, "alice", removed.lost, "device-removed")[2] == {}
    with open(path, "rb") as f:
        assert f.read() == bad
    said = [line for line in capfd.readouterr().err.splitlines()
            if "The device list" in line]
    assert len(said) == 1 and "cannot be read" in said[0]
    # Put right, it is used again.
    with open(path, "wb") as f:
        f.write(good)
    assert login_as(server, account, removed.lost)[0] == 410
    assert removed.mine in numbers(server, session)


def test_a_list_that_cannot_be_written_stops_no_login(server, two, monkeypatch):
    accounts = accounts_of(server)
    real = secretspace_server.write_atomic

    def full(path, payload):
        if os.path.basename(os.path.dirname(path)) == "devices":
            raise OSError(28, "No space left on device")
        return real(path, payload)
    monkeypatch.setattr(secretspace_server, "write_atomic", full)
    assert login_as(server, two.account, number())[0] == 200
    assert login_as(server, two.account, None)[0] == 200
    assert put(server, two.session, "device", {"synced": True})[0] == 500
    assert remove(server, two.session, two.account, two.lost)[0] == 500
    assert accounts.removal_order("alice", two.lost) is None
    assert server.request("GET", "/v2/me", token=two.lost_session)[0] == 200


# --- the account, the backup and the logs ------------------------------------------------------------

def test_a_deleted_account_takes_its_devices_along(server, removed):
    accounts = accounts_of(server)
    accounts.delete_account("alice")
    assert not os.path.exists(devices_path(server))
    gone = os.listdir(os.path.join(accounts.root, "deleted"))
    assert len([n for n in gone if n.startswith("devices-alice-")]) == 1
    assert ask(server, "alice", removed.lost)[2] == {"removed": None}
    again = Account("alice")
    assert signup(server, again)[0] == 201
    session = session_as(server, again, removed.lost)
    assert numbers(server, session) == {removed.lost}
    # And one that never had any goes as before.
    assert signup(server, Account("bob"))[0] == 201
    accounts.delete_account("bob")


def test_a_backup_holds_the_devices_and_no_sessions(server, removed, tmp_path):
    name = secretspace_server.make_backup(server.store.root,
                                          str(tmp_path / "backups"))
    with tarfile.open(tmp_path / "backups" / name) as tar:
        names = tar.getnames()
        held = json.load(tar.extractfile("store/_v2/devices/alice.json"))
    assert held == kept(server)
    assert held["removed"][0]["device"] == removed.lost
    assert not any("/sessions" in n for n in names)


def test_no_whole_number_in_any_log(server, two, capfd):
    """Not in the access log, which has the paths, and not in the audit."""
    path = f"/v2/me/devices/{two.lost}"
    assert put(server, two.session, f"devices/{two.lost}/name",
               {"name": sealed()})[0] == 200
    server.request("PUT", path.replace("devices/", "devices//") + "/name?x=" +
                   two.lost, {"name": sealed()}, token=two.session)
    server.request("PATCH", path, token=two.session)
    server.request("GET", path, token=two.session)
    assert remove(server, two.session, two.account, two.lost)[0] == 200
    assert login_as(server, two.account, two.lost)[0] == 410
    ask(server, "alice", two.lost)
    ask(server, "alice", two.lost, "device-removed")
    said = capfd.readouterr()
    text = said.out + said.err + "\n".join(server.httpd.recent_log)
    for folder, _, files in os.walk(server.store.root):
        for name in files:
            if name.endswith((".log", ".log.1")):
                with open(os.path.join(folder, name), encoding="utf-8") as f:
                    text += f.read()
    assert f"/devices/{two.lost[:8]}.../remove" in text
    for device in (two.lost, two.mine):
        assert device[:8] in text and device[:9] not in text


def test_the_admin_page_says_what_happened(admin):  # noqa: F811
    device = number()[:8]
    for event in ("device_added", "device_removed", "device_wiped"):
        admin.accounts.audit(None, event, "alice", "", device=device)
    text = re.sub("<[^>]+>", "", admin.browser().get("/admin/log")[2])
    for said in (f"signed in with a new device ({device})",
                 f"removed the device {device}",
                 f"from the removed device {device}"):
        assert said in text


def test_many_logins_at_once_lose_no_device(server, alice):
    devices = [number() for _ in range(8)]
    threads = [threading.Thread(target=login_as, args=(server, alice, d))
               for d in devices]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert {one["device"] for one in kept(server)["live"]} == set(devices)
