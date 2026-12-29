"""
SecretSpace Server 5.0.0: post-quantum only (DESIGN-PQC.md §14).

1. Apps too old are refused (426) with the "update SecretSpace" path: older
   than 5.0.0 then, than 6.0.0 since 6.0 (DESIGN-SEC-6.0.md).
2. Only hybrid wrapped keys (1181 bytes, version 3) are written at create, add
   member and rotate; a classic one (93 bytes) is refused (400). Copies stored
   before 5.0 are still served until their vault gets a new key.
3. Every write of a wrapped key carries key_sig_pq (create, add member,
   set_key_sig, and rotate with one for every member who stays).
4. Sign-up carries the four post-quantum fields; PUT /v2/me/pq-keys stays for
   accounts from before 5.0.
5. A vault is shared only with an account that has post-quantum keys (409).
6. /health: the version and the feature "pq-only".

As in the other v2 tests, keys and signatures are random bytes of the right
length: the server checks lengths only, the devices check the maths.
"""

import json
import os

import pytest

# First: it puts server/ on the path, and brings the running-server fixture.
from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (PQ_SIZES, Account, alice, b64,  # noqa: F401
                            account_path, classic_wrap, hybrid_wrap, key_sig,
                            key_sig_pq, login, session_for, signup, strip_pq)
from test_server_v2_vaults import bob, create, made, me  # noqa: F401
from test_server_v2_sharing import (carol, legacy_copies, members,  # noqa: F401
                                    my_vault, post_rotate, put_member,
                                    rotate_body, state, team, team_up)
from test_server_v2_key_sigs import put_key_sig, unsigned  # noqa: F401
from signed_login import login_body
import secretspace_server                                           # noqa: E402

ALL = ["alice", "bob", "Carol"]
CLIENT = secretspace_server.HEADER_CLIENT


def health(server):
    status, _, body = server.request("GET", "/health", token=None)
    assert status == 200
    return body


# --- 6. /health ----------------------------------------------------------------------

def test_health_says_6_x_and_pq_only(server):
    body = health(server)
    assert body["version"] == secretspace_server.SERVER_VERSION
    assert body["version"].startswith("6.")
    assert "pq-only" in body["features"]
    # the earlier features stay: an app still checks for them
    for feature in ("vaults", "sharing", "recovery", "signed-keys", "format-2",
                    "admin", "pq1", "pq2", "admin-web", "login-sig"):
        assert feature in body["features"]


# --- 1. apps older than 6.0.0 ----------------------------------------------------------

def test_health_tells_every_app_kind_it_needs_6_0_0(server):
    assert health(server)["min_client"] == {
        "windows": "6.0.0", "linux": "6.0.0", "android": "6.0.0", "ios": "6.0.0"}


# The newest of each kind before 5.0 (production on 6 Dec 2026 and the
# newest releases), and the oldest that ever sent its version.
OLD_APPS = ["windows/4.14.1", "windows/4.7.0", "windows/4.99.99",
            "linux/2.15.0", "linux/2.6.0", "android/1.3.0", "android/1.0.0",
            "ios/0.4.0", "ios/0.1.1",
            # ... and before 6.0: their login has no signature.
            "windows/5.0.0", "windows/5.4.0", "linux/5.4.0", "android/5.4.0",
            "ios/5.4.0", "ios/5.99.99"]
NEW_APPS = ["windows/6.0.0", "linux/6.0.0", "android/6.0.0", "ios/6.0.0",
            "windows/6.0.1", "linux/6.1.0", "android/7.0.0"]


@pytest.mark.parametrize("app", OLD_APPS)
def test_an_app_older_than_6_0_is_refused_and_told_to_update(server, alice, app):
    status, _, body = server.request(
        "POST", "/v2/login", login_body(server, "alice", alice.login_key),
        {CLIENT: app}, token=None)
    assert status == 426
    assert body["error"] == (
        "This server needs SecretSpace 6.0.0 or newer on this device. Update "
        "SecretSpace to 6.0.0 or newer, then sync again. Nothing was changed.")


@pytest.mark.parametrize("app", OLD_APPS)
def test_an_old_app_cannot_write_either(server, alice, app):
    session = session_for(server, alice)
    status, _, _ = server.request("POST", "/v2/vaults", {}, {CLIENT: app},
                                  token=session)
    assert status == 426
    assert len(me(server, session)["vaults"]) == 1


@pytest.mark.parametrize("app", NEW_APPS)
def test_a_6_0_app_is_served(server, alice, app):
    status, _, body = server.request(
        "POST", "/v2/login", login_body(server, "alice", alice.login_key),
        {CLIENT: app}, token=None)
    assert status == 200, body


@pytest.mark.parametrize("app", OLD_APPS)
def test_an_old_app_still_reads_health_to_learn_why(server, app):
    status, _, body = server.request("GET", "/health", None, {CLIENT: app},
                                     token=None)
    assert status == 200 and body["min_client"]


# --- 2. only hybrid wraps are written ----------------------------------------------------

def test_the_wrap_sizes():
    assert secretspace_server.WRAPPED_KEY_LEN == 93
    assert secretspace_server.WRAPPED_KEY_LEN_PQ == 1181


def test_create_refuses_a_classic_wrap_with_a_5_0_message(server, alice):
    session = session_for(server, alice)
    status, answer, sent = create(server, session, wrapped_key=classic_wrap())
    assert status == 400
    assert "not post-quantum" in answer["error"]
    assert "SecretSpace 5.0" in answer["error"]
    assert my_vault(server, session, sent["id"]) is None


def test_create_takes_a_hybrid_wrap(server, alice):
    session = session_for(server, alice)
    wrap = hybrid_wrap()
    status, view, _ = create(server, session, wrapped_key=wrap)
    assert status == 201, view
    assert view["wrapped_key"] == wrap


def test_add_member_refuses_a_classic_wrap(server, alice, bob):
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    before = state(server, view["id"], "alice", "bob")
    status, answer = put_member(server, sa, view["id"], "bob", "editor",
                                wrapped=classic_wrap())
    assert status == 400 and "not post-quantum" in answer["error"]
    assert state(server, view["id"], "alice", "bob") == before
    assert my_vault(server, session_for(server, bob), view["id"]) is None


def test_add_member_takes_a_hybrid_wrap(server, alice, bob):
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    wrap = hybrid_wrap()
    assert put_member(server, sa, view["id"], "bob", "editor",
                      wrapped=wrap)[0] == 200
    assert my_vault(server, session_for(server, bob),
                    view["id"])["wrapped_key"] == wrap


@pytest.mark.parametrize("who", ALL)
def test_rotate_refuses_one_classic_wrap_and_changes_nothing(server, team_up, who):
    t = team_up
    before = state(server, t.vid, *ALL)
    body = rotate_body(t.vid, ALL)
    body["wrapped_keys"][who] = classic_wrap()
    status, answer = post_rotate(server, t.sa, t.vid, body)
    assert status == 400 and "not post-quantum" in answer["error"]
    assert state(server, t.vid, *ALL) == before


def test_rotate_with_every_wrap_hybrid_works(server, team_up):
    t = team_up
    body = rotate_body(t.vid, ALL)
    status, view = post_rotate(server, t.sa, t.vid, body)
    assert status == 200, view
    _, _, listed = members(server, t.sa, t.vid)
    assert [m["wrap"] for m in listed["members"]] == ["pq", "pq", "pq"]


def test_stored_classic_copies_are_still_served(server, team):
    """A vault from before 5.0: its copies are classic, and stay readable
    until an owner's device gives it a new key."""
    t = team
    copies = {name: classic_wrap() for name in ALL}
    path = os.path.join(server.store.root, "_v2", "vaults", t.vid,
                        "members.json")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for name, wrap in copies.items():
        data["members"][name].update(wrapped_key=wrap, key_sig_pq="")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    for name, session in (("alice", t.sa), ("bob", t.sb), ("Carol", t.sc)):
        assert my_vault(server, session, t.vid)["wrapped_key"] == copies[name]
    _, _, listed = members(server, t.sa, t.vid)
    assert [m["wrap"] for m in listed["members"]] == ["classic"] * 3
    # a role change needs no new copy, so it still works on such a vault
    assert put_member(server, t.sa, t.vid, "Carol", "editor",
                      wrapped=None)[0] == 200
    assert my_vault(server, t.sc, t.vid)["wrapped_key"] == copies["Carol"]
    # and the upgrade -- a new key, hybrid for everyone -- replaces them
    body = rotate_body(t.vid, ALL, revision=0)
    body.pop("blob"), body.pop("revision")
    assert post_rotate(server, t.sa, t.vid, body)[0] == 200
    _, _, listed = members(server, t.sa, t.vid)
    assert [m["wrap"] for m in listed["members"]] == ["pq"] * 3


# --- 3. key_sig_pq with every wrapped key ---------------------------------------------

@pytest.mark.parametrize("pq", [None, ""])
def test_create_needs_key_sig_pq(server, alice, pq):
    session = session_for(server, alice)
    status, answer, sent = create(server, session, key_sig_pq=pq)
    assert status == 400
    assert answer["error"].startswith("The key's post-quantum signature is "
                                      "missing.")
    assert my_vault(server, session, sent["id"]) is None


@pytest.mark.parametrize("pq", [None, ""])
def test_add_member_needs_key_sig_pq(server, alice, bob, pq):
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    before = state(server, view["id"], "alice", "bob")
    assert put_member(server, sa, view["id"], "bob", "editor",
                      key_sig_pq=pq)[0] == 400
    assert state(server, view["id"], "alice", "bob") == before


@pytest.mark.parametrize("pq", [None, ""])
def test_set_key_sig_needs_key_sig_pq(server, unsigned, pq):
    t = unsigned
    before = state(server, t.vid, *ALL)
    body = {"key_sig": key_sig()}
    if pq is not None:
        body["key_sig_pq"] = pq
    assert put_key_sig(server, t.sb, t.vid, body)[0] == 400
    assert state(server, t.vid, *ALL) == before


def test_set_key_sig_with_both_signatures_works(server, unsigned):
    t = unsigned
    classic, pq = key_sig(), key_sig_pq()
    assert put_key_sig(server, t.sb, t.vid,
                       {"key_sig": classic, "key_sig_pq": pq})[0] == 200
    mine = my_vault(server, t.sb, t.vid)
    assert (mine["key_sig"], mine["key_sig_pq"], mine["key_signer"]) == \
        (classic, pq, "bob")


@pytest.mark.parametrize("change", ["none at all", "empty dict", "one missing",
                                    "one empty", "one too many"])
def test_rotate_needs_key_sig_pq_for_every_member_who_stays(server, team_up, change):
    t = team_up
    before = state(server, t.vid, *ALL)
    body = rotate_body(t.vid, ALL)
    if change == "none at all":
        body.pop("key_sigs_pq")
    elif change == "empty dict":
        body["key_sigs_pq"] = {}
    elif change == "one missing":
        body["key_sigs_pq"].pop("Carol")
    elif change == "one empty":
        body["key_sigs_pq"]["Carol"] = ""
    else:
        body["key_sigs_pq"]["mallory"] = key_sig_pq()
    status, answer = post_rotate(server, t.sa, t.vid, body)
    assert status == 400
    if change in ("none at all", "empty dict", "one missing", "one too many"):
        # the whole set is checked against the members who stay, up front
        assert answer["error"] == ("The keys' post-quantum signatures do not "
                                   "match the members who stay.")
    assert state(server, t.vid, *ALL) == before


def test_rotate_that_removes_someone_needs_signatures_only_for_who_stays(server, team_up):
    t = team_up
    body = rotate_body(t.vid, ["alice", "bob"], remove=["Carol"])
    status, view = post_rotate(server, t.sa, t.vid, body)
    assert status == 200, view
    assert my_vault(server, t.sb, t.vid)["key_sig_pq"] == \
        body["key_sigs_pq"]["bob"]


def test_key_sig_pq_still_needs_the_classic_one_beside_it(server, alice):
    session = session_for(server, alice)
    assert create(server, session, key_sig=None)[0] == 400


# --- 4. sign-up carries the post-quantum keys ------------------------------------------

@pytest.mark.parametrize("field", sorted(PQ_SIZES))
def test_signup_without_one_pq_field_is_refused(server, field):
    dora = Account("dora")
    status, _, _ = signup(server, dora, **{field: None})
    assert status == 400
    assert login(server, dora)[0] == 401
    assert not os.path.exists(account_path(server, "dora"))


def test_signup_without_any_pq_field_is_refused(server):
    dora = Account("dora")
    assert signup(server, dora, **{f: None for f in PQ_SIZES})[0] == 400
    assert not os.path.exists(account_path(server, "dora"))


def test_signup_with_the_pq_keys_stores_and_returns_them(server, alice):
    dora = Account("dora")
    assert signup(server, dora)[0] == 201
    view = me(server, session_for(server, dora))
    assert {f: view[f] for f in PQ_SIZES} == dora.pq
    _, _, found = server.request("GET", "/v2/accounts/dora/public-key",
                                 token=session_for(server, alice))
    assert {f: found[f] for f in PQ_SIZES} == dora.pq


def test_an_account_from_before_5_0_still_publishes_its_pq_keys(server, alice):
    strip_pq(server, "alice")
    session = session_for(server, alice)
    assert me(server, session)["mlkem_public"] == ""
    keys = {f: b64(os.urandom(n)) for f, n in PQ_SIZES.items()}
    status, _, _ = server.request("PUT", "/v2/me/pq-keys", keys, token=session)
    assert status == 200
    assert {f: me(server, session)[f] for f in PQ_SIZES} == keys


# --- 5. sharing only with accounts that have post-quantum keys ---------------------------

def test_a_vault_is_not_shared_with_an_account_without_pq_keys(server, alice, carol):
    strip_pq(server, "Carol")
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    before = state(server, view["id"], "alice", "Carol")
    status, answer = put_member(server, sa, view["id"], "carol", "reader")
    assert status == 409
    assert answer["error"] == ("“Carol” has to update SecretSpace to 5.0 and "
                               "sync once before a vault can be shared with "
                               "them.")
    assert state(server, view["id"], "alice", "Carol") == before
    assert my_vault(server, session_for(server, carol), view["id"]) is None


def test_once_they_publish_their_keys_they_can_be_added(server, alice, carol):
    strip_pq(server, "Carol")
    sa, sc = session_for(server, alice), session_for(server, carol)
    view, _ = made(server, sa)
    assert put_member(server, sa, view["id"], "Carol", "reader")[0] == 409
    keys = {f: b64(os.urandom(n)) for f, n in PQ_SIZES.items()}
    assert server.request("PUT", "/v2/me/pq-keys", keys, token=sc)[0] == 200
    assert put_member(server, sa, view["id"], "Carol", "reader")[0] == 200
    assert my_vault(server, sc, view["id"]) is not None


def test_the_pq_key_check_comes_before_the_wrap_check(server, alice, bob):
    """An app that could not wrap post-quantum (no keys to wrap to) gets the
    message that helps, not "wrong length"."""
    strip_pq(server, "bob")
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    status, answer = put_member(server, sa, view["id"], "bob", "editor",
                                wrapped=classic_wrap())
    assert status == 409 and "update SecretSpace to 5.0" in answer["error"]


def test_a_member_without_pq_keys_keeps_their_place_and_role_changes(server, team):
    """Someone already in a vault (from before 5.0) is not thrown out; only a
    new copy needs their keys."""
    t = team
    strip_pq(server, "Carol")
    assert put_member(server, t.sa, t.vid, "Carol", "editor",
                      wrapped=None)[0] == 200
    _, _, listed = members(server, t.sa, t.vid)
    roles = {m["username"]: m["role"] for m in listed["members"]}
    assert roles["Carol"] == "editor"
