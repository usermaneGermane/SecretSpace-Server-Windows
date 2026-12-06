"""
API v2, post-quantum step 1 (server Linux 2.6.0 / Windows 2.5.0): an
account's post-quantum public keys, set once, and post-quantum wrapped vault
keys (wrap version 3) next to the classic ones. From 5.0 (pq-only) only
hybrid wraps are written and sign-up carries the keys; tests/test_server_v5.py
has the rest of those rules.

The server never does post-quantum maths: it checks lengths, keeps the values
and hands them back. So, as in the other v2 tests, keys and signatures are
random bytes of the right length.
"""

import json
import os

import pytest

# First: it puts server/ on the path, and brings the running-server fixture.
from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (Account, alice, b64, login, session_for,  # noqa: F401
                            signup, strip_pq, classic_wrap)
from test_server_v2_vaults import (bob, create, made, me, wrapped_key)  # noqa: F401
from test_server_v2_sharing import (carol, members, post_rotate,  # noqa: F401
                                    put_member, rotate_body, state, team,
                                    team_up)
import secretspace_server                                           # noqa: E402

PQ_FIELDS = ("mlkem_public", "mldsa_public", "pq_sig", "pq_sig_mldsa")
SIZES = {"mlkem_public": 1184, "mldsa_public": 1952, "pq_sig": 64,
         "pq_sig_mldsa": 3309}
EMPTY = {field: "" for field in PQ_FIELDS}


def pq_keys(**changes):
    body = {field: b64(os.urandom(size)) for field, size in SIZES.items()}
    body.update(changes)
    return {k: v for k, v in body.items() if v is not None}


def hybrid_wrap(version=3):
    return b64(bytes([version]) +
               os.urandom(secretspace_server.WRAPPED_KEY_LEN_PQ - 1))


def put_pq(server, session, body):
    status, _, answer = server.request("PUT", "/v2/me/pq-keys", body,
                                       token=session)
    return status, answer


def mine(view):
    return {field: view[field] for field in PQ_FIELDS}


def account_file(server, name):
    path = os.path.join(server.store.root, "_v2", "accounts",
                        name.lower() + ".json")
    with open(path, "rb") as f:
        return f.read()


# --- /health ------------------------------------------------------------------------

def test_health_lists_pq1(server):
    _, _, body = server.request("GET", "/health", token=None)
    assert "pq1" in body["features"]
    assert "admin" in body["features"]            # the earlier ones stay


def test_the_sizes_are_the_designs():
    assert secretspace_server.WRAPPED_KEY_LEN == 93
    assert secretspace_server.WRAPPED_KEY_LEN_PQ == 1181
    assert {f: n for f, (_, n) in secretspace_server.PQ_KEYS.items()} == SIZES


# --- the account's post-quantum keys -----------------------------------------------

def test_me_and_lookup_have_empty_pq_keys_until_they_are_set(server, alice, carol):
    strip_pq(server, "alice")          # an account from before 5.0
    strip_pq(server, "Carol")
    session = session_for(server, alice)
    assert mine(me(server, session)) == EMPTY
    _, _, keys = server.request("GET", "/v2/accounts/carol/public-key",
                                token=session)
    assert mine(keys) == EMPTY


def test_pq_keys_can_be_set_and_are_returned_by_me_and_the_lookup(server, alice, bob):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    keys = pq_keys()
    assert put_pq(server, session, keys)[0] == 200
    assert mine(me(server, session)) == keys
    _, _, found = server.request("GET", "/v2/accounts/ALICE/public-key",
                                 token=session_for(server, bob))
    assert found == {"username": "alice", "public_key": b64(alice.public_key),
                     "signing_key": "", **keys}


def test_the_same_pq_keys_again_are_fine_and_change_nothing(server, alice):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    keys = pq_keys()
    assert put_pq(server, session, keys)[0] == 200
    before = account_file(server, "alice")
    assert put_pq(server, session, dict(keys))[0] == 200
    assert account_file(server, "alice") == before


@pytest.mark.parametrize("field", PQ_FIELDS)
def test_different_pq_keys_are_refused_and_the_first_stay(server, alice, field):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    keys = pq_keys()
    put_pq(server, session, keys)
    before = account_file(server, "alice")
    changed = dict(keys, **{field: b64(os.urandom(SIZES[field]))})
    status, answer = put_pq(server, session, changed)
    assert status == 409
    assert answer["error"] == ("This account already has post-quantum keys; "
                               "they cannot be replaced.")
    assert account_file(server, "alice") == before
    assert mine(me(server, session)) == keys


def _bad_shapes():
    for field, size in SIZES.items():
        yield field, b64(os.urandom(size - 1))
        yield field, b64(os.urandom(size + 1))
        yield field, "not base64 !!"
        yield field, None                            # missing
        yield field, ""


@pytest.mark.parametrize("field,value", list(_bad_shapes()))
def test_pq_keys_of_the_wrong_shape_are_refused(server, alice, field, value):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    before = account_file(server, "alice")
    assert put_pq(server, session, pq_keys(**{field: value}))[0] == 400
    assert account_file(server, "alice") == before
    assert mine(me(server, session)) == EMPTY


def test_a_bad_resend_after_the_keys_are_set_is_400_not_409(server, alice):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    keys = pq_keys()
    put_pq(server, session, keys)
    assert put_pq(server, session, dict(keys, pq_sig="AAAA"))[0] == 400
    assert mine(me(server, session)) == keys


@pytest.mark.parametrize("token", [None, "not-a-session"])
def test_setting_pq_keys_needs_a_session(server, alice, token):
    assert put_pq(server, token, pq_keys())[0] == 401


def test_the_server_token_is_not_a_session_for_pq_keys(server, alice):
    assert put_pq(server, TOKEN, pq_keys())[0] == 401


def test_pq_keys_are_kept_beside_the_signing_key(server, alice):
    strip_pq(server, "alice")          # an account from before 5.0
    session = session_for(server, alice)
    signing = b64(os.urandom(32))
    server.request("PUT", "/v2/me/signing-key", {"signing_key": signing},
                   token=session)
    keys = pq_keys()
    assert put_pq(server, session, keys)[0] == 200
    view = me(server, session)
    assert view["signing_key"] == signing and mine(view) == keys


# --- at sign-up ---------------------------------------------------------------------

def test_signup_may_carry_pq_keys(server, alice):
    keys = pq_keys()
    dora = Account("dora")
    assert signup(server, dora, signing_key=b64(os.urandom(32)), **keys)[0] == 201
    assert mine(me(server, session_for(server, dora))) == keys
    _, _, found = server.request("GET", "/v2/accounts/dora/public-key",
                                 token=session_for(server, alice))
    assert mine(found) == keys
    # Set once from the start: a different set is refused afterwards.
    assert put_pq(server, session_for(server, dora), pq_keys())[0] == 409


@pytest.mark.parametrize("field,value", [
    ("mlkem_public", b64(os.urandom(1183))),
    ("mldsa_public", b64(os.urandom(1953))),
    ("pq_sig", "not base64 !!"),
    ("pq_sig_mldsa", None),                     # three of the four
])
def test_signup_refuses_bad_pq_keys_and_makes_no_account(server, field, value):
    dora = Account("dora")
    status, _, _ = server.request(
        "POST", "/v2/accounts",
        dora.signup_body(**{field: value}),
        token=TOKEN)
    assert status == 400
    assert login(server, dora)[0] == 401


def test_signup_without_pq_keys_is_refused(server):
    """5.0: an account is made with its post-quantum keys, or not at all."""
    dora = Account("dora")
    assert signup(server, dora, **{f: None for f in PQ_FIELDS})[0] == 400
    assert login(server, dora)[0] == 401
    assert not os.path.exists(os.path.join(
        server.store.root, "_v2", "accounts", "dora.json"))


# --- hybrid wrapped vault keys --------------------------------------------------

def test_a_vault_can_be_created_with_a_hybrid_wrap(server, alice):
    session = session_for(server, alice)
    wrap = hybrid_wrap()
    status, view, _ = create(server, session, wrapped_key=wrap)
    assert status == 201, view
    found = [v for v in me(server, session)["vaults"] if v["id"] == view["id"]]
    assert found[0]["wrapped_key"] == wrap


def test_a_classic_wrap_is_refused_at_create(server, alice):
    """5.0 (pq-only): the 93-byte classic wrap is not written any more."""
    session = session_for(server, alice)
    before = len(me(server, session)["vaults"])
    assert create(server, session, wrapped_key=classic_wrap())[0] == 400
    assert len(me(server, session)["vaults"]) == before


@pytest.mark.parametrize("wrap", [
    b64(bytes([3]) + os.urandom(1179)), b64(bytes([3]) + os.urandom(1181)),
    b64(os.urandom(94)), b64(os.urandom(92)), b64(os.urandom(1088)),
    b64(os.urandom(637)), "", "not base64 !!", None,
])
def test_a_wrap_of_another_length_is_refused_at_create(server, alice, wrap):
    session = session_for(server, alice)
    before = len(me(server, session)["vaults"])
    assert create(server, session, wrapped_key=wrap)[0] == 400
    assert len(me(server, session)["vaults"]) == before


@pytest.mark.parametrize("version", [0, 1, 2, 4, 255])
def test_a_hybrid_length_wrap_needs_version_3(server, alice, version):
    session = session_for(server, alice)
    assert create(server, session, wrapped_key=hybrid_wrap(version))[0] == 400


def test_a_member_can_be_added_with_a_hybrid_wrap(server, alice, bob):
    session = session_for(server, alice)
    view, _ = made(server, session)
    wrap = hybrid_wrap()
    status, answer = put_member(server, session, view["id"], "bob", "reader",
                                wrapped=wrap)
    assert status == 200, answer
    theirs = [v for v in me(server, session_for(server, bob))["vaults"]
              if v["id"] == view["id"]]
    assert theirs[0]["wrapped_key"] == wrap


@pytest.mark.parametrize("wrap", [hybrid_wrap(version=2),
                                  b64(bytes([3]) + os.urandom(1181)),
                                  b64(os.urandom(500))])
def test_a_member_with_a_bad_wrap_is_refused(server, alice, bob, wrap):
    session = session_for(server, alice)
    view, _ = made(server, session)
    before = state(server, view["id"], "alice", "bob")
    assert put_member(server, session, view["id"], "bob", "reader",
                      wrapped=wrap)[0] == 400
    assert state(server, view["id"], "alice", "bob") == before


def test_rotate_stores_each_members_hybrid_wrap(server, team_up):
    t = team_up
    body = rotate_body(t.vid, ["alice", "bob", "Carol"])
    body["wrapped_keys"] = {n: hybrid_wrap() for n in ("alice", "bob", "Carol")}
    status, view = post_rotate(server, t.sa, t.vid, body)
    assert status == 200, view
    for who, session in (("alice", t.sa), ("bob", t.sb), ("Carol", t.sc)):
        found = [v for v in me(server, session)["vaults"] if v["id"] == t.vid]
        assert found[0]["wrapped_key"] == body["wrapped_keys"][who]


@pytest.mark.parametrize("wrap", [hybrid_wrap(version=1),
                                  b64(bytes([3]) + os.urandom(1179)),
                                  b64(os.urandom(94)), b64(os.urandom(93))])
def test_rotate_with_one_bad_wrap_changes_nothing(server, team_up, wrap):
    t = team_up
    before = state(server, t.vid, "alice", "bob", "Carol")
    body = rotate_body(t.vid, ["alice", "bob", "Carol"])
    body["wrapped_keys"]["bob"] = wrap
    assert post_rotate(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_rotate_for_fifty_members_with_hybrid_wraps_fits(server, alice):
    """The largest rotate there can be: 50 members (MAX_MEMBERS_PER_VAULT),
    each with a hybrid wrap and a key signature, plus the vault file. It
    has to fit in MAX_BODY with room to spare."""
    limit = secretspace_server.MAX_MEMBERS_PER_VAULT
    assert limit == 50
    session = session_for(server, alice)
    view, _ = made(server, session)
    vid = view["id"]
    names = ["alice"]
    for n in range(limit - 1):
        name = f"m{n:02d}"
        assert signup(server, Account(name))[0] == 201
        assert put_member(server, session, vid, name, "reader",
                          wrapped=hybrid_wrap())[0] == 200
        names.append(name)
    _, _, listed = members(server, session, vid)
    assert len(listed["members"]) == limit
    assert [m["wrap"] for m in listed["members"]].count("pq") == limit
    body = rotate_body(vid, names, revision=0)
    body["wrapped_keys"] = {name: hybrid_wrap() for name in names}
    body["key_sigs"] = {name: b64(os.urandom(64)) for name in names}
    size = len(json.dumps(body).encode())
    assert 50 * 1500 < size < 1024 * 1024 < secretspace_server.MAX_BODY
    status, answer = post_rotate(server, session, vid, body)
    assert status == 200, answer
    found = [v for v in me(server, session)["vaults"] if v["id"] == vid]
    assert found[0]["wrapped_key"] == body["wrapped_keys"]["alice"]
    assert found[0]["key_generation"] == 1


def test_members_tells_each_wrap_kind():
    from secretspace_server import _wrap_kind, WRAPPED_KEY_LEN, WRAPPED_KEY_LEN_PQ
    import base64 as _b
    assert _wrap_kind(_b.b64encode(bytes([3]) + bytes(WRAPPED_KEY_LEN_PQ - 1)).decode()) == "pq"
    assert _wrap_kind(_b.b64encode(bytes(WRAPPED_KEY_LEN)).decode()) == "classic"
    assert _wrap_kind("") == ""
