"""
API v2, post-quantum step 2a (server Linux 2.7.0 / Windows 2.6.0): an
ML-DSA-65 signature (``key_sig_pq``, 3309 bytes) beside each wrapped vault
key's Ed25519 one (``key_sig``), and the back-fill call
``POST /v2/vaults/{id}/key-sig-pq`` for keys signed before it existed.

The server never verifies ML-DSA: it checks the length, keeps the value with
the key it belongs to, and drops it whenever that key or its classic
signature is replaced, so no stale signature is left beside a new key. As in
the other v2 tests, signatures are random bytes of the right length.
"""

import json
import os

import pytest

# First: it puts server/ on the path, and brings the running-server fixture.
from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import Account, alice, b64, session_for, signup  # noqa: F401
from test_server_v2_vaults import (bob, create, made, me, vault_dir,  # noqa: F401
                                   wrapped_key)
from test_server_v2_sharing import (carol, my_vault, post_rotate,  # noqa: F401
                                    put_member, rotate_body, state, team,
                                    team_up, legacy_copies)
from test_server_v2_key_sigs import put_key_sig, unsigned  # noqa: F401
from test_server_v2_pq import hybrid_wrap
import secretspace_server                                           # noqa: E402


def sig() -> str:
    return b64(os.urandom(secretspace_server.KEY_SIG_LEN))


def sig_pq(size: int = 3309) -> str:
    return b64(os.urandom(size))


def post_sig_pq(server, session, vault_id, body):
    status, _, answer = server.request(
        "POST", f"/v2/vaults/{vault_id}/key-sig-pq", body, token=session)
    return status, answer


def entry(server, session, vault_id):
    """(key_sig, key_sig_pq, key_signer) of this account's view of a vault."""
    view = my_vault(server, session, vault_id)
    return view["key_sig"], view["key_sig_pq"], view["key_signer"]


def members_file(server, vault_id):
    return os.path.join(vault_dir(server, vault_id), "members.json")


def read_members(server, vault_id):
    with open(members_file(server, vault_id), encoding="utf-8") as f:
        return json.load(f)


def write_members(server, vault_id, data):
    with open(members_file(server, vault_id), "w", encoding="utf-8") as f:
        json.dump(data, f)


BAD_PQ = [sig_pq(3308), sig_pq(3310), sig_pq(64), "not base64 !!", 12345]


@pytest.fixture
def signed(server, alice, bob, carol):
    """alice's vault with bob (editor) and Carol (reader), every key signed
    by alice with Ed25519 only -- what a vault from before step 2 holds
    (5.0 writes no such copy any more; it still serves the stored ones)."""
    class Signed:
        pass
    t = Signed()
    t.sa, t.sb = session_for(server, alice), session_for(server, bob)
    t.sc = session_for(server, carol)
    status, view, _ = create(server, t.sa, key_sig=sig())
    assert status == 201, view
    t.vid = view["id"]
    assert put_member(server, t.sa, t.vid, "bob", "editor", key_sig=sig())[0] == 200
    assert put_member(server, t.sa, t.vid, "Carol", "reader",
                      key_sig=sig())[0] == 200
    legacy_copies(server, t.vid, ("key_sig_pq",))
    return t


# --- /health and the size ------------------------------------------------------------

def test_health_lists_pq2(server):
    _, _, body = server.request("GET", "/health", token=None)
    assert "pq2" in body["features"]
    assert "pq1" in body["features"]              # the earlier ones stay


def test_the_size_is_the_designs():
    assert secretspace_server.KEY_SIG_PQ_LEN == 3309


# --- creating a vault -----------------------------------------------------------------

def test_a_vault_keeps_the_pq_signature_it_was_made_with(server, alice):
    session = session_for(server, alice)
    classic, pq = sig(), sig_pq()
    status, view, sent = create(server, session, key_sig=classic, key_sig_pq=pq)
    assert status == 201, view
    assert (view["key_sig"], view["key_sig_pq"], view["key_signer"]) == \
        (classic, pq, "alice")
    assert entry(server, session, sent["id"]) == (classic, pq, "alice")


@pytest.mark.parametrize("pq", [None, ""])
def test_a_vault_without_a_pq_signature_is_refused(server, alice, pq):
    """5.0: key_sig_pq is required with every wrapped key."""
    session = session_for(server, alice)
    status, _, sent = create(server, session, key_sig=sig(), key_sig_pq=pq)
    assert status == 400
    assert my_vault(server, session, sent["id"]) is None


@pytest.mark.parametrize("bad", BAD_PQ)
def test_a_malformed_pq_signature_makes_no_vault(server, alice, bad):
    session = session_for(server, alice)
    status, _, sent = create(server, session, key_sig=sig(), key_sig_pq=bad)
    assert status == 400
    assert my_vault(server, session, sent["id"]) is None


def test_a_pq_signature_without_a_classic_one_makes_no_vault(server, alice):
    session = session_for(server, alice)
    status, answer, sent = create(server, session, key_sig=None,
                                  key_sig_pq=sig_pq())
    assert status == 400
    assert answer["error"] == ("A post-quantum signature needs the key's "
                               "signature beside it.")
    assert my_vault(server, session, sent["id"]) is None


def test_create_with_a_hybrid_wrap_and_both_signatures(server, alice):
    session = session_for(server, alice)
    status, view, _ = create(server, session, wrapped_key=hybrid_wrap(),
                             key_sig=sig(), key_sig_pq=sig_pq())
    assert status == 201, view


# --- adding a member ------------------------------------------------------------------

def test_a_new_member_gets_the_pq_signature_with_the_key(server, alice, bob):
    sa, sb = session_for(server, alice), session_for(server, bob)
    view, _ = made(server, sa)
    classic, pq = sig(), sig_pq()
    assert put_member(server, sa, view["id"], "bob", "editor",
                      key_sig=classic, key_sig_pq=pq)[0] == 200
    assert entry(server, sb, view["id"]) == (classic, pq, "alice")


@pytest.mark.parametrize("bad", BAD_PQ)
def test_a_bad_pq_signature_adds_nobody(server, alice, bob, bad):
    sa, sb = session_for(server, alice), session_for(server, bob)
    view, _ = made(server, sa)
    before = state(server, view["id"], "alice", "bob")
    assert put_member(server, sa, view["id"], "bob", "editor", key_sig=sig(),
                      key_sig_pq=bad)[0] == 400
    assert state(server, view["id"], "alice", "bob") == before
    assert my_vault(server, sb, view["id"]) is None


def test_a_member_with_a_pq_but_no_classic_signature_is_refused(server, alice, bob):
    sa = session_for(server, alice)
    view, _ = made(server, sa)
    before = state(server, view["id"], "alice", "bob")
    assert put_member(server, sa, view["id"], "bob", "editor", key_sig=None,
                      key_sig_pq=sig_pq())[0] == 400
    assert state(server, view["id"], "alice", "bob") == before


def test_a_role_change_keeps_the_pq_signature(server, alice, bob):
    sa, sb = session_for(server, alice), session_for(server, bob)
    view, _ = made(server, sa)
    classic, pq = sig(), sig_pq()
    put_member(server, sa, view["id"], "bob", "editor", key_sig=classic,
               key_sig_pq=pq)
    assert put_member(server, sa, view["id"], "bob", "reader", wrapped=None,
                      key_sig=sig(), key_sig_pq=sig_pq())[0] == 200
    assert entry(server, sb, view["id"]) == (classic, pq, "alice")


def test_a_member_added_again_has_no_old_pq_signature(server, alice, bob):
    """Stale rule on add: bob's first key is gone with him; his new entry
    has only what came with the new key."""
    sa, sb = session_for(server, alice), session_for(server, bob)
    status, view, _ = create(server, sa, key_sig=sig(), key_sig_pq=sig_pq())
    vid = view["id"]
    put_member(server, sa, vid, "bob", "editor", key_sig=sig(), key_sig_pq=sig_pq())
    body = rotate_body(vid, ["alice"], remove=["bob"], revision=0)
    body.pop("blob"), body.pop("revision")
    assert post_rotate(server, sa, vid, body)[0] == 200
    classic, pq = sig(), sig_pq()
    assert put_member(server, sa, vid, "bob", "editor", key_sig=classic,
                      key_sig_pq=pq)[0] == 200
    assert entry(server, sb, vid) == (classic, pq, "alice")


# --- changing the key -------------------------------------------------------------------

ALL = ["alice", "bob", "Carol"]
SESSIONS = (("alice", "sa"), ("bob", "sb"), ("Carol", "sc"))


def test_a_key_change_stores_each_members_pq_signature(server, team_up):
    t = team_up
    body = rotate_body(t.vid, ALL)
    body["key_sigs"] = {name: sig() for name in ALL}
    body["key_sigs_pq"] = {name: sig_pq() for name in ALL}
    status, view = post_rotate(server, t.sa, t.vid, body)
    assert status == 200, view
    assert view["key_sig_pq"] == body["key_sigs_pq"]["alice"]
    for name, attr in SESSIONS:
        assert entry(server, getattr(t, attr), t.vid) == \
            (body["key_sigs"][name], body["key_sigs_pq"][name], "alice")


def test_a_key_change_without_pq_signatures_is_refused(server, signed):
    """5.0: a client that changes the key without key_sigs_pq (an app from
    before 5.0) is refused, and the old key with its signatures stays."""
    t = signed
    for name in ALL:
        assert post_sig_pq(server, t.sa, t.vid,
                           {"member": name, "key_sig_pq": sig_pq()})[0] == 200
    before = state(server, t.vid, "alice", "bob", "Carol")
    body = rotate_body(t.vid, ALL, revision=0)
    body.pop("blob"), body.pop("revision"), body.pop("key_sigs_pq")
    assert post_rotate(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_a_key_change_with_no_signatures_at_all_is_refused(server, alice):
    sa = session_for(server, alice)
    status, view, sent = create(server, sa, key_sig=sig(), key_sig_pq=sig_pq())
    before = entry(server, sa, sent["id"])
    body = rotate_body(sent["id"], ["alice"], revision=0)
    body.pop("blob"), body.pop("revision")
    body.pop("key_sigs"), body.pop("key_sigs_pq")
    assert post_rotate(server, sa, sent["id"], body)[0] == 400
    assert entry(server, sa, sent["id"]) == before


def test_a_key_change_with_one_empty_pq_signature_is_refused(server, team_up):
    """5.0: no member who stays may be left without an ML-DSA signature."""
    t = team_up
    before = state(server, t.vid, "alice", "bob", "Carol")
    body = rotate_body(t.vid, ALL)
    body["key_sigs_pq"] = {"alice": sig_pq(), "bob": "", "Carol": sig_pq()}
    assert post_rotate(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


@pytest.mark.parametrize("change", ["missing one", "one too many", "bad length",
                                    "not base64", "not a dict",
                                    "pq without classic", "no key_sigs at all"])
def test_pq_signatures_that_do_not_fit_change_nothing(server, team_up, change):
    t = team_up
    body = rotate_body(t.vid, ALL)
    body["key_sigs"] = {name: sig() for name in ALL}
    pqs = {name: sig_pq() for name in ALL}
    if change == "missing one":
        pqs.pop("bob")
    elif change == "one too many":
        pqs["mallory"] = sig_pq()
    elif change == "bad length":
        pqs["bob"] = sig_pq(3308)
    elif change == "not base64":
        pqs["bob"] = "not base64 !!"
    elif change == "not a dict":
        pqs = ["x"]
    elif change == "pq without classic":
        body["key_sigs"]["bob"] = ""
    else:
        body.pop("key_sigs")
    body["key_sigs_pq"] = pqs
    before = state(server, t.vid, "alice", "bob", "Carol")
    assert post_rotate(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


@pytest.mark.parametrize("empty", [{}, None])
def test_an_empty_or_missing_pq_dict_is_refused(server, team_up, empty):
    t = team_up
    before = state(server, t.vid, "alice", "bob", "Carol")
    body = rotate_body(t.vid, ALL)
    body["key_sigs"] = {name: sig() for name in ALL}
    body["key_sigs_pq"] = empty
    assert post_rotate(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_rotate_for_fifty_members_with_pq_signatures_fits(server, alice):
    """The largest rotate there can be: 50 members, each with a hybrid wrap,
    an Ed25519 and an ML-DSA signature, plus the vault file. It has to fit
    in MAX_BODY with room to spare."""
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
    body = rotate_body(vid, names, revision=0)
    body["wrapped_keys"] = {name: hybrid_wrap() for name in names}
    body["key_sigs"] = {name: sig() for name in names}
    body["key_sigs_pq"] = {name: sig_pq() for name in names}
    size = len(json.dumps(body).encode())
    assert 50 * 6000 < size < 1024 * 1024 < secretspace_server.MAX_BODY
    status, answer = post_rotate(server, session, vid, body)
    assert status == 200, answer
    assert answer["key_sig_pq"] == body["key_sigs_pq"]["alice"]
    stored = read_members(server, vid)["members"]
    assert {n: m["key_sig_pq"] for n, m in stored.items()} == body["key_sigs_pq"]


# --- a member vouches for its own key (PUT .../key-sig) --------------------------------

def test_set_key_sig_carries_a_pq_signature(server, unsigned):
    t = unsigned
    classic, pq = sig(), sig_pq()
    assert put_key_sig(server, t.sb, t.vid,
                       {"key_sig": classic, "key_sig_pq": pq})[0] == 200
    assert entry(server, t.sb, t.vid) == (classic, pq, "bob")


def test_set_key_sig_without_pq_is_refused(server, unsigned):
    """5.0: set_key_sig without key_sig_pq is refused and changes nothing,
    not even a stale ML-DSA signature left on the entry."""
    t = unsigned
    data = read_members(server, t.vid)
    data["members"]["bob"]["key_sig_pq"] = sig_pq()       # left from before
    write_members(server, t.vid, data)
    before = state(server, t.vid, "alice", "bob", "Carol")
    assert put_key_sig(server, t.sb, t.vid, {"key_sig": sig()})[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


@pytest.mark.parametrize("bad", BAD_PQ)
def test_set_key_sig_with_a_bad_pq_signature_changes_nothing(server, unsigned, bad):
    t = unsigned
    before = state(server, t.vid, "alice", "bob", "Carol")
    assert put_key_sig(server, t.sb, t.vid,
                       {"key_sig": sig(), "key_sig_pq": bad})[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


# --- back-fill: POST .../key-sig-pq ------------------------------------------------------

def test_the_signer_back_fills_each_key_it_signed(server, signed):
    t = signed
    added = {}
    for name in ALL:
        added[name] = sig_pq()
        status, answer = post_sig_pq(server, t.sa, t.vid,
                                     {"member": name, "key_sig_pq": added[name]})
        assert (status, answer) == (200, {})
    for name, attr in SESSIONS:
        classic, pq, signer = entry(server, getattr(t, attr), t.vid)
        assert (pq, signer) == (added[name], "alice") and classic


def test_back_fill_touches_only_the_named_entry(server, signed):
    t = signed
    before = {name: entry(server, getattr(t, attr), t.vid)
              for name, attr in SESSIONS}
    pq = sig_pq()
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": pq})[0] == 200
    after = {name: entry(server, getattr(t, attr), t.vid)
             for name, attr in SESSIONS}
    assert after["bob"] == before["bob"][:1] + (pq, "alice")
    assert after["alice"] == before["alice"] and after["Carol"] == before["Carol"]


def test_the_member_name_is_matched_without_case(server, signed):
    t = signed
    pq = sig_pq()
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "CAROL", "key_sig_pq": pq})[0] == 200
    assert entry(server, t.sc, t.vid)[1] == pq


def test_the_same_pq_signature_again_is_a_no_op(server, signed):
    t = signed
    pq = sig_pq()
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": pq})[0] == 200
    before = state(server, t.vid, "alice", "bob", "Carol")
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": pq})[0] == 200
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_a_different_pq_signature_is_refused_and_the_first_stays(server, signed):
    t = signed
    pq = sig_pq()
    post_sig_pq(server, t.sa, t.vid, {"member": "bob", "key_sig_pq": pq})
    before = state(server, t.vid, "alice", "bob", "Carol")
    status, answer = post_sig_pq(server, t.sa, t.vid,
                                 {"member": "bob", "key_sig_pq": sig_pq()})
    assert status == 409
    assert answer["error"] == "This key has a post-quantum signature already."
    assert state(server, t.vid, "alice", "bob", "Carol") == before
    assert entry(server, t.sb, t.vid)[1] == pq


def test_a_pq_signature_from_create_is_not_replaced_either(server, alice):
    sa = session_for(server, alice)
    pq = sig_pq()
    status, view, _ = create(server, sa, key_sig=sig(), key_sig_pq=pq)
    assert post_sig_pq(server, sa, view["id"],
                       {"member": "alice", "key_sig_pq": sig_pq()})[0] == 409
    assert post_sig_pq(server, sa, view["id"],
                       {"member": "alice", "key_sig_pq": pq})[0] == 200
    assert entry(server, sa, view["id"])[1] == pq


def test_a_key_without_a_classic_signature_takes_no_pq_one(server, unsigned):
    t = unsigned                   # keys added without any signature
    before = state(server, t.vid, "alice", "bob", "Carol")
    status, answer = post_sig_pq(server, t.sa, t.vid,
                                 {"member": "bob", "key_sig_pq": sig_pq()})
    assert status == 409
    assert answer["error"] == "This key has no signature to stand beside."
    assert state(server, t.vid, "alice", "bob", "Carol") == before


@pytest.mark.parametrize("who,target", [("sb", "bob"), ("sb", "Carol"),
                                        ("sc", "Carol"), ("sb", "alice")])
def test_a_member_who_did_not_sign_the_key_is_refused(server, signed, who, target):
    """bob and Carol are members, but alice signed every key: not even the
    key's own holder may vouch for it with ML-DSA."""
    t = signed
    before = state(server, t.vid, "alice", "bob", "Carol")
    status, answer = post_sig_pq(server, getattr(t, who), t.vid,
                                 {"member": target, "key_sig_pq": sig_pq()})
    assert status == 403
    assert answer["error"] == ("Only the account that signed this key can "
                               "add its post-quantum signature.")
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_a_member_who_is_not_an_owner_back_fills_its_own_signature(server, unsigned):
    """bob (editor) signed his own key with PUT .../key-sig before step 2,
    so he is its signer: he may add the ML-DSA one, and alice (an owner)
    may not."""
    t = unsigned
    data = read_members(server, t.vid)
    data["members"]["bob"].update(key_sig=sig(), key_signer="bob")
    write_members(server, t.vid, data)
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 403
    pq = sig_pq()
    assert post_sig_pq(server, t.sb, t.vid,
                       {"member": "bob", "key_sig_pq": pq})[0] == 200
    assert entry(server, t.sb, t.vid)[1:] == (pq, "bob")


def test_a_removed_signer_can_no_longer_back_fill(server, unsigned):
    t = unsigned
    assert put_key_sig(server, t.sb, t.vid,
                       {"key_sig": sig(), "key_sig_pq": sig_pq()})[0] == 200
    # bob, the signer of his own key, leaves the vault: he is no member now.
    assert server.request("DELETE", f"/v2/vaults/{t.vid}/members/bob",
                          token=t.sb)[0] == 200
    assert post_sig_pq(server, t.sb, t.vid,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 404


def test_an_outsider_learns_nothing(server, signed):
    t = signed
    dave = Account("dave")
    assert signup(server, dave)[0] == 201
    before = state(server, t.vid, "alice", "bob", "Carol")
    status, answer = post_sig_pq(server, session_for(server, dave), t.vid,
                                 {"member": "bob", "key_sig_pq": sig_pq()})
    assert (status, answer["error"]) == (404, "No such vault.")
    assert post_sig_pq(server, session_for(server, dave), "f" * 32,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 404
    assert state(server, t.vid, "alice", "bob", "Carol") == before


@pytest.mark.parametrize("token", [None, "not-a-session", TOKEN])
def test_back_fill_needs_a_session(server, signed, token):
    t = signed
    assert post_sig_pq(server, token, t.vid,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 401


def test_back_fill_for_someone_not_in_the_vault(server, signed):
    t = signed
    dave = Account("dave")
    assert signup(server, dave)[0] == 201
    for name in ("dave", "nobody"):
        status, answer = post_sig_pq(server, t.sa, t.vid,
                                     {"member": name, "key_sig_pq": sig_pq()})
        assert status == 404
        assert answer["error"] == "That account is not a member of this vault."


@pytest.mark.parametrize("body", [
    {"key_sig_pq": sig_pq()},                          # no member
    {"member": "", "key_sig_pq": sig_pq()},
    {"member": 7, "key_sig_pq": sig_pq()},
    {"member": "bob"},                                 # no signature
    {"member": "bob", "key_sig_pq": ""},
    {"member": "bob", "key_sig_pq": sig_pq(3308)},
    {"member": "bob", "key_sig_pq": sig_pq(3310)},
    {"member": "bob", "key_sig_pq": sig_pq(64)},
    {"member": "bob", "key_sig_pq": "not base64 !!"},
    {"member": "bob", "key_sig_pq": 3309},
])
def test_a_malformed_back_fill_is_refused(server, signed, body):
    t = signed
    before = state(server, t.vid, "alice", "bob", "Carol")
    assert post_sig_pq(server, t.sa, t.vid, body)[0] == 400
    assert state(server, t.vid, "alice", "bob", "Carol") == before


def test_the_personal_vault_has_no_key_to_back_fill(server, alice):
    session = session_for(server, alice)
    assert post_sig_pq(server, session, alice.vault,
                       {"member": "alice", "key_sig_pq": sig_pq()})[0] == 400


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
def test_only_post_reaches_back_fill(server, signed, method):
    t = signed
    body = None if method in ("GET", "DELETE") else \
        {"member": "bob", "key_sig_pq": sig_pq()}
    status, _, _ = server.request(method, f"/v2/vaults/{t.vid}/key-sig-pq",
                                  body, token=t.sa)
    assert status == 404
    assert entry(server, t.sb, t.vid)[1] == ""


def test_back_filled_then_a_key_change_replaces_it(server, signed):
    t = signed
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 200
    body = rotate_body(t.vid, ALL, revision=0)
    body.pop("blob"), body.pop("revision")
    assert post_rotate(server, t.sa, t.vid, body)[0] == 200
    # the new key's own ML-DSA signature, never the back-filled one
    assert entry(server, t.sb, t.vid)[1] == body["key_sigs_pq"]["bob"]
    assert post_sig_pq(server, t.sa, t.vid,
                       {"member": "bob", "key_sig_pq": sig_pq()})[0] == 409


def test_back_fill_writes_no_audit_line_like_set_key_sig(server, signed):
    t = signed
    status, _, before = server.request("GET", f"/v2/vaults/{t.vid}/log",
                                       token=t.sa)
    assert status == 200
    post_sig_pq(server, t.sa, t.vid, {"member": "bob", "key_sig_pq": sig_pq()})
    _, _, after = server.request("GET", f"/v2/vaults/{t.vid}/log", token=t.sa)
    assert after == before


def test_members_shows_a_copy_only_to_the_account_that_signed_it():
    store = secretspace_server.AccountStore.__new__(secretspace_server.AccountStore)
    data = {"key_generation": 1, "members": {
        "alice": {"role": "owner", "wrapped_key": "WA", "key_sig": "SA", "key_signer": "alice"},
        "bob": {"role": "editor", "wrapped_key": "WB", "key_sig": "SB", "key_signer": "Alice",
                "key_sig_pq": "PB"},
        "carol": {"role": "reader", "wrapped_key": "WC", "key_sig": "", "key_signer": "alice"},
        "dave": {"role": "reader", "wrapped_key": "WD", "key_sig": "SD", "key_signer": "bob"}}}
    store._read_json = lambda path: data if path == "M" else None
    store._members_path = lambda vid: "M"
    store._account_path = lambda name: "A"
    store.vault_format = lambda m: 2
    store.account_format = lambda r: 2
    seen = {m["username"]: m for m in store.members("v", "alice")["members"]}
    assert seen["alice"]["signed"] == {"wrapped_key": "WA", "key_sig": "SA", "key_sig_pq": ""}
    assert seen["bob"]["signed"] == {"wrapped_key": "WB", "key_sig": "SB", "key_sig_pq": "PB"}
    assert "signed" not in seen["carol"]          # no Ed25519 signature: nothing to add to
    assert "signed" not in seen["dave"]           # signed by someone else
    as_bob = {m["username"]: m for m in store.members("v", "bob")["members"]}
    assert [n for n, m in as_bob.items() if "signed" in m] == ["dave"]
    assert all("signed" not in m for m in store.members("v")["members"])
