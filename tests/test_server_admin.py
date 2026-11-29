"""
The server admin API (DESIGN-ADMIN.md): only an account on the server's admin
list may use it, and that list is written on the server only.
"""

import os

import pytest

# First: it puts server/ on the path, and brings the running-server fixture.
from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import Account, alice, session_for, signup  # noqa: F401
from test_server_v2_vaults import bob, made  # noqa: F401
from test_server_v2_sharing import carol, put_member  # noqa: F401
import secretspace_server                                           # noqa: E402


def accounts_of(server):
    return secretspace_server.AccountStore(server.store.root)


@pytest.fixture
def admin(server, alice):
    """alice is the server's admin; returns her session."""
    accounts_of(server).set_admins(["alice"])
    return session_for(server, alice)


def me(server, session):
    """(status, body) of GET /v2/me."""
    status, _, body = server.request("GET", "/v2/me", token=session)
    return status, body


def call(server, session, method, path, body=None):
    status, _, answer = server.request(method, "/v2/admin/" + path, body,
                                       token=session)
    return status, answer


# --- who may use it ---------------------------------------------------------------

def test_health_says_there_is_an_admin_api(server):
    _, _, body = server.request("GET", "/health", token=None)
    assert "admin" in body["features"]


def test_admin_is_off_until_an_admin_is_added_on_the_server(server, alice):
    session = session_for(server, alice)
    status, answer = call(server, session, "GET", "status")
    assert status == 403
    assert "Admin is off" in answer["error"]
    assert secretspace_server.admin_add_command("alice") in answer["error"]


def test_the_command_to_make_an_admin_is_this_systems(monkeypatch):
    monkeypatch.setattr(secretspace_server.os, "name", "posix")
    assert secretspace_server.admin_add_command("bob") == \
        "sudo secretspace-setup admin add bob"
    monkeypatch.setattr(secretspace_server.os, "name", "nt")
    assert secretspace_server.admin_add_command("bob") == \
        '"C:\\Program Files\\SecretSpace Server\\SecretSpace-Server-Setup.exe" admin add bob'


def test_the_admin_list_ignores_case(server, alice):
    accounts_of(server).set_admins(["ALICE"])
    session = session_for(server, alice)
    assert call(server, session, "GET", "status")[0] == 200
    assert call(server, session, "POST", "accounts/alice/disable")[0] == 400   # still her own


def test_an_account_that_is_not_an_admin_is_refused(server, admin, bob):
    session = session_for(server, bob)
    for method, path in (("GET", "status"), ("GET", "accounts"), ("GET", "signup"),
                         ("GET", "log"), ("POST", "accounts/alice/disable"),
                         ("DELETE", "accounts/alice")):
        status, answer = call(server, session, method, path)
        assert status == 403, (method, path)
        assert "bob is not an admin" in answer["error"]


def test_no_login_no_admin(server, admin):
    for token in (None, TOKEN, "nonsense"):
        status, _ = call(server, token, "GET", "status")
        assert status == 401


def test_the_list_is_read_on_every_request(server, admin):
    assert call(server, admin, "GET", "status")[0] == 200
    accounts_of(server).set_admins([])
    assert call(server, admin, "GET", "status")[0] == 403


# --- status --------------------------------------------------------------------

def test_status(server, admin, bob):
    status, answer = call(server, admin, "GET", "status")
    assert status == 200
    assert answer["version"] == secretspace_server.SERVER_VERSION
    assert answer["accounts"] == 2 and answer["vaults"] == 2   # two personal vaults
    assert answer["admins"] == ["alice"]
    assert answer["tls"] == {"on": False}
    assert answer["signup_open"] is True
    assert answer["disk"]["total"] >= answer["disk"]["free"] > 0
    assert answer["started_at"].endswith("Z")


# --- accounts ------------------------------------------------------------------

def test_the_accounts_list(server, admin, bob):
    status, answer = call(server, admin, "GET", "accounts")
    assert status == 200
    rows = {a["username"]: a for a in answer["accounts"]}
    assert set(rows) == {"alice", "bob"}
    assert rows["alice"]["admin"] and not rows["bob"]["admin"]
    assert rows["alice"]["last_login"].endswith("Z")      # she logged in
    assert rows["bob"]["last_login"] == ""                 # he never did
    assert rows["bob"]["vaults"] == 1 and not rows["bob"]["disabled"]
    assert rows["bob"]["created_at"].endswith("Z")
    assert set(rows["bob"]) == {"username", "created_at", "last_login", "vaults",
                                "bytes", "disabled", "admin"}


def test_disable_ends_the_sessions_and_refuses_logins_until_enabled(server, admin, bob):
    session = session_for(server, bob)
    assert me(server, session)[0] == 200
    assert call(server, admin, "POST", "accounts/bob/disable")[0] == 200
    assert me(server, session)[0] == 401
    status, _, _ = server.request("POST", "/v2/login", {
        "username": "bob", "login_key": secretspace_server._b64(bob.login_key)},
        token=None)
    assert status == 401
    rows = {a["username"]: a for a in call(server, admin, "GET", "accounts")[1]["accounts"]}
    assert rows["bob"]["disabled"]
    assert call(server, admin, "POST", "accounts/bob/enable")[0] == 200
    assert me(server, session)[0] == 401          # the old login stays ended
    assert me(server, session_for(server, bob))[0] == 200


def test_an_admin_cannot_act_on_their_own_account(server, admin):
    for method, path in (("POST", "accounts/alice/disable"), ("DELETE", "accounts/alice")):
        status, answer = call(server, admin, method, path)
        assert status == 400
    assert me(server, admin)[0] == 200


def test_unknown_accounts_and_endpoints(server, admin):
    assert call(server, admin, "POST", "accounts/nobody/disable")[0] == 404
    assert call(server, admin, "DELETE", "accounts/nobody")[0] == 404
    assert call(server, admin, "POST", "accounts/alice/rename")[0] == 404
    assert call(server, admin, "GET", "secrets")[0] == 404


def test_delete_takes_the_account_and_its_vaults(server, admin, bob, carol):
    sb = session_for(server, bob)
    own, _ = made(server, sb)                      # only bob is in it
    view, _ = made(server, admin)                   # alice's, bob an editor
    assert put_member(server, admin, view["id"], "bob", "editor")[0] == 200
    root = server.store.root
    bobs_personal = me(server, sb)[1]["personal_vault"]

    status, answer = call(server, admin, "DELETE", "accounts/bob")
    assert status == 200
    assert answer == {"vaults_deleted": 2, "vaults_left": 1}
    assert me(server, sb)[0] == 401                  # his sessions ended
    vaults = os.path.join(root, "_v2", "vaults")
    assert not os.path.exists(os.path.join(vaults, own["id"]))
    assert not os.path.exists(os.path.join(vaults, bobs_personal))
    assert os.path.exists(os.path.join(vaults, view["id"]))
    members = accounts_of(server).members(view["id"])["members"]
    assert [m["username"] for m in members] == ["alice"]
    deleted = os.listdir(os.path.join(root, "_v2", "deleted"))
    assert any(n.startswith("account-bob-") for n in deleted)   # kept, as a vault is
    assert signup(server, Account("bob"))[0] == 201              # the name is free


def test_delete_is_refused_for_the_only_owner_of_a_shared_vault(server, admin, bob):
    sb = session_for(server, bob)
    view, _ = made(server, sb)
    assert put_member(server, sb, view["id"], "alice", "editor")[0] == 200
    status, answer = call(server, admin, "DELETE", "accounts/bob")
    assert status == 409
    assert "only owner of 1 shared vault" in answer["error"]
    assert me(server, sb)[0] == 200                  # nothing changed
    assert accounts_of(server).account("bob") is not None


# --- the sign-up code ------------------------------------------------------------

def test_the_token_is_the_sign_up_code_until_an_admin_sets_one(server, admin):
    status, answer = call(server, admin, "GET", "signup")
    assert answer == {"open": True, "code": TOKEN, "source": "token"}
    status, answer = call(server, admin, "POST", "signup", {"action": "new"})
    assert status == 200 and answer["source"] == "admin" and answer["open"]
    code = answer["code"]
    assert len(code) >= 16 and code != TOKEN
    assert signup(server, Account("dave"))[0] == 401            # the token no longer
    assert signup(server, Account("dave"), token=code)[0] == 201
    # the 2.x vault sync keeps the token
    assert server.request("GET", "/vault/someone/meta")[0] == 200


def test_sign_up_turned_off(server, admin):
    status, answer = call(server, admin, "POST", "signup", {"action": "off"})
    assert answer == {"open": False, "code": "", "source": "admin"}
    status, _, body = signup(server, Account("dave"))
    assert status == 403 and "closed" in body["error"]
    assert signup(server, Account("dave"), token="")[0] == 403
    assert call(server, admin, "GET", "status")[1]["signup_open"] is False
    new = call(server, admin, "POST", "signup", {"action": "new"})[1]["code"]
    assert signup(server, Account("dave"), token=new)[0] == 201


def test_a_sign_up_action_must_be_known(server, admin):
    assert call(server, admin, "POST", "signup", {"action": "show"})[0] == 400


# --- the log -------------------------------------------------------------------

def test_the_log_has_the_events_and_the_access_lines(server, admin, bob):
    server.request("POST", "/v2/login", {"username": "bob", "login_key":
                   secretspace_server._b64(b"\0" * 32)}, token=None)
    assert call(server, admin, "POST", "accounts/bob/disable")[0] == 200
    server.request("GET", "/health?secret=1", token=None)
    status, answer = call(server, admin, "GET", "log?limit=50")
    assert status == 200
    events = [(e["event"], e["by"]) for e in answer["events"]]
    assert events[0] == ("admin_disable", "alice")             # newest first
    assert ("login_failed", "bob") in events and ("login", "alice") in events
    assert answer["events"][0]["account"] == "bob"
    access = answer["access"]
    assert any("GET /health" in line for line in access)
    assert not any("secret=1" in line for line in access)      # no query strings


def test_the_log_limit(server, admin):
    for _ in range(5):
        server.request("GET", "/health", token=None)
    answer = call(server, admin, "GET", "log?limit=2")[1]
    assert len(answer["access"]) == 2 and len(answer["events"]) <= 2
    assert call(server, admin, "GET", "log?limit=nonsense")[0] == 200


# --- what the admin never gets ----------------------------------------------------

def test_nothing_secret_is_answered(server, admin, bob):
    for path in ("status", "accounts", "log"):
        text = str(call(server, admin, "GET", path)[1])
        for word in ("login_key", "keyset", "wrapped_key", "recovery\"", "hash"):
            assert word not in text, (path, word)


def test_certificate_facts(tmp_path):
    from test_server_tls import OPENSSL, make_pair
    if OPENSSL is None:
        pytest.skip("no openssl here")
    cert, _ = make_pair(str(tmp_path))
    facts = secretspace_server.certificate_facts(cert)
    assert len(facts["sha256"]) == 64
    assert facts["expires"].endswith("Z")
    assert secretspace_server.certificate_facts(str(tmp_path / "missing")) == {}
