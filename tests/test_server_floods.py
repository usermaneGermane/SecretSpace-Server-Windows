"""
What someone who only reaches the ports can use up (5.4.0): connections,
threads, scrypt, the count of wrong passwords, and the log.
"""

import http.client
import json
import os
import socket
import threading
import time
import types

import pytest

from test_server_http import TOKEN, server  # noqa: F401  (fixture)
from test_server_v2 import (Account, alice, b64, login, put_vault,  # noqa: F401
                            session_for, signup, vault_blob)
from test_admin_web import (ADMIN, OTHER, OTHER_PASSWORD,  # noqa: F401
                            PASSWORD, Browser, admin)
from test_server_keepalive import closed_by_server, raw_exchange
from signed_login import login_pair, sign_recovery, signed
import secretspace_server                                           # noqa: E402
import secretspace_setup                                            # noqa: E402

MINE, STRANGER = "192.168.1.20", "192.168.1.66"


@pytest.fixture
def accounts(server):
    return secretspace_server.accounts_of(server.httpd)


@pytest.fixture
def source(server, monkeypatch):
    """Requests seem to come from the address last given to it."""
    real = secretspace_server.SyncServer.finish_request
    now = {"address": MINE}
    monkeypatch.setattr(
        secretspace_server.SyncServer, "finish_request",
        lambda self, request, client: real(self, request,
                                           (now["address"], client[1])))
    return lambda address: now.update(address=address)


def dial(port, sent=b""):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    if sent:
        sock.sendall(sent)
    return sock


def wait_for(condition, seconds=10):
    ends = time.monotonic() + seconds
    while not condition() and time.monotonic() < ends:
        time.sleep(0.01)
    return condition()


# --- time ---------------------------------------------------------------------------

@pytest.fixture
def quick(monkeypatch):
    """The same clocks, faster. (raising=False: on a server without them the
    tests then fail for what they are about.)"""
    for name, seconds in (("HEADER_SECONDS", 0.5), ("TRANSFER_SECONDS", 0.5),
                          ("STALL_SECONDS", 0.4), ("UNREAD_BODY_SECONDS", 0.3)):
        monkeypatch.setattr(secretspace_server, name, seconds, raising=False)
    for handler in (secretspace_server.Handler, secretspace_server.AdminHandler):
        monkeypatch.setattr(handler, "idle_seconds", 0.5, raising=False)


BEGUN = {
    "nothing": b"",
    "half a line": b"POST /v2/lo",
    "half the headers": b"POST /v2/login HTTP/1.1\r\nHost: x\r\n",
    "no body": b"POST /v2/login HTTP/1.1\r\nHost: x\r\nContent-Length: 900\r\n\r\n",
    "a body nobody wants":
        b"POST /v2/nothing HTTP/1.1\r\nHost: x\r\nContent-Length: 60000\r\n\r\nx",
    "an admin form":
        b"POST /admin/login HTTP/1.1\r\nHost: a\r\nOrigin: https://a\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 60000\r\n\r\nx",
}


@pytest.mark.parametrize("page", [False, True], ids=["sync", "admin"])
@pytest.mark.parametrize("begun", BEGUN)
def test_a_connection_that_goes_quiet_is_ended(admin, quick, begun, page):
    httpd = admin.httpd if page else admin.server.httpd
    sock = dial(httpd.server_address[1], BEGUN[begun])
    try:
        # Ended by the server: its end of the connection is closed.
        sock.settimeout(8)
        while sock.recv(65536):
            pass
    except ConnectionError:
        pass
    finally:
        sock.close()


@pytest.mark.parametrize("begun", ["half the headers", "no body"])
def test_a_trickle_does_not_keep_a_connection(server, quick, begun):
    """Each byte is in time; all of them together are not."""
    sock = dial(server.port, BEGUN[begun])
    started = time.monotonic()
    try:
        with pytest.raises(OSError):
            while time.monotonic() - started < 8:
                sock.sendall(b"a")
                time.sleep(0.05)
    finally:
        sock.close()
    assert time.monotonic() - started < 7


def test_a_large_vault_over_a_slow_line_still_arrives(server, alice, quick,
                                                      monkeypatch):
    """Longer than any of the clocks, but moving."""
    monkeypatch.setattr(secretspace_server, "MIN_BYTES_PER_SECOND", 20000,
                        raising=False)
    blob = b64(b"PMV3\x01" + bytes.fromhex(alice.vault) + bytes(4) +
               os.urandom(60000))
    data = json.dumps({"blob": blob}).encode()
    sock = dial(server.port, (
        f"PUT /v2/vaults/{alice.vault} HTTP/1.1\r\nHost: x\r\nAuthorization: "
        f"Bearer {session_for(server, alice)}\r\nContent-Length: {len(data)}"
        "\r\n\r\n").encode())
    started = time.monotonic()
    for at in range(0, len(data), 4000):
        sock.sendall(data[at:at + 4000])
        time.sleep(0.1)
    assert time.monotonic() - started > 1.5
    head, body = raw_exchange(sock, b"")
    sock.close()
    assert b" 200 " in head and json.loads(body)["revision"] == 1


def test_a_client_that_does_not_read_its_answer_is_let_go(server, alice, quick,
                                                          monkeypatch):
    monkeypatch.setattr(secretspace_server, "MIN_BYTES_PER_SECOND", 10 ** 8,
                        raising=False)
    session = session_for(server, alice)
    big = b64(b"PMV3\x01" + bytes.fromhex(alice.vault) + bytes(4) +
              os.urandom(5_500_000))
    assert put_vault(server, session, alice.vault, big)[0] == 200
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.connect(("127.0.0.1", server.port))
    sock.sendall((f"GET /v2/vaults/{alice.vault} HTTP/1.1\r\nHost: x\r\n"
                  f"Authorization: Bearer {session}\r\n\r\n").encode())
    try:
        assert wait_for(lambda: server.httpd.open_connections, 5)
        assert wait_for(lambda: not server.httpd.open_connections, 10)
    finally:
        sock.close()


def test_a_call_without_a_login_takes_a_small_body_only(server):
    for path in ("/v2/login", "/v2/recovery", "/v2/accounts"):
        sock = dial(server.port)
        head, _ = raw_exchange(sock, (
            f"POST {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {TOKEN}"
            "\r\nContent-Length: 8000000\r\n\r\n{").encode())
        sock.close()
        assert b" 413 " in head, path


# --- how many ---------------------------------------------------------------------

def test_there_is_a_limit_on_connections_and_closing_makes_room(server):
    server.httpd.max_connections = 5
    held = [dial(server.port) for _ in range(5)]
    assert wait_for(lambda: sum(server.httpd._held.values()) == 5)
    extra = dial(server.port)
    assert closed_by_server(extra)
    extra.close()
    for sock in held:
        sock.close()
    assert wait_for(lambda: not server.httpd._held)
    assert server.request("GET", "/health", token=None)[0] == 200


def test_the_admin_page_and_the_sync_port_do_not_share_theirs(admin):
    admin.httpd.max_connections = 3
    held = [dial(admin.port) for _ in range(3)]
    assert wait_for(lambda: sum(admin.httpd._held.values()) == 3)
    extra = dial(admin.port)
    assert closed_by_server(extra)
    assert admin.server.request("GET", "/health", token=None)[0] == 200
    for sock in (*held, extra):
        sock.close()


def test_one_address_has_only_a_part_of_them():
    httpd = secretspace_server.SyncServer(("127.0.0.1", 0),
                                          secretspace_server.Handler)
    try:
        httpd.max_connections, httpd.max_per_address = 10, 3
        assert [bool(httpd._let_in(STRANGER)) for _ in range(5)] == \
            [False] * 3 + [True] * 2
        assert not httpd._let_in(MINE)
        # One IPv6 customer, whatever the address in the network.
        assert [bool(httpd._let_in(f"2001:db8::{n}")) for n in range(1, 5)] == \
            [False] * 3 + [True]
        # A reverse proxy on this machine is everyone: only the total counts.
        assert [bool(httpd._let_in("127.0.0.1")) for _ in range(4)] == \
            [False] * 3 + [True]
        httpd._let_out(STRANGER)
        assert not httpd._let_in(STRANGER)
        for address in (STRANGER,) * 3 + (MINE,) + ("127.0.0.1",) * 3 + \
                ("2001:db8::9",) * 3:
            httpd._let_out(address)
        assert not httpd._held
    finally:
        httpd.server_close()


def test_no_thread_to_be_had_closes_the_connection_and_counts_right(server,
                                                                    monkeypatch):
    def none(self):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(secretspace_server.threading.Thread, "start", none)
    sock = dial(server.port)
    assert closed_by_server(sock)
    sock.close()
    monkeypatch.undo()
    assert not server.httpd._held
    assert server.request("GET", "/health", token=None)[0] == 200


def test_the_numbers_fit_the_service():
    """The files a process gets without LimitNOFILE (1024) are enough too."""
    assert secretspace_server.MAX_CONNECTIONS + \
        secretspace_server.ADMIN_MAX_CONNECTIONS < 900
    assert secretspace_server.MAX_CONNECTIONS_PER_ADDRESS * 4 <= \
        secretspace_server.MAX_CONNECTIONS
    here = os.path.dirname(secretspace_server.__file__)
    for unit in ("secretspace-sync.service", "secretspace-admin-helper.service"):
        path = os.path.join(here, unit)
        if os.path.exists(path):            # not in the Windows repository
            with open(path, encoding="utf-8") as f:
                assert "\nLimitNOFILE=4096\n" in f.read()
    assert "\nLimitNOFILE=4096\n" in secretspace_setup.unit_text()


# --- scrypt and the admin's count -------------------------------------------------

def together(calls):
    ready = threading.Barrier(len(calls))
    out = [None] * len(calls)

    def run(n):
        ready.wait()
        out[n] = calls[n]()
    threads = [threading.Thread(target=run, args=(n,)) for n in range(len(calls))]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return out


@pytest.fixture
def scrypts(monkeypatch):
    """How many scrypt runs there were, and at the same time at most."""
    real = secretspace_server.hashlib.scrypt
    seen = types.SimpleNamespace(now=0, most=0, all=0)
    lock = threading.Lock()

    def scrypt(*a, **k):
        with lock:
            seen.now, seen.all = seen.now + 1, seen.all + 1
            seen.most = max(seen.most, seen.now)
        try:
            return real(*a, **k)
        finally:
            with lock:
                seen.now -= 1
    monkeypatch.setattr(secretspace_server.hashlib, "scrypt", scrypt)
    return seen


def test_admin_logins_at_the_same_time_are_counted_before_they_are_checked(
        admin, scrypts):
    said = together([lambda: Browser(admin.port).login(ADMIN, "a wrong password")[0]
                     for _ in range(20)])
    assert said.count(401) == 5 and said.count(429) == 15
    assert scrypts.all == 5
    assert scrypts.most <= secretspace_server.ADMIN_SCRYPT_AT_ONCE


def test_re_asked_passwords_at_the_same_time_too(admin, scrypts):
    browser = admin.browser()
    scrypts.all = 0
    session = next(iter(admin.state.sessions._sessions.values()))
    handler = types.SimpleNamespace(state=admin.state, address="127.0.0.1",
                                    _audit=lambda *a, **k: None)
    said = together([lambda: secretspace_server.AdminHandler._reask(
        handler, session, "a wrong password") for _ in range(12)])
    assert sum("not your admin password" in s for s in said) == 5
    assert sum("Too many wrong" in s for s in said) == 7
    assert scrypts.all == 5 and browser


def test_app_logins_do_not_all_hash_at_once(server, scrypts):
    said = together([lambda n=n: login(server, Account(f"user{n}"))[0]
                     for n in range(16)])
    assert set(said) == {401}
    assert scrypts.all == 16
    assert scrypts.most <= secretspace_server.SCRYPT_AT_ONCE


def test_a_name_no_admin_can_have_is_not_kept_and_costs_no_hash(admin, scrypts):
    admin.browser()
    scrypts.all = 0
    long = "x" * 60000
    assert Browser(admin.port).login(long, "whatever it is")[0] == 401
    assert scrypts.all == 0
    assert [k for k in admin.state.limiter._failures] == [("address", "127.0.0.1")]
    assert admin.last("admin_login_failed")["by"] == "?"


def test_asking_how_long_to_wait_keeps_nothing():
    limiter = secretspace_server.AdminLimiter()
    for n in range(50):
        assert limiter.wait(f"10.0.0.{n}", f"name{n}") == 0
    assert not limiter._failures


def test_the_admins_count_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(secretspace_server, "ADMIN_MAX_COUNTED", 20)
    limiter = secretspace_server.AdminLimiter()
    for n in range(100):
        limiter.take(f"10.0.0.{n}", f"name{n}")
    for _ in range(100):
        limiter.failed("10.0.0.99", "name99")
    assert len(limiter._failures) == 20
    assert max(map(len, limiter._failures.values())) <= limiter.MOST


def test_the_admin_log_says_a_pause_once(admin):
    for _ in range(5):
        Browser(admin.port).login(ADMIN, "wrong password here")
    for _ in range(20):
        assert Browser(admin.port).login(ADMIN, "wrong password here")[0] == 429
    paused = [e for e in admin.events() if e["event"] == "admin_login_paused"]
    assert len(paused) == 1


def test_the_admin_log_says_the_next_pause_again():
    now = [0.0]
    limiter = secretspace_server.AdminLimiter(clock=lambda: now[0])
    for _ in range(5):
        assert limiter.take("10.0.0.1", "a") == (0, False)
    assert [limiter.take("10.0.0.1", "a")[1] for _ in range(3)] == [
        True, False, False]
    now[0] += 31
    assert limiter.take("10.0.0.1", "a") == (0, False)
    assert [limiter.take("10.0.0.1", "a")[1] for _ in range(3)] == [
        True, False, False]


# --- the count of one account -------------------------------------------------------

def wrong(server, name="alice"):
    return login(server, Account(name))[0]


def test_a_stranger_cannot_pause_the_owners_own_devices(server, alice, source):
    source(STRANGER)
    said = [wrong(server) for _ in range(30)]
    assert said == [401] * 10 + [429] * 20
    source(MINE)
    for _ in range(3):
        assert login(server, alice)[0] == 200
    source(STRANGER)
    assert login(server, alice)[0] == 429       # still waits itself


def test_nor_pause_a_recovery(server, source):
    alice, proof = Account("alice"), os.urandom(32)
    assert signup(server, alice, recovery_proof=b64(proof))[0] == 201
    source(STRANGER)
    [wrong(server) for _ in range(30)]
    source(MINE)
    assert server.request("POST", "/v2/recovery", sign_recovery(server, alice, {
        "username": "alice", "recovery_proof": b64(proof),
        "login_key": b64(alice.login_key), "keyset": alice.keyset,
        "recovery": alice.recovery}), token=None)[0] == 200


@pytest.fixture
def cheap(monkeypatch):
    """scrypt that takes no time, for thousands of tries."""
    monkeypatch.setattr(secretspace_server, "login_key_matches",
                        lambda key, stored: key == b"right".ljust(32))


def tried(alice, accounts, right=False):
    """A login of alice as ``cheap`` takes it: a new number each time, the
    right signature, and the Login Key that is right or wrong."""
    return lambda: {
        "username": "alice", "login_key": b64(
            b"right".ljust(32) if right else bytes(32)),
        **signed(None, login_pair(alice.login_key), "login", "alice",
                 nonce=accounts.challenges.new(), certificate="-",
                 origin="http://10.0.0.1:8787")}


def test_many_addresses_together_get_only_what_one_name_allows(accounts, server,
                                                               alice, cheap,
                                                               monkeypatch):
    clock = [0.0]
    size, per_minute = secretspace_server.NAME_FAILURES
    monkeypatch.setattr(accounts, "names", secretspace_server.NameLimit(
        size, per_minute, clock=lambda: clock[0]))

    bad = tried(alice, accounts)()

    def tries(first, n):
        """One wrong try from each of ``n`` addresses: how many were heard."""
        heard = 0
        for at in range(first, first + n):
            try:
                accounts.login(bad, f"10.{at >> 16}.{at >> 8 & 255}.{at & 255}")
            except secretspace_server.V2Error as e:
                heard += e.status == 401
        return heard
    assert tries(0, 3000) == size
    clock[0] += 3600
    assert tries(3000, 3000) == size            # an hour refills, no more
    clock[0] += 60
    assert tries(6000, 3000) == per_minute


def test_an_address_the_account_logged_in_from_does_not_wait_for_that(
        accounts, server, alice, cheap):
    good, bad = tried(alice, accounts, True), tried(alice, accounts)()
    assert accounts.login(good(), MINE)["session"]
    for n in range(150):
        with pytest.raises(secretspace_server.V2Error):
            accounts.login(bad, f"10.0.1.{n}")
    with pytest.raises(secretspace_server.V2Error) as stop:
        accounts.login(good(), "10.0.2.1")        # a new address has to wait
    assert stop.value.status == 429
    assert accounts.login(good(), MINE)["session"]
    # Known or not, wrong tries of its own still pause it.
    for _ in range(10):
        with pytest.raises(secretspace_server.V2Error):
            accounts.login(bad, MINE)
    with pytest.raises(secretspace_server.V2Error) as stop:
        accounts.login(good(), MINE)
    assert stop.value.status == 429


def test_a_name_without_an_account_waits_the_same(accounts, server, alice, cheap):
    bad = tried(alice, accounts)()

    def seen(name):
        out = []
        for n in range(120):
            try:
                accounts.login({**bad, "username": name}, f"10.0.1.{n}")
            except secretspace_server.V2Error as e:
                out.append((e.status, str(e)))
        return out
    assert seen("alice") == seen("nobody")


def test_good_logins_do_not_use_up_the_name(accounts, server, alice, cheap):
    good = tried(alice, accounts, True)
    for n in range(150):
        assert accounts.login(good(), f"10.0.3.{n}")["session"]
    assert len(accounts._known["alice"]) == secretspace_server.KNOWN_ADDRESSES
    assert accounts._known["alice"][-1] == "10.0.3.149"


# --- the log and the address's own limit -----------------------------------------------

def test_a_pause_is_one_line_in_the_log(server, accounts, alice, source):
    source(STRANGER)
    for _ in range(60):
        wrong(server)
    lines = [(line["event"], line["status"]) for line in accounts.login_log(1000)
             if line["event"] == "login_failed"]
    assert lines == [("login_failed", 429)] + [("login_failed", 401)] * 10


def test_one_address_cannot_go_on_for_ever(server, accounts, alice, source,
                                           monkeypatch):
    """A try during a pause costs little, not nothing."""
    monkeypatch.setattr(accounts, "tries",
                        secretspace_server.AddressLimit(12, 0.001))
    source(STRANGER)
    errors = [login(server, Account("alice"))[2]["error"] for _ in range(120)]
    assert sum("this address" in e for e in errors) >= 60
    assert "this address" in errors[-1]


def test_failed_tries_do_not_push_the_logins_out(tmp_path, monkeypatch):
    monkeypatch.setattr(secretspace_server, "AUDIT_ROTATE_BYTES", 2000)
    store = secretspace_server.AccountStore(str(tmp_path))
    store.audit(None, "login", "alice", MINE)
    store.audit(None, "admin_vault_deleted", "root1", MINE, vault="x")
    for n in range(500):
        store.audit(None, "login_failed", f"user{n}", STRANGER, status=401)
        store.audit(None, "admin_login_failed", "?", STRANGER)
        store.audit(None, "address_paused", "", STRANGER)
    assert store._last_logins() .keys() == {"alice"}
    for limit in (4, 1000):
        events = [line["event"] for line in store.login_log(limit)]
        assert {"login", "admin_vault_deleted"} <= set(events)
        assert len(events) <= limit
    assert os.path.getsize(tmp_path / "_v2" / "attempts.log") < 2500


def test_the_log_shows_both_files_as_one_newest_first(tmp_path, monkeypatch):
    store = secretspace_server.AccountStore(str(tmp_path))
    for n, event in enumerate(("login", "login_failed", "login",
                               "address_paused", "admin_login")):
        monkeypatch.setattr(secretspace_server, "utc_now",
                            lambda n=n: f"2026-01-01T00:00:0{n}Z")
        store.audit(None, event, f"n{n}")
    assert [line["by"] for line in store.login_log(10)] == [
        "n4", "n3", "n2", "n1", "n0"]
    assert [line["by"] for line in store.login_log(2)] == ["n4", "n3"]
    assert store.login_log(1)


# --- names and log lines ------------------------------------------------------------

@pytest.mark.parametrize("name", ["alice\n", "\nalice", "alice\r\n", "a\nb"])
def test_a_line_break_is_no_part_of_a_name(server, alice, name):
    assert not secretspace_server.valid_username(name)
    assert signup(server, Account(name))[0] == 400
    assert secretspace_server.accounts_of(server.httpd).usernames() == ["alice"]


def test_nor_of_a_vault_id(server, alice):
    session = session_for(server, alice)
    assert server.request("GET", f"/v2/vaults/{alice.vault}%0A",
                          token=session)[0] == 404
    assert signup(server, Account("eve"), personal_vault="0" * 32 + "\n")[0] == 400


@pytest.mark.parametrize("name", ["alice", "Ann Lee", "a.b-c_d", "x" * 63,
                                  "ends.", "ends "])
def test_names_that_were_fine_still_are(server, name):
    assert secretspace_server.valid_username(name)
    account = Account(name)
    assert signup(server, account)[0] == 201 and login(server, account)[0] == 200


@pytest.mark.parametrize("page", [False, True], ids=["sync", "admin"])
def test_a_request_cannot_write_log_lines_of_its_own(admin, capsys, page):
    port = admin.port if page else admin.server.port
    forged = b'admin 10.0.0.9 - "POST /admin/login" 303 -'
    for mark in (b"\x85", b"\x0b", b"\x1b[2K", b"\r", b'" 200 -', b"\x9b"):
        sock = dial(port, b"GET /x" + mark + forged + b" HTTP/1.1\r\nHost: x\r\n\r\n")
        sock.recv(4096)
        sock.close()
    sock = dial(port, b"\x1bGET\x85 /x\r\n\r\n")      # not a request at all
    sock.recv(4096)
    sock.close()
    assert wait_for(lambda: not (admin.httpd if page else
                                 admin.server.httpd)._held)
    said = capsys.readouterr().err
    logged = said + "\n".join(admin.server.httpd.recent_log)
    assert "\\x85" in logged and "\\x1b" in logged
    for line in logged.splitlines():
        assert line.count('"') in (0, 2), line
        assert not line.startswith("admin 10.0.0.9")
    assert not set(logged) & set("\x85\x0b\x1b\r\x9b")


def test_a_very_long_request_line_is_cut_in_the_log(server, capsys):
    server.request("GET", "/" + "a" * 5000, token=None)
    assert max(map(len, server.httpd.recent_log)) < 600


def test_a_sign_up_code_that_is_not_ascii_is_only_wrong(server):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    conn.putrequest("POST", "/v2/accounts")
    conn.putheader("Authorization", b"Bearer \xe9\xe9\xe9")
    conn.putheader("Content-Length", "2")
    conn.endheaders(b"{}")
    assert conn.getresponse().status == 401
    conn.close()
