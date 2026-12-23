"""
HTTP/1.1 keep-alive (5.1.7): one connection carries many requests.

What has to hold for that to be safe: every answer carries a Content-Length
(nothing relies on the connection closing to end a body), an error leaves
the connection usable, a request body the server did not need is read away
or the connection ends, an idle connection ends by itself, "Connection:
close" is honoured, and an HTTP/1.0 client or an app that opens a new
connection per request (5.0/5.1) is served as before.
"""

import http.client
import json
import os
import socket
import sys
import time

import pytest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))

import secretspace_server                                           # noqa: E402
from test_server_http import (ALICE, TOKEN, VAULT_1,               # noqa: E402
                              server)                               # noqa: F401



def auth(server) -> dict:
    """alice's login (the account is made at the first use)."""
    return {"Authorization": f"Bearer {server.session}"}


def connect(server):
    return http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)


def ask(conn, method, path, body=None, headers=None):
    """One request on ``conn``; (status, headers, raw body)."""
    if isinstance(body, dict):
        body = json.dumps(body).encode("utf-8")
    conn.request(method, path, body=body, headers=dict(headers or {}))
    response = conn.getresponse()
    return response.status, response.headers, response.read()


def raw_exchange(sock, data):
    """Send ``data``, read one whole answer (head + Content-Length body)."""
    sock.sendall(data)
    got = b""
    while b"\r\n\r\n" not in got:
        chunk = sock.recv(4096)
        assert chunk, f"closed before an answer: {got!r}"
        got += chunk
    head, _, rest = got.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            length = int(value)
    while len(rest) < length:
        chunk = sock.recv(4096)
        assert chunk
        rest += chunk
    return head, rest


def closed_by_server(sock, within=5.0) -> bool:
    sock.settimeout(within)
    try:
        return sock.recv(1) == b""
    except (ConnectionResetError, ConnectionAbortedError):
        return True
    except socket.timeout:
        return False


def test_the_handler_speaks_http_1_1():
    assert secretspace_server.Handler.protocol_version == "HTTP/1.1"


def test_three_requests_over_one_connection(server):
    conn = connect(server)
    try:
        status, headers, raw = ask(conn, "GET", "/health")
        assert status == 200 and json.loads(raw)["ok"] is True
        sock = conn.sock
        status, _, _ = ask(conn, "PUT", ALICE, {"blob": VAULT_1}, auth(server))
        assert status == 200
        assert conn.sock is sock
        status, _, raw = ask(conn, "GET", ALICE, headers=auth(server))
        assert status == 200 and json.loads(raw)["blob"] == VAULT_1
        assert conn.sock is sock            # never reconnected
        assert headers.get("Connection") is None
    finally:
        conn.close()


def test_error_answers_keep_the_connection_usable(server):
    conn = connect(server)
    try:
        ask(conn, "GET", "/health")
        sock = conn.sock
        mine = auth(server)
        assert ask(conn, "GET", "/nothing", headers=mine)[0] == 404
        assert ask(conn, "GET", ALICE)[0] == 401                 # no login
        assert ask(conn, "PUT", ALICE, b"not json", mine)[0] == 400
        assert ask(conn, "PUT", ALICE, {"blob": VAULT_1}, mine)[0] == 200
        assert ask(conn, "PUT", ALICE, {"blob": VAULT_1},
                   {**mine, "If-Match": "7"})[0] == 409
        assert ask(conn, "PUT", "/vault/alice", {"blob": VAULT_1})[0] == 410
        assert ask(conn, "GET", "/v2/me")[0] == 401
        assert ask(conn, "POST", "/v2/login", {"username": "nobody",
                                                "login_key": "AAAA"})[0] >= 400
        assert ask(conn, "GET", ALICE + "/meta", headers=mine)[0] == 200
        assert conn.sock is sock
    finally:
        conn.close()


def test_a_small_body_refused_unread_is_read_away(server):
    """A PUT refused before its body was needed (no login): the body must
    not be taken for the next request."""
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        body = json.dumps({"blob": VAULT_1}).encode()
        head, _ = raw_exchange(s, (
            f"PUT {ALICE} HTTP/1.1\r\nHost: x\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
        assert head.startswith(b"HTTP/1.1 401")
        assert b"Connection: close" not in head
        head, rest = raw_exchange(s, b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and json.loads(rest)["ok"]


def test_a_big_body_refused_unread_ends_the_connection(server):
    body = b"x" * (secretspace_server.KEEPALIVE_DRAIN_BYTES + 1)
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        head, _ = raw_exchange(s, (
            f"PUT {ALICE} HTTP/1.1\r\nHost: x\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
        assert head.startswith(b"HTTP/1.1 401")
        assert b"\r\nConnection: close" in head
        assert closed_by_server(s)


@pytest.mark.parametrize("method,path,token", [
    ("GET", "/health", False),
    ("GET", ALICE, True),
    ("GET", ALICE + "/meta", True),
    ("GET", ALICE, False),                      # 401
    ("GET", "/vault/alice", True),              # 410
    ("PATCH", "/vault/alice", False),           # 410, whatever the method
    ("GET", "/elsewhere", True),                # 404
    ("POST", "/elsewhere", True),               # 501, send_error
    ("DELETE", "/elsewhere", True),             # 501, send_error
    ("PATCH", ALICE, True),                     # 501, no such method
    ("GET", "/v2/me", False),                   # 401 (v2)
    ("GET", "/v2/nothing", True),               # v2 refusal
    ("GET", "/v2/prelogin/nobody", False),
])
def test_every_answer_has_a_content_length(server, method, path, token):
    conn = connect(server)
    try:
        status, headers, raw = ask(conn, method, path,
                                   headers=auth(server) if token else {})
        assert headers.get("Content-Length") == str(len(raw)), (status, headers)
    finally:
        conn.close()


def test_an_old_app_too_old_to_be_served_gets_a_length(server):
    conn = connect(server)
    try:
        status, headers, raw = ask(conn, "GET", "/v2/me", headers={
            secretspace_server.HEADER_CLIENT: "windows/4.0.0"})
        assert status == 426
        assert headers.get("Content-Length") == str(len(raw))
    finally:
        conn.close()


def test_an_idle_connection_is_closed(server, monkeypatch):
    monkeypatch.setattr(secretspace_server.Handler, "idle_seconds", 0.3)
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        head, _ = raw_exchange(s, b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200")
        started = time.monotonic()
        assert closed_by_server(s, within=5)
        assert time.monotonic() - started < 4


def test_a_connection_that_never_asks_is_closed(server, monkeypatch):
    monkeypatch.setattr(secretspace_server.Handler, "idle_seconds", 0.3)
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        assert closed_by_server(s, within=5)
    # and nothing of it is logged as an error
    assert not any("timed out" in line for line in server.httpd.recent_log)


def test_connection_close_from_the_client_is_honoured(server):
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        head, _ = raw_exchange(s, b"GET /health HTTP/1.1\r\nHost: x\r\n"
                                  b"Connection: close\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200")
        assert b"\r\nConnection: close" in head
        assert closed_by_server(s)


def test_an_http_1_0_client_is_answered_and_closed(server):
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        head, rest = raw_exchange(s, b"GET /health HTTP/1.0\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200") and json.loads(rest)["ok"]
        assert closed_by_server(s)


def test_beyond_the_cap_every_answer_closes(server, monkeypatch):
    monkeypatch.setattr(secretspace_server, "MAX_KEEPALIVE_CONNECTIONS", 0)
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        head, _ = raw_exchange(s, b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b"\r\nConnection: close" in head
        assert closed_by_server(s)


def test_connections_are_counted_and_released(server):
    conn = connect(server)
    try:
        ask(conn, "GET", "/health")
        assert server.httpd.open_connections == 1
    finally:
        conn.close()
    deadline = time.monotonic() + 5
    while server.httpd.open_connections and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.httpd.open_connections == 0


def test_chunked_bodies_end_the_connection(server):
    """No SecretSpace app sends one; with no length to go by, the server
    must not read on into what follows."""
    with socket.create_connection(("127.0.0.1", server.port), timeout=10) as s:
        s.sendall(b"PUT " + ALICE.encode() + b" HTTP/1.1\r\nHost: x\r\n"
                  b"Authorization: Bearer " + server.session.encode() + b"\r\n"
                  b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        got = b""
        while chunk := s.recv(4096):
            got += chunk
        assert got.startswith(b"HTTP/1.1 4")
        assert b"\r\nConnection: close" in got


def test_a_one_request_per_connection_client_works_as_before(server):
    """What 5.0/5.1 apps do (urllib): a new connection per request, closed
    by the app after the answer."""
    for _ in range(5):
        status, _, body = server.request("GET", "/health", token=None)
        assert status == 200 and body["ok"] is True
    assert server.push(VAULT_1)[0] == 200
    assert server.pull()[2]["blob"] == VAULT_1


def test_over_tls_one_handshake_serves_many_requests(tmp_path):
    """HTTPS with the certificate pinned, as the apps do: one handshake."""
    import ssl
    from test_server_tls import OPENSSL, make_pair
    if OPENSSL is None:
        pytest.skip("no openssl here")
    import threading
    cert, key = make_pair(str(tmp_path))
    httpd = secretspace_server.bind("127.0.0.1", 0)
    httpd.store = secretspace_server.Store(str(tmp_path / "store"))
    httpd.token = TOKEN
    os.makedirs(httpd.store.root, exist_ok=True)
    httpd.ssl_context = secretspace_server.tls_context(cert, key)
    thread = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPSConnection(
            "127.0.0.1", httpd.server_address[1], timeout=10,
            context=ssl.create_default_context(cafile=cert))
        try:
            assert ask(conn, "GET", "/health")[0] == 200
            sock = conn.sock
            assert ask(conn, "GET", "/v2/prelogin/alice")[0] == 200
            assert ask(conn, "GET", "/nothing")[0] == 404
            assert ask(conn, "GET", "/health")[0] == 200
            assert conn.sock is sock
        finally:
            conn.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
