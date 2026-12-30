"""
The 6.0 login as an app makes it, for the tests: a one-time number from the
server, and a signature that names the server the connection really goes to.

Written from DESIGN-SEC-6.0 and not from the server's code: the messages are
put together here on their own, and ``cryptography`` signs them, so a mistake
in the server does not hide behind the same one here.

An app derives its login's key pair from the master password. The tests have
no password: here the pair comes from the (random) Login Key, so that a test
which knows an account's Login Key can log in with it. A real app must never do
that -- the Login Key is what a dishonest server gets to see -- and the tests
of attacks give the two apart (``seed=``).
"""

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding,
                                                          PublicFormat)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def key_from(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_of(key) -> str:
    """The public half, as it is sent."""
    return b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def login_pair(login_key: bytes) -> Ed25519PrivateKey:
    """The tests' login key pair for a Login Key (see above)."""
    return key_from(hashlib.sha256(b"tests only|" + login_key).digest())


def message(what, username, nonce, certificate, origin, extra) -> bytes:
    return (f"SecretSpace 6 {what}\n{username}\n{nonce}\n{certificate}\n"
            f"{origin}\n{extra}").encode("utf-8")


def challenge(server) -> str:
    status, _, body = server.request("GET", "/v2/challenge", token=None)
    assert status == 200, body
    return body["nonce"]


def seen(server) -> tuple:
    """(certificate, origin) of a connection to ``server``: plain http on
    127.0.0.1, unless it says otherwise (``seen``)."""
    return getattr(server, "seen", None) or (
        "-", f"http://127.0.0.1:{server.port}")


def signed(server, key, what, username, extra="-", nonce=None,
           certificate=None, origin=None) -> dict:
    """The four fields nonce, certificate, origin and signature."""
    if nonce is None:
        nonce = challenge(server)
    if certificate is None:
        certificate = seen(server)[0]
    if origin is None:
        origin = seen(server)[1]
    return {"nonce": nonce, "certificate": certificate, "origin": origin,
            "signature": b64(key.sign(message(
                what, username, nonce, certificate, origin, extra)))}


def login_body(server, username, login_key, key=None, **how) -> dict:
    return {"username": username, "login_key": b64(login_key),
            **signed(server, key or login_pair(login_key), "login", username,
                     **how)}


def login_key_body(server, account, login_public=None, **how) -> dict:
    """PUT /v2/me/login-key, signed by the account's signing key."""
    public = login_public or public_of(login_pair(account.login_key))
    return {"login_public": public,
            **signed(server, how.pop("key", account.signing), "login key",
                     account.username, public, **how)}


def keyset_body(server, account, login_key, keyset, **how) -> dict:
    """PUT /v2/me/keyset: a new password."""
    public = public_of(login_pair(login_key))
    return {"login_key": b64(login_key), "keyset": keyset,
            **login_key_body(server, account, public, **how)}


def text_hash(text) -> str:
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def sign_recovery(server, account, body, **how) -> dict:
    """``body`` of POST /v2/recovery with the login's public key that goes
    with its Login Key, and the signature; what it has already stays."""
    body = dict(body)
    if "login_public" not in body:
        try:
            key = base64.b64decode(body.get("login_key") or "")
        except ValueError:
            key = b""
        body["login_public"] = public_of(login_pair(key))
    extra = (f"{body['login_public']} {text_hash(body.get('keyset'))} "
             f"{text_hash(body.get('recovery'))}")
    return {**signed(server, how.pop("key", account.signing), "recover",
                     account.username, extra, **how), **body}
