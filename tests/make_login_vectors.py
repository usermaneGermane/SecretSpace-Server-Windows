#!/usr/bin/env python3
"""
Writes login-vectors.json: the 6.0 login with fixed seeds, for every app and
the server to be tested against (DESIGN-SEC-6.0.md, sections 2 and 3).

    python tests/make_login_vectors.py          # writes it beside this file

Everything here is made up for this file. It needs ``cryptography`` and
nothing of the server, whose tests read the file (test_login_vectors.py).
"""

import base64
import hashlib
import json
import os
import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (Encoding,
                                                          PublicFormat)

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "login-vectors.json")

#: What Argon2id gives for a master password: 32 bytes. The app's own vectors
#: cover that step.
STRETCHED = bytes(range(32))
SECRET_KEY = bytes(range(0x40, 0x50))
#: The account's signing key, ``ed25519_seed`` in its keyset.
SIGNING_SEED = bytes(range(0x80, 0xa0))
#: Sealed texts as they are sent: base64, signed by the hash of that text.
KEYSET = base64.b64encode(b"SSK4 not a real keyset").decode()
RECOVERY = base64.b64encode(b"SSK4 not a real recovery copy").decode()
NONCE = base64.b64encode(bytes(range(0x10, 0x48))).decode()

#: (username, certificate, origin) of each case.
CASES = {
    "https": ("Alice", hashlib.sha256(b"a certificate").hexdigest(),
              "https://pass.example.com:443"),
    "https, ipv6 address, a name with a space": (
        "alice b", hashlib.sha256(b"another certificate").hexdigest(),
        "https://[2001:db8::7]:59872"),
    "plain http": ("alice", "-", "http://192.0.2.10:8787"),
}


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def public_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key() \
        .public_bytes(Encoding.Raw, PublicFormat.Raw)


def text_hash(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def login_seed(username):
    who = unicodedata.normalize("NFKC", username).encode("utf-8")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=SECRET_KEY,
                info=b"SecretSpace4 login signature|" + who).derive(STRETCHED)


def case(name, username, certificate, origin):
    seed = login_seed(username)
    public = b64(public_of(seed))

    def signed(what, by, extra):
        text = "\n".join((f"SecretSpace 6 {what}", username, NONCE,
                          certificate, origin, extra))
        return {"extra": extra, "message": text, "signature": b64(
            Ed25519PrivateKey.from_private_bytes(by).sign(text.encode()))}
    return {
        "name": name, "username": username, "nonce": NONCE,
        "certificate": certificate, "origin": origin,
        "login_seed": seed.hex(), "login_public": public,
        "login": signed("login", seed, "-"),
        "login key": signed("login key", SIGNING_SEED, public),
        "recover": signed("recover", SIGNING_SEED,
                          f"{public} {text_hash(KEYSET)} {text_hash(RECOVERY)}")}


def vectors():
    return {
        "about": "SecretSpace 6.0 login, made by make_login_vectors.py. Seeds "
                 "and raw keys in hex, everything that is sent as it is sent "
                 "(standard base64). login_seed = HKDF-SHA256(ikm=stretched, "
                 "salt=secret_key, info='SecretSpace4 login signature|' + "
                 "username, 32). 'login' is signed by login_seed's key, 'login "
                 "key' and 'recover' by signing_seed's. A message is its UTF-8 "
                 "bytes, with a line feed between the fields and none at the "
                 "end.",
        "stretched": STRETCHED.hex(), "secret_key": SECRET_KEY.hex(),
        "signing_seed": SIGNING_SEED.hex(),
        "signing_key": b64(public_of(SIGNING_SEED)),
        "keyset": KEYSET, "recovery": RECOVERY,
        "cases": [case(name, *how) for name, how in CASES.items()]}


def text():
    return json.dumps(vectors(), indent=2) + "\n"


if __name__ == "__main__":
    with open(PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(text())
    print("Wrote " + PATH)
