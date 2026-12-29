"""
The server's own Ed25519 check (6.0.0): plain Python, so it is held to RFC
8032, to ``cryptography`` (OpenSSL), and to the file the apps are tested with.
"""

import base64
import json
import os
import random

import pytest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from test_server_http import TOKEN  # noqa: F401  (puts server/ on the path)
import make_login_vectors
from signed_login import public_of
import secretspace_server as srv

P, L = 2 ** 255 - 19, srv._ED_L

#: RFC 8032, 7.1: public key, message, signature (TEST 1, 2, 3, SHA(abc)).
RFC_8032 = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
     "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


def test_the_vectors_of_the_rfc():
    for public, message, signature in RFC_8032:
        public = bytes.fromhex(public)
        message, signature = bytes.fromhex(message), bytes.fromhex(signature)
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        assert srv.ed25519_verify(public, message, signature)
        assert not srv.ed25519_verify(public, message + b"\0", signature)


def openssl_says(public, message, signature) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def test_random_signatures_and_changed_ones_as_openssl_judges_them():
    rng = random.Random(6)
    seen = {True: 0, False: 0}
    for n in range(150):
        key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        public = base64.b64decode(public_of(key))
        message = rng.randbytes(n)
        signature = key.sign(message)
        assert srv.ed25519_verify(public, message, signature)
        assert srv.ed25519_key_ok(public)
        for _ in range(3):
            what = [bytearray(public), bytearray(message or b"x"),
                    bytearray(signature)]
            part = rng.choice(what)
            part[rng.randrange(len(part))] ^= 1 << rng.randrange(8)
            changed = [bytes(w) for w in what]
            mine = srv.ed25519_verify(*changed)
            assert mine == openssl_says(*changed)
            seen[mine] += 1
    assert seen[False] == 450


def test_a_second_way_to_write_a_signature_is_refused():
    key = Ed25519PrivateKey.from_private_bytes(bytes(32))
    public, signature = base64.b64decode(public_of(key)), key.sign(b"m")
    s = int.from_bytes(signature[32:], "little")
    for more in (s + L, s + 2 * L):
        again = signature[:32] + more.to_bytes(32, "little")
        assert not srv.ed25519_verify(public, b"m", again)
        assert not openssl_says(public, b"m", again)


#: Points of order 1, 2, 4 and 8, and ways to write them that are not theirs.
WEAK = [bytes([1]) + bytes(31), (P - 1).to_bytes(32, "little"), bytes(32),
        bytes(31) + b"\x80", bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")]


@pytest.mark.parametrize("public", WEAK, ids=lambda raw: raw.hex()[:8])
def test_a_key_that_any_signature_could_fit_is_not_taken(public):
    assert not srv.ed25519_key_ok(public)


def test_a_key_with_two_spellings_has_one_here():
    twice = [(P + y).to_bytes(32, "little") for y in range(19)]
    for raw in (*twice, bytes([1]) + bytes(30) + b"\x80", b"\xff" * 32):
        assert srv._ed_point(raw) is None
        assert not srv.ed25519_key_ok(raw)
        assert not srv.ed25519_verify(raw, b"m", raw + bytes(32))


@pytest.mark.parametrize("public, signature", [
    (b"", bytes(64)), (bytes(31), bytes(64)), (bytes(33), bytes(64)),
    (srv._ED_BASE, b""), (srv._ED_BASE, bytes(63)), (srv._ED_BASE, bytes(65)),
    (srv._ED_BASE, bytes(64)), (srv._ED_BASE, b"\xff" * 64)])
def test_what_has_the_wrong_length_or_is_junk_is_no_signature(public, signature):
    assert srv.ed25519_verify(public, b"m", signature) is False


# --- the file for the apps ----------------------------------------------------------

def test_the_vectors_file_is_what_its_script_writes():
    with open(make_login_vectors.PATH, encoding="utf-8", newline="") as f:
        assert f.read().replace("\r\n", "\n") == make_login_vectors.text()


def test_the_server_reads_the_vectors_as_the_apps_do():
    with open(make_login_vectors.PATH, encoding="utf-8") as f:
        data = json.load(f)
    assert len(data["cases"]) == 3
    keys = {"login": "login_public", "login key": None, "recover": None}
    for case in data["cases"]:
        extras = {"login": "-", "login key": case["login_public"],
                  "recover": " ".join((case["login_public"],
                                       srv._text_hash(data["keyset"]),
                                       srv._text_hash(data["recovery"])))}
        for what, own in keys.items():
            signer = case[own] if own else data["signing_key"]
            claim = srv.Claim({**{k: case[k] for k in (
                "nonce", "certificate", "origin")},
                "signature": case[what]["signature"]})
            assert claim.signed_by(signer, what, case["username"], extras[what])
            assert case[what]["message"].encode() == srv.signed_message(
                what, case["username"], case["nonce"], case["certificate"],
                case["origin"], extras[what])
            for other in keys:
                if other != what:
                    assert not claim.signed_by(signer, other, case["username"],
                                               extras[what])


def test_no_key_never_signs(monkeypatch):
    """The stand-in for a name without an account is a real point, and so
    someone may know a signature that fits it."""
    claim = srv.Claim({"nonce": "x", "certificate": "-",
                       "origin": "http://a:1", "signature": srv._b64(bytes(64))})
    asked = []
    monkeypatch.setattr(srv, "ed25519_verify",
                        lambda *a: asked.append(a) or True)
    assert claim.signed_by("", "login", "a", "-") is False
    assert len(asked) == 1                      # the same work
    assert claim.signed_by(srv._b64(srv._ED_BASE), "login", "a", "-") is True
