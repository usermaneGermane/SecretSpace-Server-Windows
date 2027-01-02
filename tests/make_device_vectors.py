#!/usr/bin/env python3
"""
Writes device-vectors.json: "My devices" (6.1.0) with fixed seeds, for every
app and the server to be tested against (PROTOCOL-6.1.0.md, sections 1 to 3).

    python tests/make_device_vectors.py          # writes it beside this file

Everything here is made up for this file. It needs ``cryptography`` and
nothing of the server, whose tests read the file (test_server_devices.py).
"""

import base64
import json
import os
import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (Encoding,
                                                          PublicFormat)

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "device-vectors.json")

INFO = b"SecretSpace6 device|v1"
#: The account's personal vault key and ``ed25519_seed`` in its keyset, and
#: those of another account.
VAULT_KEY = bytes(range(32))
SIGNING_SEED = bytes(range(0x80, 0xa0))
OTHER_VAULT_KEY = bytes(range(0x20, 0x40))
OTHER_SIGNING_SEED = bytes(range(0xa0, 0xc0))

DEVICE = bytes(range(0x50, 0x60)).hex()
OTHER_DEVICE = bytes(range(0xf0, 0x100)).hex()
REMOVED_AT = "2027-01-02T15:30:00Z"
OTHER_TIME = "2027-01-02T15:30:01Z"
#: Fixed here only: an app takes a new random nonce for every text.
NAME_NONCE = bytes(range(0xc0, 0xcc))
ABOUT_NONCE = bytes(range(0xd0, 0xdc))

#: (username, device, name, about) of each case.
CASES = {
    "a computer": ("Alice", DEVICE, "Office PC",
                   {"type": "windows", "version": "6.1.0"}),
    "a name in other letters, a username with a space": (
        "alice b", OTHER_DEVICE, "Eva\u2019s \u0442\u0435\u043b\u0435\u0444"
        "\u043e\u043d \U0001f4f1", {"type": "ios", "version": "6.1.0"}),
    "the longest name": ("Alice", OTHER_DEVICE, "\u6a5f" * 46 + "x" * 14,
                         {"type": "android", "version": "6.1.0"}),
    "from a later version: another type, and a key nobody knows yet": (
        "Alice", DEVICE, "Fridge",
        {"colour": "white", "type": "fridge", "version": "7.0.0"}),
}

#: Plain names and whether an app may seal them: 1 to 60 characters, at most
#: 200 bytes of UTF-8, no control characters.
NAMES = [
    ("x", True), ("x" * 60, True), ("\u6a5f" * 60, True),
    ("\U0001f4f1" * 50, True), ("", False), ("x" * 61, False),
    ("\U0001f4f1" * 51, False), ("two\nlines", False), ("a\u0000b", False),
    ("a\u007fb", False), ("a\u0085b", False),
]


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def public_of(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key() \
        .public_bytes(Encoding.Raw, PublicFormat.Raw)


def text_key(vault_key):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"",
                info=INFO).derive(vault_key)


def aad(part, device, username):
    who = unicodedata.normalize("NFKC", username)
    return (f"SecretSpace6 device {part}\0v1\0{device}\0{who}").encode("utf-8")


def seal(part, plain, nonce, username, device, vault_key=VAULT_KEY):
    return b64(nonce + AESGCM(text_key(vault_key)).encrypt(
        nonce, plain.encode("utf-8"), aad(part, device, username)))


def sealed(part, plain, nonce, username, device):
    return {"plain": plain, "nonce": nonce.hex(),
            "aad": aad(part, device, username).hex(),
            "sealed": seal(part, plain, nonce, username, device)}


def message(username, device, removed_at, label="SecretSpace 6 remove device"):
    return "\n".join((label, username, device, removed_at))


def sign(text, seed=SIGNING_SEED):
    return b64(Ed25519PrivateKey.from_private_bytes(seed).sign(
        text.encode("utf-8")))


def case(name, username, device, title, about):
    text = message(username, device, REMOVED_AT)
    return {
        "case": name, "username": username, "device": device,
        "name": sealed("name", title, NAME_NONCE, username, device),
        "about": sealed("about", json.dumps(
            about, sort_keys=True, separators=(",", ":")), ABOUT_NONCE,
            username, device),
        "message": text, "message_hex": text.encode("utf-8").hex(),
        "order": {"device": device, "removed_at": REMOVED_AT,
                  "signature": sign(text)}}


def bad_orders():
    """Orders that the device DEVICE of Alice must not obey."""
    good = message("Alice", DEVICE, REMOVED_AT)
    mine = sign(good)

    def order(why, signature, device=DEVICE, removed_at=REMOVED_AT):
        return {"why": why, "order": {"device": device,
                                      "removed_at": removed_at,
                                      "signature": signature}}
    raw = base64.b64decode(mine)
    return [
        order("signed for another user",
              sign(message("alice b", DEVICE, REMOVED_AT))),
        order("signed for the name in another spelling",
              sign(message("alice", DEVICE, REMOVED_AT))),
        order("signed for another device",
              sign(message("Alice", OTHER_DEVICE, REMOVED_AT))),
        order("right, but for another device than this one",
              sign(message("Alice", OTHER_DEVICE, REMOVED_AT)),
              device=OTHER_DEVICE),
        order("another device's number put into this one's order", mine,
              device=OTHER_DEVICE),
        order("signed for another time",
              sign(message("Alice", DEVICE, OTHER_TIME))),
        order("the time was changed", mine, removed_at=OTHER_TIME),
        order("signed by another key", sign(good, OTHER_SIGNING_SEED)),
        order("signed for something else", sign(message(
            "Alice", DEVICE, REMOVED_AT, "SecretSpace 6 login"))),
        order("signed with a line feed at the end", sign(good + "\n")),
        order("one bit of the signature changed",
              b64(raw[:10] + bytes([raw[10] ^ 1]) + raw[11:])),
        order("no signature", ""),
    ]


def bad_texts():
    """Sealed texts that do not open for the device DEVICE of Alice, as
    ``part``."""
    plain = "Office PC"
    good = seal("name", plain, NAME_NONCE, "Alice", DEVICE)
    raw = base64.b64decode(good)

    def text(why, value, part="name"):
        return {"why": why, "part": part, "sealed": value}
    return [
        text("sealed for another user",
             seal("name", plain, NAME_NONCE, "alice b", DEVICE)),
        text("sealed for another device",
             seal("name", plain, NAME_NONCE, "Alice", OTHER_DEVICE)),
        text("sealed with another key",
             seal("name", plain, NAME_NONCE, "Alice", DEVICE,
                  OTHER_VAULT_KEY)),
        text("a name in the place of the type", good, part="about"),
        text("one bit changed", b64(raw[:-1] + bytes([raw[-1] ^ 1]))),
        text("cut short", b64(raw[:20])),
        text("nothing", ""),
    ]


def vectors():
    return {
        "about": "SecretSpace 6.1 \"My devices\", made by "
                 "make_device_vectors.py. Keys, seeds, nonces and raw bytes "
                 "in hex, everything that is sent as it is sent (standard "
                 "base64). text_key = HKDF-SHA256(ikm=personal_vault_key, "
                 "salt='', info=text_key_info, 32). sealed = base64(nonce + "
                 "AES-256-GCM(text_key, nonce, plain in UTF-8, aad)). An "
                 "order is signed by signing_seed's key over message: its "
                 "UTF-8 bytes, with a line feed between the fields and none "
                 "at the end. bad_orders and bad_texts are about the account "
                 "and the device of 'this_device', with the keys above them: "
                 "none may be obeyed, none opens.",
        "personal_vault_key": VAULT_KEY.hex(),
        "text_key_info": INFO.decode("ascii"),
        "text_key": text_key(VAULT_KEY).hex(),
        "signing_seed": SIGNING_SEED.hex(),
        "signing_key": b64(public_of(SIGNING_SEED)),
        "other_personal_vault_key": OTHER_VAULT_KEY.hex(),
        "other_signing_seed": OTHER_SIGNING_SEED.hex(),
        "other_signing_key": b64(public_of(OTHER_SIGNING_SEED)),
        "cases": [case(name, *how) for name, how in CASES.items()],
        "this_device": {"username": "Alice", "device": DEVICE},
        "bad_orders": bad_orders(),
        "bad_texts": bad_texts(),
        "names": [{"plain": plain, "allowed": allowed}
                  for plain, allowed in NAMES]}


def text():
    return json.dumps(vectors(), indent=2) + "\n"


if __name__ == "__main__":
    with open(PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(text())
    print("Wrote " + PATH)
