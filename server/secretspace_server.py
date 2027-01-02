#!/usr/bin/env python3
"""
SecretSpace sync server -- a store for encrypted vault blobs.

What it is NOT: it cannot read your passwords. The client encrypts the vault
before it ever reaches the network, so this process holds AES-256-GCM
ciphertext it has no key for. It never sees a master password, a Secret Key or
a vault key, and there is deliberately nothing here that could -- no password
reset, no "forgot my vault".

What it does: stores vault blobs, stamps each with a revision number, and
refuses a write that was computed against an older revision. That refusal is
the whole point. Without it, two PCs that both edited offline would silently
overwrite each other; with it, the second one is told to merge first.

The API is /v2/: accounts and sessions, for SecretSpace 3 and later (see the
API v2 section below). The routes of SecretSpace 2.x (/vault/<user>, one token
shared by everyone) are gone since 5.1.9 and answer 410; the files they stored
are kept.

Standard library only, so it runs on any box with Python 3 and nothing to
install. See README.md for deployment.
"""

import collections
import csv
import errno
import html
import io
import ipaddress
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import sys
import json
import hmac
import base64
import hashlib
import argparse
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

#: Refuse anything larger than this. A vault is kilobytes; a megabyte is
#: already absurd, and the limit keeps a bad request from eating memory.
MAX_BODY = 8 * 1024 * 1024

#: Previous revisions kept per user. Server-side undo, in the same spirit as
#: the client's archive: getting it wrong should cost a restore, not a vault.
HISTORY_LIMIT = 20

#: A vault blob is base64 of marker||...||nonce||ct. Below this it cannot be
#: one, so it is a misdirected request rather than a vault.
MIN_BLOB_BYTES = 28

#: Same rule the client applies, because these become directory names.
#: Used with fullmatch only: "$" would also let a name end in a line break.
VALID_USER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._ -]{0,62})")
WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

#: Where it listens when neither a flag nor the environment says otherwise.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787

#: One change to the store at a time. Reentrant: a request's rights are looked
#: at again inside it (AccountStore.still_allowed) around the change itself,
#: which takes it as well.
_lock = threading.RLock()

#: What a log line may not hold as it came: line breaks and other control
#: characters (a stranger could write lines of their own), and the characters
#: that turn the text around them.
_LOG_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e"
                         "\u2066-\u2069]")
#: The longest request line a log line holds.
LOG_REQUEST_MAX = 400


def log_safe(text) -> str:
    """``text`` with what does not belong in a log line written out
    (\\x0a for a line break)."""
    return _LOG_UNSAFE.sub(
        lambda found: "\\x%02x" % ord(found.group()) if ord(found.group()) < 256
        else "\\u%04x" % ord(found.group()), str(text))


def logged_request(line: str) -> str:
    """A request line for the access log: no query string, of a device's
    number only the start, and nothing that could end the quotes it stands
    in."""
    line = re.sub(r"\?\S*", "", line, count=1)
    line = re.sub(r"(/me/+devices/+[^/\s]{8})[^/\s]+", r"\1...", line)
    if len(line) > LOG_REQUEST_MAX:
        line = line[:LOG_REQUEST_MAX] + "..."
    return log_safe(line.replace("\\", "\\\\").replace('"', "\\x22"))


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------
#: What this server is called on the wire.
SERVICE_NAME = "secretspace-sync"
#: Settings come from the environment under this prefix (HOST, PORT, TOKEN).
ENV_PREFIX = "SECRETSPACE_"
#: The two optional headers of an upload.
HEADER_KEY_GENERATION = "X-SecretSpace-Key-Generation"
HEADER_DROP_HISTORY = "X-SecretSpace-Drop-History"
#: What an app says it is on every request since Windows 4.7.0 / Linux 2.6.0:
#: "windows/4.7.0". Older apps send nothing and are served as before.
HEADER_CLIENT = "X-SecretSpace-Client"

#: The oldest app of each kind this server works with, told to everyone by
#: /health and refused below it. From 6.0 a login carries a signature for
#: this server, which no older app makes. (An app older than HEADER_CLIENT --
#: Windows 4.7.0 / Linux 2.6.0 -- sends no version and cannot be refused this
#: way; its login has no signature and is refused for that.)
MIN_CLIENT = {"windows": "6.0.0", "linux": "6.0.0", "android": "6.0.0",
              "ios": "6.0.0"}

_CLIENT = re.compile(r"([a-z]{1,16})/(\d{1,4})\.(\d{1,4})\.(\d{1,4})")


def read_version() -> str:
    """This server's version: version.py beside this file ("" when it is not
    there; the Windows program sets SERVER_VERSION itself). The file is not
    in secretspace_server.py because each repository has its own version."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "version.py"), encoding="utf-8") as f:
            found = re.search(r'^__version__ = "([^"]{1,32})"', f.read(), re.M)
    except (OSError, ValueError):
        return ""
    return found.group(1) if found else ""


SERVER_VERSION = read_version()


def refused_client(header) -> str:
    """Why an app that calls itself ``header`` is refused, or ""."""
    found = _CLIENT.fullmatch(header or "")
    least = MIN_CLIENT.get(found.group(1)) if found else None
    if least is None or tuple(map(int, found.groups()[1:])) >= \
            tuple(map(int, least.split("."))):
        return ""
    return (f"This server needs SecretSpace {least} or newer on this device. "
            f"Update SecretSpace to {least} or newer, then sync again. "
            "Nothing was changed.")


#: What /vault/... answers (410) from 5.1.9, whoever asks and whatever for:
#: the routes of SecretSpace 2.x, which one shared token opened. The files
#: they stored stay in the store, one folder per name, beside _v2.
GONE_2X = ("This server no longer syncs SecretSpace 2.x vaults: it needs an "
           "account, which SecretSpace 3 or newer has. Install SecretSpace "
           f"{MIN_CLIENT['windows']} or newer, make an account and import "
           "this vault. Nothing was changed.")

# The project was called PassMan until November 2026. These are the names
# from then. They are only ever READ -- from a settings file written by an
# older setup, a request from an older app, an account not converted yet --
# and never written. They go when the old apps do.
LEGACY_ENV_PREFIX = "PASSMAN_"
LEGACY_HEADER_KEY_GENERATION = "X-PassMan-Key-Generation"
LEGACY_HEADER_DROP_HISTORY = "X-PassMan-Drop-History"
LEGACY_KEYSET_MAGIC = b"PMK3"
LEGACY_VAULT_MAGIC = b"PMV3"


def env_setting(environ, name: str) -> str:
    """A setting from the environment: the current name, else the old one."""
    return (environ.get(ENV_PREFIX + name, "").strip()
            or environ.get(LEGACY_ENV_PREFIX + name, "").strip())


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def valid_username(name: str) -> bool:
    if not name or not VALID_USER.fullmatch(name):
        return False
    return name.rstrip(". ").lower() not in WINDOWS_RESERVED


def write_atomic(path: str, payload: bytes) -> None:
    """Same durability rule as the client: a crash must not truncate a vault."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Store:
    """One directory per user: the blob, its metadata, and recent history."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)

    def _dir(self, user: str) -> str:
        return os.path.join(self.root, user)

    def _blob_path(self, user: str) -> str:
        return os.path.join(self._dir(user), "vault.enc")

    def _meta_path(self, user: str) -> str:
        return os.path.join(self._dir(user), "meta.json")

    def meta(self, user: str) -> dict:
        """Current metadata, or revision 0 when this user has never pushed."""
        try:
            with open(self._meta_path(user), encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "revision" in data:
                # Stores written before key_generation existed read as 0,
                # which is also what a client that never changed its
                # password holds -- so an upgrade changes nothing.
                data.setdefault("key_generation", 0)
                return data
        except (OSError, ValueError):
            pass
        return {"revision": 0, "sha256": "", "updated_at": "", "size": 0,
                "key_generation": 0}

    def read(self, user: str) -> bytes:
        with open(self._blob_path(user), "rb") as f:
            return f.read()

    def exists(self, user: str) -> bool:
        return os.path.exists(self._blob_path(user))

    def write(self, user: str, blob: bytes, key_generation=None,
              drop_history: bool = False) -> dict:
        """
        Store a new revision and return its metadata.

        ``key_generation`` is how many times the client has changed this
        vault's master password. The server cannot check it -- it has no key
        -- it only keeps it, so another PC can tell whether the copy here was
        encrypted under an older or a newer password than its own. None keeps
        whatever was stored.

        ``drop_history`` discards every earlier revision, including the one
        this write replaces. The client asks for it after a password change:
        those revisions are still encrypted under the old password, which is
        exactly what someone changing a leaked password wants gone.
        """
        current = self.meta(user)
        revision = int(current["revision"]) + 1
        if key_generation is None:
            key_generation = int(current.get("key_generation", 0))

        if drop_history:
            self._drop_history(user)
        elif self.exists(user):
            self._archive(user, int(current["revision"]))

        meta = {
            "revision": revision,
            "sha256": hashlib.sha256(blob).hexdigest(),
            "updated_at": utc_now(),
            "size": len(blob),
            "key_generation": key_generation,
        }
        write_atomic(self._blob_path(user), blob)
        write_atomic(self._meta_path(user),
                     json.dumps(meta, indent=2).encode("utf-8"))
        return meta

    def _drop_history(self, user: str) -> None:
        history = os.path.join(self._dir(user), "history")
        try:
            for name in os.listdir(history):
                os.remove(os.path.join(history, name))
        except OSError:
            pass                      # nothing there, or already gone

    def _archive(self, user: str, revision: int) -> None:
        """Keep the outgoing revision, then trim the oldest away."""
        history = os.path.join(self._dir(user), "history")
        try:
            write_atomic(os.path.join(history, f"{revision:08d}.enc"),
                         self.read(user))
        except OSError:
            return                    # history is a nicety, never block a write
        try:
            kept = sorted(f for f in os.listdir(history) if f.endswith(".enc"))
            for stale in kept[:-HISTORY_LIMIT]:
                os.remove(os.path.join(history, stale))
        except OSError:
            pass


# ===========================================================================
# Ed25519, verifying only (6.0.0)
# ===========================================================================
#
# RFC 8032 in plain Python, because the standard library has no signatures
# and this server needs no package. Everything here is public (a public key, a
# message, a signature), so it does not matter that its time depends on
# them. It never signs: no private key is ever on a server.

_ED_P = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_D2 = 2 * _ED_D % _ED_P
_ED_ROOT = pow(2, (_ED_P - 1) // 4, _ED_P)      # a square root of -1
_ED_BASE = bytes([0x58]) + bytes([0x66]) * 31


def _ed_point(raw: bytes):
    """The point 32 bytes stand for, as (X, Y, Z, T), or None: not on the
    curve, or not written in the one way it should be."""
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & (2 ** 255 - 1)
    if len(raw) != 32 or y >= _ED_P:
        return None
    u, v = (y * y - 1) % _ED_P, (_ED_D * y * y + 1) % _ED_P
    x = u * pow(v, 3, _ED_P) * pow(u * pow(v, 7, _ED_P), (_ED_P - 5) // 8,
                                   _ED_P) % _ED_P
    if (v * x * x - u) % _ED_P:
        x = x * _ED_ROOT % _ED_P
        if (v * x * x - u) % _ED_P:
            return None
    if not x and sign:
        return None
    if x & 1 != sign:
        x = _ED_P - x
    return x, y, 1, x * y % _ED_P


def _ed_double(point):
    x, y, z, _ = point
    a, b = x * x, y * y
    h = a + b
    e = h - (x + y) ** 2
    g = a - b
    f = 2 * z * z + g
    return e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P


def _ed_ready(point):
    """A point as _ed_add takes its second one."""
    x, y, z, t = point
    return (y - x) % _ED_P, (y + x) % _ED_P, _ED_D2 * t % _ED_P, 2 * z


def _ed_add(point, ready, minus=False):
    x, y, z, t = point
    less, more, t2, z2 = ready
    if minus:
        less, more, t2 = more, less, -t2
    a, b, c, d = (y - x) * less, (y + x) * more, t * t2, z * z2
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _ED_P, g * h % _ED_P, f * g % _ED_P, e * h % _ED_P


def _ed_multiples(point, width: int) -> list:
    """1, 3, 5 ... times the point, ready to add."""
    twice, found = _ed_ready(_ed_double(point)), [point]
    for _ in range(2 ** (width - 2) - 1):
        found.append(_ed_add(found[-1], twice))
    return [_ed_ready(p) for p in found]


def _ed_digits(number: int, width: int) -> list:
    """``number`` in few odd digits, of both signs, lowest first (wNAF)."""
    digits = []
    while number:
        digit = 0
        if number & 1:
            digit = number & (2 ** width - 1)
            if digit >= 2 ** (width - 1):
                digit -= 2 ** width
            number -= digit
        digits.append(digit)
        number >>= 1
    return digits


_ED_BASES = _ed_multiples(_ed_point(_ED_BASE), 8)


def ed25519_key_ok(public: bytes) -> bool:
    """Is this a public key a signature can mean something for? Not one of
    the few points that some signature fits whatever was signed."""
    point = _ed_point(public)
    if point is None:
        return False
    for _ in range(3):
        point = _ed_double(point)
    return bool(point[0] % _ED_P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Is ``signature`` one of ``message`` by the key ``public``? Strict: one
    way only to write each value, and no cofactor, as OpenSSL does it."""
    if len(public) != 32 or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    point = _ed_point(public)
    if s >= _ED_L or point is None:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message)
                       .digest(), "little") % _ED_L
    # s * base - k * point, both at once.
    points = _ed_multiples(point, 5)
    of_base, of_point = _ed_digits(s, 8), _ed_digits(k, 5)
    size = max(len(of_base), len(of_point))
    of_base += [0] * (size - len(of_base))
    of_point += [0] * (size - len(of_point))
    total = (0, 1, 1, 0)
    for b, p in zip(reversed(of_base), reversed(of_point)):
        total = _ed_double(total)
        if b:
            total = _ed_add(total, _ED_BASES[abs(b) >> 1], b < 0)
        if p:
            total = _ed_add(total, points[abs(p) >> 1], p > 0)
    x, y, z, _ = total
    z = pow(z, _ED_P - 2, _ED_P)
    x, y = x * z % _ED_P, y * z % _ED_P
    return (y | (x & 1) << 255).to_bytes(32, "little") == signature[:32]


# ===========================================================================
# A login that is good for this server only (6.0.0, DESIGN-SEC-6.0.md)
# ===========================================================================
#
# With the Login Key, a login carries a signature over a one-time number of
# this server and over the server the app is really connected to: the
# certificate it sees and the address it uses. Sent on to another server, it
# opens nothing. The same goes for what replaces a login: a new password and
# a recovery are signed by the account's own signing key.

#: How long a one-time number is good for, and how many used ones are
#: remembered (each cost its sender a right login).
CHALLENGE_SECONDS = 120
MAX_USED_CHALLENGES = 50000

_CERTIFICATE = re.compile(r"-|[0-9a-f]{64}")
#: scheme://host:port in one way of writing only: lower case, the port always
#: there, IPv6 in [ ], no path.
_ORIGIN = re.compile(r"(https?)://(\[[0-9a-z:.%_~-]{2,100}\]|[0-9a-z._~-]{1,253})"
                     r":([1-9][0-9]{0,4})")
#: The most addresses SECRETSPACE_PUBLIC_URLS may hold.
PUBLIC_URLS_MAX = 16


def signed_message(what: str, username: str, nonce: str, certificate: str,
                   origin: str, extra: str) -> bytes:
    """What an app signs for ``what``: "login", "login key" or "recover"."""
    return "\n".join((f"SecretSpace 6 {what}", username, nonce, certificate,
                      origin, extra)).encode("utf-8")


def _same_origin(origin: str) -> str:
    """An origin for comparing: an IPv6 address in its shortest form."""
    found = _ORIGIN.fullmatch(origin)
    if found and found.group(2).startswith("["):
        try:
            host = ipaddress.IPv6Address(found.group(2)[1:-1])
        except ValueError:
            return origin
        return f"{found.group(1)}://[{host}]:{found.group(3)}"
    return origin


def check_public_urls(text) -> list:
    """The public_urls setting (a comma list) as origins, or ValueError.
    The port may be left out (443, or 80 for http)."""
    found = []
    for part in str(text or "").replace(" ", ",").split(","):
        if not part:
            continue
        url = part.lower()
        url = url[:-1] if url.endswith("/") else url
        if re.fullmatch(r"https?://(\[[^\]]*\]|[^:\[\]]*)", url):
            url += ":443" if url.startswith("https:") else ":80"
        origin = _ORIGIN.fullmatch(url)
        if not origin or int(origin.group(3)) > 65535 or \
                (origin.group(2)[0] == "[" and _ip(origin.group(2)[1:-1])
                 is None):
            raise ValueError(f"{part!r} is not an address of a server: use "
                             "https://name or https://name:port, with nothing "
                             "after it.")
        url = _same_origin(url)
        if url not in found:
            found.append(url)
    if len(found) > PUBLIC_URLS_MAX:
        raise ValueError(f"That is more than {PUBLIC_URLS_MAX} addresses.")
    return found


#: What this server is to an app: the SHA-256 of its certificate ("" without
#: HTTPS) and the addresses its admin entered (check_public_urls).
Identity = collections.namedtuple("Identity", "certificate public_urls")
PLAIN_HTTP = Identity("", ())


def loaded_certificate(context: ssl.SSLContext) -> bytes:
    """The certificate a server with this ``context`` shows, as DER. Asked
    the way an app would, by a handshake in memory: a file can hold a whole
    chain, or another certificate by now."""
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    client.set_ciphers("ALL:@SECLEVEL=0")       # it only looks
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    here = context.wrap_bio(to_server, to_client, server_side=True)
    app = client.wrap_bio(to_client, to_server)
    for _ in range(10):
        for side in (app, here):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                continue
            if side is app:
                return app.getpeercert(True)
    raise ssl.SSLError("the certificate could not be read back")


class Challenges:
    """
    The one-time numbers of logins. None is kept when it is given out, so
    asking for them fills nothing: each is its time, 16 random bytes and a
    MAC under a key that lives as long as this process (so a number from
    before a restart, whose use is forgotten, is not taken either). Kept are
    those that were used, until they are too old anyway.
    """

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._key = os.urandom(32)
        # Not since when the server runs: that is nobody's business.
        self._zero = clock() - int.from_bytes(os.urandom(4), "big")
        self._used = {}                         # number -> when it is too old
        self._lock = threading.Lock()

    def _now(self) -> int:
        return int((self.clock() - self._zero) * 1000)

    def _mac(self, body: bytes) -> bytes:
        return hmac.new(self._key, b"challenge|" + body,
                        hashlib.sha256).digest()

    def new(self) -> str:
        body = struct.pack(">Q", self._now()) + os.urandom(16)
        return _b64(body + self._mac(body))

    def _ends(self, nonce) -> int:
        """When this number ends, or V2Error unless it is one of ours, still
        good and written as it was given out."""
        try:
            raw = base64.b64decode(nonce.encode("ascii"), validate=True)
        except Exception:
            raw = b""
        if len(raw) == 56 and _b64(raw) == nonce and \
                hmac.compare_digest(self._mac(raw[:24]), raw[24:]):
            ends = struct.unpack(">Q", raw[:8])[0] + CHALLENGE_SECONDS * 1000
            if self._now() <= ends:
                return ends
        raise self._refused()

    @staticmethod
    def _refused() -> "V2Error":
        return V2Error(412, "The one-time number of this request is too old, "
                            "or was used before. Try again.")

    def check(self, nonce) -> None:
        """V2Error unless this number can still be used."""
        self._ends(nonce)
        with self._lock:
            if nonce in self._used:
                raise self._refused()

    def use(self, nonce) -> None:
        """Take it, once; V2Error for the second one, also at the same time."""
        ends = self._ends(nonce)
        with self._lock:
            now = self._now()
            for old in [n for n, at in self._used.items() if at < now]:
                del self._used[old]
            if nonce in self._used:
                raise self._refused()
            if len(self._used) >= MAX_USED_CHALLENGES:
                raise V2Error(429, "Too many logins at once. Wait a minute, "
                                   "then try again.")
            self._used[nonce] = ends


class Claim:
    """What an app says it is connected to, with its one-time number and its
    signature: the fields nonce, certificate, origin and signature of a
    request. Only their form is checked here."""

    def __init__(self, body: dict):
        self.nonce, self.certificate, self.origin = (
            body.get(name) for name in ("nonce", "certificate", "origin"))
        if None in (self.nonce, self.certificate, self.origin,
                    body.get("signature")):
            raise V2Error(400, "The signature for this server is missing. This "
                               "server needs SecretSpace 6.0.0 or newer: "
                               "update SecretSpace, then sync again.")
        if not isinstance(self.nonce, str) or len(self.nonce) > 200:
            raise V2Error(400, "The one-time number is not valid.")
        if not isinstance(self.certificate, str) or \
                not _CERTIFICATE.fullmatch(self.certificate):
            raise V2Error(400, "The certificate's SHA-256 is not valid.")
        found = _ORIGIN.fullmatch(self.origin) \
            if isinstance(self.origin, str) else None
        if not found or int(found.group(3)) > 65535:
            raise V2Error(400, "The server's address in the request is not "
                               "valid.")
        if (found.group(1) == "http") != (self.certificate == "-"):
            raise V2Error(400, "The server's address and certificate in the "
                               "request do not go together.")
        self.signature = _unb64(body["signature"], "The signature", 64)

    def signed_by(self, key: str, what: str, username: str,
                  extra: str) -> bool:
        """Did the key (base64) sign this, for ``what``? With no key, no; but
        only after as much work as for one, so that the time an answer takes
        does not say which names exist."""
        try:
            public = base64.b64decode(key) if key else b""
        except ValueError:
            public = b""
        good = ed25519_verify(public or _ED_BASE, signed_message(
            what, username, self.nonce, self.certificate, self.origin, extra),
            self.signature)
        return good and bool(public)

    def check_server(self, here: Identity) -> None:
        """V2Error (421) unless the server the app is connected to is this
        one. Only asked once the signature was right."""
        if here.certificate and self.certificate == here.certificate:
            return
        if _same_origin(self.origin) in here.public_urls:
            return
        if not here.certificate and not here.public_urls and \
                self.certificate == "-":
            return              # plain http, and nothing to compare with
        raise V2Error(421, "This server does not know the address you use "
                           f"({self.origin}), so it refused the login. "
                           "Someone may be between you and the server: do not "
                           "use this connection. Only if its admin put a "
                           "reverse proxy in front of it: they enter this "
                           "address on the server, with " +
                           setup_command("public-urls " + self.origin))


# ===========================================================================
# SecretSpace 3 accounts: API v2
# ===========================================================================
#
# The server never sees a master password, a Secret Key or a vault key:
#
# - an account is the client's Login Key (hashed here), its public key, and
#   its keyset and recovery copy, both sealed on the device;
# - a vault is a blob kept by the Store above, with its revision, If-Match
#   and history rules, plus who may use it.
#
# It all lives in <store>/_v2/. The folders beside it, <store>/<user>/, are
# vaults of SecretSpace 2.x, synced here before 5.1.9: nothing reads, changes
# or deletes them any more (a backup made on the admin page includes them). A
# 2.x username cannot start with "_", so none can collide with _v2.

V2_DIR = "_v2"

#: How long a login lasts.
SESSION_SECONDS = 12 * 3600

#: The Login Key is 32 bytes from HKDF (password + Secret Key), already far
#: beyond guessing, so the stored hash needs no slow KDF of its own -- scrypt
#: with modest cost only makes a stolen accounts folder useless to replay.
#: It is in the standard library, which keeps the server free of packages.
LOGIN_KEY_LEN = 32
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1

#: Wrong logins for one name from one address before that address waits, the
#: window they are counted in, and the wait. By address (5.4.0), so a stranger
#: cannot pause the owner's own devices. The Login Key cannot be guessed; this
#: is about noise.
MAX_LOGIN_FAILURES = 10
FAILURE_WINDOW = 15 * 60
LOCKOUT_SECONDS = 60
#: And for one name from everywhere together, as (tries at once, tries that
#: come back per minute): however many addresses someone has, this is all they
#: get. An address the name logged in from since the server started
#: (KNOWN_ADDRESSES of them are remembered, the last ones) does not wait for
#: it.
NAME_FAILURES = (100, 6)
KNOWN_ADDRESSES = 16
#: Names, and pairs of a name and an address, counted at once. Names nobody
#: has are counted too, so without a limit made-up ones would fill the memory.
MAX_NAMES_COUNTED = 10000
#: What a try during a pause costs its address (ADDRESS_FAILURES): little, as
#: a device with an old password goes on trying beside others that sync, but
#: not nothing, or one address could go on for ever.
PAUSED_TRY_COST = 0.05

#: scrypt runs at the same time, for the logins of apps and for those of the
#: admin page. Each takes 16 or 32 MB and a processor, and anyone may ask.
SCRYPT_AT_ONCE = 4
ADMIN_SCRYPT_AT_ONCE = 2
_scrypt_slots = threading.BoundedSemaphore(SCRYPT_AT_ONCE)
_admin_scrypt_slots = threading.BoundedSemaphore(ADMIN_SCRYPT_AT_ONCE)

#: What one address may do without a login, as (tries at once, tries that come
#: back per minute). Asking about a name (pre-login, recovery copy) counts
#: every time; a login, a recovery or a sign-up only when it fails. So any
#: number of devices behind one address can sync, and what runs out is
#: guessing and collecting names. This machine itself is not limited: a
#: reverse proxy here would make everyone one address.
ADDRESS_LOOKUPS = (120, 12)
ADDRESS_FAILURES = (300, 20)
#: The same for a device that asks whether it was removed (6.1.0), counted
#: apart: an app asks at every start, before anyone unlocks it.
ADDRESS_DEVICE_ASKS = (120, 12)
#: Addresses counted at once; the one quiet for longest makes room.
MAX_ADDRESSES_COUNTED = 10000
TOO_MANY_FROM_ADDRESS = ("Too many attempts from this address. Wait a minute, "
                         "then try again.")

#: The client's Argon2id default, for the made-up answer to a pre-login for an
#: account that does not exist (see AccountStore.prelogin).
DEFAULT_KDF = {"memory_kib": 65536, "passes": 3, "lanes": 1}

VAULT_ID = re.compile(r"[0-9a-f]{32}")      # fullmatch, as VALID_USER
ROLES = ("owner", "editor", "reader")
ROLES_THAT_WRITE = ("owner", "editor")

#: People in one vault, and vaults one account may be in (its own and the
#: ones shared with it). Both only keep a mistake or a prank from growing
#: without end.
MAX_MEMBERS_PER_VAULT = 50
MAX_VAULTS_LISTED = 200

#: A device's number: 16 random bytes that an app makes for one account on
#: one device (6.1.0, "My devices"). It says which device it is and proves
#: nothing. fullmatch, as VALID_USER.
DEVICE_ID = re.compile(r"[0-9a-f]{32}")
#: Devices an account's list holds, and removed ones it remembers.
MAX_DEVICES = 50
MAX_REMOVED_DEVICES = 500
#: What a device says about itself is sealed by the apps: base64 of a nonce,
#: the text and a tag, at most this long.
MAX_DEVICE_NAME = 400
MAX_DEVICE_ABOUT = 600
MIN_SEALED_TEXT = 12 + 1 + 16
#: A question about a device is answered after this long at the earliest, so
#: that the time it took does not say whether the name has an account.
DEVICE_ASK_SECONDS = 0.05
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

#: The server's own record of what happened (who logged in, who uploaded,
#: who was added or removed): one JSON object per line, only ever appended.
#: A file that reaches this size is renamed to <name>.1 (replacing the
#: previous .1) and a new one started.
AUDIT_ROTATE_BYTES = 2 * 1024 * 1024
#: What the logs say of the address a request came from: "full"; "short", the
#: network only (IPv4 with its last number 0, IPv6 to /48); or "off".
LOG_ADDRESS_MODES = ("full", "short", "off")
#: The most days the audit logs can be told to keep their lines (0: no limit
#: of days, only the size above), and how often older ones are looked for.
LOG_DAYS_MAX = 3650
LOG_PRUNE_SECONDS = 24 * 3600
#: Lines an owner is sent when asking for a vault's log.
AUDIT_LINES_SENT = 200

#: The sign-up code an admin set (<store>/_v2/SIGNUP_FILE). Without the file
#: the server's token is the sign-up code, as before 2.5.0 / 2.4.0.
SIGNUP_FILE = "signup.json"
#: Access-log lines kept in memory for an admin to read (since the start).
RECENT_LOG_LINES = 500
#: The longest admin log shown at once.
ADMIN_LOG_LINES = 1000

#: Vaults an account may make besides its personal one. Whoever holds the
#: sign-up code can make an account; this keeps one from filling the disk
#: with empty vaults.
MAX_VAULTS_PER_ACCOUNT = 50

#: A vault key wrapped to a member (account_crypto.wrap_key on the client):
#: version, a one-off X25519 public key, a nonce, the key and its tag.
WRAPPED_KEY_LEN = 1 + 32 + 12 + 32 + 16

#: The same key wrapped post-quantum (wrap version 3, the first byte): also an
#: ML-KEM-768 ciphertext (1088 bytes), so a quantum computer that one day
#: breaks X25519 still cannot unwrap it. The server cannot tell more than
#: the length and the version byte; the devices do the rest.
WRAPPED_KEY_LEN_PQ = 1 + 32 + 1088 + 12 + 32 + 16
WRAP_VERSION_PQ = 3


def _wrapped_key(value, what: str) -> str:
    """A wrapped vault key as it is written from 5.0 on: post-quantum only
    (1181 bytes, starting with byte 3). A classic one (93 bytes) is refused
    -- copies stored before 5.0 are still served until their vault gets a
    new key -- and anything else too."""
    raw = _unb64(value, what)
    if len(raw) == WRAPPED_KEY_LEN_PQ and raw[0] == WRAP_VERSION_PQ:
        return _b64(raw)
    if len(raw) == WRAPPED_KEY_LEN:
        raise V2Error(400, f"{what} is not post-quantum. This server needs "
                           "SecretSpace 5.0 or newer: update SecretSpace, "
                           "then sync again.")
    raise V2Error(400, f"{what} has the wrong length.")



def _wrap_kind(stored: str) -> str:
    """How a member's vault key is wrapped, told by its length alone:
    "pq" (hybrid, wrap version 3), "classic", or "" when there is none."""
    if not stored:
        return ""
    try:
        size = len(base64.b64decode(stored))
    except Exception:
        return ""
    return "pq" if size == WRAPPED_KEY_LEN_PQ else "classic"

#: An account's post-quantum public keys and the two signatures that vouch
#: for them, as the client sends them (PUT /v2/me/pq-keys or at sign-up):
#: an ML-KEM-768 key (to wrap vault keys to), an ML-DSA-65 key, an Ed25519
#: signature by the account's signing key over both, and an ML-DSA-65
#: signature over the same (proof that the account holds the new key). The
#: server only checks the lengths, keeps them and hands them out; the
#: devices check the signatures.
PQ_KEYS = {"mlkem_public": ("The ML-KEM public key", 1184),
           "mldsa_public": ("The ML-DSA public key", 1952),
           "pq_sig": ("The post-quantum keys' signature", 64),
           "pq_sig_mldsa": ("The post-quantum keys' ML-DSA signature", 3309)}


def _pq_keys(body: dict) -> dict:
    """The four post-quantum fields of a request, checked and as stored."""
    return {field: _b64(_unb64(body.get(field), what, length))
            for field, (what, length) in PQ_KEYS.items()}


def _pq_view(record) -> dict:
    """An account's post-quantum fields as the API returns them ("" unset)."""
    return {field: (record or {}).get(field, "") for field in PQ_KEYS}

#: With each wrapped key comes a signature by the account that wrapped it
#: (Ed25519, 64 bytes). A device accepts a vault key only with a signature
#: from itself or from someone it knows -- so a dishonest server cannot hand
#: out a key of its own making and read what is then uploaded under it. The
#: server only keeps and returns the signature; the devices check it.
KEY_SIG_LEN = 64


def _key_sig(value):
    """An optional key signature as stored ("" when none came)."""
    if value is None or value == "":
        return ""
    return _b64(_unb64(value, "The key's signature", KEY_SIG_LEN))


#: Beside it, from post-quantum step 2 on, an ML-DSA-65 signature by the
#: signer's post-quantum key over the same message (3309 bytes), so the key
#: stays vouched for once a quantum computer could forge Ed25519. Required
#: with every wrapped key written from 5.0 on; the server only checks the
#: length, the devices check the signature.
KEY_SIG_PQ_LEN = 3309


def _key_sig_pq(value, key_sig: str):
    """A post-quantum key signature as stored. It is required (5.0), and only
    ever stands next to a classic one (``key_sig``)."""
    if value is None or value == "":
        raise V2Error(400, "The key's post-quantum signature is missing. This "
                           "server needs SecretSpace 5.0 or newer: update "
                           "SecretSpace, then sync again.")
    sig = _b64(_unb64(value, "The key's post-quantum signature",
                      KEY_SIG_PQ_LEN))
    if not key_sig:
        raise V2Error(400, "A post-quantum signature needs the key's "
                           "signature beside it.")
    return sig


#: A vault's name arrives sealed under the vault's key, so the server cannot
#: read it: a nonce, the name (up to 200 bytes) and a tag.
MIN_SEALED_NAME = 12 + 1 + 16
MAX_SEALED_NAME = 12 + 200 + 16

#: What a device proves it can open the account's keyset with, when it
#: recovers the account with the 12-word phrase (account_crypto.recovery_proof):
#: 32 bytes, stored here only as a hash, like the Login Key.
RECOVERY_PROOF_LEN = 32

#: The size of a recovery copy for an account's usual keyset, for the
#: made-up answer about a name that has no account (see recovery_copy).
_RECOVERY_BODY = 12 + 259 + 16

#: The account files' layouts, from the client (account_crypto.py). Format 2
#: is what SecretSpace 4 writes; format 1 is an account from SecretSpace 3
#: that has not been converted yet.
_KEYSET_MAGIC = b"SSK4"
_KEYSET_VERSION = 2
_KEYSET_HEADER = 4 + 1 + 1 + 4 + 1 + 1 + 16     # magic ver kdf mem passes lanes salt
_VAULT_MAGIC = b"SSV4"
FORMAT_OLD, FORMAT_NOW = 1, 2


#: The most a recovery copy's signature (``recovery_sig``) may take, in
#: base64: room for an Ed25519 and an ML-DSA one.
RECOVERY_SIG_MAX = 8 * 1024


class V2Error(Exception):
    """A refusal with its HTTP status and the message the user sees."""

    #: Said before for the same pause: not for the log again.
    repeated = False
    #: What the answer holds besides the message.
    more = {}

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class DeviceRemoved(V2Error):
    """A login of a device that was removed from the account. ``order`` is
    what tells the device so, signed by the account."""

    def __init__(self, order: dict):
        super().__init__(410, "This device was removed from the account. The "
                              "account is still on this server.")
        self.more = {"removed": order}


def _unb64(text, what: str, length: int = None) -> bytes:
    try:
        raw = base64.b64decode(str(text).encode("ascii"), validate=True)
    except Exception:
        raise V2Error(400, f"{what} is not valid base64.") from None
    if length is not None and len(raw) != length:
        raise V2Error(400, f"{what} has the wrong length.")
    return raw


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _recovery_sig(body: dict) -> str:
    """
    The signature that may come with a recovery copy (5.4.0): the account's
    own, so its devices can tell a copy one of them made from one this server
    made up. Kept and handed out, never checked here. "" when none came: an
    older app's copy must not stand beside the signature of the copy before.
    """
    value = body.get("recovery_sig")
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or len(value) > RECOVERY_SIG_MAX:
        raise V2Error(400, "The recovery copy's signature is not valid.")
    return _b64(_unb64(value, "The recovery copy's signature"))


def _public_key(value, what: str) -> str:
    """An Ed25519 public key as it is stored, or V2Error."""
    if value is None:
        raise V2Error(400, f"{what} is missing. This server needs SecretSpace "
                           "6.0.0 or newer: update SecretSpace, then sync "
                           "again.")
    raw = _unb64(value, what, 32)
    if not ed25519_key_ok(raw):
        raise V2Error(400, f"{what} is not a public key.")
    return _b64(raw)


def _device_id(value) -> str:
    """A device's number in a request, or V2Error."""
    if not isinstance(value, str) or not DEVICE_ID.fullmatch(value):
        raise V2Error(400, "The device's number is not valid.")
    return value


def short_device(device: str) -> str:
    """A device's number as logs hold it: never all of it."""
    return device[:8]


def _sealed_text(body: dict, field: str, longest: int) -> str:
    """A device's sealed ``field`` as it is stored, "" when none came. Only
    its form can be checked here."""
    value = body.get(field)
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > longest:
        raise V2Error(400, f"The device's {field} is not valid.")
    raw = _unb64(value, f"The device's {field}")
    if len(raw) < MIN_SEALED_TEXT:
        raise V2Error(400, f"The device's {field} is not valid.")
    return _b64(raw)


def _request_time(value, what: str) -> str:
    """A time in a request, written exactly as utc_now() writes it."""
    try:
        if _TIME.fullmatch(value):
            datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
            return value
    except (TypeError, ValueError):
        pass
    raise V2Error(400, f"{what} is not valid.")


def removal_message(username: str, device: str, removed_at: str) -> bytes:
    """What the account's signing key signs to remove a device. The device
    checks it too, before it deletes anything."""
    return "\n".join(("SecretSpace 6 remove device", username, device,
                      removed_at)).encode("utf-8")


def _text_hash(sealed: str) -> str:
    """The SHA-256 of a sealed text as it came (its base64)."""
    return hashlib.sha256(sealed.encode("ascii")).hexdigest()


def keyset_kdf(sealed: str, recovery: bool = False) -> dict:
    """
    The key-derivation header of a sealed keyset (what a new device needs to
    turn a master password into the key that opens it). The rest is
    ciphertext this server cannot and does not need to read.
    """
    raw = _unb64(sealed, "The recovery copy" if recovery else "The keyset")
    if len(raw) < _KEYSET_HEADER + 12 + 16 or \
            raw[:4] not in (_KEYSET_MAGIC, LEGACY_KEYSET_MAGIC):
        raise V2Error(400, "That is not a SecretSpace keyset.")
    kdf = raw[5]
    if kdf != (0 if recovery else 1):
        raise V2Error(400, "The keyset and its recovery copy are swapped.")
    memory_kib = int.from_bytes(raw[6:10], "big")
    return {"memory_kib": memory_kib, "passes": raw[10], "lanes": raw[11],
            "salt": _b64(raw[12:28])}


def keyset_format(sealed: str) -> int:
    """Which account format a sealed keyset is in (see keyset_kdf)."""
    raw = _unb64(sealed, "The keyset")
    return FORMAT_NOW if raw[:4] == _KEYSET_MAGIC else FORMAT_OLD


def hash_login_key(login_key: bytes, salt: bytes = None) -> dict:
    salt = salt or os.urandom(16)
    with _scrypt_slots:
        digest = hashlib.scrypt(login_key, salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                                p=SCRYPT_P, dklen=32)
    return {"salt": _b64(salt), "hash": _b64(digest), "n": SCRYPT_N,
            "r": SCRYPT_R, "p": SCRYPT_P}


def login_key_matches(login_key: bytes, stored: dict) -> bool:
    try:
        with _scrypt_slots:
            digest = hashlib.scrypt(
                login_key, salt=base64.b64decode(stored["salt"]),
                n=int(stored["n"]), r=int(stored["r"]), p=int(stored["p"]),
                dklen=32)
        return hmac.compare_digest(digest, base64.b64decode(stored["hash"]))
    except Exception:
        return False


#: What a login or a recovery is checked against for a name with no account:
#: no key has this hash, and checking takes as long as for a real one.
_NOBODY = {"salt": _b64(bytes(16)), "hash": _b64(bytes(32)), "n": SCRYPT_N,
           "r": SCRYPT_R, "p": SCRYPT_P}


def check_log_addresses(text) -> str:
    """The log_addresses setting ("" is "full"), or ValueError."""
    mode = str(text or "").strip().lower() or "full"
    if mode not in LOG_ADDRESS_MODES:
        raise ValueError(f"{text!r} is not a way to log addresses: use "
                         f"{', '.join(LOG_ADDRESS_MODES)}.")
    return mode


def check_log_days(text) -> int:
    """The log_days setting ("" is 0, no limit), or ValueError."""
    text = str("" if text is None else text).strip() or "0"
    if not re.fullmatch(r"[0-9]{1,5}", text) or int(text) > LOG_DAYS_MAX:
        raise ValueError(f"{text!r} is not a number of days from 0 (no limit) "
                         f"to {LOG_DAYS_MAX}.")
    return int(text)


def _ip(address):
    """``address`` as an IP address, an IPv4 one inside IPv6 as itself;
    None when it is not one."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def logged_address(address, mode: str) -> str:
    """A client's address as the logs may hold it (LOG_ADDRESS_MODES); ""
    for none. Only for logs: the limits and the admin page's logins go by
    the real one, in memory."""
    if mode == "full" or not address:
        return str(address or "")
    ip = _ip(address) if mode == "short" else None
    if ip is None:
        return ""
    network = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}",
                                   strict=False)
    return str(network.network_address)


def counted_address(address) -> str:
    """What the limits count ``address`` as: itself, or for IPv6 its /64
    network, which is what one customer gets."""
    ip = _ip(address)
    if ip is None:
        return str(address)[:64]
    if ip.version == 6 and not ip.is_loopback:
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class AddressLimit:
    """
    How often one address may try something: ``size`` times at once, and
    ``per_minute`` more each minute. One IPv6 network (/64) is one address.
    In memory only, for MAX_ADDRESSES_COUNTED addresses.
    """

    def __init__(self, size: int, per_minute: float, clock=time.monotonic):
        self.size, self.per_minute, self.clock = size, per_minute, clock
        self._used = collections.OrderedDict()  # address -> [used, at, said]
        self._lock = threading.Lock()

    @staticmethod
    def _key(address):
        """What is counted, or None for this machine (not limited)."""
        ip = _ip(address)
        if ip is not None and ip.is_loopback:
            return None
        return counted_address(address)

    def take(self, address) -> bool:
        """One try, counted now: False when none is left."""
        key = self._key(address)
        if key is None:
            return True
        now = self.clock()
        with self._lock:
            entry = self._used.pop(key, None) or [0.0, now, False]
            entry[0] = max(0.0, entry[0] - (now - entry[1]) *
                           self.per_minute / 60)
            entry[1] = now
            if not entry[0]:
                entry[2] = False
            self._used[key] = entry             # the newest, at the end
            while len(self._used) > MAX_ADDRESSES_COUNTED:
                self._used.popitem(last=False)
            if entry[0] + 1 > self.size:
                return False
            entry[0] += 1
            return True

    def give_back(self, address, amount: float = 1) -> None:
        """That try does not count after all (or only partly)."""
        with self._lock:
            entry = self._used.get(self._key(address))
            if entry:
                entry[0] = max(0.0, entry[0] - amount)

    def first_refusal(self, address) -> bool:
        """Is this the first refusal since the address was last quiet? (One
        line in the log for it, not one per try.)"""
        with self._lock:
            entry = self._used.get(self._key(address))
            if not entry or entry[2]:
                return False
            entry[2] = True
            return True


class NameLimit(AddressLimit):
    """The same for one name, whatever the address (NAME_FAILURES)."""

    @staticmethod
    def _key(name):
        return str(name).lower()[:64]


class AccountStore:
    """Accounts, sessions and vaults of API v2, under <store>/_v2.
    ``log_addresses`` and ``log_days``: what its audit logs keep."""

    def __init__(self, store_root: str, log_addresses: str = "full",
                 log_days: int = 0):
        self.log_addresses = log_addresses
        self.log_days = log_days
        self.lookups = AddressLimit(*ADDRESS_LOOKUPS)
        self.tries = AddressLimit(*ADDRESS_FAILURES)
        self.root = os.path.join(os.path.abspath(store_root), V2_DIR)
        self.vaults = Store(os.path.join(self.root, "vaults"))
        self.names = NameLimit(*NAME_FAILURES)
        self.challenges = Challenges()
        self.asked = AddressLimit(*ADDRESS_LOOKUPS)
        self.device_asks = AddressLimit(*ADDRESS_DEVICE_ASKS)
        # Refused logins of a removed device: one line in the log a minute.
        self._removed_said = NameLimit(1, 1)
        # Names whose devices file was said to be damaged.
        self._devices_said = set()
        # (username (lower), counted_address) -> [[times], pause logged]
        self._failures = collections.OrderedDict()
        # username (lower) -> the addresses it logged in from, newest last
        self._known = collections.OrderedDict()
        self._failure_lock = threading.Lock()
        self._audit_lock = threading.Lock()

    # -- files --------------------------------------------------------------
    def _account_path(self, username: str) -> str:
        # One file per name regardless of case: "Alice" and "alice" are one
        # account, as they are one folder on Windows.
        return os.path.join(self.root, "accounts", username.lower() + ".json")

    def _devices_path(self, username: str) -> str:
        """Named as the account's file is."""
        return os.path.join(self.root, "devices", username.lower() + ".json")

    def _members_path(self, vault_id: str) -> str:
        return os.path.join(self.vaults.root, vault_id, "members.json")

    @staticmethod
    def _read_json(path: str):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    @staticmethod
    def _write_json(path: str, data) -> None:
        write_atomic(path, json.dumps(data, indent=2, sort_keys=True).encode("utf-8"))

    # -- the audit log ----------------------------------------------------------
    def _audit_path(self, vault_id: str = None) -> str:
        if vault_id is None:
            return os.path.join(self.root, "logins.log")
        return os.path.join(self.vaults.root, vault_id, "audit.log")

    def _attempts_path(self) -> str:
        """The log of what failed (events ending in _failed and _paused).
        Strangers can cause those, any number of times, so they have a file
        of their own (5.4.0): they push out only each other, never who logged
        in and what an admin did."""
        return os.path.join(self.root, "attempts.log")

    def audit(self, vault_id, event: str, by: str, address: str = "",
              **details) -> None:
        """
        Append one line to a vault's log (``vault_id`` None: the log of
        logins). Never raises: a full disk must not turn a finished upload
        into an error -- the line is then simply missing. ``address`` is the
        real one; the line holds what the log_addresses setting lets it.
        """
        line = {"at": utc_now(), "event": event, "by": by,
                "address": logged_address(address, self.log_addresses)}
        line.update(details)
        path = self._audit_path(vault_id)
        if vault_id is None and event.endswith(("_failed", "_paused")):
            path = self._attempts_path()
        try:
            with self._audit_lock:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                try:
                    if os.path.getsize(path) >= AUDIT_ROTATE_BYTES:
                        os.replace(path, path + ".1")
                except OSError:
                    pass
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(line, sort_keys=True) + "\n")
        except OSError:
            pass

    def _audit_files(self) -> list:
        """Every audit log there is: the logins', each vault's and those of
        the deleted vaults, each with its .1."""
        folders = []
        for parent in (self.vaults.root, os.path.join(self.root, "deleted")):
            try:
                folders += [os.path.join(parent, n) for n in os.listdir(parent)]
            except OSError:
                pass
        paths = [self._audit_path(), self._attempts_path()] + [
            os.path.join(f, "audit.log") for f in folders]
        return [p + end for p in paths for end in (".1", "")]

    def prune_audit(self, now: float = None) -> int:
        """
        Remove the audit lines older than log_days, and say how many. With 0
        nothing is ever removed. Each file is written anew beside the old one
        and swapped in, so a crash leaves one or the other; a file that
        cannot be changed now is left for the next time.
        """
        if not self.log_days:
            return 0
        oldest = datetime.fromtimestamp(
            (time.time() if now is None else now) - self.log_days * 86400,
            timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        removed = 0
        for path in self._audit_files():
            # _lock too: a vault's folder must not be moved (deleted) while
            # a file in it is open, nor a backup made half-way.
            with _lock, self._audit_lock:
                try:
                    removed += self._prune_file(path, oldest)
                except OSError:
                    pass
        return removed

    @staticmethod
    def _prune_file(path: str, oldest: str) -> int:
        try:
            with open(path, "rb") as f:
                lines = f.readlines()
        except FileNotFoundError:
            return 0
        kept, keep = [], True
        for line in lines:
            try:
                at = json.loads(line.decode("utf-8"))["at"]
                datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ")
                keep = at >= oldest
            except (ValueError, KeyError, TypeError):
                pass            # cannot be read: goes with the line before it
            if keep:
                kept.append(line)
        if len(kept) == len(lines):
            return 0
        if kept:
            write_atomic(path, b"".join(kept))
        else:
            os.remove(path)
        return len(lines) - len(kept)

    def audit_lines(self, vault_id: str) -> dict:
        """The newest lines of a vault's log, oldest first."""
        lines = []
        try:
            # Locked, as every reader: Windows does not let a file that is
            # open be renamed (audit) or swapped (prune_audit).
            with self._audit_lock, \
                    open(self._audit_path(vault_id), encoding="utf-8") as f:
                for text in f.readlines()[-AUDIT_LINES_SENT:]:
                    try:
                        line = json.loads(text)
                    except ValueError:
                        continue
                    if isinstance(line, dict):
                        lines.append(line)
        except OSError:
            pass
        return {"lines": lines}

    def account(self, username: str):
        """The stored account, or None. Matches the name exactly."""
        if not valid_username(username):
            return None
        record = self._read_json(self._account_path(username))
        if not record or record.get("username") != username:
            return None
        return record

    def _server_key(self) -> bytes:
        path = os.path.join(self.root, "server.key")
        try:
            with open(path, "rb") as f:
                key = f.read()
            if len(key) == 32:
                return key
        except OSError:
            pass
        key = os.urandom(32)
        write_atomic(path, key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key

    # -- pre-login ------------------------------------------------------------
    def _made_up(self, username: str) -> tuple:
        """
        (the name as it is spelled, the salt) of an account that does not
        exist: from a key only this server has, so the same on every ask and
        for every way of typing the name. The apps need the stored spelling
        of a real account (it goes into the keys), so a made-up one gets a
        usual spelling as well: "name", now and then "Name".
        """
        mac = hmac.new(self._server_key(), b"prelogin|" +
                       username.lower().encode(), hashlib.sha256).digest()
        name = username.lower()
        if mac[16] < 64:
            name = name[:1].upper() + name[1:]
        return name, mac[:16]

    def prelogin(self, username: str) -> dict:
        """
        How a device turns this account's master password into keys: the
        Argon2id salt and cost from the stored keyset. For a name with no
        account the answer is made up -- a salt derived from a key only this
        server has, so it is the same on every ask -- and the login then simply
        fails. That way the answer does not say which names exist: both are
        written alike, field by field, and take about as long.
        """
        if not valid_username(username):
            raise V2Error(400, "Not a valid username.")
        record = self._read_json(self._account_path(username))
        if record:
            name, kdf = record["username"], record["kdf"]
        else:
            name, salt = self._made_up(username)
            kdf = {**DEFAULT_KDF, "salt": _b64(salt)}
        return {"username": name, "kdf": {
            field: kdf[field] for field in (*DEFAULT_KDF, "salt")}}

    # -- sign-up ------------------------------------------------------------
    def create_account(self, body: dict, allowed=None) -> dict:
        """``allowed``: called once more inside the lock, right before the
        account is made; raises when signing up was closed meanwhile."""
        username = body.get("username")
        if not isinstance(username, str) or not valid_username(username):
            raise V2Error(400, "Not a valid username.")
        login_key = _unb64(body.get("login_key"), "The login key", LOGIN_KEY_LEN)
        kdf = keyset_kdf(body.get("keyset"))
        keyset_kdf(body.get("recovery"), recovery=True)
        public_key = _unb64(body.get("public_key"), "The public key", 32)
        signing_key = _public_key(body.get("signing_key"), "The signing key")
        login_public = _public_key(body.get("login_public"),
                                   "The login's public key")
        # The post-quantum keys: all four, always (5.0 is post-quantum only).
        pq_keys = _pq_keys(body)
        proof = body.get("recovery_proof")
        if proof is not None:
            proof = hash_login_key(_unb64(proof, "The recovery proof",
                                          RECOVERY_PROOF_LEN))
        vault_id = body.get("personal_vault")
        if not isinstance(vault_id, str) or not VAULT_ID.fullmatch(vault_id):
            raise V2Error(400, "The personal vault id is not valid.")
        recovery_sig = _recovery_sig(body)

        with _lock:
            if allowed is not None:
                allowed()
            if self._read_json(self._account_path(username)) is not None:
                raise V2Error(409, f"There is already an account called "
                                   f"“{username}” on this server.")
            if os.path.exists(os.path.join(self.vaults.root, vault_id)):
                raise V2Error(409, "That vault id is already in use.")
            self._write_json(self._members_path(vault_id), {
                "kind": "personal", "created_at": utc_now(),
                "members": {username: {"role": "owner"}}})
            self._write_json(self._account_path(username), {
                "username": username,
                "created_at": utc_now(),
                "login": hash_login_key(login_key),
                "login_public": login_public,
                "public_key": _b64(public_key),
                "signing_key": signing_key,
                **pq_keys,
                "recovery_check": proof,
                "keyset": body["keyset"],
                "recovery": body["recovery"],
                "recovery_sig": recovery_sig,
                "kdf": kdf,
                "format": keyset_format(body["keyset"]),
                "personal_vault": vault_id,
                "disabled": False,
            })
        return {"username": username, "personal_vault": vault_id}

    # -- logging in ---------------------------------------------------------
    def _count_try(self, username: str, address: str) -> None:
        """
        Count one try at a name's login or recovery, before the slow check (so
        that many at the same time do not all pass), or refuse it: 429 while
        the name is paused for this address, or for everyone it does not know.
        _try_worked takes a try that was right off the count again.
        """
        name, where = username.lower(), counted_address(address)
        now = time.time()
        refused = first = False
        with self._failure_lock:
            entry = self._failures.pop((name, where), None) or [[], False]
            entry[0] = [t for t in entry[0] if now - t < FAILURE_WINDOW]
            if entry[0]:
                self._failures[name, where] = entry
            if len(entry[0]) >= MAX_LOGIN_FAILURES \
                    and now - entry[0][-1] < LOCKOUT_SECONDS:
                refused, first, entry[1] = True, not entry[1], True
            known = where in self._known.get(name, ())
        if not refused and not known and not self.names.take(name):
            refused, first = True, self.names.first_refusal(name)
        if refused:
            error = V2Error(429, "Too many wrong attempts for this account. "
                                 "Wait a minute, then try again.")
            error.repeated = not first
            raise error
        with self._failure_lock:
            entry = self._failures.setdefault((name, where), [[], False])
            # Only the newest matter.
            entry[0] = [*entry[0], now][-MAX_LOGIN_FAILURES:]
            entry[1] = False
            while len(self._failures) > MAX_NAMES_COUNTED:
                self._failures.popitem(last=False)

    def _try_forgiven(self, username: str, address: str) -> None:
        """The try just counted was right, but could not be let in for
        another reason: it does not count, and changes nothing else."""
        name, where = username.lower(), counted_address(address)
        with self._failure_lock:
            entry = self._failures.get((name, where))
            if entry and entry[0]:
                entry[0].pop()
            known = where in self._known.get(name, ())
        if not known:
            self.names.give_back(name)

    def _try_worked(self, username: str, address: str) -> None:
        """The try just counted was right: this address starts from none, and
        the name no longer makes it wait for what others do."""
        name, where = username.lower(), counted_address(address)
        with self._failure_lock:
            self._failures.pop((name, where), None)
            known = self._known.pop(name, [])
            new = where not in known
            self._known[name] = [w for w in known if w != where][
                1 - KNOWN_ADDRESSES:] + [where]
            while len(self._known) > MAX_NAMES_COUNTED:
                self._known.popitem(last=False)
        if new:                             # a known one was never counted
            self.names.give_back(name)

    @staticmethod
    def _unchanged(record, before, *fields) -> bool:
        """Are these fields of the account still what they were when they
        were checked, outside the lock?"""
        return record is not None and before is not None and all(
            record.get(f) == before.get(f) for f in fields)

    def login(self, body: dict, address: str = "",
              here: Identity = PLAIN_HTTP) -> dict:
        """
        The Login Key, and the login's signature for this server (``here``).
        An account from before 6.0 has no key to check the signature with
        yet: its Login Key alone opens a session that can only hand that key
        in (ENROL_ROUTES), and that takes the account's signing key.

        ``device`` (6.1.0) is the device's number. A removed one is told so
        whatever its password, which is often an old one, and before its try
        is counted.
        """
        username = body.get("username")
        if not isinstance(username, str) or not valid_username(username):
            raise V2Error(400, "Not a valid username.")
        device = body.get("device")
        device = "" if device is None else _device_id(device)
        login_key = _unb64(body.get("login_key"), "The login key", LOGIN_KEY_LEN)
        claim = Claim(body)
        self._refuse_removed(username, device)
        self.challenges.check(claim.nonce)
        self._count_try(username, address)
        record = self.account(username)
        # Hash and verify even when there is no such account or the key is
        # wrong, so the answer takes as long either way and its timing does
        # not tell which names exist.
        ok = login_key_matches(login_key, record["login"] if record
                               else _NOBODY) and record is not None
        public = (record or {}).get("login_public", "")
        signed = claim.signed_by(public, "login", username, "-")
        enrol = not public
        token = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
        try:
            with _lock:
                # The check above took a while: the device may have been
                # removed, the password changed (which ends every session) or
                # the account turned off since.
                self._refuse_removed(username, device)
                now = self.account(username) if ok and (signed or enrol) \
                    else None
                if not self._unchanged(now, record, "login", "login_public",
                                       "signing_key") or now.get("disabled"):
                    raise V2Error(401, "Wrong username, master password or "
                                       "Secret Key.")
                if not enrol:
                    claim.check_server(here)
                self.challenges.use(claim.nonce)
                if not enrol:
                    self._note_login(username, device, address)
                self._write_session(token, username,
                                    time.time() + SESSION_SECONDS, enrol,
                                    device)
        except V2Error as e:
            if e.status != 401:
                self._try_forgiven(username, address)
            raise
        self._try_worked(username, address)
        self._drop_expired_sessions()
        return {"session": token, "username": username,
                "expires_in": SESSION_SECONDS, "enrol": enrol}

    # -- sessions -----------------------------------------------------------
    def _session_path(self, token: str) -> str:
        # Stored under its hash: a copy of this folder logs nobody in.
        name = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return os.path.join(self.root, "sessions", name + ".json")

    def _write_session(self, token: str, username: str, expires: float,
                       enrol: bool, device: str = "") -> None:
        self._write_json(self._session_path(token), {
            "username": username, "expires": expires, "device": device,
            "login": "enrol" if enrol else "signed"})

    def session(self, token: str):
        """(username, whether it may only hand in the login's public key) of
        a session token, or None. One from before 6.0, which says nothing of
        how it was opened, counts as ended: the app logs in again."""
        if not token or len(token) > 200:
            return None
        try:
            session = self._read_json(self._session_path(token))
        except (OSError, ValueError):
            return None
        if not session or session.get("expires", 0) < time.time() or \
                session.get("login") not in ("signed", "enrol"):
            return None
        record = self.account(session.get("username", ""))
        if not record or record.get("disabled"):
            return None
        return record["username"], session["login"] != "signed"

    def session_user(self, token: str):
        """The username a session token belongs to, or None."""
        session = self.session(token)
        return session[0] if session else None

    def session_device(self, token: str) -> str:
        """The number of the device that opened a session, "" when it did not
        say (an app older than 6.1.0) or the session has ended."""
        try:
            session = self._read_json(self._session_path(token)) or {}
        except (OSError, ValueError):
            session = {}
        return str(session.get("device") or "")

    def still_allowed(self, token: str, username: str) -> None:
        """
        For a change, inside _lock: is this session still the user's? A
        request is checked when it arrives, but its body can take its time,
        and a login ended meanwhile (a new password, a disabled account, a
        removed device) must not change anything any more.
        """
        if self.session_user(token) != username:
            raise V2Error(401, "Not logged in, or the login has expired.")

    def still_member(self, username: str, vault_id: str, roles,
                     generation: int = None) -> None:
        """The same for a vault: is the user still in it with one of
        ``roles``, and is its key the one from when the request began
        (``generation``, None: does not matter)?"""
        role = self.role(username, vault_id)
        if role is None:
            raise V2Error(404, "No such vault.")
        if role not in roles:
            raise V2Error(403, "Only an owner of this vault can do that."
                          if tuple(roles) == ("owner",) else
                          "You can read this vault but not change it.")
        if generation is not None and \
                self.key_generation(vault_id) != generation:
            raise V2Error(409, "The vault's key was changed in the meantime. "
                               "Sync, then try again.")

    def logout(self, token: str) -> None:
        try:
            os.remove(self._session_path(token))
        except OSError:
            pass

    @staticmethod
    def _end_session_file(path: str) -> None:
        """Remove a session that must end now. Windows does not remove a file
        while a request of that session reads it, which takes no time: try
        again, or the session would live on."""
        for _ in range(50):
            try:
                os.remove(path)
                return
            except PermissionError:
                time.sleep(0.01)
            except OSError:
                return

    def _drop_expired_sessions(self, keep_user: str = None, keep_token: str = None,
                               user_to_end: str = None,
                               device_to_end: str = None) -> None:
        """Remove expired sessions; with ``user_to_end``, also every session
        of that user except ``keep_token``'s, or with ``device_to_end`` only
        those of this device of the user."""
        folder = os.path.join(self.root, "sessions")
        keep = os.path.basename(self._session_path(keep_token)) if keep_token else None
        now = time.time()
        try:
            names = os.listdir(folder)
        except OSError:
            return
        for name in names:
            path = os.path.join(folder, name)
            try:
                session = self._read_json(path) or {}
            except (OSError, ValueError):
                session = {}
            ending = (user_to_end is not None and name != keep
                      and session.get("username") == user_to_end
                      and device_to_end in (None, session.get("device")))
            if ending:
                self._end_session_file(path)
            elif session.get("expires", 0) < now:
                try:
                    os.remove(path)
                except OSError:
                    pass

    # -- the account's devices (6.1.0) ----------------------------------------
    #
    # <store>/_v2/devices/<name>.json: {"live": [...], "removed": [...],
    # "older_app_at": when an app older than 6.1.0 last logged in}. Live ones
    # are in the order of their last login and removed ones in the order they
    # were removed here, so what has to make room does not hang on a clock.
    # Read and written inside _lock only. Names and types are sealed by the
    # apps; the removal order is signed by the account, so this server cannot
    # make one up.

    LIVE_FIELDS = ("device", "added", "last_login", "last_sync", "name",
                   "about")
    REMOVED_FIELDS = ("device", "added", "last_sync", "name", "about",
                      "removed_at", "signature", "done_at")

    @classmethod
    def _devices_good(cls, data) -> bool:
        """Is this what _write_devices wrote?"""
        return isinstance(data, dict) and \
            isinstance(data.get("older_app_at"), str) and all(
                isinstance(data.get(kind), list) and all(
                    isinstance(one, dict) and
                    all(isinstance(one.get(f), str) for f in fields) and
                    DEVICE_ID.fullmatch(one["device"])
                    for one in data[kind])
                for kind, fields in (("live", cls.LIVE_FIELDS),
                                     ("removed", cls.REMOVED_FIELDS)))

    def _devices_trouble(self, username: str, what: str) -> None:
        """One line in the log, until the file is good again."""
        if username.lower() not in self._devices_said:
            self._devices_said.add(username.lower())
            sys.stderr.write(log_safe(
                f"The device list {self._devices_path(username)} {what}. "
                "Logins and syncing go on without it.") + "\n")
            sys.stderr.flush()

    def _devices(self, username: str) -> dict:
        """The account's devices. No file: none yet. One that cannot be read
        is V2Error 503 and stays as it is: an empty list written over it
        would let every removed device in again for good."""
        try:
            with open(self._devices_path(username), "rb") as f:
                data = json.loads(f.read().decode("utf-8"))
        except FileNotFoundError:
            return {"live": [], "removed": [], "older_app_at": ""}
        except (OSError, ValueError, RecursionError):
            data = None
        if not self._devices_good(data):
            self._devices_trouble(username, "cannot be read")
            raise V2Error(503, "The list of this account's devices cannot be "
                               "read on the server. Syncing still works. Ask "
                               "the server's admin to look at its log.")
        self._devices_said.discard(username.lower())
        return data

    def _write_devices(self, username: str, devices: dict) -> None:
        try:
            self._write_json(self._devices_path(username), devices)
        except OSError as e:
            self._devices_trouble(username, f"cannot be written ({e.strerror})")
            raise V2Error(500, "Could not store the list of this account's "
                               "devices.") from None

    @staticmethod
    def _device(entries: list, device: str):
        """The entry of this device, or None."""
        return next((one for one in entries if one["device"] == device), None)

    def removal_order(self, username: str, device: str):
        """What was signed when this device was removed from the account;
        None for a live or unknown number, no such account, and a list that
        cannot be read: nobody is told to delete anything for that."""
        with _lock:
            try:
                found = self._device(self._devices(username)["removed"], device)
            except V2Error:
                found = None
            if self.account(username) is None or found is None:
                return None
            return {f: found[f] for f in ("device", "removed_at", "signature")}

    def _refuse_removed(self, username: str, device: str) -> None:
        """For a login: DeviceRemoved when its device was removed."""
        order = self.removal_order(username, device) if device else None
        if order is not None:
            error = DeviceRemoved(order)
            error.repeated = not self._removed_said.take(device)
            raise error

    def _note_login(self, username: str, device: str, address: str) -> None:
        """Inside the lock: a right, full login of this device ("": of an app
        that does not say). Never in the way of the login."""
        new = False
        try:
            devices = self._devices(username)
            live, now = devices["live"], utc_now()
            if device:
                entry = self._device(live, device)
                new = entry is None
                if new:
                    entry = {**dict.fromkeys(self.LIVE_FIELDS, ""),
                             "device": device, "added": now}
                else:
                    live.remove(entry)
                entry["last_login"] = now
                live.append(entry)
                del live[:-MAX_DEVICES]
            else:
                devices["older_app_at"] = now
            self._write_devices(username, devices)
        except V2Error:                     # _devices_trouble has said it
            return
        if new:
            self.audit(None, "device_added", username, address,
                       device=short_device(device))

    def my_devices(self, username: str, device: str) -> dict:
        """The list as the account's own devices see it; ``device`` is the
        one that asks."""
        with _lock:
            devices = self._devices(username)
        return {"this": device,
                "devices": [
                    {f: one[f] for f in self.LIVE_FIELDS} for one in
                    sorted(devices["live"],
                           key=lambda one: (one["added"], one["device"]))],
                "removed": [
                    {f: one[f] for f in self.REMOVED_FIELDS if f != "signature"}
                    for one in devices["removed"][::-1]],
                "older_app_at": devices["older_app_at"]}

    def update_device(self, username: str, device: str, body: dict) -> dict:
        """What a device says about itself after a sync. Its name only the
        first time: from then on it is renamed in the list (rename_device),
        by any device."""
        name = _sealed_text(body, "name", MAX_DEVICE_NAME)
        about = _sealed_text(body, "about", MAX_DEVICE_ABOUT)
        synced = body.get("synced", False)
        if not isinstance(synced, bool):
            raise V2Error(400, "\"synced\" is true or left out.")
        if not device:
            raise V2Error(409, "This login did not say which device it is. "
                               "Log in again with SecretSpace 6.1.0 or newer.")
        with _lock:
            devices = self._devices(username)
            entry = self._device(devices["live"], device)
            if entry is None:
                raise V2Error(409, "This device is not in the account's list "
                                   "any more. Log in again.")
            before = dict(entry)
            entry["name"] = entry["name"] or name
            entry["about"] = about or entry["about"]
            if synced:
                entry["last_sync"] = utc_now()
            if entry != before:
                self._write_devices(username, devices)
            return {"name": entry["name"]}

    def rename_device(self, username: str, device: str, body: dict) -> dict:
        name = _sealed_text(body, "name", MAX_DEVICE_NAME)
        if not name:
            raise V2Error(400, "The device's name is missing.")
        with _lock:
            devices = self._devices(username)
            entry = self._device(devices["live"], device)
            if entry is None:
                raise V2Error(404, "No such device.")
            if entry["name"] != name:
                entry["name"] = name
                self._write_devices(username, devices)
        return {"name": name}

    def checked_removal(self, username: str, device: str, own: str,
                        body: dict) -> dict:
        """The order to remove ``device``, from a request of the device
        ``own``. Done before the lock, as a signature takes a moment; whether
        it was right ("good") is said by remove_device, after whether there
        is such a device."""
        removed_at = _request_time(body.get("removed_at"),
                                   "The time of the removal")
        signature = _unb64(body.get("signature"), "The signature", 64)
        if device == own:
            raise V2Error(400, "This is the device you are using. Log out of "
                               "it instead.")
        key = (self.account(username) or {}).get("signing_key", "")
        good = bool(key) and ed25519_verify(
            base64.b64decode(key),
            removal_message(username, device, removed_at), signature)
        return {"removed_at": removed_at, "signature": _b64(signature),
                "good": good}

    def remove_device(self, username: str, device: str, order: dict,
                      address: str = "") -> None:
        """
        Refuse this device from now on and keep the order for it. Its
        sessions end in the same lock, and with them every change it has
        under way (still_allowed). Removing it again changes nothing.
        """
        with _lock:
            devices = self._devices(username)
            removed = devices["removed"]
            if self._device(removed, device) is None:
                entry = self._device(devices["live"], device)
                if entry is None:
                    raise V2Error(404, "No such device.")
                if not order["good"]:
                    raise V2Error(403, "The account's signature is missing or "
                                       "wrong. Nothing was changed.")
                devices["live"].remove(entry)
                removed.append({
                    **{f: entry[f] for f in ("device", "added", "last_sync",
                                             "name", "about")},
                    "removed_at": order["removed_at"],
                    "signature": order["signature"], "done_at": ""})
                while len(removed) > MAX_REMOVED_DEVICES:
                    # One that obeyed no longer needs its order.
                    removed.remove(next((one for one in removed
                                         if one["done_at"]), removed[0]))
                self._write_devices(username, devices)
                self.audit(None, "device_removed", username, address,
                           device=short_device(device))
            self._drop_expired_sessions(user_to_end=username,
                                        device_to_end=device)

    def device_wiped(self, username: str, device: str,
                     address: str = "") -> None:
        """A removed device says that it deleted the account from itself:
        noted once. Anything else changes nothing and is not told so."""
        with _lock:
            if self.removal_order(username, device) is None:
                return
            try:
                devices = self._devices(username)
                entry = self._device(devices["removed"], device)
                if entry["done_at"]:
                    return
                entry["done_at"] = utc_now()
                self._write_devices(username, devices)
            except V2Error:                 # _devices_trouble has said it
                return
            self.audit(None, "device_wiped", username, address,
                       device=short_device(device))

    def forget_device(self, username: str, device: str) -> None:
        """Logged out on the device itself: it leaves the list."""
        with _lock:
            devices = self._devices(username)
            entry = self._device(devices["live"], device)
            if entry is not None:
                devices["live"].remove(entry)
                self._write_devices(username, devices)

    # -- the account itself -------------------------------------------------
    def _vault_view(self, username: str, vault_id: str):
        """What an account is told about one of its vaults, or None when it
        is not (or no longer) a member."""
        members = self._read_json(self._members_path(vault_id)) or {}
        member = members.get("members", {}).get(username)
        if member is None:
            return None
        meta = self.vaults.meta(vault_id)
        view = {"id": vault_id, "kind": members.get("kind", "personal"),
                "role": member.get("role", "owner"),
                "revision": meta["revision"],
                "key_generation": int(members.get("key_generation", 0)),
                "members": len(members.get("members", {}))}
        # The personal vault's key is in the keyset and it has no name; every
        # other vault carries its key wrapped to this member, and its name
        # sealed under that key.
        if view["kind"] != "personal":
            view["name"] = members.get("name", "")
            view["wrapped_key"] = member.get("wrapped_key", "")
            view["key_sig"] = member.get("key_sig", "")
            view["key_signer"] = member.get("key_signer", "")
            view["key_sig_pq"] = member.get("key_sig_pq", "")
        return view

    def me(self, username: str, enrol: bool = False) -> dict:
        """The account as its own devices see it. ``enrol``: only what a
        device needs to open the keyset and hand in the login's public
        key."""
        record = self.account(username)
        vault_id = record["personal_vault"]
        if enrol:
            return {"username": record["username"], "keyset": record["keyset"],
                    "kdf": record["kdf"], "format": self.account_format(record),
                    "personal_vault": vault_id,
                    "login_public": record.get("login_public", "")}
        vaults = []
        for each in [vault_id] + list(record.get("vaults", [])):
            view = self._vault_view(username, each)
            if view is not None:
                vaults.append(view)
        return {"username": record["username"], "public_key": record["public_key"],
                "signing_key": record.get("signing_key", ""),
                "login_public": record.get("login_public", ""),
                **_pq_view(record),
                "can_recover": bool(record.get("recovery_check")),
                "keyset": record["keyset"], "recovery": record["recovery"],
                "recovery_sig": record.get("recovery_sig", ""),
                "kdf": record["kdf"], "personal_vault": vault_id,
                "format": self.account_format(record),
                "vaults": vaults}

    @staticmethod
    def account_format(record) -> int:
        """1 for an account from SecretSpace 3 not converted yet, else 2."""
        return int((record or {}).get("format", FORMAT_OLD) or FORMAT_OLD)

    def vouched(self, username: str, body: dict, here: Identity,
                sets_signing_key: bool = False) -> dict:
        """
        Check that the account's signing key signed the login's public key in
        ``body``, for this server: what it takes to change how the account
        logs in, whatever session asks. Done before the lock, as it takes a
        moment; _take_vouched looks again inside it. ``sets_signing_key``:
        an account that never sent its signing key (not synced since
        SecretSpace 3.0) may send it in the same body.
        """
        claim = Claim(body)
        public = _public_key(body.get("login_public"), "The login's public key")
        given = body.get("signing_key") if sets_signing_key else None
        if given is not None:
            given = _public_key(given, "The signing key")
        self.challenges.check(claim.nonce)
        key = (self.account(username) or {}).get("signing_key", "")
        if key and given and given != key:
            raise V2Error(409, "This account already has a signing key; it "
                               "cannot be replaced.")
        if not key and not given:
            raise V2Error(409, "This account's signing key is not on this "
                               "server yet. Update SecretSpace, then sync "
                               "again.")
        if not claim.signed_by(key or given, "login key", username, public):
            raise V2Error(403, "The account's signature is missing or wrong. "
                               "Nothing was changed.")
        claim.check_server(here)
        return {"login_public": public, "signing_key": key or given,
                "nonce": claim.nonce}

    def _take_vouched(self, record: dict, vouched: dict) -> None:
        """Inside the lock: put what vouched() checked into the account's
        ``record``, not written yet, and use up its one-time number."""
        if record.get("signing_key", "") not in ("", vouched["signing_key"]):
            raise V2Error(409, "This account already has a signing key; it "
                               "cannot be replaced.")
        self.challenges.use(vouched["nonce"])
        record.update({"signing_key": vouched["signing_key"],
                       "login_public": vouched["login_public"]})

    def _session_signed(self, token: str, address: str = "") -> None:
        """This session may do everything now: its device has shown that it
        holds the account's keys."""
        session = self._read_json(self._session_path(token)) if token else None
        if session and session.get("login") == "enrol":
            device = str(session.get("device") or "")
            self._note_login(session["username"], device, address)
            self._write_session(token, session["username"], session["expires"],
                                False, device)

    def set_login_public(self, username: str, vouched: dict,
                         token: str, address: str = "") -> bool:
        """
        The login's public key of an account from before 6.0. Once: another
        one comes only with the password it belongs to (change_keyset), so a
        request from before a password change cannot put the old one back.
        False when it was there already.
        """
        with _lock:
            record = self.account(username)
            had = record.get("login_public", "")
            if had and had != vouched["login_public"]:
                raise V2Error(409, "This account's login was changed on "
                                   "another device. Log in again.")
            self._take_vouched(record, vouched)
            self._write_json(self._account_path(username), record)
            self._session_signed(token, address)
        return not had

    def change_keyset(self, username: str, body: dict, keep_token: str,
                      vouched: dict, address: str = "") -> bool:
        """
        A new master password: the same keys under a new seal, and the Login
        Key and the login's public key (``vouched``) that go with it. Every
        other session of the account ends -- a password is changed when it may
        have leaked.

        It is also how an account from SecretSpace 3 is converted: the same
        keys sealed in the new format. Returns True when this call converted
        the account. A converted account never goes back: a device that
        still sends the old format has an old app.
        """
        login_key = _unb64(body.get("login_key"), "The login key", LOGIN_KEY_LEN)
        kdf = keyset_kdf(body.get("keyset"))
        new_format = keyset_format(body["keyset"])
        with _lock:
            record = self.account(username)
            had = self.account_format(record)
            if new_format < had:
                raise V2Error(409, "This account was converted to the new "
                                   "format on another device. Update "
                                   "SecretSpace on this one.")
            self._take_vouched(record, vouched)
            record.update({"login": hash_login_key(login_key),
                           "keyset": body["keyset"], "kdf": kdf,
                           "format": new_format,
                           "password_changed_at": utc_now()})
            if new_format > had:
                record["converted_at"] = utc_now()
            self._write_json(self._account_path(username), record)
            self._drop_expired_sessions(user_to_end=username,
                                        keep_token=keep_token)
            self._session_signed(keep_token, address)
        return new_format > had

    def set_signing_key(self, username: str, body: dict) -> None:
        """
        The public half of the key an account signs its changes with. Set
        once: an account made before signing existed sends it at its next
        login, and from then on it cannot be swapped -- not even by someone
        holding a session of the account.
        """
        key = _b64(_unb64(body.get("signing_key"), "The signing key", 32))
        with _lock:
            record = self.account(username)
            had = record.get("signing_key", "")
            if had and had != key:
                raise V2Error(409, "This account already has a signing key; "
                                   "it cannot be replaced.")
            if not had:
                record["signing_key"] = key
                self._write_json(self._account_path(username), record)

    def set_pq_keys(self, username: str, body: dict) -> None:
        """
        The account's post-quantum public keys, with the signatures that
        vouch for them. Set once, like the signing key: the same four values
        again change nothing, anything else is refused -- not even someone
        holding a session of the account can swap them. The server does not
        check the signatures; a contact's device does, against the signing
        key it already trusts.
        """
        keys = _pq_keys(body)
        with _lock:
            record = self.account(username)
            had = {field: record.get(field, "") for field in PQ_KEYS}
            if any(had.values()):
                if had != keys:
                    raise V2Error(409, "This account already has post-quantum "
                                       "keys; they cannot be replaced.")
                return
            record.update(keys)
            self._write_json(self._account_path(username), record)

    # -- recovery (phase 5) -----------------------------------------------------
    def set_recovery_proof(self, username: str, body: dict) -> None:
        """
        What lets this account be recovered here with its 12-word phrase.
        An account made before recovery existed sends it once, at its next
        sync; it cannot be replaced afterwards. (It comes from the account's
        own keys, which a new phrase does not change.)
        """
        proof = _unb64(body.get("recovery_proof"), "The recovery proof",
                       RECOVERY_PROOF_LEN)
        with _lock:
            record = self.account(username)
            had = record.get("recovery_check")
            if had and not login_key_matches(proof, had):
                raise V2Error(409, "This account can already be recovered; "
                                   "that cannot be replaced.")
            if not had:
                record["recovery_check"] = hash_login_key(proof)
                self._write_json(self._account_path(username), record)

    def set_recovery_copy(self, username: str, body: dict) -> None:
        """A new 12-word phrase: the keyset under it replaces the old copy,
        so the old phrase opens nothing from now on."""
        keyset_kdf(body.get("recovery"), recovery=True)
        recovery_sig = _recovery_sig(body)
        with _lock:
            record = self.account(username)
            record.update({"recovery": body["recovery"],
                           "recovery_sig": recovery_sig,
                           "recovery_changed_at": utc_now()})
            self._write_json(self._account_path(username), record)

    def recovery_copy(self, username: str) -> dict:
        """
        The account's keyset under its 12-word phrase, for a device that
        recovers the account. Handing it out is safe: it opens only with the
        phrase, 128 random bits. For a name with no account, or a disabled
        one, the copy is made up, the same on every ask, so it does not say
        which names exist (as prelogin). One thing tells: a copy made by
        SecretSpace 3 that never got a new phrase is still in the old format.
        """
        if not valid_username(username):
            raise V2Error(400, "Not a valid username.")
        # Any letter case, as the account's file is found (prelogin's rule).
        record = self._read_json(self._account_path(username))
        if record and not record.get("disabled"):
            return {"username": record["username"], "recovery": record["recovery"]}
        # A disabled account keeps its spelling, as in the pre-login.
        name = record["username"] if record else self._made_up(username)[0]
        key = self._server_key()
        filler, block = b"", 0
        while len(filler) < _RECOVERY_BODY:
            filler += hmac.new(key, b"recovery|%d|" % block +
                               username.lower().encode(), hashlib.sha256).digest()
            block += 1
        header = _KEYSET_MAGIC + bytes([_KEYSET_VERSION, 0]) + \
            bytes(4 + 1 + 1 + 16)
        return {"username": name,
                "recovery": _b64(header + filler[:_RECOVERY_BODY])}

    def recover(self, body: dict, address: str = "",
                here: Identity = PLAIN_HTTP) -> dict:
        """
        A forgotten master password: the device opened the recovery copy
        with the phrase, proves it holds the account's keys (the proof, and a
        signature by the signing key for this server), and sends the same
        keys under a new password (with the Login Key and the login's public
        key that go with it) and under a new phrase. Every session of the
        account ends.
        """
        username = body.get("username")
        if not isinstance(username, str) or not valid_username(username):
            raise V2Error(400, "Not a valid username.")
        proof = _unb64(body.get("recovery_proof"), "The recovery proof",
                       RECOVERY_PROOF_LEN)
        login_key = _unb64(body.get("login_key"), "The login key", LOGIN_KEY_LEN)
        kdf = keyset_kdf(body.get("keyset"))
        keyset_kdf(body.get("recovery"), recovery=True)
        recovery_sig = _recovery_sig(body)
        login_public = _public_key(body.get("login_public"),
                                   "The login's public key")
        claim = Claim(body)
        self.challenges.check(claim.nonce)
        self._count_try(username, address)
        before = self.account(username) or {}
        stored = before.get("recovery_check")
        # Hash and verify even when there is nothing to compare with, as
        # login does.
        ok = login_key_matches(proof, stored or _NOBODY) and stored is not None
        ok = claim.signed_by(before.get("signing_key", ""), "recover", username,
                             f"{login_public} {_text_hash(body['keyset'])} "
                             f"{_text_hash(body['recovery'])}") and ok
        with _lock:
            # As login: what was checked must still be so.
            record = self.account(username) if ok else None
            if not self._unchanged(record, before, "recovery_check",
                                   "signing_key", "login", "login_public") or \
                    record.get("disabled"):
                # One answer for a wrong proof or signature, no such account,
                # a disabled one and one that never sent its proof: anyone
                # can ask.
                raise V2Error(401, "The recovery phrase does not open this "
                                   "account on this server. (If the account "
                                   "has not synced since SecretSpace 3.0, "
                                   "first sync it once from a device that "
                                   "still has it.)")
            try:
                claim.check_server(here)
                self.challenges.use(claim.nonce)
            except V2Error:
                self._try_forgiven(username, address)
                raise
            self._try_worked(username, address)
            new_format = keyset_format(body["keyset"])
            if new_format < self.account_format(record):
                raise V2Error(409, "This account was converted to the new "
                                   "format on another device. Update "
                                   "SecretSpace on this one.")
            record.update({"login": hash_login_key(login_key),
                           "login_public": login_public,
                           "keyset": body["keyset"], "kdf": kdf,
                           "format": new_format,
                           "recovery": body["recovery"],
                           "recovery_sig": recovery_sig,
                           "password_changed_at": utc_now(),
                           "recovered_at": utc_now()})
            self._write_json(self._account_path(username), record)
            self._drop_expired_sessions(user_to_end=username)
        return {"username": username}

    def find_account(self, name: str):
        """An account by name in any letter case (as people type it when they
        share a vault), or None. Disabled accounts are not found."""
        if not isinstance(name, str) or not valid_username(name):
            return None
        record = self._read_json(self._account_path(name))
        if not record or record.get("disabled"):
            return None
        return record

    def public_keys(self, name: str) -> dict:
        """What is needed to share a vault with an account and to check what
        it signed: its public keys, and its name as it spells it."""
        record = self.find_account(name)
        if record is None:
            raise V2Error(404, f"There is no account called “{name}” on this "
                               "server.")
        return {"username": record["username"],
                "public_key": record["public_key"],
                "signing_key": record.get("signing_key", ""),
                **_pq_view(record)}

    # -- vaults -------------------------------------------------------------
    @staticmethod
    def _sealed_name(body: dict) -> str:
        name = body.get("name")
        try:
            size = len(base64.b64decode(name, validate=True))
        except Exception:
            size = 0
        if not isinstance(name, str) or not MIN_SEALED_NAME <= size <= MAX_SEALED_NAME:
            raise V2Error(400, "The vault's name is missing or too long.")
        return name

    def create_vault(self, username: str, body: dict) -> dict:
        """
        A further vault for ``username``, who becomes its owner. The client
        made the vault's id and key; the server gets the key only wrapped to
        the owner's public key, and the name only sealed under the vault key.
        """
        vault_id = body.get("id")
        if not isinstance(vault_id, str) or not VAULT_ID.fullmatch(vault_id):
            raise V2Error(400, "The vault id is not valid.")
        name = self._sealed_name(body)
        wrapped = _wrapped_key(body.get("wrapped_key"), "The vault key")
        key_sig = _key_sig(body.get("key_sig"))
        key_sig_pq = _key_sig_pq(body.get("key_sig_pq"), key_sig)
        with _lock:
            record = self.account(username)
            mine = list(record.get("vaults", []))
            made = sum(1 for each in mine
                       if (self._read_json(self._members_path(each)) or {})
                       .get("created_by") == username)
            if made >= MAX_VAULTS_PER_ACCOUNT or len(mine) >= MAX_VAULTS_LISTED:
                raise V2Error(403, f"An account can have {MAX_VAULTS_PER_ACCOUNT} "
                                   "vaults besides its personal one.")
            if os.path.exists(os.path.join(self.vaults.root, vault_id)):
                raise V2Error(409, "That vault id is already in use.")
            self._write_json(self._members_path(vault_id), {
                "kind": "shared", "created_at": utc_now(),
                "created_by": username, "name": name, "key_generation": 0,
                "members": {username: {"role": "owner", "wrapped_key": wrapped,
                                       "key_sig": key_sig,
                                       "key_sig_pq": key_sig_pq,
                                       "key_signer": username}}})
            record["vaults"] = mine + [vault_id]
            self._write_json(self._account_path(username), record)
        return self._vault_view(username, vault_id)

    def rename_vault(self, username: str, vault_id: str, body: dict) -> dict:
        name = self._sealed_name(body)
        with _lock:
            members = self._read_json(self._members_path(vault_id)) or {}
            if members.get("kind") == "personal":
                raise V2Error(400, "The personal vault has no name to change.")
            members["name"] = name
            self._write_json(self._members_path(vault_id), members)
        return self._vault_view(username, vault_id)

    def delete_vault(self, username: str, vault_id: str) -> None:
        """
        Take a vault away from every member. Its folder is not erased but
        moved to <store>/_v2/deleted/, so whoever runs the server can bring a
        vault back that was deleted by mistake -- and can empty that folder
        when they are sure.
        """
        with _lock:
            members = self._read_json(self._members_path(vault_id)) or {}
            if members.get("kind") == "personal":
                raise V2Error(400, "The personal vault cannot be deleted; it "
                                   "goes with the account.")
            for name in members.get("members", {}):
                record = self.account(name)
                if record and vault_id in record.get("vaults", []):
                    record["vaults"] = [v for v in record["vaults"]
                                        if v != vault_id]
                    self._write_json(self._account_path(name), record)
            graveyard = os.path.join(self.root, "deleted")
            os.makedirs(graveyard, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            os.replace(os.path.join(self.vaults.root, vault_id),
                       os.path.join(graveyard, f"{vault_id}-{stamp}"))
        self.admin_labels.forget([vault_id])

    # -- members ------------------------------------------------------------
    def _shared(self, vault_id: str) -> dict:
        """A vault's members file, for a change to who is in it."""
        members = self._read_json(self._members_path(vault_id)) or {}
        if members.get("kind") == "personal":
            raise V2Error(400, "A personal vault cannot be shared; make "
                               "another vault for that.")
        return members

    @staticmethod
    def _owners(members: dict) -> list:
        return [n for n, m in members.get("members", {}).items()
                if m.get("role") == "owner"]

    def members(self, vault_id: str, caller: str = "") -> dict:
        """
        Who is in a vault -- every member may know. The wrapped keys stay
        out, except that the account that signed a member's copy also gets
        that copy and its signatures back (``signed``): it made them, so
        nothing new is told, and it lets that device add a post-quantum
        signature to the copies it signed before (DESIGN-PQC.md §11).
        """
        members = self._read_json(self._members_path(vault_id)) or {}
        me = (caller or "").lower()

        def line(name, m):
            view = {"username": name, "role": m.get("role", "owner"),
                    "added_by": m.get("added_by", ""),
                    "added_at": m.get("added_at", ""),
                    "format": self.account_format(
                        self._read_json(self._account_path(name))),
                    "wrap": _wrap_kind(m.get("wrapped_key", ""))}
            signer = str(m.get("key_signer", "") or "")
            if me and signer.lower() == me and m.get("key_sig"):
                view["signed"] = {"wrapped_key": m.get("wrapped_key", ""),
                                  "key_sig": m.get("key_sig", ""),
                                  "key_sig_pq": m.get("key_sig_pq", "")}
            return view

        return {"key_generation": int(members.get("key_generation", 0)),
                "format": self.vault_format(members),
                "members": [line(name, m) for name, m in
                            sorted(members.get("members", {}).items(),
                                   key=lambda kv: kv[0].lower())]}

    # -- the format of a vault ------------------------------------------------
    # A vault is converted (format 2) once it has been stored in the new
    # form. That may only happen when every member's account is converted,
    # so nobody is locked out of a vault by someone else's update; and from
    # then on it takes neither an upload in the old form nor a member whose
    # app could not read it.
    @staticmethod
    def vault_format(members: dict) -> int:
        return int((members or {}).get("format", FORMAT_OLD) or FORMAT_OLD)

    def _members_all_converted(self, members: dict) -> bool:
        return all(self.account_format(self._read_json(self._account_path(n)))
                   >= FORMAT_NOW for n in (members or {}).get("members", {}))

    def check_blob(self, raw: bytes, vault_id: str, generation: int = None,
                   staying=None) -> int:
        """check_vault_blob, plus the rules above. Returns the blob's format.
        ``staying``: the members after this call, when it removes some."""
        blob_format = check_vault_blob(raw, vault_id, generation)
        members = self._read_json(self._members_path(vault_id)) or {}
        if blob_format < self.vault_format(members):
            raise V2Error(409, "This vault was converted to the new format. "
                               "Update SecretSpace on this device.")
        if blob_format > self.vault_format(members):
            people = members if staying is None else {
                "members": {n: 1 for n in staying}}
            if not self._members_all_converted(people):
                raise V2Error(409, "Not every member of this vault has "
                                   "updated SecretSpace yet; it stays in the "
                                   "old format until they have.")
        return blob_format

    def note_vault_format(self, vault_id: str, blob_format: int) -> None:
        """Remember that a vault is now stored in the new form."""
        if blob_format < FORMAT_NOW:
            return
        with _lock:
            members = self._read_json(self._members_path(vault_id)) or {}
            if members and self.vault_format(members) < blob_format:
                members["format"] = blob_format
                self._write_json(self._members_path(vault_id), members)

    def put_member(self, actor: str, vault_id: str, name: str, body: dict) -> dict:
        """
        Add an account to a vault, or change a member's role (owners only;
        the caller has checked). A new member comes with the vault key
        wrapped to their public key by the owner's device -- the server never
        holds a key it could hand out itself. Returns {"username", "role",
        "added": bool}.
        """
        role = body.get("role")
        if role not in ROLES:
            raise V2Error(400, "The role must be owner, editor or reader.")
        with _lock:
            members = self._shared(vault_id)
            people = members.setdefault("members", {})
            target = self.find_account(name)
            if target is None:
                raise V2Error(404, f"There is no account called “{name}” on "
                                   "this server.")
            who = target["username"]
            if who in people:
                if people[who].get("role") == "owner" and role != "owner" \
                        and self._owners(members) == [who]:
                    raise V2Error(409, "A vault needs at least one owner.")
                people[who]["role"] = role
                self._write_json(self._members_path(vault_id), members)
                return {"username": who, "role": role, "added": False}
            if not target.get("mlkem_public"):
                # 5.0: a vault key goes only to an account it can be wrapped
                # to post-quantum. Older accounts publish theirs at their
                # first 5.0 sync (PUT /v2/me/pq-keys).
                raise V2Error(409, f"“{who}” has to update SecretSpace to 5.0 "
                                   "and sync once before a vault can be "
                                   "shared with them.")
            wrapped = _wrapped_key(body.get("wrapped_key"), "The vault key")
            key_sig = _key_sig(body.get("key_sig"))
            key_sig_pq = _key_sig_pq(body.get("key_sig_pq"), key_sig)
            if self.vault_format(members) > self.account_format(target):
                raise V2Error(409, f"“{who}” has to update SecretSpace and "
                                   "unlock their account once before they "
                                   "can join this vault.")
            if len(people) >= MAX_MEMBERS_PER_VAULT:
                raise V2Error(403, f"A vault can have {MAX_MEMBERS_PER_VAULT} "
                                   "members.")
            listed = list(target.get("vaults", []))
            if len(listed) >= MAX_VAULTS_LISTED:
                raise V2Error(409, f"“{who}” is in too many vaults already.")
            people[who] = {"role": role, "wrapped_key": wrapped,
                           "key_sig": key_sig, "key_sig_pq": key_sig_pq,
                           "key_signer": actor,
                           "added_by": actor, "added_at": utc_now()}
            self._write_json(self._members_path(vault_id), members)
            target["vaults"] = listed + [vault_id]
            self._write_json(self._account_path(who), target)
            return {"username": who, "role": role, "added": True}

    def _unlist(self, name: str, vault_id: str) -> None:
        record = self.account(name)
        if record and vault_id in record.get("vaults", []):
            record["vaults"] = [v for v in record["vaults"] if v != vault_id]
            self._write_json(self._account_path(name), record)

    def leave_vault(self, username: str, vault_id: str) -> None:
        """A member takes themself out of a vault. (An owner removes someone
        else with :meth:`rotate`, which changes the key in the same step.)"""
        with _lock:
            members = self._shared(vault_id)
            people = members.get("members", {})
            if self._owners(members) == [username]:
                raise V2Error(409, "You are this vault's only owner: make "
                                   "someone else an owner first, or delete "
                                   "the vault.")
            people.pop(username, None)
            self._write_json(self._members_path(vault_id), members)
            self._unlist(username, vault_id)

    def rotate(self, actor: str, vault_id: str, body: dict) -> dict:
        """
        Give a vault a new key, optionally removing members in the same step
        (owners only; the caller has checked). The owner's device made the
        key; what arrives is the vault re-encrypted under it, its name sealed
        again, and the key wrapped to every member who stays. It all changes
        together or not at all:

        - ``generation`` must be the next one;
        - ``wrapped_keys`` must name exactly the members who stay;
        - ``blob`` must be this vault at that generation, made against the
          revision the server holds (``revision``), or absent while the
          vault has never been uploaded.

        Earlier revisions are dropped: they are under the old key, which the
        removed members still have.
        """
        with _lock:
            members = self._shared(vault_id)
            people = members.get("members", {})
            generation = int(members.get("key_generation", 0)) + 1
            if body.get("generation") != generation:
                raise V2Error(409, "The vault's key was changed in the "
                                   "meantime. Sync, then try again.")
            removed = body.get("remove") or []
            if not isinstance(removed, list) or actor in removed or \
                    any(name not in people for name in removed):
                raise V2Error(400, "The members to remove are not valid.")
            staying = [name for name in people if name not in removed]
            wrapped = body.get("wrapped_keys")
            if not isinstance(wrapped, dict) or sorted(wrapped) != sorted(staying):
                raise V2Error(409, "The members of this vault changed in the "
                                   "meantime. Sync, then try again.")
            clean = {name: _wrapped_key(wrapped[name], "A vault key")
                     for name in staying}
            sigs = body.get("key_sigs") or {}
            if not isinstance(sigs, dict) or \
                    (sigs and sorted(sigs) != sorted(staying)):
                raise V2Error(400, "The keys' signatures do not match the "
                                   "members who stay.")
            sigs = {name: _key_sig(sigs.get(name)) for name in staying}
            sigs_pq = body.get("key_sigs_pq") or {}
            if not isinstance(sigs_pq, dict) or sorted(sigs_pq) != sorted(staying):
                raise V2Error(400, "The keys' post-quantum signatures do not "
                                   "match the members who stay.")
            sigs_pq = {name: _key_sig_pq(sigs_pq.get(name), sigs[name])
                       for name in staying}
            name = self._sealed_name(body)

            current = int(self.vaults.meta(vault_id)["revision"])
            blob = body.get("blob")
            if blob is None:
                if current != 0:
                    raise V2Error(400, "The vault under its new key is missing.")
            else:
                if body.get("revision") != current:
                    raise V2Error(409, f"Vault has moved on: server is at "
                                       f"revision {current}. Sync, then try "
                                       "again.")
                try:
                    raw = base64.b64decode(str(blob).encode("ascii"), validate=True)
                except Exception:
                    raise V2Error(400, "Blob is not valid base64.") from None
                blob_format = self.check_blob(raw, vault_id, generation,
                                              staying=staying)
                self.vaults.write(vault_id, str(blob).encode("ascii"),
                                  generation, drop_history=True)
                if blob_format > self.vault_format(members):
                    members["format"] = blob_format

            for gone in removed:
                del people[gone]
            for each in staying:
                people[each]["wrapped_key"] = clean[each]
                people[each]["key_sig"] = sigs[each]
                # Never an old ML-DSA signature beside a new key.
                people[each]["key_sig_pq"] = sigs_pq[each]
                people[each]["key_signer"] = actor
            members["key_generation"] = generation
            members["name"] = name
            self._write_json(self._members_path(vault_id), members)
            for gone in removed:
                self._unlist(gone, vault_id)
        return self._vault_view(actor, vault_id)

    def set_key_sig(self, username: str, vault_id: str, body: dict) -> None:
        """
        A member vouches for the wrapped key it already holds, for a vault
        made before keys were signed -- so its other devices will accept
        that key. Only while that key has no signature: one made by an
        owner is never replaced.
        """
        sig = _key_sig(body.get("key_sig"))
        if not sig:
            raise V2Error(400, "The key's signature is missing.")
        sig_pq = _key_sig_pq(body.get("key_sig_pq"), sig)
        with _lock:
            members = self._shared(vault_id)
            entry = members.get("members", {}).get(username)
            if entry.get("key_sig"):
                raise V2Error(409, "This key is signed already.")
            entry["key_sig"], entry["key_signer"] = sig, username
            entry["key_sig_pq"] = sig_pq
            self._write_json(self._members_path(vault_id), members)

    def set_key_sig_pq(self, username: str, vault_id: str, body: dict) -> None:
        """
        The post-quantum signature for a wrapped key that has only its
        classic one (post-quantum step 2a, back-fill): only from the account
        that signed that key (its ``key_signer``), and only once -- the same
        signature again is fine, a different one is refused. The server
        cannot check it; a device that cannot verify it refuses the key.
        """
        name = body.get("member")
        if not isinstance(name, str) or not name:
            raise V2Error(400, "The member is missing.")
        sig_pq = body.get("key_sig_pq")
        if sig_pq is None or sig_pq == "":
            raise V2Error(400, "The key's post-quantum signature is missing.")
        sig_pq = _b64(_unb64(sig_pq, "The key's post-quantum signature",
                             KEY_SIG_PQ_LEN))
        with _lock:
            members = self._shared(vault_id)
            people = members.get("members", {})
            found = [n for n in people if n.lower() == name.lower()]
            if not found:
                raise V2Error(404, "That account is not a member of this "
                                   "vault.")
            entry = people[found[0]]
            if entry.get("key_signer") != username:
                raise V2Error(403, "Only the account that signed this key can "
                                   "add its post-quantum signature.")
            if not entry.get("key_sig"):
                raise V2Error(409, "This key has no signature to stand "
                                   "beside.")
            if entry.get("key_sig_pq"):
                if entry["key_sig_pq"] == sig_pq:
                    return
                raise V2Error(409, "This key has a post-quantum signature "
                                   "already.")
            entry["key_sig_pq"] = sig_pq
            self._write_json(self._members_path(vault_id), members)

    def key_generation(self, vault_id: str) -> int:
        members = self._read_json(self._members_path(vault_id)) or {}
        return int(members.get("key_generation", 0))

    # -- the server admin web page (DESIGN-ADMIN-WEB.md) ------------------------
    @property
    def admin_users(self) -> "AdminUsers":
        """The web admins (<store>/_v2/admin_web.json)."""
        return AdminUsers(self.root)

    @property
    def admin_labels(self) -> "AdminLabels":
        """The admins' labels for vaults (<store>/_v2/admin_labels.json)."""
        return AdminLabels(self.root, self.vaults.root)

    def signup(self):
        """The sign-up code an admin set: {"open", "code"}, or None when none
        was set (then the server's token is the code)."""
        try:
            data = self._read_json(os.path.join(self.root, SIGNUP_FILE))
        except (OSError, ValueError):
            data = None
        if not isinstance(data, dict):
            return None
        code = data.get("code") if isinstance(data.get("code"), str) else ""
        return {"open": bool(data.get("open")) and len(code) >= 16, "code": code}

    def new_signup_code(self) -> str:
        code = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("=")
        with _lock:
            self._write_json(os.path.join(self.root, SIGNUP_FILE),
                             {"open": True, "code": code, "set_at": utc_now()})
        return code

    def close_signup(self) -> None:
        with _lock:
            self._write_json(os.path.join(self.root, SIGNUP_FILE),
                             {"open": False, "code": "", "set_at": utc_now()})

    def usernames(self) -> list:
        folder = os.path.join(self.root, "accounts")
        try:
            files = sorted(os.listdir(folder))
        except OSError:
            return []
        names = []
        for name in files:
            if not name.endswith(".json"):
                continue
            try:
                record = self._read_json(os.path.join(folder, name)) or {}
            except (OSError, ValueError):
                continue
            if isinstance(record, dict) and valid_username(record.get("username", "")):
                names.append(record["username"])
        return sorted(names, key=str.lower)

    def _vault_bytes(self, vault_id: str) -> int:
        total = 0
        for folder, _, files in os.walk(os.path.join(self.vaults.root, vault_id)):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(folder, name))
                except OSError:
                    pass
        return total

    def _last_login_lines(self, event: str) -> dict:
        """name -> the newest log line of ``event`` by it ({"at",
        "address", ...})."""
        found = {}
        for line in self.login_log(ADMIN_LOG_LINES * 10)[::-1]:
            if line.get("event") == event:
                found[str(line.get("by", ""))] = line
        return found

    def _last_logins(self, event: str = "login") -> dict:
        """name -> when it last logged in, from the log of logins (``event``
        "admin_login" for the web admins)."""
        found = {}
        for path in (self._audit_path() + ".1", self._audit_path()):
            try:
                with self._audit_lock, open(path, encoding="utf-8") as f:
                    for text in f:
                        try:
                            line = json.loads(text)
                        except ValueError:
                            continue
                        if isinstance(line, dict) and line.get("event") == event:
                            found[line.get("by", "")] = line.get("at", "")
            except OSError:
                pass
        return found

    def admin_accounts(self) -> list:
        logins = self._last_logins()
        out = []
        for name in self.usernames():
            record = self.account(name) or {}
            vaults = [record.get("personal_vault")] + list(record.get("vaults", []))
            vaults = [v for v in vaults if v and VAULT_ID.fullmatch(v)]
            out.append({"username": name, "created_at": record.get("created_at", ""),
                        "last_login": logins.get(name, ""),
                        "vaults": len(vaults),
                        "bytes": sum(self._vault_bytes(v) for v in vaults),
                        "disabled": bool(record.get("disabled")),
                        "pq_keys": bool(record.get("mlkem_public"))})
        return out

    def admin_vaults(self) -> list:
        """Every vault as the admin page shows it: what the server itself
        knows. A vault's name is sealed under its key, so it is not here."""
        try:
            ids = sorted(n for n in os.listdir(self.vaults.root) if VAULT_ID.fullmatch(n))
        except OSError:
            return []
        out = []
        for vault_id in ids:
            try:
                members = self._read_json(self._members_path(vault_id)) or {}
            except (OSError, ValueError):
                members = {}
            people = members.get("members", {}) if isinstance(members, dict) else {}
            kind = members.get("kind", "personal")
            rows = [{"username": n, "role": m.get("role", "owner"),
                     "wrap": _wrap_kind(m.get("wrapped_key", ""))}
                    for n, m in sorted(people.items(), key=lambda kv: kv[0].lower())]
            if kind == "personal":
                pq = "personal"          # its key is in the account's keyset
            else:
                pq = "yes" if rows and all(r["wrap"] == "pq" for r in rows) else "no"
            meta = self.vaults.meta(vault_id)
            out.append({"id": vault_id, "kind": kind,
                        "owners": [r["username"] for r in rows if r["role"] == "owner"],
                        "members": rows,
                        "key_generation": int(members.get("key_generation", 0) or 0),
                        "post_quantum": pq, "bytes": self._vault_bytes(vault_id),
                        "revision": meta["revision"],
                        "updated_at": meta.get("updated_at", "")})
        return out

    def admin_remove_member(self, vault_id: str, name: str) -> None:
        """
        The admin takes an account out of a shared vault, as deleting the
        account does: it no longer gets the vault, and its place and its
        wrapped key go. The key is not changed (the server cannot): an owner
        gives the vault a new key from a device afterwards.
        """
        if not isinstance(vault_id, str) or not VAULT_ID.fullmatch(vault_id):
            raise V2Error(404, "There is no such vault.")
        with _lock:
            members = self._read_json(self._members_path(vault_id))
            if not members:
                raise V2Error(404, "There is no such vault.")
            if members.get("kind") == "personal":
                raise V2Error(400, "A personal vault has one member, its "
                                   "account: it goes when the account is "
                                   "deleted.")
            people = members.get("members", {})
            if name not in people:
                raise V2Error(404, f"{name} is not a member of this vault.")
            if len(people) == 1:
                raise V2Error(409, f"{name} is the only member of this vault: "
                                   "delete the vault instead.")
            if self._owners(members) == [name]:
                raise V2Error(409, f"{name} is the only owner of this vault. "
                                   "Make another member an owner first (on a "
                                   "device), or delete the vault.")
            del people[name]
            self._write_json(self._members_path(vault_id), members)
            self._unlist(name, vault_id)

    def admin_delete_vault(self, vault_id: str) -> None:
        """The admin deletes a shared vault (kept in _v2/deleted)."""
        if not isinstance(vault_id, str) or not VAULT_ID.fullmatch(vault_id) or \
                not os.path.isdir(os.path.join(self.vaults.root, vault_id)):
            raise V2Error(404, "There is no such vault.")
        self.delete_vault("", vault_id)

    def store_bytes(self) -> int:
        """The size of the whole store (<store>), in bytes."""
        total = 0
        for folder, _, files in os.walk(os.path.dirname(self.root)):
            for name in files:
                try:
                    total += os.path.getsize(os.path.join(folder, name))
                except OSError:
                    pass
        return total

    def set_disabled(self, name: str, disabled: bool) -> None:
        """An admin turns an account off (or on again); its sessions end."""
        with _lock:
            record = self.account(name)
            if record is None:
                raise V2Error(404, "There is no such account.")
            record["disabled"] = bool(disabled)
            self._write_json(self._account_path(name), record)
            if disabled:
                self._drop_expired_sessions(user_to_end=name)

    def delete_account(self, name: str) -> dict:
        """
        An admin deletes an account: its personal vault, its sessions, its
        list of devices, and its place in every shared vault. A vault it was
        the only member of goes (moved to <store>/_v2/deleted, as a deleted
        vault is). Refused while it is the only owner of a vault that has
        other members.
        """
        with _lock:
            record = self.account(name)
            if record is None:
                raise V2Error(404, "There is no such account.")
            shared = [v for v in record.get("vaults", []) if VAULT_ID.fullmatch(v or "")]
            alone, blocked = [], []
            for vault_id in shared:
                members = self._read_json(self._members_path(vault_id)) or {}
                people = members.get("members", {})
                if name not in people:
                    continue
                if len(people) == 1:
                    alone.append(vault_id)
                elif self._owners(members) == [name]:
                    blocked.append(vault_id)
            if blocked:
                raise V2Error(409, f"{name} is the only owner of "
                                   f"{len(blocked)} shared vault(s) with other "
                                   "members. Make one of those members an "
                                   "owner first (Members, on a device of "
                                   f"{name}), then delete the account.")
            for vault_id in shared:
                if vault_id in alone:
                    continue
                members = self._read_json(self._members_path(vault_id)) or {}
                if members.get("members", {}).pop(name, None) is not None:
                    self._write_json(self._members_path(vault_id), members)
            gone = [record.get("personal_vault")] + alone
            graveyard = os.path.join(self.root, "deleted")
            os.makedirs(graveyard, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            for vault_id in gone:
                if vault_id and VAULT_ID.fullmatch(vault_id) and \
                        os.path.isdir(os.path.join(self.vaults.root, vault_id)):
                    os.replace(os.path.join(self.vaults.root, vault_id),
                               os.path.join(graveyard, f"{vault_id}-{stamp}"))
            # Before the account's file: a new account of that name must not
            # find this one's devices.
            if os.path.exists(self._devices_path(name)):
                os.replace(self._devices_path(name), os.path.join(
                    graveyard, f"devices-{name.lower()}-{stamp}.json"))
            os.replace(self._account_path(name),
                       os.path.join(graveyard, f"account-{name.lower()}-{stamp}.json"))
            self._drop_expired_sessions(user_to_end=name)
        self.admin_labels.forget([v for v in gone if v])
        return {"vaults_deleted": len([v for v in gone if v]),
                "vaults_left": len(shared) - len(alone)}

    def vault_count(self) -> int:
        try:
            return len([n for n in os.listdir(self.vaults.root) if VAULT_ID.fullmatch(n)])
        except OSError:
            return 0

    def login_log(self, limit: int) -> list:
        """The newest lines of the log of logins (with admin actions) and of
        the failed tries, newest first. When there are more than ``limit``,
        each kind has at least half of it: a flood of failed tries leaves the
        logins in sight."""
        done = self._login_lines(self._audit_path())[-limit:]
        failed = self._login_lines(self._attempts_path())[-limit:]
        failed = failed[-max(limit - len(done), limit // 2, 1):]
        done = done[-max(limit - len(failed), 0):] \
            if limit > len(failed) else []
        # Both are in the order they were written; sorted() keeps it within
        # one second.
        return sorted(done + failed,
                      key=lambda line: str(line.get("at", "")))[::-1]

    def _login_lines(self, path: str) -> list:
        """Every line of a log and its .1, oldest first."""
        lines = []
        for path in (path + ".1", path):
            try:
                with self._audit_lock, open(path, encoding="utf-8") as f:
                    for text in f:
                        try:
                            line = json.loads(text)
                        except ValueError:
                            continue
                        if isinstance(line, dict):
                            lines.append(line)
            except OSError:
                pass
        return lines

    def role(self, username: str, vault_id: str):
        """This user's role in the vault, or None (also for no such vault)."""
        if not VAULT_ID.fullmatch(vault_id or ""):
            return None
        members = self._read_json(self._members_path(vault_id)) or {}
        member = members.get("members", {}).get(username)
        return member.get("role") if member else None


def check_vault_blob(raw: bytes, vault_id: str, generation: int = None) -> int:
    """A v2 vault blob must be a SecretSpace vault and name the vault it is
    stored as, so a confused client cannot put one vault's file in another's
    place. With ``generation`` it must also say it is under the vault's
    current key: a device that missed a key change must sync before it
    uploads, or it would put back a copy that the removed members can read.
    Returns the blob's format (1 = from SecretSpace 3, 2 = the current one)."""
    if raw[:4] not in (_VAULT_MAGIC, LEGACY_VAULT_MAGIC) or \
            len(raw) < 4 + 1 + 16 + 4 + 12 + 16:
        raise V2Error(400, "That is not a SecretSpace vault.")
    if raw[5:21] != bytes.fromhex(vault_id):
        raise V2Error(400, "That vault file belongs to another vault.")
    if generation is not None and \
            int.from_bytes(raw[21:25], "big") != generation:
        raise V2Error(409, "This vault's key was changed on another device. "
                           "Sync again to get the new key.")
    return FORMAT_NOW if raw[:4] == _VAULT_MAGIC else FORMAT_OLD


#: Keep-alive (5.1.7). How long a connection may wait, idle, for its next
#: request (and a new one for its first) before the server closes it, so an
#: app that keeps its connection open between requests never holds a thread
#: for longer than this once it stops talking.
KEEPALIVE_IDLE_SECONDS = 30

#: Once a request has begun (5.4.0): how long its first line and headers may
#: take in all, and how long a client may send nothing in the middle of it.
HEADER_SECONDS = 15
STALL_SECONDS = 30
#: A body, and an answer, may take this long, plus one second for every
#: MIN_BYTES_PER_SECOND that did move. So a large vault over a slow line gets
#: the time it needs, and a client that only holds the connection does not.
TRANSFER_SECONDS = 30
MIN_BYTES_PER_SECOND = 4096
#: How long a body nobody asked for is read away before the answer.
UNREAD_BODY_SECONDS = 10
#: The largest body of a call that needs no login (a sign-up is about 12 KB).
OPEN_BODY_MAX = 64 * 1024

#: Connections a listener has at once, in all and from one address
#: (counted_address; this machine itself has only the first limit, as a
#: reverse proxy here is everyone). More are closed at once. The sync port
#: and the admin page count apart, so one cannot use up the other.
MAX_CONNECTIONS = 512
MAX_CONNECTIONS_PER_ADDRESS = 64
ADMIN_MAX_CONNECTIONS = 64
ADMIN_MAX_CONNECTIONS_PER_ADDRESS = 32

#: At most this many connections are kept open between requests at once.
#: Beyond it every answer says "Connection: close" and the connection ends
#: after that one request, as before 5.1.7, so one client opening many
#: connections cannot keep many threads waiting. Each thread waits at most
#: KEEPALIVE_IDLE_SECONDS.
MAX_KEEPALIVE_CONNECTIONS = 64

#: A request body the server answered without reading (a refusal before the
#: body was needed) is read away before the answer when it is at most this
#: big, so the connection stays usable; a larger one ends the connection.
KEEPALIVE_DRAIN_BYTES = 64 * 1024


def accounts_of(sync) -> AccountStore:
    """The sync server's AccountStore, made on first use from its store, so
    a server set up in code (the tests, the clients' test copies) gets v2
    without extra wiring."""
    with _lock:             # one only: it remembers the numbers used
        found = getattr(sync, "accounts", None)
        if found is None:
            found = sync.accounts = AccountStore(
                sync.store.root, getattr(sync, "log_addresses", "full"),
                getattr(sync, "log_days", 0))
    return found


#: All that a session may do which was opened with the Login Key alone, by an
#: account from before 6.0 (AccountStore.login): (method, the parts of the
#: path after /v2/). Any other call is refused, in one place (_v2_route), so
#: a new one is as well until it is written here. (GET /v2/challenge, which
#: such a device needs too, takes no session.)
ENROL_ROUTES = frozenset({("GET", "me"), ("PUT", "me", "keyset"),
                          ("PUT", "me", "login-key"), ("POST", "logout")})


class _TimedReader(io.RawIOBase):
    """What a client sends, read against two clocks: ``allow`` says how long
    the whole of the next part may take, and STALL_SECONDS how long it may
    send nothing. A timeout ends the connection."""

    def __init__(self, connection):
        super().__init__()
        self.connection = connection
        self.allow(STALL_SECONDS)

    def allow(self, seconds: float, rate: float = 0, stall: float = None) -> None:
        """From now: ``seconds`` in all, and with ``rate`` one more for every
        ``rate`` bytes that arrive."""
        self.ends = time.monotonic() + seconds
        self.rate = rate
        self.stall = STALL_SECONDS if stall is None else stall

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        left = self.ends - time.monotonic()
        if left <= 0:
            raise socket.timeout("timed out")
        self.connection.settimeout(min(left, self.stall))
        got = self.connection.recv_into(buffer)
        if self.rate:
            self.ends += got / self.rate
        return got


class TimedHandler(BaseHTTPRequestHandler):
    """What the sync port and the admin page share: no part of a request or
    of its answer can take for ever, and the log holds no line that a client
    made up."""

    idle_seconds = KEEPALIVE_IDLE_SECONDS

    def setup(self):
        super().setup()
        self.rfile.close()              # the socket stays open
        self._reader = _TimedReader(self.connection)
        self.rfile = io.BufferedReader(self._reader)

    def handle_one_request(self):
        # The wait for the first byte is the idle wait, and its end is not an
        # error. From then on the headers are timed.
        self._reader.allow(self.idle_seconds, stall=self.idle_seconds)
        try:
            begun = self.rfile.peek(1)
        except OSError:
            begun = b""
        if not begun:
            self.close_connection = True
            return
        self._reader.allow(HEADER_SECONDS)
        super().handle_one_request()

    def _read_timed(self, length: int) -> bytes:
        """``length`` bytes of the body, or fewer when the client ended."""
        self._reader.allow(TRANSFER_SECONDS, MIN_BYTES_PER_SECOND)
        return self.rfile.read(length)

    def _write_timed(self, body: bytes) -> None:
        self.connection.settimeout(
            TRANSFER_SECONDS + len(body) / MIN_BYTES_PER_SECOND)
        self.wfile.write(body)

    def flush_headers(self):
        self.connection.settimeout(TRANSFER_SECONDS)
        super().flush_headers()

    def log_error(self, fmt, *args):
        """As the access line: a refused request is quoted in it too."""
        self.log_message("%s", (fmt % args)[:LOG_REQUEST_MAX]
                         .replace('"', "\\x22"))

    def log_request(self, code="-", size="-"):
        """The standard access line, with the query string cut out."""
        if isinstance(code, HTTPStatus):
            code = code.value
        self.log_message('"%s" %s %s', logged_request(self.requestline),
                         str(code), str(size))


class Handler(TimedHandler):
    server_version = "SecretSpaceSync/2"

    # HTTP/1.1 (5.1.7): a connection carries many requests, so a sync is one
    # TLS handshake rather than one per request. Every answer has a
    # Content-Length (_send; send_error closes the connection), every
    # request body is read or the connection closed (end_headers), an idle
    # connection ends after KEEPALIVE_IDLE_SECONDS, and "Connection: close"
    # from a client is honoured. An app that does not reuse connections
    # (5.0/5.1) works as before: it closes after each answer.
    protocol_version = "HTTP/1.1"

    # -- keep-alive -----------------------------------------------------------
    def handle_one_request(self):
        self._body_left = 0
        self._said_close = False
        super().handle_one_request()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        if self.headers.get("Transfer-Encoding"):
            # Never sent by a SecretSpace app: no body length to go by, so
            # the connection cannot carry another request after this one.
            self.close_connection = True
        try:
            self._body_left = max(0, int(self.headers.get("Content-Length", 0)))
        except ValueError:
            self._body_left = 0
            self.close_connection = True
        if getattr(self.server, "open_connections", 0) >                 MAX_KEEPALIVE_CONNECTIONS:
            self.close_connection = True
        if self._is_2x():
            # Here and not in each do_...: one answer for every method, given
            # before the token, the app's version or the store is looked at,
            # so it says nothing about any of them.
            self._error(410, GONE_2X)
            return False                # answered; the connection carries on
        return True

    def _is_2x(self) -> bool:
        """A route of SecretSpace 2.x: /vault and everything under it."""
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        return parts[:1] == ["vault"]

    def _read_exact(self, length: int) -> bytes:
        """The request body (``length`` bytes); counted, so end_headers knows
        whether any of it is left unread."""
        data = self._read_timed(length)
        self._body_left = max(0, getattr(self, "_body_left", 0) - len(data))
        return data

    def send_header(self, keyword, value):
        if keyword.lower() == "connection" and value.lower() == "close":
            self._said_close = True
        super().send_header(keyword, value)

    def end_headers(self):
        left = getattr(self, "_body_left", 0)
        if left and not self.close_connection:
            # Answered without reading the body: read it away now (a small
            # one), or end the connection after this answer -- left in the
            # stream it would be taken for the next request.
            if left <= KEEPALIVE_DRAIN_BYTES:
                self._reader.allow(UNREAD_BODY_SECONDS)
                try:
                    self._body_left -= len(self.rfile.read(left))
                except OSError:
                    pass
            if self._body_left:
                self.close_connection = True
        if self.close_connection and not getattr(self, "_said_close", False)                 and self.request_version == "HTTP/1.1":
            self.send_header("Connection", "close")
        super().end_headers()

    # -- plumbing ---------------------------------------------------------
    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self._write_timed(body)

    def _error(self, status: int, message: str) -> None:
        self._send(status, {"error": message})

    def address_string(self) -> str:
        """The client's address as the log may hold it."""
        return logged_address(self.client_address[0], getattr(
            self.server, "log_addresses", "full")) or "-"

    def log_message(self, fmt, *args):
        """
        Access log without the query string, and never a body.

        Paths carry usernames, which is as much as this log should ever know.
        Flushed per line: under systemd stderr is a pipe, and before Python
        3.9 a pipe is block-buffered, so the journal would lag behind.
        """
        line = "%s - %s" % (self.address_string(), log_safe(fmt % args))
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
        recent = getattr(self.server, "recent_log", None)
        if recent is not None:
            recent.append(utc_now() + " " + line)

    def _has_token(self) -> bool:
        """The server's token, the sign-up code until an admin sets one."""
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        # Constant-time: a timing oracle on the token would let it be guessed
        # byte by byte by anyone who can reach the port.
        return hmac.compare_digest(header[len(prefix):].encode("utf-8"),
                                   self.server.token.encode("utf-8"))

    def _refused(self) -> bool:
        """Answer an app that is too old (426), before anything else."""
        why = refused_client(self.headers.get(HEADER_CLIENT))
        if why:
            self._error(426, why)
        return bool(why)

    # -- routes -----------------------------------------------------------
    def do_GET(self):
        if self.path.split("?")[0] == "/health":
            # "api" lost its 1 (the 2.x routes) in 5.1.9.
            # "features" lets a 3.0 client say "this server is too old for
            # that" instead of failing half-way: "vaults" = several vaults
            # per account (2.0.0-alpha.2).
            # "sharing" = members, roles, key change and the audit log
            # (2.0.0-alpha.3). "recovery" = an account recovered with its
            # 12-word phrase (2.0.0-alpha.4). "signed-keys" = a signature is
            # kept with every wrapped vault key (2.0.0-alpha.5). "format-2" =
            # accounts and vaults in the format SecretSpace 4 writes (2.1.0).
            # "admin" = the server admin API (Linux 2.5.0 / Windows 2.4.0);
            # from 5.1.0 it only answers 410 with the address of the admin
            # web page, and stays listed so that a 5.0 app's Server admin
            # button still asks and shows that answer. "admin-web" = the
            # admin web page (5.1.0).
            # "pq1" = post-quantum account keys (PUT /v2/me/pq-keys) and
            # post-quantum wrapped vault keys (Linux 2.6.0 / Windows 2.5.0).
            # "pq2" = an ML-DSA signature beside each vault key's Ed25519 one
            # (key_sig_pq, POST .../key-sig-pq) (Linux 2.7.0 / Windows 2.6.0).
            # "pq-only" = SecretSpace 5.0: only hybrid wrapped keys, each with
            # its ML-DSA signature, sign-up with post-quantum keys, sharing
            # only with accounts that have them, apps 5.0.0 or newer (5.0.0).
            # "login-sig" = a login, a new password and a recovery carry a
            # signature for this server (GET /v2/challenge, PUT
            # /v2/me/login-key), apps 6.0.0 or newer (6.0.0).
            # "devices" = an account's list of devices, and removing one
            # (``device`` at login, /v2/me/devices, /v2/device-status) (6.1.0).
            # "admin_port" (not a feature: a field) = the port the admin web
            # page runs on, 0 when it is off or could not start (5.1.6). An
            # app links to https://<host>[:port]/admin from it, without
            # ":port" for 443, and assumes 443 when the field is missing.
            return self._send(200, {"ok": True, "service": SERVICE_NAME,
                                    "version": SERVER_VERSION,
                                    "min_client": MIN_CLIENT,
                                    "api": [2],
                                    "features": ["vaults", "sharing",
                                                 "recovery", "signed-keys",
                                                 "format-2", "admin", "pq1",
                                                 "pq2", "pq-only",
                                                 "admin-web", "login-sig",
                                                 "devices"],
                                    "admin_port": int(getattr(
                                        self.server, "admin_port", 0) or 0)})
        if self._refused():
            return None
        if self._is_v2():
            return self._v2("GET")
        return self._error(404, "No such endpoint.")

    def do_PUT(self):
        if self._refused():
            return None
        if self._is_v2():
            return self._v2("PUT")
        return self._error(404, "No such endpoint.")

    def do_POST(self):
        if self._refused():
            return None
        if self._is_v2():
            return self._v2("POST")
        # Only /v2/ takes POST and DELETE.
        self.send_error(501, "Unsupported method ('POST')")

    def do_DELETE(self):
        if self._refused():
            return None
        if self._is_v2():
            return self._v2("DELETE")
        self.send_error(501, "Unsupported method ('DELETE')")

    # -- one blob -------------------------------------------------------------
    def _send_blob(self, store, name, tail):
        with _lock:                     # the blob its metadata is about
            meta = store.meta(name)
            if tail == "meta" or not store.exists(name):
                blob = None
            else:
                try:
                    blob = store.read(name)
                except OSError as e:
                    raise V2Error(500, "Could not read the stored vault: "
                                       f"{e}") from None
        if tail == "meta":
            return self._send(200, meta)
        if blob is None:
            # Not an error: it is how a client learns it is the first to push.
            return self._send(200, {**meta, "blob": None})
        return self._send(200, {**meta, "blob": blob.decode("ascii")})

    def _read_body(self, limit: int = MAX_BODY) -> dict:
        """The request's JSON body, or V2Error."""
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            raise V2Error(400, "Bad Content-Length.") from None
        if length <= 0:
            raise V2Error(400, "Empty body.")
        if length > limit:
            raise V2Error(413, "That is far larger than a vault."
                          if limit == MAX_BODY else
                          "That is far larger than this call needs.")
        # Outside the try: a client that is too slow gets no answer.
        data = self._read_exact(length)
        try:
            payload = json.loads(data.decode("utf-8"))
        except Exception:
            raise V2Error(400, "Body must be JSON.") from None
        if not isinstance(payload, dict):
            raise V2Error(400, "Body must be a JSON object.")
        return payload

    def _change(self, token: str, username: str, act, vault=None):
        """
        Carry out a change and send its answer. The request was allowed when
        it arrived, but its body may have come much later (a client can hold
        it back), so everything it was allowed for is looked at again here,
        in the same lock as the change itself: the session, and with
        ``vault`` (still_member's arguments after the user) the place in the
        vault. ``act()`` returns (status, payload), sent once the lock is
        free, so a slow client keeps nobody waiting.
        """
        with _lock:
            self.accounts.still_allowed(token, username)
            if vault is not None:
                self.accounts.still_member(username, *vault)
            status, payload = act()
        return self._send(status, payload)

    def _upload(self, token, username, vault_id, address):
        """PUT /v2/vaults/<id>: a new revision of the vault's blob."""
        store, accounts = self.accounts.vaults, self.accounts
        payload = self._read_body()
        try:
            blob = payload["blob"].encode("ascii")
        except Exception:
            raise V2Error(400, "Body must be JSON: {\"blob\": \"<base64>\"}"
                          ) from None

        # A light sanity check. The server cannot validate a vault it cannot
        # decrypt, but it can refuse something that is plainly not one, so a
        # confused client cannot replace a good vault with garbage.
        try:
            raw = base64.b64decode(blob, validate=True)
        except Exception:
            raise V2Error(400, "Blob is not valid base64.") from None
        if len(raw) < MIN_BLOB_BYTES:
            raise V2Error(400, "Blob is too short to be a vault.")

        # Optional, and absent from clients older than password-change
        # support; the store then keeps what it had.
        noted = self.headers.get(HEADER_KEY_GENERATION)
        if noted is None:
            noted = self.headers.get(LEGACY_HEADER_KEY_GENERATION)
        if noted is not None:
            try:
                noted = int(noted)
            except ValueError:
                noted = -1
            if noted < 0:
                raise V2Error(400, "The key generation header must be a "
                                   "whole number, 0 or more.")
        drop_history = "1" in (self.headers.get(HEADER_DROP_HISTORY),
                               self.headers.get(LEGACY_HEADER_DROP_HISTORY))
        expected = self.headers.get("If-Match", "").strip().strip('"')

        def store_it():
            # One writer at a time (_change holds the lock): check-then-write
            # has to be atomic, or two simultaneous pushes could both pass
            # the revision check -- and a copy under an old key the
            # generation check.
            blob_format = accounts.check_blob(
                raw, vault_id, accounts.key_generation(vault_id))
            current = int(store.meta(vault_id)["revision"])
            if not expected:
                # Only a first push may omit If-Match. Requiring it thereafter
                # is what stops a client that never read from clobbering.
                if current != 0:
                    raise V2Error(428, "Include If-Match with the revision "
                                       "you merged against.")
            elif expected == "*":
                pass                        # explicit "I mean to overwrite"
            elif expected != str(current):
                raise V2Error(409, f"Vault has moved on: server is at revision "
                                   f"{current}, you merged against {expected}. "
                                   "Pull and merge again.")
            try:
                meta = store.write(vault_id, blob, noted, drop_history)
            except OSError as e:
                raise V2Error(500, f"Could not store the vault: {e}") from None
            accounts.note_vault_format(vault_id, blob_format)
            accounts.audit(vault_id, "upload", username, address,
                           revision=meta["revision"])
            return 200, meta
        return self._change(token, username, store_it,
                            (vault_id, ROLES_THAT_WRITE))

    # -- API v2: SecretSpace 3 accounts -------------------------------------
    def _is_v2(self) -> bool:
        return self.path.split("?")[0].startswith("/v2/")

    @property
    def accounts(self) -> AccountStore:
        return accounts_of(self.server)

    def _bearer(self) -> str:
        header = self.headers.get("Authorization", "")
        return header[len("Bearer "):] if header.startswith("Bearer ") else ""

    def _v2(self, method: str):
        # Names in a path arrive percent-encoded ("a%20b"). Whatever a part
        # decodes to, it is only ever compared with fixed words or checked as
        # a username or a vault id before it is used.
        parts = [urllib.parse.unquote(p)
                 for p in self.path.split("?")[0].split("/") if p][1:]
        try:
            return self._v2_route(method, parts)
        except V2Error as e:
            return self._send(e.status, {"error": str(e), **e.more})

    def _within(self, limit: AddressLimit) -> None:
        """Count one try of this address against ``limit``; 429 when it has
        none left, before anything is read or looked up."""
        address = self.client_address[0]
        if limit.take(address):
            return
        if limit.first_refusal(address):
            self.accounts.audit(None, "address_paused", "", address)
        raise V2Error(429, TOO_MANY_FROM_ADDRESS)

    def _open_try(self, call, failed: str, address: str) -> dict:
        """A login or a recovery: counted against the address before anything
        is read, off the count again when it was right, and logged as
        ``failed`` when not -- for a pause once, not for every try in it."""
        accounts = self.accounts
        self._within(accounts.tries)
        body = self._read_body(OPEN_BODY_MAX)
        tried = body.get("username")
        tried = tried if isinstance(tried, str) and valid_username(tried) else "?"
        try:
            reply = call(body, address, self.server.identity())
        except V2Error as e:
            if e.status == 429:             # the name's own pause
                accounts.tries.give_back(address, 1 - PAUSED_TRY_COST)
            elif e.status in (410, 421):    # a removed device; or right, but
                                            # by an unknown address
                accounts.tries.give_back(address)
            if not e.repeated:
                accounts.audit(None, failed, tried, address, status=e.status)
            raise
        accounts.tries.give_back(address)
        accounts.asked.give_back(address)
        return reply

    def _v2_route(self, method, parts):
        accounts = self.accounts
        route = (method, parts[0] if parts else "", len(parts))

        # -- no login needed ---------------------------------------------------
        # Limited per address: _within counts the try, and give_back takes it
        # off the count again where it did not fail.
        if route == ("GET", "prelogin", 2):
            self._within(accounts.lookups)
            return self._send(200, accounts.prelogin(parts[1]))
        address = self.client_address[0]
        if route == ("GET", "challenge", 1):
            # Counted apart from the questions about names, and off the count
            # again when it was used for something right: syncing goes on when
            # someone behind the same address asked too much.
            self._within(accounts.asked)
            return self._send(200, {"nonce": accounts.challenges.new()})
        if route == ("POST", "login", 1):
            reply = self._open_try(accounts.login, "login_failed", address)
            accounts.audit(None, "login", reply["username"], address)
            return self._send(200, reply)
        if method == "POST" and len(parts) == 1 and \
                parts[0] in ("device-status", "device-removed"):
            # A removed device asks without a login: its password is often an
            # old one. The answer is the same for a live number, an unknown
            # one and a name nobody has.
            self._within(accounts.device_asks)
            body = self._read_body(OPEN_BODY_MAX)
            began = time.monotonic()
            name, device = body.get("username"), _device_id(body.get("device"))
            if not isinstance(name, str) or not valid_username(name):
                raise V2Error(400, "Not a valid username.")
            if parts[0] == "device-status":
                answer = {"removed": accounts.removal_order(name, device)}
            else:
                accounts.device_wiped(name, device, address)
                answer = {}
            time.sleep(max(0.0, began + DEVICE_ASK_SECONDS - time.monotonic()))
            return self._send(200, answer)
        if route == ("GET", "recovery", 2):
            self._within(accounts.lookups)
            return self._send(200, accounts.recovery_copy(parts[1]))
        if route == ("POST", "recovery", 1):
            done = self._open_try(accounts.recover, "recovery_failed", address)
            accounts.audit(None, "account_recovered", done["username"], address)
            return self._send(200, done)
        if route == ("POST", "accounts", 1):
            self._within(accounts.tries)

            def may_sign_up():
                # The sign-up code: the one an admin set, else the server's
                # token (whoever was given it may make an account here).
                signup = accounts.signup()
                if signup is not None and not signup["open"]:
                    raise V2Error(403, "Sign-up is closed on this server. "
                                       "Ask its admin for a sign-up code.")
                if signup is not None:
                    if not hmac.compare_digest(self._bearer().encode("utf-8"),
                                               signup["code"].encode("utf-8")):
                        raise V2Error(401, "Bad or missing sign-up code.")
                elif not self._has_token():
                    raise V2Error(401, "Bad or missing sign-up code (the "
                                       "server's token).")
            may_sign_up()
            made = accounts.create_account(self._read_body(OPEN_BODY_MAX),
                                           may_sign_up)
            accounts.tries.give_back(address)
            accounts.audit(None, "account_created", made["username"], address)
            return self._send(201, made)

        # The admin API of the 5.0 apps' Server admin window is gone: the
        # server is managed on its own web page from 5.1.0. Such an app is
        # told where (410), logged in or not.
        if parts and parts[0] == "admin":
            return self._error(410, admin_moved_message(
                self.headers.get("Host", ""),
                getattr(self.server, "admin_port", DEFAULT_ADMIN_PORT)))

        # -- everything else needs a session -------------------------------
        token = self._bearer()
        session = accounts.session(token)
        if session is None:
            return self._error(401, "Not logged in, or the login has expired.")
        username, enrol = session
        if enrol and (method, *parts) not in ENROL_ROUTES:
            return self._error(403, "This account's login is not complete on "
                                    "this server yet. Update SecretSpace to "
                                    f"{MIN_CLIENT['windows']} or newer, then "
                                    "sync again.")

        if route == ("GET", "me", 1):
            return self._send(200, accounts.me(username, enrol))
        if parts and parts[0] == "me" and \
                parts[1:2] in (["device"], ["devices"]):
            return self._v2_device_call(method, parts[1:], token, username,
                                        address)
        if route == ("POST", "logout", 1):
            accounts.logout(token)
            return self._send(200, {})
        if route == ("PUT", "me", 2) and parts[1] in (
                "keyset", "login-key", "signing-key", "pq-keys",
                "recovery-proof", "recovery"):
            body = self._read_body()
            vouched = accounts.vouched(
                username, body, self.server.identity(),
                sets_signing_key=parts[1] == "login-key") \
                if parts[1] in ("keyset", "login-key") else None

            def keyset():
                converted = accounts.change_keyset(username, body, token,
                                                   vouched, address)
                accounts.asked.give_back(address)
                accounts.audit(None, "account_converted" if converted
                               else "password_changed", username, address)

            def login_key():
                new = accounts.set_login_public(username, vouched, token,
                                                address)
                accounts.asked.give_back(address)
                if new:
                    accounts.audit(None, "login_key_added", username, address)

            def recovery():
                accounts.set_recovery_copy(username, body)
                accounts.audit(None, "recovery_phrase_changed", username,
                               address)
            change = {
                "keyset": keyset, "login-key": login_key,
                "recovery": recovery,
                "signing-key": lambda: accounts.set_signing_key(username, body),
                "pq-keys": lambda: accounts.set_pq_keys(username, body),
                "recovery-proof":
                    lambda: accounts.set_recovery_proof(username, body),
            }[parts[1]]
            return self._change(token, username, lambda: (change(), (200, {}))[1])
        if route == ("GET", "accounts", 3) and parts[2] == "public-key":
            return self._send(200, accounts.public_keys(parts[1]))
        if route == ("POST", "vaults", 1):
            body = self._read_body()

            def create():
                made = accounts.create_vault(username, body)
                accounts.audit(made["id"], "vault_created", username, address)
                return 201, made
            return self._change(token, username, create)
        if parts and parts[0] == "vaults" and len(parts) in (2, 3, 4):
            vault_id = parts[1]
            tail = parts[2] if len(parts) >= 3 else ""
            role = accounts.role(username, vault_id)
            # Not a member and no such vault answer alike, so a guess at an
            # id learns nothing.
            if role is None or tail not in ("", "meta", "name", "members",
                                            "rotate", "log", "key-sig",
                                            "key-sig-pq"):
                return self._error(404, "No such vault.")
            if len(parts) == 4 and tail != "members":
                return self._error(404, "No such endpoint.")
            call = self._v2_vault_call(
                method, tail, len(parts), parts[3] if len(parts) == 4 else "",
                vault_id, username, address)
            if call is not None:
                if role not in call["roles"]:
                    return self._error(403, "Only an owner of this vault can "
                                            "do that.")
                # What the body says about a key (a wrapped one, a name sealed
                # under it) is about the one the vault has now.
                generation = accounts.key_generation(vault_id) \
                    if call["keyed"] else None
                body = (self._read_body(),) if call["body"] else ()
                return self._change(token, username,
                                    lambda: call["run"](*body),
                                    (vault_id, call["roles"], generation))
            if tail == "members" and method == "GET" and len(parts) == 3:
                return self._send(200, accounts.members(vault_id, username))
            if method == "GET" and tail in ("", "meta") and len(parts) <= 3:
                return self._send_blob(accounts.vaults, vault_id, tail)
            if method == "PUT" and not tail:
                if role not in ROLES_THAT_WRITE:
                    return self._error(403, "You can read this vault but not "
                                            "change it.")
                return self._upload(token, username, vault_id, address)
        return self._error(404, "No such endpoint.")

    def _v2_device_call(self, method, parts, token, username, address):
        """The calls about the account's devices: /v2/me/device is the one
        whose session this is, /v2/me/devices the list."""
        accounts = self.accounts
        own = accounts.session_device(token)
        what = (method, parts[0], len(parts))
        if what == ("GET", "devices", 1):
            return self._change(token, username, lambda: (
                200, accounts.my_devices(username, own)))
        if what == ("PUT", "device", 1):
            body = self._read_body(OPEN_BODY_MAX)
            return self._change(token, username, lambda: (
                200, accounts.update_device(username, own, body)))
        if what == ("DELETE", "device", 1):
            return self._change(token, username, lambda: (
                accounts.forget_device(username, own), (200, {}))[1])
        if len(parts) == 3 and parts[0] == "devices" and \
                (method, parts[2]) in (("PUT", "name"), ("POST", "remove")):
            device = parts[1]
            if not DEVICE_ID.fullmatch(device):
                return self._error(404, "No such device.")
            body = self._read_body(OPEN_BODY_MAX)
            if method == "PUT":
                return self._change(token, username, lambda: (
                    200, accounts.rename_device(username, device, body)))
            order = accounts.checked_removal(username, device, own, body)
            return self._change(token, username, lambda: (
                accounts.remove_device(username, device, order, address),
                (200, {}))[1])
        return self._error(404, "No such endpoint.")

    def _v2_vault_call(self, method, tail, count, member, vault_id, actor,
                       address):
        """
        The calls about a vault itself rather than what is in it -- its
        name, its members, its key, its log, deleting it. Returns None for
        anything else, or {"run": the call, which returns (status, payload),
        "roles": who may make it, "body": whether it takes the request's
        body, "keyed": whether that body is about the vault's present key}.
        """
        accounts = self.accounts
        owner = ("owner",)

        def rename(body):
            view = accounts.rename_vault(actor, vault_id, body)
            accounts.audit(vault_id, "vault_renamed", actor, address)
            return 200, view

        def delete():
            # Logged first: the line then leaves with the vault's folder.
            accounts.audit(vault_id, "vault_deleted", actor, address)
            accounts.delete_vault(actor, vault_id)
            return 200, {}

        def put_member(body):
            done = accounts.put_member(actor, vault_id, member, body)
            accounts.audit(vault_id,
                           "member_added" if done["added"] else "member_role",
                           actor, address, member=done["username"],
                           role=done["role"])
            return 200, done

        def leave():
            accounts.leave_vault(actor, vault_id)
            accounts.audit(vault_id, "member_left", actor, address)
            return 200, {}

        def rotate(body):
            view = accounts.rotate(actor, vault_id, body)
            accounts.audit(vault_id, "key_changed", actor, address,
                           generation=view["key_generation"],
                           removed=list(body.get("remove") or []))
            return 200, view

        def key_sig(body):
            accounts.set_key_sig(actor, vault_id, body)
            return 200, {}

        def key_sig_pq(body):
            accounts.set_key_sig_pq(actor, vault_id, body)
            return 200, {}

        def refuse(status, message):
            def run():
                raise V2Error(status, message)
            return run

        def call(run, roles, body=False, keyed=False):
            return {"run": run, "roles": roles, "body": body, "keyed": keyed}

        what = (method, tail, count)
        if what == ("PUT", "name", 3):
            return call(rename, owner, body=True, keyed=True)
        if what == ("DELETE", "", 2):
            return call(delete, owner)
        if what == ("PUT", "members", 4):
            return call(put_member, owner, body=True, keyed=True)
        if what == ("DELETE", "members", 4):
            # Only yourself; an owner removes others by changing the key.
            if member != actor:
                return call(refuse(
                    400, "Remove a member by changing the vault's key "
                         "(rotate), so they cannot read what is written "
                         "afterwards."), owner)
            return call(leave, ROLES)
        if what == ("POST", "rotate", 3):
            return call(rotate, owner, body=True)   # checks the key itself
        if what == ("GET", "log", 3):
            return call(lambda: (200, accounts.audit_lines(vault_id)), owner)
        if what == ("PUT", "key-sig", 3):
            return call(key_sig, ROLES, body=True, keyed=True)
        # Any member may call it; set_key_sig_pq lets only the key's signer.
        if what == ("POST", "key-sig-pq", 3):
            return call(key_sig_pq, ROLES, body=True, keyed=True)
        if tail in ("name", "rotate", "log", "key-sig", "key-sig-pq") \
                or method == "DELETE" \
                or (tail == "members" and (count == 4 or method != "GET")):
            return call(refuse(404, "No such endpoint."), ROLES)
        return None


# ===========================================================================
# The server admin web page (5.1.0, DESIGN-ADMIN-WEB.md)
# ===========================================================================
#
# Its own HTTPS listener (by default on 443), with the sync port's
# certificate, answering only on the local networks. Web admins are not
# SecretSpace accounts: each has a name and a password, set on the server
# with `secretspace-setup admin password NAME` (or by another web admin).
# Plain server-rendered HTML and a little JavaScript, all from this file.
#
# What needs root (the ports, the firewall, a new certificate, an update, a
# restart) goes to a separate privileged helper that takes only the actions
# in HELPER_ACTIONS, checked by check_helper_request -- on Linux the
# secretspace-admin-helper service on a Unix socket, on Windows a SYSTEM task
# reading request files from a protected folder (secretspace_setup.py).

#: The web admins: <store>/_v2/ADMIN_WEB_FILE, a scrypt hash per name.
ADMIN_WEB_FILE = "admin_web.json"
#: The admins' own labels for vaults: <store>/_v2/ADMIN_LABELS_FILE. Seen on
#: the admin page only, never sent to a device.
ADMIN_LABELS_FILE = "admin_labels.json"
ADMIN_LABEL_MAX = 40
#: scrypt for an admin password: a person's password, so a slow hash.
ADMIN_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
#: n=2^15, r=8 needs 32 MiB, OpenSSL's default ceiling: give it room.
_ADMIN_MAXMEM = 64 * 1024 * 1024
ADMIN_PASSWORD_MIN = 12
ADMIN_PASSWORD_MAX = 256
VALID_ADMIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")

#: Where the page listens when nothing says otherwise; 0 turns it off.
DEFAULT_ADMIN_PORT = 443
#: Who may open it when admin_networks is not set: this machine and the
#: private ranges.
PRIVATE_NETWORKS = ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
                    "192.168.0.0/16", "fc00::/7", "fe80::/10")

#: A login lasts this long without a click, and this long at most.
ADMIN_IDLE_SECONDS = 30 * 60
ADMIN_SESSION_SECONDS = 8 * 3600
#: Failed logins (and failed password re-asks) per address and per name in
#: the window before the backoff starts; the first wait, doubled after each
#: further failure, up to the window.
ADMIN_MAX_FAILURES = 5
ADMIN_FAILURE_WINDOW = 15 * 60
ADMIN_BACKOFF_SECONDS = 30

#: Addresses, and names, whose failed logins are counted at once; the ones
#: quiet for longest make room.
ADMIN_MAX_COUNTED = 10000

ADMIN_COOKIE = "__Host-ssadmin"
#: The login form's own token (there is no session yet to hold one).
ADMIN_LOGIN_COOKIE = "__Host-sslogin"
ADMIN_CSP = ("default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
             "base-uri 'none'")
#: The largest form the page takes.
ADMIN_FORM_MAX = 64 * 1024
#: The longest search the Accounts and Log pages take (?q=).
ADMIN_QUERY_MAX = 64
#: The most lines of the log the Log page shows (the CSV has them all).
ADMIN_LOG_SHOWN = 500

#: Where "check for update" asks.
RELEASE_REPOS = {"linux": "usermaneGermane/SecretSpace-Server-Linux",
                 "windows": "usermaneGermane/SecretSpace-Server-Windows"}

BACKUP_NAME = re.compile(r"secretspace-backup-\d{8}T\d{6}Z\.tar\.gz")

#: The privileged helper: the only actions it takes.
HELPER_ACTIONS = ("set-port", "set-admin-networks", "set-log",
                  "firewall-allow", "firewall-remove", "tls-new", "update",
                  "restart")
#: set-admin-networks: at most this many networks, in at most this many
#: characters, written with nothing but these (no space, no dash, no letter
#: past f: nothing a command line could take for an option or a word).
ADMIN_NETWORKS_MAX = 16
_ADMIN_NETWORKS_TEXT = re.compile(r"[0-9a-fA-F:./,]{1,1024}")
#: Linux: its socket (root:secretspace, 0660).
HELPER_SOCKET = "/run/secretspace-admin/helper.sock"
#: Windows: the request and reply folders beside the store.
HELPER_REQUESTS = "admin-requests"
HELPER_REPLIES = "admin-replies"
#: How long the page waits for the helper (an update downloads first).
HELPER_TIMEOUT = 300
#: The largest request or reply the helper exchanges.
HELPER_MESSAGE_MAX = 64 * 1024

_HOSTNAME = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                       r"[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
                       r"[A-Za-z0-9])?)*")


def check_admin_networks(text) -> list:
    """
    The networks of a new admin_networks list, "10.0.0.0/8,fd00::/8": at
    most ADMIN_NETWORKS_MAX IPv4 or IPv6 networks, separated by commas, none
    of them everyone (/0), each once. ValueError says what is wrong. The
    helper (set-admin-networks) and the page both check with it.
    """
    if not isinstance(text, str) or not _ADMIN_NETWORKS_TEXT.fullmatch(text):
        raise ValueError("Type IP networks (CIDR) separated by commas, such "
                         "as 192.168.1.0/24, 10.8.0.0/24.")
    parts = text.split(",")
    if len(parts) > ADMIN_NETWORKS_MAX:
        raise ValueError(f"At most {ADMIN_NETWORKS_MAX} networks.")
    networks = []
    for part in parts:
        if not part:
            raise ValueError("One of the networks is empty (two commas).")
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"{part} is not an IP network (CIDR).") from None
        if network.prefixlen == 0:
            raise ValueError(f"{part} is every address: not on a LAN page. "
                             "Name the networks.")
        if network not in networks:
            networks.append(network)
    return networks


def check_helper_request(action, args) -> list:
    """
    The helper's allow-list: ``args`` of ``action`` as they are carried
    out, or ValueError. Both the page (before it asks) and the helper
    (before it acts) call it; the helper's call is the one that counts.

    - set-port sync|admin N: the sync port (1024-65535) or the admin page's
      (1-65535, 0 = off);
    - set-admin-networks CIDRS: who may open the admin page, one argument
      of comma-separated networks (check_admin_networks), as
      "10.0.0.0/8,192.168.1.0/24";
    - set-log full|short|off DAYS: the addresses in the logs, and the days
      the audit logs keep their lines (0 = no limit);
    - firewall-allow CIDR / firewall-remove CIDR: one IPv4 address or
      network, never everyone (/0);
    - tls-new [HOST]: a new certificate, also for HOST (an IP address or a
      DNS name);
    - update, restart: nothing more.
    """
    if not isinstance(action, str) or action not in HELPER_ACTIONS:
        raise ValueError("That is not an action the helper takes.")
    longest = 1024 if action == "set-admin-networks" else 253
    if not isinstance(args, list) or len(args) > 2 or \
            not all(isinstance(a, str) and 0 < len(a) <= longest for a in args):
        raise ValueError(f"The arguments of {action} are not valid.")
    if action == "set-port":
        if len(args) != 2 or args[0] not in ("sync", "admin") or \
                not re.fullmatch(r"[0-9]{1,5}", args[1]):
            raise ValueError("set-port takes sync or admin, and a port number.")
        port = int(args[1])
        if args[0] == "sync" and not 1024 <= port <= 65535:
            raise ValueError("The sync port must be from 1024 to 65535.")
        if args[0] == "admin" and not 0 <= port <= 65535:
            raise ValueError("The admin port must be from 1 to 65535, or 0 "
                             "to turn the page off.")
        return [args[0], str(port)]
    if action == "set-admin-networks":
        if len(args) != 1:
            raise ValueError("set-admin-networks takes one list of networks.")
        return [",".join(str(n) for n in check_admin_networks(args[0]))]
    if action == "set-log":
        if len(args) != 2:
            raise ValueError("set-log takes full, short or off, and a number "
                             "of days.")
        return [check_log_addresses(args[0]), str(check_log_days(args[1]))]
    if action in ("firewall-allow", "firewall-remove"):
        if len(args) != 1 or not re.fullmatch(r"[0-9./]{7,18}", args[0]):
            raise ValueError(f"{action} takes one IPv4 address or network, "
                             "such as 192.168.0.1 or 10.20.0.0/24.")
        try:
            network = ipaddress.IPv4Network(args[0], strict=False)
        except ValueError:
            raise ValueError(f"{args[0]} is not an IPv4 address or "
                             "network.") from None
        if network.prefixlen == 0:
            raise ValueError(f"{args[0]} would let everyone in; name the "
                             "networks.")
        return [str(network.network_address) if network.prefixlen == 32
                else str(network)]
    if action == "tls-new":
        if not args:
            return []
        if len(args) != 1 or "%" in args[0]:
            raise ValueError("tls-new takes at most one address or host name.")
        try:
            return [str(ipaddress.ip_address(args[0]))]
        except ValueError:
            pass
        if not _HOSTNAME.fullmatch(args[0]):
            raise ValueError(f"{args[0]} is not an IP address or a host name.")
        return [args[0].lower()]
    if args:
        raise ValueError(f"{action} takes no arguments.")
    return []


def parse_admin_networks(text) -> list:
    """The admin_networks setting as networks: "" or "default" is the
    private ranges, and "default" in a list adds them ("default,
    100.64.0.0/10" widens them). ValueError for anything else that is not
    a CIDR."""
    parts = [p for p in (text or "").replace(" ", ",").split(",") if p] \
        or ["default"]
    parts = [n for p in parts
             for n in (PRIVATE_NETWORKS if p.lower() == "default" else (p,))]
    networks = []
    for part in parts:
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise ValueError(f"{part!r} is not an IP network (CIDR).") from None
    if not networks:
        raise ValueError("admin_networks names no network.")
    return networks


def admin_address_allowed(address, networks) -> bool:
    """Is a request from ``address`` let in by ``networks``?"""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip in network for network in networks
               if network.version == ip.version)


def admin_moved_message(host_header: str, admin_port) -> str:
    """What a 5.0 app's Server admin window is told (410)."""
    if not admin_port:
        return ("Server admin moved to the web page, which is off on this "
                "server (admin port 0). Turn it on on the server: "
                "secretspace-setup admin port 443.")
    host = (host_header or "").strip()
    if host.startswith("["):
        host = host[:host.find("]") + 1] if "]" in host else ""
    else:
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]-]{1,255}", host or ""):
        host = "<server>"
    port = "" if int(admin_port) == 443 else f":{int(admin_port)}"
    return f"Server admin moved to the web page: https://{host}{port}/admin"


# -- web admins --------------------------------------------------------------
def hash_admin_password(password: str, salt: bytes = None) -> dict:
    salt = salt or os.urandom(16)
    with _admin_scrypt_slots:
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                                n=ADMIN_SCRYPT["n"], r=ADMIN_SCRYPT["r"],
                                p=ADMIN_SCRYPT["p"], maxmem=_ADMIN_MAXMEM,
                                dklen=32)
    return {"salt": _b64(salt), "hash": _b64(digest), **ADMIN_SCRYPT}


def admin_password_matches(password: str, stored) -> bool:
    try:
        with _admin_scrypt_slots:
            digest = hashlib.scrypt(password.encode("utf-8"),
                                    salt=base64.b64decode(stored["salt"]),
                                    n=int(stored["n"]), r=int(stored["r"]),
                                    p=int(stored["p"]), maxmem=_ADMIN_MAXMEM,
                                    dklen=32)
        return hmac.compare_digest(digest, base64.b64decode(stored["hash"]))
    except Exception:
        return False


def admin_password_problem(password, again=None) -> str:
    """Why a new admin password is refused, or ""."""
    if not isinstance(password, str) or len(password) < ADMIN_PASSWORD_MIN:
        return (f"The password must have at least {ADMIN_PASSWORD_MIN} "
                "characters.")
    if len(password) > ADMIN_PASSWORD_MAX:
        return (f"The password can have at most {ADMIN_PASSWORD_MAX} "
                "characters.")
    if again is not None and again != password:
        return "The two passwords are not the same."
    return ""


_admin_file_lock = threading.Lock()
#: What the password of a name that is no admin is checked against: nothing
#: has this hash, and checking takes as long as for a real one.
_NO_ADMIN = {"salt": _b64(bytes(16)), "hash": _b64(bytes(32)), **ADMIN_SCRYPT}


class AdminUsers:
    """The web admins, in <store>/_v2/admin_web.json:
    {"admins": {name: {"scrypt": {...}, "created_at", "changed_at"}}}."""

    def __init__(self, v2_root: str):
        self.path = os.path.join(v2_root, ADMIN_WEB_FILE)

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        admins = data.get("admins") if isinstance(data, dict) else None
        if not isinstance(admins, dict):
            return {}
        return {n: r for n, r in admins.items()
                if isinstance(n, str) and VALID_ADMIN.fullmatch(n)
                and isinstance(r, dict)}

    def _save(self, admins: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        # Made readable by its owner only (mkstemp). No chmod afterwards: root
        # runs this too (the setup), in a folder the service may write.
        write_atomic(self.path, json.dumps({"admins": admins}, indent=2,
                                           sort_keys=True).encode("utf-8"))

    def names(self) -> list:
        return sorted(self._load(), key=str.lower)

    def records(self) -> dict:
        """name -> {"created_at", "changed_at"} (no hashes)."""
        return {n: {"created_at": r.get("created_at", ""),
                    "changed_at": r.get("changed_at", "")}
                for n, r in self._load().items()}

    def set_password(self, name: str, password: str) -> bool:
        """Add a web admin or change its password; True when it was added.
        ValueError says why it was refused."""
        if not isinstance(name, str) or not VALID_ADMIN.fullmatch(name):
            raise ValueError("An admin name is 1 to 32 letters, digits, dots, "
                             "dashes or underscores, starting with a letter "
                             "or digit.")
        problem = admin_password_problem(password)
        if problem:
            raise ValueError(problem)
        with _admin_file_lock:
            admins = self._load()
            other = [n for n in admins if n.lower() == name.lower() and n != name]
            if other:
                raise ValueError(f"There is a web admin {other[0]} already "
                                 "(names do not depend on letter case).")
            added = name not in admins
            record = admins.get(name) or {"created_at": utc_now()}
            record["scrypt"] = hash_admin_password(password)
            record["changed_at"] = utc_now()
            admins[name] = record
            self._save(admins)
        return added

    def remove(self, name: str) -> bool:
        """Take a web admin away; False when there was none of that name."""
        with _admin_file_lock:
            admins = self._load()
            if name not in admins:
                return False
            del admins[name]
            self._save(admins)
        return True

    def verify(self, name, password) -> bool:
        """Is this the admin's password? Takes as long for a name that does
        not exist, so the answer's timing does not tell which names do."""
        record = self._load().get(name) if isinstance(name, str) else None
        stored = record.get("scrypt") if record else None
        ok = admin_password_matches(password if isinstance(password, str)
                                    else "", stored or _NO_ADMIN)
        return ok and stored is not None


_admin_labels_lock = threading.Lock()
#: What a label may not hold: control characters, and the bidi controls that
#: would turn the text around it.
_LABEL_REFUSED = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e"
                            "\u2066-\u2069]")


def admin_label_problem(label: str) -> str:
    """Why ``label`` (already stripped) cannot be a vault's label, or ""."""
    if len(label) > ADMIN_LABEL_MAX:
        return (f"A label is at most {ADMIN_LABEL_MAX} characters. "
                "Nothing was changed.")
    if _LABEL_REFUSED.search(label):
        return "A label cannot hold control characters. Nothing was changed."
    return ""


class AdminLabels:
    """The web admins' labels for vaults, in <store>/_v2/admin_labels.json:
    {"labels": {vault_id: label}}. A vault's name is sealed on the devices;
    a label is what an admin types to tell vaults apart on the admin page.
    It is never sent to a device or through the sync API."""

    def __init__(self, v2_root: str, vaults_root: str):
        self.path = os.path.join(v2_root, ADMIN_LABELS_FILE)
        self.vaults_root = vaults_root

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        labels = data.get("labels") if isinstance(data, dict) else None
        if not isinstance(labels, dict):
            return {}
        return {v: t for v, t in labels.items()
                if isinstance(v, str) and VAULT_ID.fullmatch(v)
                and isinstance(t, str) and t.strip() == t and t
                and not admin_label_problem(t)}

    def _save(self, labels: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        write_atomic(self.path, json.dumps({"labels": labels}, indent=2,
                                           sort_keys=True).encode("utf-8"))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def all(self) -> dict:
        """vault id -> label."""
        return self._load()

    def set(self, vault_id, label) -> str:
        """Give a vault its label, or take it away when ``label`` is empty;
        returns the label as kept. ValueError says why it was refused."""
        if not isinstance(vault_id, str) or not VAULT_ID.fullmatch(vault_id) \
                or not os.path.isdir(os.path.join(self.vaults_root, vault_id)):
            raise ValueError("There is no such vault. Nothing was changed.")
        label = label.strip() if isinstance(label, str) else ""
        problem = admin_label_problem(label)
        if problem:
            raise ValueError(problem)
        with _admin_labels_lock:
            labels = self._load()
            if label:
                labels[vault_id] = label
            elif labels.pop(vault_id, None) is None:
                return ""
            self._save(labels)
        return label

    def forget(self, vault_ids) -> None:
        """Drop the labels of vaults that are gone. Never raises: it runs
        after a vault was deleted, which must not turn into an error."""
        with _admin_labels_lock:
            labels = self._load()
            gone = [v for v in vault_ids if v in labels]
            if not gone:
                return
            for vault_id in gone:
                del labels[vault_id]
            try:
                self._save(labels)
            except OSError:
                pass


# -- sessions and the login limit ---------------------------------------------
class AdminSessions:
    """The page's logins, in memory only: a restart logs everyone out."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self._sessions = {}             # sha256(token) -> session
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _alive(self, session, now) -> bool:
        return (now - session["created"] < ADMIN_SESSION_SECONDS and
                now - session["seen"] < ADMIN_IDLE_SECONDS)

    def create(self, name: str, address: str) -> str:
        token = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
        now = self.clock()
        with self._lock:
            for key in [k for k, s in self._sessions.items()
                        if not self._alive(s, now)]:
                del self._sessions[key]
            self._sessions[self._key(token)] = {
                "name": name, "address": address, "created": now, "seen": now,
                "csrf": base64.urlsafe_b64encode(os.urandom(32))
                .decode("ascii").rstrip("="), "flash": []}
        return token

    def get(self, token):
        """The session of ``token``, kept alive, or None."""
        if not token or len(token) > 100:
            return None
        now = self.clock()
        with self._lock:
            key = self._key(token)
            session = self._sessions.get(key)
            if session is None:
                return None
            if not self._alive(session, now):
                del self._sessions[key]
                return None
            session["seen"] = now
            return session

    def end(self, token) -> None:
        if token:
            with self._lock:
                self._sessions.pop(self._key(token), None)

    def addresses(self, name: str) -> list:
        """The addresses ``name`` is logged in from now (alive sessions)."""
        now = self.clock()
        with self._lock:
            return sorted({s["address"] for s in self._sessions.values()
                           if s["name"] == name and self._alive(s, now)})

    def end_for(self, name: str, keep=None) -> None:
        """End every login of ``name`` except the session ``keep``."""
        with self._lock:
            for key in [k for k, s in self._sessions.items()
                        if s["name"] == name and s is not keep]:
                del self._sessions[key]


class AdminLimiter:
    """Failed logins (and failed password re-asks) per address and per
    name: ADMIN_MAX_FAILURES in ADMIN_FAILURE_WINDOW, then a wait that
    doubles with each further failure. A try is counted before its password
    is checked (take), so tries at the same time do not all pass."""

    #: The newest failures remembered of one address or name: after so many
    #: the wait is as long as the window.
    MOST = ADMIN_MAX_FAILURES + 8

    def __init__(self, clock=time.time):
        self.clock = clock
        # ("address" or "name", which) -> [times]
        self._failures = collections.OrderedDict()
        self._announced = {}            # the same -> the pause last logged
        self._lock = threading.Lock()

    @staticmethod
    def _keys(address, name):
        keys = [("address", counted_address(address))]
        if name:
            keys.append(("name", str(name).lower()))
        return keys

    def _waiting(self, keys, now) -> list:
        """[(seconds left, key, its newest failure)] of the keys that must
        wait. Changes nothing: anyone can ask."""
        found = []
        for key in keys:
            recent = [t for t in self._failures.get(key, ())
                      if now - t < ADMIN_FAILURE_WINDOW]
            if len(recent) >= ADMIN_MAX_FAILURES:
                pause = min(ADMIN_FAILURE_WINDOW, ADMIN_BACKOFF_SECONDS *
                            2 ** (len(recent) - ADMIN_MAX_FAILURES))
                left = recent[-1] + pause - now
                if left > 0:
                    found.append((int(left) + 1, key, recent[-1]))
        return found

    def wait(self, address, name="") -> int:
        """Seconds until another try is allowed (0: now)."""
        with self._lock:
            return max([left for left, _, _ in self._waiting(
                self._keys(address, name), self.clock())], default=0)

    def _count(self, keys, now) -> None:
        for key in keys:
            recent = [t for t in self._failures.pop(key, ())
                      if now - t < ADMIN_FAILURE_WINDOW]
            self._failures[key] = [*recent, now][-self.MOST:]
            self._announced.pop(key, None)
        while len(self._failures) > ADMIN_MAX_COUNTED:
            self._announced.pop(self._failures.popitem(last=False)[0], None)

    def take(self, address, name="") -> tuple:
        """One try, counted now: (0, False), or (the seconds to wait, whether
        this is the first refusal of that pause: one line in the log)."""
        now = self.clock()
        keys = self._keys(address, name)
        with self._lock:
            waiting = self._waiting(keys, now)
            if not waiting:
                self._count(keys, now)
                return 0, False
            first = False
            for _, key, since in waiting:
                if self._announced.get(key) != since:
                    self._announced[key] = since
                    first = True
            return max(left for left, _, _ in waiting), first

    def failed(self, address, name="") -> None:
        """A failure, counted without asking whether it was allowed."""
        with self._lock:
            self._count(self._keys(address, name), self.clock())

    def cleared(self, address, name="") -> None:
        with self._lock:
            for key in self._keys(address, name):
                self._failures.pop(key, None)
                self._announced.pop(key, None)


# -- the helper, seen from the server --------------------------------------------
class HelperError(Exception):
    """The helper could not be asked, or did not answer."""


class SocketHelper:
    """Linux: the secretspace-admin-helper service, on its Unix socket."""

    def __init__(self, path: str = HELPER_SOCKET, timeout: float = HELPER_TIMEOUT):
        self.path = path
        self.timeout = timeout

    def call(self, request: dict) -> dict:
        family = getattr(socket, "AF_UNIX", None)
        if family is None:
            raise HelperError("This system has no Unix sockets.")
        try:
            conn = socket.socket(family, socket.SOCK_STREAM)
        except OSError as e:
            raise HelperError(f"The admin helper cannot be reached: {e}") from None
        try:
            conn.settimeout(self.timeout)
            try:
                conn.connect(self.path)
            except OSError as e:
                raise HelperError(
                    "The admin helper is not running (secretspace-admin-helper"
                    f".service: {e.strerror or e}). On the server: sudo "
                    "systemctl enable --now secretspace-admin-helper") from None
            conn.sendall(json.dumps(request).encode("utf-8") + b"\n")
            conn.shutdown(socket.SHUT_WR)
            data = b""
            while len(data) <= HELPER_MESSAGE_MAX:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError as e:
            raise HelperError(f"The admin helper did not answer: {e}") from None
        finally:
            conn.close()
        return _helper_reply(data)


def _helper_reply(data: bytes) -> dict:
    try:
        reply = json.loads(data.decode("utf-8"))
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        raise HelperError("The admin helper's answer cannot be read.")
    return reply


class FileHelper:
    """Windows: the SecretSpace Admin Helper task (SYSTEM) takes request
    files from a folder only it, administrators and the server may write,
    and puts its reply in another."""

    def __init__(self, requests: str, replies: str,
                 timeout: float = HELPER_TIMEOUT, poll: float = 0.25,
                 sleep=time.sleep, clock=time.time):
        self.requests, self.replies = requests, replies
        self.timeout, self.poll, self.sleep, self.clock = timeout, poll, sleep, clock

    def call(self, request: dict) -> dict:
        if not os.path.isdir(self.requests):
            raise HelperError("The admin helper is not set up on this server: "
                              "run SecretSpace-Server-Installer.exe again.")
        rid = os.urandom(16).hex()
        part = os.path.join(self.requests, rid + ".part")
        try:
            with open(part, "w", encoding="utf-8") as f:
                json.dump(request, f)
            os.replace(part, os.path.join(self.requests, rid + ".json"))
        except OSError as e:
            raise HelperError(f"The request cannot be written: {e}") from None
        reply = os.path.join(self.replies, rid + ".json")
        deadline = self.clock() + self.timeout
        while self.clock() < deadline:
            try:
                with open(reply, "rb") as f:
                    data = f.read(HELPER_MESSAGE_MAX + 1)
                if data:
                    return _helper_reply(data)
            except OSError:
                pass
            self.sleep(self.poll)
        try:
            os.remove(os.path.join(self.requests, rid + ".json"))
        except OSError:
            pass
        raise HelperError("The admin helper did not answer. Check in Task "
                          "Scheduler that 'SecretSpace Admin Helper' runs.")


def default_helper(store_root: str):
    if os.name == "nt":
        base = os.path.dirname(os.path.abspath(store_root))
        return FileHelper(os.path.join(base, HELPER_REQUESTS),
                          os.path.join(base, HELPER_REPLIES))
    return SocketHelper()


# -- backups and updates -----------------------------------------------------------
def make_backup(store_root: str, backup_dir: str) -> str:
    """
    A copy of the store as backup_dir/secretspace-backup-<UTC>.tar.gz,
    readable by the service account only. Writes wait while it is made, so
    the copy is of one moment. The logins in progress (sessions) are left
    out. Returns the file's name.
    """
    os.makedirs(backup_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"secretspace-backup-{stamp}.tar.gz"
    path = os.path.join(backup_dir, name)
    if os.path.exists(path):
        raise V2Error(409, "A backup was made this second already.")

    def keep(info):
        parts = info.name.split("/")
        if parts[1:3] == [V2_DIR, "sessions"] or \
                os.path.basename(info.name).startswith(".tmp-"):
            return None
        return info

    part = path + ".part"
    with _lock:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as raw:
                with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                    tar.add(store_root, arcname="store", filter=keep)
        except BaseException:
            try:
                os.remove(part)
            except OSError:
                pass
            raise
    os.replace(part, path)
    return name


def list_backups(backup_dir: str) -> list:
    """The backups, newest first: {"name", "bytes", "at"}."""
    try:
        names = [n for n in os.listdir(backup_dir) if BACKUP_NAME.fullmatch(n)]
    except OSError:
        return []
    out = []
    for name in sorted(names, reverse=True):
        try:
            size = os.path.getsize(os.path.join(backup_dir, name))
        except OSError:
            continue
        stamp = name[len("secretspace-backup-"):-len(".tar.gz")]
        at = f"{stamp[0:4]}-{stamp[4:6]}-{stamp[6:8]}T{stamp[9:11]}:" \
             f"{stamp[11:13]}:{stamp[13:15]}Z"
        out.append({"name": name, "bytes": size, "at": at})
    return out


def delete_backup(backup_dir: str, name: str) -> None:
    if not isinstance(name, str) or not BACKUP_NAME.fullmatch(name):
        raise V2Error(400, "That is not the name of a backup.")
    try:
        os.remove(os.path.join(backup_dir, name))
    except FileNotFoundError:
        raise V2Error(404, "There is no such backup.") from None


def version_tuple(text) -> tuple:
    found = re.match(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})", str(text or ""))
    return tuple(int(n) for n in found.groups()) if found else ()


def latest_release(platform_name: str) -> dict:
    """The newest published release on GitHub: {"version", "url"}. Only
    asked when an admin presses "Check for update"."""
    url = (f"https://api.github.com/repos/{RELEASE_REPOS[platform_name]}"
           "/releases/latest")
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "SecretSpace-Server"})
    with urllib.request.urlopen(request, timeout=15) as answer:
        data = json.loads(answer.read(1_000_000).decode("utf-8"))
    tag = str(data.get("tag_name", ""))
    return {"version": tag[1:] if tag.startswith("v") else tag,
            "url": str(data.get("html_url", ""))}


def read_settings_file(path) -> dict:
    """KEY=value lines of sync.env (the setup writes it); {} without it."""
    values = {}
    if not path:
        return values
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


# -- the page ------------------------------------------------------------------
# The look of the SecretSpace desktop app in its dark mode ("Soft", the
# app's DESIGN-LOOK.md): every colour is the dark half of a token of the
# app's theme.py, named beside it, or one of the page's own two tints.
# 5.1.8 (the owner-approved mockups A): a compact menu in sentence case,
# cards with a thin line around them, lists with a ⋯ menu per row, names in
# bold. Green is for the one main action of a page and for what is
# selected; red is for what deletes, refuses or is wrong; amber for what
# wants a look.
ADMIN_CSS = """\
@font-face{font-family:"Manrope";font-style:normal;font-weight:400;
font-display:swap;src:url("/admin/fonts/Manrope-Regular.ttf") format("truetype")}
@font-face{font-family:"Manrope";font-style:normal;font-weight:700;
font-display:swap;src:url("/admin/fonts/Manrope-Bold.ttf") format("truetype")}
:root{color-scheme:dark;
--bg:#15161A;           /* theme.BG, the window */
--bar:#1A1C21;          /* theme.HEADER_BG, the menu */
--card:#1F2127;         /* theme.CARD */
--hover:#2A2D36;        /* theme.CARD_HOVER: lines in a list, a menu */
--selected:#1F3128;     /* theme.SELECTED, the page you are on; success */
--input:#191B20;        /* theme.INPUT_BG, a field */
--line:#2E313A;         /* theme.BORDER, around a card or a field */
--fg:#F0F1F4;           /* theme.TEXT */
--muted:#A2A8B3;        /* theme.MUTED, quiet text */
--green:#56E39F;        /* theme.GREEN, the accent */
--green-hover:#3FCB87;  /* theme.GREEN_HOVER */
--on-green:#05230F;     /* theme.ON_ACCENT, text on the green */
--danger:#F2766E;       /* theme.DANGER */
--danger-hover:#FF938A; /* theme.DANGER_HOVER */
--on-danger:#2A0603;    /* theme.ON_DANGER, text on the red */
--danger-bg:#3A2523;    /* admin page only: under a red message */
--warn-bg:#3A2E14;      /* admin page only: an amber badge */
--warn:#F2B955}         /* theme.WARN */
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 "Manrope","Segoe UI","DejaVu Sans",system-ui,sans-serif}
body.app{display:flex;min-height:100vh}
h1,h2,p,dl,dd,pre{margin:0}
h1{font-size:32px;font-weight:700;line-height:1.1;letter-spacing:-0.3px}
h2{font-size:17px;font-weight:700;line-height:1.3}
a{color:var(--green)}
b,strong{font-weight:700}
code,pre{font-family:ui-monospace,Consolas,"DejaVu Sans Mono",monospace;
font-size:13px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;color:var(--muted)}
.muted{color:var(--muted)}.warn{color:var(--warn)}
.bad{color:var(--danger);font-weight:700}.good{color:var(--green);font-weight:700}
:focus-visible{outline:2px solid var(--green);outline-offset:2px}
/* the menu on the left */
.side{flex:none;width:248px;background:var(--bar)}
.side-in{position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;
flex-direction:column;padding:24px 16px}
.brand-s strong{display:block;margin:0 10px;font-size:16px;line-height:1.3}
.brand-s span{display:block;margin:4px 10px 6px;font-size:13px;
color:var(--muted);overflow-wrap:anywhere}
.group{display:flex;flex-direction:column;gap:2px}
.group p{margin:14px 10px 4px;font-size:13px;color:var(--muted)}
.group a{display:block;padding:8px 10px;border-radius:8px;color:var(--fg);
font-weight:600;text-decoration:none}
.group a:hover{background:var(--card)}
.group a.on,.group a.on:hover{color:var(--green);background:var(--selected);
font-weight:700}
.who{margin-top:auto;padding:20px 10px 0;display:flex;flex-wrap:wrap;
align-items:center;gap:4px 6px;font-size:13px;color:var(--muted)}
.who b{color:var(--fg);overflow-wrap:anywhere}
.top{display:none}
/* the page */
main{flex:1;min-width:0;max-width:1120px;padding:36px 44px 48px;display:flex;
flex-direction:column;gap:20px}
.head{display:flex;flex-wrap:wrap;align-items:flex-end;gap:16px}
.head>div{flex:1 1 240px;min-width:0}
.sub{margin:6px 0 0;color:var(--muted);max-width:76ch}
.foot{font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.foot code{color:var(--fg)}
.flash{padding:12px 16px;border-radius:12px;background:var(--selected);
color:var(--fg);border:1px solid var(--green);white-space:pre-wrap;
overflow-wrap:anywhere}
.flash.error{background:var(--danger-bg);color:var(--danger);
border-color:var(--danger)}
.card{display:flex;flex-direction:column;gap:12px;min-width:0;padding:20px 24px;
background:var(--card);border:1px solid var(--line);border-radius:16px}
.card>p.muted,.card>.muted{font-size:13px}
.card>p.state{font-size:14px;max-width:72ch}
.card>p b{color:var(--fg)}
.list{min-width:0;background:var(--card);border:1px solid var(--line);
border-radius:16px}
.item{display:flex;flex-wrap:wrap;align-items:center;gap:12px 16px;
padding:16px 22px;border-bottom:1px solid var(--hover)}
.item:last-child{border-bottom:0}
.list>p.muted{padding:18px 22px}
.info{flex:1 1 240px;min-width:0}
.info>strong{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 10px;
font-size:16px;overflow-wrap:anywhere}
.info>span{display:block;margin-top:4px;font-size:13px;color:var(--muted);
overflow-wrap:anywhere}
.info b{color:var(--fg)}
.info code{font-size:13px;font-weight:400;color:var(--muted)}
.info .nolabel{color:var(--muted)}
.badge{display:inline-flex;align-items:center;padding:2px 8px;border-radius:6px;
font-size:12px;font-weight:700;line-height:1.5;white-space:nowrap;
background:var(--hover);color:var(--muted)}
.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.you{background:var(--selected);color:var(--green)}
/* buttons and fields */
form{margin:0}
form.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
form.row input:not([size]){flex:1 1 200px;max-width:300px}
form.row input.wide{flex:1 1 100%;max-width:none}
form.row.wide{flex:1 1 100%;min-width:0}
input,select{font:inherit;font-size:15px;font-weight:400;color:var(--fg);
background:var(--input);
border:1px solid var(--line);border-radius:9px;height:40px;padding:0 12px;
max-width:100%;min-width:0}
input::placeholder{color:var(--muted);opacity:1}
input:focus,select:focus{border-color:var(--green)}
button,.btn{font:inherit;font-size:14px;font-weight:600;cursor:pointer;
display:inline-flex;align-items:center;justify-content:center;gap:6px;height:38px;
padding:0 14px;border-radius:9px;border:1px solid var(--line);
background:transparent;color:var(--fg);white-space:nowrap;text-decoration:none;
user-select:none}
button:hover,.btn:hover{background:var(--hover)}
button.main{height:40px;padding:0 18px;border:0;font-weight:700;
color:var(--on-green);background:var(--green)}
button.main:hover{background:var(--green-hover)}
button.danger{border:0;font-weight:700;color:var(--on-danger);
background:var(--danger)}
button.danger:hover{background:var(--danger-hover)}
button.red,.btn.red{color:var(--danger)}
button:disabled,button:disabled:hover{opacity:.5;cursor:not-allowed;
background:transparent}
button.link{height:auto;padding:0;border:0;font-size:13px;font-weight:700;
color:var(--green);background:transparent}
button.link:hover{background:transparent;text-decoration:underline}
.btn.icon{width:40px;padding:0;font-size:16px;line-height:1}
.btn.plain{border-color:transparent;color:var(--muted)}
.btn.plain:hover{background:transparent;color:var(--fg)}
summary{list-style:none;cursor:pointer}
summary::-webkit-details-marker{display:none}
details[open]>summary.btn{background:var(--hover)}
.acts{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
/* a row's menu (a <details>: it works without the script) */
.menu{position:relative}
.pop{position:absolute;right:0;top:calc(100% + 6px);z-index:5;width:260px;
display:flex;flex-direction:column;padding:6px;border-radius:12px;
background:var(--hover);border:1px solid var(--line)}
.pop form{display:block}
.pop>a,.pop>button,.pop>form>button,.pop>details>summary{display:flex;width:100%;
justify-content:flex-start;height:38px;padding:0 12px;border:0;border-radius:8px;
font-weight:600;color:var(--fg);background:transparent;text-decoration:none}
.pop>a:hover,.pop>form>button:hover,.pop>details>summary:hover{
background:var(--line)}
.pop>button:disabled:hover{background:transparent}
.pop .red,.pop>details>summary.red{color:var(--danger)}
.pop hr{height:1px;margin:4px 6px;border:0;background:var(--line)}
.pop>p{padding:6px 12px;font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.pop>p code{color:var(--fg);word-break:break-all}
/* a panel under its row or card, shown while its toggle is open */
.panel{display:none;flex:1 1 100%;flex-wrap:wrap;align-items:center;gap:12px 14px;
padding:16px 18px;border-radius:12px;background:var(--input)}
.hold:has(details.p1[open]) .panel.p1,
.hold:has(details.p2[open]) .panel.p2,
.hold:has(details.p3[open]) .panel.p3{display:flex}
.hold:has(details.p1[open]) .menu>.pop,
.hold:has(details.p2[open]) .menu>.pop,
.hold:has(details.p3[open]) .menu>.pop{display:none}
@supports not selector(:has(a)){.panel{display:flex}}
.panel>p{flex:1 1 100%;font-size:13px;line-height:1.6;color:var(--muted)}
.panel>p.title{font-size:14px;color:var(--fg);font-weight:700}
.panel b{color:var(--fg)}
.panel form.row{flex:0 1 auto}
.panel form.row.wide{flex:1 1 100%}
.find{margin:0}
.find input{width:280px;max-width:100%}
/* Status */
.health{gap:16px;padding:22px 24px}
.title{display:flex;flex-wrap:wrap;align-items:center;gap:12px}
.title h2{flex:1 1 200px;font-size:22px}
.lamp{flex:none;width:12px;height:12px;border-radius:50%;background:var(--green)}
.lamp.warn{background:var(--warn)}
.lamp.bad{background:var(--danger)}
.checks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 28px}
.check{display:flex;gap:10px;min-width:0}
.check>i{flex:none;width:14px;font-style:normal;font-weight:700;
color:var(--green)}
.check.c-warn>i{color:var(--warn)}
.check.c-bad>i{color:var(--danger)}
.check b{display:block}
.check span{display:block;font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.split{display:flex;flex-wrap:wrap;align-items:flex-start;gap:18px}
.split>.card{flex:3 1 420px}
.counts{flex:2 1 260px;display:flex;flex-direction:column;gap:12px}
.count{display:block;padding:16px 20px;border-radius:16px;text-decoration:none;
color:var(--fg);background:var(--card);border:1px solid var(--line)}
.count:hover{background:var(--hover)}
.count strong{font-size:26px;line-height:1.2}
.count span{color:var(--muted)}
dl.facts{display:grid;grid-template-columns:150px minmax(0,1fr)}
dl.facts dt,dl.facts dd{padding:8px 0;border-top:1px solid var(--hover)}
dl.facts dt{padding-right:16px;color:var(--muted)}
dl.facts dd{overflow-wrap:anywhere}
details.fold{padding:14px 22px;background:var(--card);border:1px solid var(--line);
border-radius:16px}
details.fold>summary{font-weight:700}
details.fold>summary::before{content:"\\25B8\\00A0\\00A0"}
details.fold[open]>summary::before{content:"\\25BE\\00A0\\00A0"}
details.fold[open]>summary{margin-bottom:12px}
details.fold>p{margin:0 0 12px;font-size:13px;color:var(--muted)}
details.fold>form{margin:0 0 10px}
/* Log */
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.seg{display:flex;flex-wrap:wrap;gap:4px;padding:4px;border-radius:11px;
background:var(--input);border:1px solid var(--line)}
.seg a{display:inline-flex;align-items:center;height:34px;padding:0 12px;
border-radius:8px;font-weight:600;text-decoration:none;color:var(--muted)}
.seg a:hover{color:var(--fg)}
.seg a.on{font-weight:700;color:var(--fg);background:var(--hover)}
.bar form{flex:1 1 220px;display:flex}
.bar input{flex:1}
.days{padding:6px 22px 12px}
.days h2{margin:14px 0 6px;font-size:13px;color:var(--muted)}
.days>p.muted{padding:12px 0}
.ev{display:flex;flex-wrap:wrap;align-items:baseline;gap:2px 16px;padding:9px 0;
border-top:1px solid var(--hover)}
.ev>time{flex:none;width:52px;color:var(--muted)}
.ev>p{flex:1 1 300px;min-width:0;overflow-wrap:anywhere}
.ev small{font-size:12px;color:var(--muted)}
.ev>.addr{font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.ev>em{flex:none;min-width:56px;text-align:right;font-style:normal;font-size:13px;
font-weight:700;color:var(--danger)}
/* Sign-up, Web admins, Backups */
.code{font-family:ui-monospace,Consolas,"DejaVu Sans Mono",monospace;
font-weight:700;color:var(--fg);word-break:break-all}
.fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 16px}
.fields label,form.login label{display:flex;flex-direction:column;gap:6px;
font-size:13px;font-weight:700}
.fields input{width:100%}
form.stack{display:flex;flex-direction:column;align-items:flex-start;gap:14px}
form.stack .fields{align-self:stretch}
.stats{flex-direction:row;flex-wrap:wrap;gap:16px 40px}
.stats span{display:block;font-size:13px;color:var(--muted)}
.stats strong{display:block;margin-top:4px;font-size:22px}
/* Network and HTTPS */
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;
align-items:start}
.card h2 .lamp{display:inline-block;width:9px;height:9px;margin:0 0 2px 10px}
dl.kv{display:grid;grid-template-columns:max-content minmax(0,1fr)}
dl.kv dt,dl.kv dd{padding:6px 0;border-top:1px solid var(--hover)}
dl.kv dt{padding-right:24px;color:var(--muted)}
dl.kv dd{font-weight:700;overflow-wrap:anywhere}
dl.kv code{font-weight:400;word-break:break-all}
details.more>summary{font-size:13px;color:var(--muted);text-decoration:underline}
details.more[open]>summary{margin-bottom:8px}
.chips{display:flex;flex-wrap:wrap;align-items:flex-start;gap:8px}
.chip,details.src summary{display:inline-flex;align-items:center;gap:8px;
height:34px;padding:0 12px;border-radius:17px;font-weight:600;color:var(--fg);
background:var(--input);border:1px solid var(--line)}
details.src summary{padding:0 5px 0 12px}
details.src summary i{display:flex;align-items:center;justify-content:center;
width:24px;height:24px;border-radius:12px;font-style:normal;color:var(--fg);
background:var(--hover)}
details.src summary:hover i,details.src[open] summary i{background:var(--line)}
details.src[open]{flex:1 1 100%}
details.src .panel{display:flex;margin-top:10px}
.chips>details>summary.btn{height:34px;border-radius:17px}
.chips+.panel{margin-top:4px}
/* Log in */
main.alone{max-width:468px;min-height:100vh;margin:0 auto;padding:48px 24px;
justify-content:center;gap:22px}
.brand{display:flex;align-items:center;gap:10px;font-size:16px;font-weight:700}
.brand svg{flex:none;color:var(--green)}
.hello h1{font-size:36px;line-height:1.05}
.hello p{margin-top:8px;color:var(--muted);overflow-wrap:anywhere}
form.login{display:flex;flex-direction:column;gap:22px}
form.login input{width:100%;height:46px}
form.login button{width:100%;height:50px;font-size:16px}
.forgot{font-size:13px;color:var(--muted);overflow-wrap:anywhere}
.forgot code{color:var(--fg)}
@media (max-width:1100px){
main{padding:32px 32px 44px}
.grid2{grid-template-columns:minmax(0,1fr)}
}
/* A phone: a top bar with a Menu instead of the menu on the left. */
@media (max-width:900px){
body.app{flex-direction:column}
.side{display:none}
.top{position:sticky;top:0;z-index:10;display:flex;align-items:center;
justify-content:space-between;gap:12px;padding:10px 20px;background:var(--bar);
border-bottom:1px solid var(--line)}
.top>div{min-width:0}
.top>div strong{display:block;font-size:15px;line-height:1.3}
.top>div span{display:block;font-size:13px;color:var(--muted)}
.navpop{position:absolute;left:0;right:0;top:100%;max-height:calc(100vh - 64px);
overflow-y:auto;padding:4px 20px 20px;background:var(--bar);
border-bottom:1px solid var(--line)}
.navpop nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 16px}
.navpop .who{padding:16px 10px 0}
main{padding:20px 20px 40px;gap:16px}
h1{font-size:26px}
.card{padding:18px}
.item{padding:14px 18px}
.list>p.muted{padding:16px 18px}
.checks,.fields{grid-template-columns:minmax(0,1fr)}
dl.facts{grid-template-columns:110px minmax(0,1fr)}
.head>form,.find,.find input{width:100%}
.days{padding:4px 18px 10px}
.ev>em{min-width:0;text-align:left}
.pop{width:min(260px,calc(100vw - 40px))}
}
"""

#: Each text colour of ADMIN_CSS on each surface it is drawn on, as
#: (text, surface) custom properties: WCAG AA wants 4.5:1 for every one of
#: them (the app's test_look asks the same of theme.py). A test reads the
#: hex values out of ADMIN_CSS itself.
ADMIN_CONTRAST = (
    [(fg, bg) for fg in ("--fg", "--muted", "--green", "--danger", "--warn")
     for bg in ("--bg", "--bar", "--card", "--input")] +
    [("--fg", "--hover"), ("--muted", "--hover"),     # a menu, a quiet hover
     ("--fg", "--line"), ("--muted", "--line"),       # a menu item, hovered
     ("--danger", "--hover"), ("--danger", "--line"),  # Delete... in a menu
     ("--green", "--hover"),                          # a link in a menu
     ("--danger", "--danger-bg"),                     # an error message
     ("--warn", "--warn-bg"),                         # Not post-quantum yet
     ("--fg", "--selected"), ("--green", "--selected"),   # page on, You
     ("--on-green", "--green"), ("--on-green", "--green-hover"),
     ("--on-danger", "--danger"), ("--on-danger", "--danger-hover")])

#: The files the admin page serves from admin_assets/ beside this file
#: (Manrope, SIL Open Font License: Manrope-OFL.txt), by their URL. Nothing
#: of the request is ever joined to a path: only these names are read.
ADMIN_ASSETS = {
    "/admin/fonts/Manrope-Regular.ttf": ("Manrope-Regular.ttf", "font/ttf"),
    "/admin/fonts/Manrope-Bold.ttf": ("Manrope-Bold.ttf", "font/ttf"),
    "/admin/fonts/Manrope-OFL.txt": ("Manrope-OFL.txt",
                                     "text/plain; charset=utf-8"),
}
ADMIN_ASSET_DIR = "admin_assets"
_admin_asset_cache = {}


def admin_asset(name: str):
    """The bytes of one of ADMIN_ASSETS' files, or None when it is not
    shipped. Looked for beside this file (the .deb, a checkout), then in a
    PyInstaller bundle's folder (the Windows exe)."""
    if name not in {file for file, _ in ADMIN_ASSETS.values()}:
        return None
    if name in _admin_asset_cache:
        return _admin_asset_cache[name]
    folders = [os.path.dirname(os.path.abspath(__file__))]
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        folders.append(bundle)
    for folder in folders:
        try:
            with open(os.path.join(folder, ADMIN_ASSET_DIR, name), "rb") as f:
                data = f.read()
        except OSError:
            continue
        _admin_asset_cache[name] = data
        return data
    return None


ADMIN_JS = """\
// SecretSpace Server admin page. Every page works without this script: it
// only asks before a form with data-confirm, closes what is open, and
// copies the sign-up code.
document.addEventListener("submit", function (event) {
  var question = event.target.getAttribute("data-confirm");
  if (question && !window.confirm(question)) {
    event.preventDefault();
  }
});
// Cancel in a panel: close it where it is, without loading the page again
// (without this script the link loads the page, which closes it too).
document.addEventListener("click", function (event) {
  var link = event.target.closest ? event.target.closest("[data-close]") : null;
  if (!link) {
    return;
  }
  var hold = link.closest("details.src") || link.closest(".hold");
  if (!hold) {
    return;
  }
  event.preventDefault();
  if (hold.tagName === "DETAILS") {
    hold.open = false;
  }
  hold.querySelectorAll("details[open]").forEach(function (d) {
    d.open = false;
  });
});
// The menus (a row's ... and the phone's Menu): a click outside one, or
// Escape, closes it; an action in it that opens a panel closes it too.
function closeMenus(keep) {
  document.querySelectorAll("details.menu[open], details.navm[open]").forEach(
    function (menu) {
      if (!keep || !menu.contains(keep)) {
        menu.open = false;
      }
    });
}
document.addEventListener("click", function (event) {
  closeMenus(event.target);
  var pick = event.target.closest ? event.target.closest(".pop summary") : null;
  if (pick) {
    var menu = pick.closest("details.menu");
    window.setTimeout(function () { menu.open = false; }, 0);
  }
});
document.addEventListener("keydown", function (event) {
  if (event.key === "Escape") {
    closeMenus(null);
  }
});
// Copy code (sign-up): the button stays hidden without this script.
document.querySelectorAll("button[data-copy]").forEach(function (button) {
  var label = button.textContent;
  button.hidden = false;
  button.addEventListener("click", function () {
    function said(text) {
      button.textContent = text;
      window.setTimeout(function () { button.textContent = label; }, 2000);
    }
    try {
      navigator.clipboard.writeText(button.getAttribute("data-copy")).then(
        function () { said("Copied"); },
        function () { said("Could not copy"); });
    } catch (e) {
      said("Could not copy");
    }
  });
});
"""

#: The menu (5.1.3; 5.1.8 in sentence case): its groups, and the pages in
#: each.
ADMIN_GROUPS = (
    ("Overview", (("status", "Status"), ("log", "Log"))),
    ("People", (("accounts", "Accounts"), ("signup", "Sign-up"),
                ("admins", "Web admins"))),
    ("Data", (("vaults", "Vaults"), ("backups", "Backups"))),
    ("System", (("network", "Network and HTTPS"),)))
ADMIN_NAV = tuple(page for _, pages in ADMIN_GROUPS for page in pages)

#: Status: the disk is a problem above this share in use, the certificate
#: from this many days before it runs out, the newest backup when it is
#: older than this many days.
DISK_FULL_PERCENT = 85
CERT_SOON_DAYS = 30
BACKUP_OLD_DAYS = 7


def _e(value) -> str:
    return html.escape(str(value), quote=True)


def _size(n) -> str:
    """A size as people read it, never in bytes: "0 KB", "1 KB" (for
    anything under it), "18 KB", "1.2 MB", "66.9 GB"."""
    try:
        n = max(0, int(n or 0))
    except (TypeError, ValueError):
        n = 0
    if n == 0:
        return "0 KB"
    if n < 1024 * 1024:
        return f"{min(1023, max(1, round(n / 1024)))} KB"
    n = n / (1024 * 1024)
    for unit in ("MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _time_left(seconds) -> str:
    """How long until a date, roughly: "10 years", "8 months", "12 days"."""
    if seconds <= 0:
        return "expired"
    if seconds < 86400:
        return "less than a day"
    days = -int(-seconds // 86400)  # a part of a day is a day still to go
    if days >= 365:
        years = days // 365
        return f"{years} year{'s' if years != 1 else ''}"
    if days >= 60:
        return f"{days // 30} months"
    return f"{days} day{'s' if days != 1 else ''}"


def _how_long(seconds) -> str:
    """A span of time in words: "under a minute", "1 minute", "35
    minutes", "2 hours", "13 days"."""
    seconds = max(0, int(seconds or 0))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return "under a minute"


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
           "Oct", "Nov", "Dec")


def _parse_at(text):
    """A stored time ("2026-12-09T13:53:40Z", UTC) as a datetime, or None."""
    try:
        return datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None


def _date(at, now) -> str:
    """"3 Dec", or "3 Dec 2025" in another year."""
    text = f"{at.day} {_MONTHS[at.month - 1]}"
    return text if at.year == now.year else f"{text} {at.year}"


def _full_date(text) -> str:
    """A stored time as a date with its year (not escaped): "3 Mar 2028"."""
    at = _parse_at(text)
    if at is None:
        return str(text or "")
    return f"{at.day} {_MONTHS[at.month - 1]} {at.year}"


def _ago(text, now=None) -> str:
    """A stored time as people say it (not escaped): "just now", "5 minutes
    ago", "2 hours ago", "yesterday", else the date. Times are UTC."""
    at = _parse_at(text)
    if at is None:
        return str(text or "")
    now = now or datetime.now(timezone.utc)
    seconds = (now - at).total_seconds()
    if -300 <= seconds < 60:
        return "just now"
    if 0 < seconds < 3600:
        minutes = int(seconds // 60)
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    if 0 < seconds and at.date() == now.date():
        hours = int(seconds // 3600)
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    if 0 < seconds and (now.date() - at.date()).days == 1:
        return "yesterday"
    return _date(at, now)


def _stamp(text, now=None) -> str:
    """A stored time with its clock time (not escaped): "Today 15:32",
    "Yesterday 21:17", "8 Dec 18:40". Times are UTC."""
    at = _parse_at(text)
    if at is None:
        return str(text or "")
    now = now or datetime.now(timezone.utc)
    clock = at.strftime("%H:%M")
    days = (now.date() - at.date()).days
    if days == 0:
        return f"Today {clock}"
    if days == 1:
        return f"Yesterday {clock}"
    return f"{_date(at, now)} {clock}"


def _said(text, now=None) -> str:
    """_stamp inside a sentence (not escaped): "today 15:32", "yesterday
    21:17", "8 Dec 18:40"."""
    found = _stamp(text, now)
    if found.startswith(("Today ", "Yesterday ")):
        return found[:1].lower() + found[1:]
    return found


def _day(text, now=None) -> str:
    """The day of a stored time (not escaped): "Today", "Yesterday", "3
    Dec", "3 Dec 2025"; "Undated" for a line without a time."""
    at = _parse_at(text)
    if at is None:
        return "Undated"
    now = now or datetime.now(timezone.utc)
    days = (now.date() - at.date()).days
    if days == 0:
        return "Today"
    if days == 1:
        return "Yesterday"
    return _date(at, now)


def _on_day(text, now=None) -> str:
    """The day inside a sentence (not escaped): "today", "yesterday",
    "on 3 Dec"."""
    found = _day(text, now)
    if found in ("Today", "Yesterday"):
        return found.lower()
    return "on " + found if _parse_at(text) else str(text or "")


def _bare_day(text, now=None) -> str:
    """The day after "since" (not escaped): "today", "yesterday", "3 Dec"."""
    found = _day(text, now)
    return found.lower() if found in ("Today", "Yesterday") else (
        found if _parse_at(text) else str(text or ""))


def _clock(text, now=None) -> str:
    """The clock time of a stored time (not escaped): "15:31"."""
    at = _parse_at(text)
    return at.strftime("%H:%M") if at else str(text or "")


def _time(text, how=_ago) -> str:
    """A stored time for the page: as people say it, the exact time in the
    tooltip and in datetime=. Escaped."""
    if _parse_at(text) is None:
        return f"<time>{_e(text or '-')}</time>"
    return (f'<time datetime="{_e(text)}" title="{_e(text)}">'
            f"{_e(how(text))}</time>")


def _names(parts) -> str:
    """"bob", "bob and dave", "bob, carol and dave": ``parts`` as they are
    (escape them first)."""
    parts = list(parts)
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


def _plural(n, word, words=None) -> str:
    """"1 vault", "3 vaults"."""
    return f"{n} {word if n == 1 else (words or word + 's')}"


#: The apps, in the order Status names them.
_APP_NAMES = (("windows", "Windows"), ("linux", "Linux"),
              ("android", "Android"), ("ios", "iPhone"))


def _short_version(text) -> str:
    """"5.0.0" as people say it, "5.0"; "5.1.2" stays."""
    parts = str(text).split(".")
    if len(parts) == 3 and parts[2] == "0":
        return ".".join(parts[:2])
    return str(text)


def apps_served(minimum=None) -> str:
    """Which apps this server serves, in words (not escaped): "Windows,
    Linux, Android and iPhone from 5.0"."""
    minimum = MIN_CLIENT if minimum is None else minimum
    names = dict(_APP_NAMES)
    order = [key for key, _ in _APP_NAMES] + sorted(
        key for key in minimum if key not in names)
    by_version = {}
    for key in order:
        if key in minimum:
            by_version.setdefault(_short_version(minimum[key]), []).append(
                names.get(key, key))
    return "; ".join(f"{_names(apps)} from {version}"
                     for version, apps in by_version.items())


def platform_words() -> str:
    """The system the server runs on, as people name it (not escaped):
    "Ubuntu 26.04 · Python 3.13", "Windows 11 · Python 3.13"."""
    system = ""
    if os.name == "nt":
        system = f"Windows {platform.release()}".strip()
    else:
        try:
            with open("/etc/os-release", encoding="utf-8") as f:
                fields = dict(line.rstrip("\n").split("=", 1) for line in f
                              if "=" in line and not line.startswith("#"))
            system = " ".join(fields.get(key, "").strip().strip('"')
                              for key in ("NAME", "VERSION_ID")).strip()
        except (OSError, ValueError, UnicodeDecodeError):
            system = ""
        system = system or f"{platform.system()} {platform.release()}".strip()
    python = ".".join(platform.python_version_tuple()[:2])
    return f"{system} · Python {python}" if system else f"Python {python}"


def health_checks(started_at="", started=None, https=False, cert=None,
                  backups=(), disk=None, update=None, now=None) -> list:
    """
    The checks of Status's health panel, from what the server itself knows:
    each {"look": "ok", "warn" or "bad", "title", "detail"} (plain text).
    ``cert``: certificate_facts(); ``backups``: list_backups(), newest
    first; ``disk``: (total, free) bytes or None; ``update``: the last check
    for an update or None.
    """
    now = now or datetime.now(timezone.utc)
    checks = []

    def check(look, title, detail=""):
        checks.append({"look": look, "title": title, "detail": detail})
    # Sync: this page runs in the sync server's own process.
    since = _parse_at(started_at)
    if since is not None:
        ran = (now.timestamp() - started) if started else \
            (now - since).total_seconds()
        check("ok", "Sync is running",
              f"Since {_said(started_at, now)} ({_how_long(ran)})")
    else:
        check("ok", "Sync is running", "Its start time is not known.")
    # HTTPS and its certificate.
    cert = cert or {}
    if not https:
        check("bad", "HTTPS is off",
              "Turn it on on the server: " + setup_command("tls on"))
    elif cert.get("expires_at") is None:
        check("warn", "HTTPS is on", "The certificate's expiry is not known.")
    else:
        left = cert["expires_at"] - now.timestamp()
        on = _full_date(cert.get("expires", ""))
        if left <= 0:
            check("bad", "The certificate has expired",
                  f"On {on}. Make a new one on Network and HTTPS.")
        elif left <= CERT_SOON_DAYS * 86400:
            check("bad", f"The certificate expires in {_time_left(left)}",
                  f"On {on}. Make a new one on Network and HTTPS.")
        else:
            check("ok", "HTTPS is on", f"Pinned certificate, valid until {on}")
    # The newest backup.
    backups = list(backups or ())
    kept = _plural(len(backups), "backup") + " kept"
    at = _parse_at(backups[0]["at"]) if backups else None
    if not backups:
        check("warn", "No backup yet", "Make one on Backups.")
    elif at is None:
        check("warn", "The last backup's time is not known", kept)
    else:
        days = (now.date() - at.date()).days
        if days > BACKUP_OLD_DAYS:
            check("warn", f"Last backup {_date(at, now)}",
                  f"{days} days ago · {kept}")
        else:
            day = _day(backups[0]["at"], now)
            check("ok", "Backed up " + (day.lower() if days <= 1 else day),
                  f"{at.strftime('%H:%M')} · {kept}")
    # The disk the store is on.
    if not disk or not disk[0]:
        check("warn", "Disk use not known", "The server could not read it.")
    else:
        total, free = disk
        used = 100.0 * (total - free) / total
        detail = f"{_size(free)} free of {_size(total)}"
        if used > DISK_FULL_PERCENT:
            check("bad", f"Disk {int(round(used))}% full", detail)
        else:
            check("ok", f"Disk {int(round(used))}% used", detail)
    # An update, when someone checked and there is one.
    if update and update.get("newer"):
        check("warn", "An update is out",
              f"{update.get('version', '?')} is out; this server runs "
              f"{SERVER_VERSION or '?'}. Update it below.")
    return checks


def health_title(checks) -> tuple:
    """(the panel's title, its look): the first red problem, else the
    first amber one, else "Everything is running"."""
    for look in ("bad", "warn"):
        for found in checks:
            if found["look"] == look:
                return found["title"], look
    return "Everything is running", "ok"


def _toggle(label: str, n: int = 1, red: bool = False) -> str:
    """The button that opens panel ``n`` of its .hold (a <details>: it works
    without the script; CSS :has shows the panel)."""
    return (f'<details class="p{n}"><summary class="btn{" red" if red else ""}">'
            f"{_e(label)}</summary></details>")


def _panel(inner: str, n: int = 1, cancel: str = "") -> str:
    """A panel under its row or card, shown while its _toggle is open. Its
    Cancel reloads ``cancel`` without the script, closes it with it."""
    close = (f'<a class="btn plain" href="{_e(cancel)}" data-close>Cancel</a>'
             if cancel else "")
    return f'<div class="panel p{n}">{inner}{close}</div>'


def _row_menu(label: str, items: str) -> str:
    """A row's ⋯ menu: a <details>, so it opens without the script.
    ``items``: its links, forms and toggles, as HTML."""
    return (f'<details class="menu"><summary class="btn icon" '
            f'aria-label="{_e(label)}" title="{_e(label)}">⋯</summary>'
            f'<div class="pop">{items}</div></details>')


def _badge(text, look: str = "") -> str:
    """A small label for an exception: quiet, "warn" (amber) or "you"."""
    return f'<span class="badge{" " + look if look else ""}">{_e(text)}</span>'


class AdminState:
    """Everything the admin page keeps: its settings, logins and helper."""

    def __init__(self, sync, port: int = DEFAULT_ADMIN_PORT, networks=None,
                 settings_path=None, helper=None, backup_dir=None,
                 platform_name=None):
        self.sync = sync
        self.port = port
        self.networks = list(networks) if networks is not None \
            else parse_admin_networks("")
        self.settings_path = settings_path
        self.helper = helper or default_helper(sync.store.root)
        self.backup_dir = backup_dir or os.path.join(
            os.path.dirname(os.path.abspath(sync.store.root)), "backups")
        self.platform = platform_name or ("windows" if os.name == "nt"
                                          else "linux")
        self.sessions = AdminSessions()
        self.limiter = AdminLimiter()
        self.update = None              # the last "check for update"
        self.latest_release = latest_release

    @property
    def accounts(self) -> AccountStore:
        return accounts_of(self.sync)

    def setting(self, name: str) -> str:
        """A sync.env setting, read fresh (the helper may have changed it),
        else from the environment the server started with."""
        values = read_settings_file(self.settings_path)
        found = values.get(ENV_PREFIX + name) or \
            values.get(LEGACY_ENV_PREFIX + name)
        return (found or "").strip() if values else env_setting(os.environ, name)


class AdminHandler(TimedHandler):
    """The admin web page. Every request: the network gate first; every
    page but the login needs a session; every POST needs the Origin of
    this page and the session's CSRF token."""

    server_version = "SecretSpace"
    sys_version = ""

    @property
    def state(self) -> AdminState:
        return self.server.admin

    @property
    def address(self) -> str:
        return self.client_address[0]

    # -- plumbing -----------------------------------------------------------
    def _logged_address(self) -> str:
        """``address`` as a log may hold it."""
        return logged_address(self.address, getattr(
            self.state.sync, "log_addresses", "full"))

    def address_string(self) -> str:
        return self._logged_address() or "-"

    def log_message(self, fmt, *args):
        line = "admin %s - %s" % (self.address_string(), log_safe(fmt % args))
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
        recent = getattr(self.state.sync, "recent_log", None)
        if recent is not None:
            recent.append(utc_now() + " " + line)

    def _respond(self, status: int, body: bytes, content_type: str,
                 headers=()) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", ADMIN_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # same-origin, not no-referrer: under no-referrer a browser sends
        # "Origin: null" with the page's own forms, and _origin_ok refuses
        # every POST (5.1.0 could not log in). Other sites still get nothing.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self._write_timed(body)

    def _text(self, status: int, text: str) -> None:
        self._respond(status, text.encode("utf-8"), "text/plain; charset=utf-8")

    def _html(self, status: int, text: str, headers=()) -> None:
        self._respond(status, text.encode("utf-8"), "text/html; charset=utf-8",
                      headers)

    def _redirect(self, where: str, headers=()) -> None:
        self._respond(303, b"", "text/plain; charset=utf-8",
                      [("Location", where), *headers])

    @staticmethod
    def _cookie_header(name: str, value: str, end: bool = False) -> tuple:
        text = f"{name}={value}; HttpOnly; Secure; SameSite=Strict; Path=/"
        return ("Set-Cookie", text + ("; Max-Age=0" if end else ""))

    def _cookie(self, name: str) -> str:
        for part in self.headers.get("Cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return ""

    def _gate(self) -> bool:
        """The network gate: before anything else, even the login page."""
        if admin_address_allowed(self.address, self.state.networks):
            return True
        self._text(403, "Forbidden: the admin page answers only on the "
                        "networks in its admin_networks setting.")
        return False

    def _session(self):
        session = self.state.sessions.get(self._cookie(ADMIN_COOKIE))
        if session is None or session["address"] != self.address:
            return None
        if session["name"] not in self.state.accounts.admin_users.names():
            self.state.sessions.end_for(session["name"])
            return None
        return session

    def _origin_ok(self) -> bool:
        """A POST must come from this page: its Origin is this host."""
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if not origin or not host or len(host) > 300:
            return False
        return hmac.compare_digest(origin.encode("utf-8", "replace"),
                                   ("https://" + host).encode("utf-8", "replace"))

    def _form(self):
        """The POST's form fields ({name: value}), or None."""
        kind = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return None
        if kind != "application/x-www-form-urlencoded" or \
                not 0 <= length <= ADMIN_FORM_MAX:
            return None
        try:
            text = self._read_timed(length).decode("utf-8")
            fields = urllib.parse.parse_qs(text, keep_blank_values=True,
                                           max_num_fields=50)
        except (ValueError, UnicodeDecodeError):
            return None
        return {key: values[0] for key, values in fields.items()}

    def _audit(self, session, event: str, **details) -> None:
        self.state.accounts.audit(None, event, session["name"], self.address,
                                  **details)

    # -- the shell of every page --------------------------------------------
    def _shown_host(self) -> str:
        """The address the browser used, to show in the menu and on the
        login page, and nowhere else: the Host header (443 left out), or
        "this server" when it is missing or too long. Always escaped where
        it is used."""
        host = self.headers.get("Host", "").strip()
        if host.endswith(":443"):
            host = host[:-4]
        return host if 0 < len(host) <= 100 else "this server"

    @staticmethod
    def _groups(active: str) -> str:
        """The pages in their groups, the page ``active`` marked."""
        groups = ""
        for group, pages in ADMIN_GROUPS:
            links = "".join(
                f'<a href="/admin/{key}" class="on" aria-current="page">'
                f"{_e(label)}</a>" if key == active else
                f'<a href="/admin/{key}">{_e(label)}</a>'
                for key, label in pages)
            groups += f'<div class="group"><p>{_e(group)}</p>{links}</div>'
        return groups

    def _menu(self, session, active: str) -> str:
        """The menu on the left (the server, the pages in their groups, who
        is logged in and Log out), and for a phone the same in a top bar's
        Menu (a <details>: it opens without the script). CSS shows one of
        the two, never both."""
        groups = self._groups(active)
        who = (f'<div class="who"><b>{_e(session["name"])}</b>'
               '<span aria-hidden="true">·</span>'
               '<form method="post" action="/admin/logout">'
               f'<input type="hidden" name="csrf" value="{_e(session["csrf"])}">'
               '<button class="link">Log out</button></form></div>')
        title = dict(ADMIN_NAV).get(active, "")
        return (
            '<aside class="side"><div class="side-in"><div class="brand-s">'
            "<strong>SecretSpace Server</strong>"
            f"<span>{_e(self._shown_host())} · {_e(SERVER_VERSION or '?')}"
            "</span></div>"
            f'<nav aria-label="Admin pages">{groups}</nav>{who}</div></aside>'
            '<header class="top"><div><strong>SecretSpace Server</strong>'
            f"<span>{_e(title)}</span></div>"
            '<details class="navm"><summary class="btn">Menu</summary>'
            f'<div class="navpop"><nav aria-label="Admin pages">{groups}</nav>'
            f"{who}</div></details></header>")

    def _page(self, title: str, body: str, session=None, active: str = "",
              status: int = 200, headers=(), action: str = "",
              sub: str = "") -> None:
        """A page: the menu and the content beside it, whose header holds
        the page's title, a line under it (``sub``, HTML) and an action
        (``action``, HTML). Without a session (the login page): no menu,
        the body alone."""
        flash = ""
        if session is not None:
            for kind, text in session["flash"]:
                flash += (f'<div class="flash{" error" if kind == "error" else ""}"'
                          f' role="status">{_e(text)}</div>')
            session["flash"] = []
        if session is not None:
            sub = f'<p class="sub">{sub}</p>' if sub else ""
            shell = (f'<body class="app">{self._menu(session, active)}<main>'
                     f'<div class="head"><div><h1>{_e(title)}</h1>{sub}'
                     f"</div>{action}</div>{flash}{body}</main></body>")
        else:
            shell = f'<body><main class="alone">{body}</main></body>'
        self._html(status, (
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, "
            "initial-scale=1\">"
            f"<title>{_e(title)} - SecretSpace Server admin</title>"
            "<link rel=\"stylesheet\" href=\"/admin/style.css\">"
            "<script src=\"/admin/app.js\" defer></script></head>"
            f"{shell}</html>"), headers)

    def _post_form(self, session, action: str, inner: str, button: str,
                   confirm: str = "", danger: bool = False,
                   klass: str = "row", main: bool = False,
                   red: bool = False) -> str:
        """A form with one button: quiet, quiet with red text (red), red
        (danger) or, for the one main action of a page, green (main)."""
        ask = f' data-confirm="{_e(confirm)}"' if confirm else ""
        look = " class=danger" if danger else " class=main" if main else             " class=red" if red else ""
        return (f'<form class="{klass}" method="post" action="{_e(action)}"{ask}>'
                f'<input type="hidden" name="csrf" value="{_e(session["csrf"])}">'
                f'{inner}<button{look}>'
                f"{_e(button)}</button></form>")

    @staticmethod
    def _password_field(label="Your admin password") -> str:
        return (f'<input type="password" name="password" required '
                f'autocomplete="current-password" placeholder="{_e(label)}" '
                f'aria-label="{_e(label)}">')

    @staticmethod
    def _hidden(name: str, value) -> str:
        return f'<input type="hidden" name="{_e(name)}" value="{_e(value)}">'

    def _done(self, session, message: str, where: str, error: bool = False):
        session["flash"].append(("error" if error else "ok", message))
        return self._redirect(where)

    def _reask(self, session, password) -> str:
        """The admin's password, asked again before a root action or a
        change of who is admin. "" when it is right, else why not."""
        name = session["name"]
        wait, _ = self.state.limiter.take(self.address, name)
        if wait:
            return (f"Too many wrong passwords: wait {wait} s, then try "
                    "again. Nothing was done.")
        if self.state.accounts.admin_users.verify(name, password):
            self.state.limiter.cleared(self.address, name)
            return ""
        self._audit(session, "admin_reask_failed")
        return "That is not your admin password. Nothing was done."

    # -- methods ------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._gate():
            return None
        path = urllib.parse.urlsplit(self.path).path
        if path == "/admin/style.css":
            return self._respond(200, ADMIN_CSS.encode("utf-8"),
                                 "text/css; charset=utf-8")
        if path == "/admin/app.js":
            return self._respond(200, ADMIN_JS.encode("utf-8"),
                                 "text/javascript; charset=utf-8")
        if path in ADMIN_ASSETS:
            name, kind = ADMIN_ASSETS[path]
            data = admin_asset(name)
            if data is None:
                return self._text(404, "There is no such page.")
            return self._respond(200, data, kind)
        if path == "/admin/login":
            return self._login_page()
        pages = {"/admin/status": self._status, "/admin/accounts": self._accounts,
                 "/admin/vaults": self._vaults, "/admin/signup": self._signup,
                 "/admin/admins": self._admins, "/admin/log": self._log,
                 "/admin/log.csv": self._log_csv, "/admin/network": self._network,
                 "/admin/backups": self._backups}
        if path not in pages and path not in ("/", "/admin", "/admin/"):
            return self._text(404, "There is no such page.")
        session = self._session()
        if session is None:
            return self._redirect("/admin/login")
        if path in ("/", "/admin", "/admin/"):
            return self._redirect("/admin/status")
        return pages[path](session)

    def do_POST(self):
        if not self._gate():
            return None
        if not self._origin_ok():
            return self._text(403, "Refused: this request did not come from "
                                   "the admin page (Origin).")
        form = self._form()
        if form is None:
            return self._text(400, "That is not a form of the admin page.")
        path = urllib.parse.urlsplit(self.path).path
        if path == "/admin/login":
            return self._login(form)
        session = self._session()
        if session is None:
            return self._text(403, "Log in first.")
        if not hmac.compare_digest(str(form.get("csrf", "")).encode("utf-8"),
                                   session["csrf"].encode("utf-8")):
            return self._text(403, "Refused: the form's security token does "
                                   "not match. Reload the page and try again.")
        actions = {
            "/admin/logout": self._post_logout,
            "/admin/status/check-update": self._post_check_update,
            "/admin/helper": self._post_helper,
            "/admin/network/admin-networks": self._post_admin_networks,
            "/admin/accounts/disable": self._post_account,
            "/admin/accounts/enable": self._post_account,
            "/admin/accounts/delete": self._post_account,
            "/admin/vaults/remove-member": self._post_remove_member,
            "/admin/vaults/label": self._post_label_vault,
            "/admin/vaults/delete": self._post_delete_vault,
            "/admin/signup/new": self._post_signup,
            "/admin/signup/close": self._post_signup,
            "/admin/signup/token": self._post_show_token,
            "/admin/admins/set": self._post_set_admin,
            "/admin/admins/remove": self._post_remove_admin,
            "/admin/backups/make": self._post_make_backup,
            "/admin/backups/delete": self._post_delete_backup,
        }
        action = actions.get(path)
        if action is None:
            return self._text(404, "There is no such action.")
        try:
            return action(session, form, path)
        except V2Error as e:
            section = path.split("/")[2]
            return self._done(session, str(e), "/admin/" + (
                section if section in dict(ADMIN_NAV) else "status"), True)

    # -- logging in and out ----------------------------------------------------
    #: The shield of the login page (the app's mark): drawn in currentColor,
    #: so its colour comes from the style sheet.
    SHIELD = ('<svg width="26" height="26" viewBox="0 0 24 24" fill="none" '
              'stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" '
              'aria-hidden="true" focusable="false">'
              '<path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z"></path>'
              '<rect x="9" y="11" width="6" height="5" rx="1"></rect>'
              '<path d="M10 11V9.5a2 2 0 0 1 4 0V11"></path></svg>')

    def _login_page(self, error: str = "", status: int = 200) -> None:
        token = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("=")
        command = _e(admin_password_command("NAME"))
        if self.state.accounts.admin_users.names():
            note = ""
            forgot = ('<p class="forgot">Forgot it? On the server: '
                      f"<code>{command}</code></p>")
        else:
            note = ("<p class=warn>No web admin has a password yet. On the "
                    f"server: <code>{command}</code></p>")
            forgot = ""
        problem = f'<div class="flash error">{_e(error)}</div>' if error else ""
        self._page("Log in", (
            f'<div class="brand">{self.SHIELD}<span>SecretSpace Server</span>'
            '</div><div class="hello"><h1>Log in</h1>'
            f"<p>Admin page of {_e(self._shown_host())}. Web admins are not "
            "SecretSpace accounts.</p></div>"
            f"{problem}{note}"
            '<form class="login" method="post" action="/admin/login">'
            f'{self._hidden("csrf", token)}'
            '<label>Admin name<input id="name" name="name" required '
            'autocomplete="username" placeholder="Your admin name" autofocus>'
            '</label><label>Password<input id="password" name="password" '
            'type="password" required autocomplete="current-password" '
            'placeholder="Your password"></label>'
            f"<button class=main>Log in</button></form>{forgot}"),
            status=status,
            headers=[self._cookie_header(ADMIN_LOGIN_COOKIE, token)])

    def _login(self, form):
        expected = self._cookie(ADMIN_LOGIN_COOKIE)
        if not expected or not hmac.compare_digest(
                str(form.get("csrf", "")).encode("utf-8"),
                expected.encode("utf-8")):
            return self._text(403, "Refused: the login form's security token "
                                   "does not match. Reload the page.")
        # A name no admin can have is a wrong one, and is neither kept nor
        # worth a hash; the try counts for its address all the same.
        name = str(form.get("name", "")).strip()
        name = name if VALID_ADMIN.fullmatch(name) else ""
        shown = name or "?"
        wait, first = self.state.limiter.take(self.address, name)
        if wait:
            if first:
                self.state.accounts.audit(None, "admin_login_paused", shown,
                                          self.address)
            return self._login_page(f"Too many failed logins: wait {wait} s, "
                                    "then try again.", 429)
        if not name or not self.state.accounts.admin_users.verify(
                name, form.get("password", "")):
            self.state.accounts.audit(None, "admin_login_failed", shown,
                                      self.address)
            return self._login_page("Wrong name or password.", 401)
        self.state.limiter.cleared(self.address, name)
        token = self.state.sessions.create(name, self.address)
        self.state.accounts.audit(None, "admin_login", name, self.address)
        return self._redirect("/admin/status", [
            self._cookie_header(ADMIN_COOKIE, token),
            self._cookie_header(ADMIN_LOGIN_COOKIE, "", end=True)])

    def _post_logout(self, session, form, path):
        self._audit(session, "admin_logout")
        self.state.sessions.end(self._cookie(ADMIN_COOKIE))
        return self._redirect("/admin/login",
                              [self._cookie_header(ADMIN_COOKIE, "", end=True)])

    # -- Status -----------------------------------------------------------------
    #: The mark of each look of a health check (the words say it too).
    MARKS = {"ok": "✓", "warn": "!", "bad": "✕"}

    def _status(self, session):
        state, accounts, sync = self.state, self.state.accounts, self.state.sync
        try:
            usage = shutil.disk_usage(accounts.root if os.path.isdir(accounts.root)
                                      else sync.store.root)
            disk = (usage.total, usage.free)
        except OSError:
            disk = None
        cert = getattr(sync, "tls_cert", None)
        backups = list_backups(state.backup_dir)
        update = state.update
        checks = health_checks(getattr(sync, "started_at", ""),
                               getattr(sync, "started", None), bool(cert),
                               certificate_facts(cert) if cert else {},
                               backups, disk, update)
        title, look = health_title(checks)
        rows = "".join(
            f'<div class="check c-{c["look"]}"><i aria-hidden="true">'
            f'{self.MARKS[c["look"]]}</i><p><b>{_e(c["title"])}</b>'
            f'<span>{_e(c["detail"])}</span></p></div>' for c in checks)
        check = self._post_form(session, "/admin/status/check-update", "",
                                "Check for update", klass="act")
        body = (f'<section class="card health" aria-labelledby="health">'
                f'<div class="title"><span class="lamp {look}" '
                f'aria-hidden="true"></span><h2 id="health">{_e(title)}</h2>'
                f'{check}</div><div class="checks">{rows}</div></section>')
        # This server, in plain words.
        version = _e(SERVER_VERSION or "?")
        if update is None:
            version += ' <span class="muted">(not checked for updates)</span>'
        elif update.get("error"):
            version += (' <span class="bad">(could not check: '
                        f"{_e(update['error'])})</span>")
        elif update.get("newer"):
            version += (f' <span class="warn">· {_e(update["version"])} is '
                        f'out</span> <span class="muted">(checked '
                        f"{_e(_said(update['at']))})</span>")
        else:
            version += (' <span class="muted">(the newest, checked '
                        f"{_e(_said(update['at']))})</span>")
        facts = (
            ("Version", version),
            ("Platform", _e(platform_words())),
            ("Ports", _e(f"Sync {sync.server_address[1]} · this page "
                         f"{state.port}")),
            ("Apps it serves", _e(apps_served())),
            ("Store", _e(f"{_size(accounts.store_bytes())} in "
                         f"{os.path.dirname(accounts.root)}")),
            ("Admin networks", _e(", ".join(str(n) for n in state.networks))))
        server = ('<section class="card"><h2>This server</h2><dl class="facts">' +
                  "".join(f"<dt>{label}</dt><dd>{value}</dd>"
                          for label, value in facts) + "</dl></section>")
        # Small counts that lead to their pages.
        people = accounts.admin_accounts()
        off = sum(1 for a in people if a["disabled"])
        if not people:
            said = "accounts yet"
        elif len(people) == 1:
            said = "account, " + ("disabled" if off else "active")
        elif not off:
            said = "accounts, " + ("both" if len(people) == 2 else "all") + \
                " active"
        else:
            said = f"accounts, {len(people) - off} active · {off} disabled"
        vaults = accounts.admin_vaults()
        shared = sum(1 for v in vaults if v["kind"] != "personal")
        vaults_said = ("vaults yet" if not vaults else
                       ("vault" if len(vaults) == 1 else "vaults") +
                       (f", {shared} shared" if shared else ", none shared"))
        if backups:
            backups_said = (("backup" if len(backups) == 1 else "backups") +
                            f" kept, newest {_said(backups[0]['at'])}")
        else:
            backups_said = "backups yet"

        def count(page, n, words):
            return (f'<a class="count" href="/admin/{page}"><strong>{n}</strong>'
                    f" <span>{_e(words)}</span></a>")
        body += (f'<div class="split">{server}<div class="counts">' +
                 count("accounts", len(people), said) +
                 count("vaults", len(vaults), vaults_said) +
                 count("backups", len(backups), backups_said) + "</div></div>")
        # Update and restart, folded: rare, and each asks for the password.
        newer = bool(update and update.get("newer"))
        body += (f'<details class="fold"{" open" if newer else ""}>'
                 "<summary>Update or restart the server</summary>"
                 "<p>Both run as root through the admin helper, and ask for "
                 "your password again. Every device reconnects by itself.</p>")
        body += self._post_form(
            session, "/admin/helper",
            self._hidden("action", "update") + self._password_field(),
            "Update the server",
            confirm="Update SecretSpace Server now? It restarts, and every "
                    "device reconnects by itself.")
        body += self._post_form(
            session, "/admin/helper",
            self._hidden("action", "restart") + self._password_field(),
            "Restart the server", confirm="Restart the server now?")
        body += "</details>"
        return self._page("Status", body, session, "status")

    def _post_check_update(self, session, form, path):
        state = self.state
        self._audit(session, "admin_update_check")
        try:
            found = state.latest_release(state.platform)
            state.update = {"version": found["version"], "at": utc_now(),
                            "newer": version_tuple(found["version"]) >
                            version_tuple(SERVER_VERSION)}
        except Exception as e:      # the network, GitHub, its answer
            state.update = {"error": str(e)[:200] or type(e).__name__,
                            "at": utc_now()}
        return self._redirect("/admin/status")

    def _post_helper(self, session, form, path):
        action = str(form.get("action", ""))
        args = [str(form[key]).strip() for key in ("arg1", "arg2")
                if str(form.get(key, "")).strip()]
        back = "/admin/status" if action in ("update", "restart") \
            else "/admin/log" if action == "set-log" else "/admin/network"
        try:
            if action == "set-admin-networks":
                # Only through Allowed networks, which checks the admin
                # keeps their own way in.
                raise ValueError("Change who may open this page in its "
                                 "own card on Network and HTTPS.")
            args = check_helper_request(action, args)
        except ValueError as e:
            return self._done(session, f"{e} Nothing was done.", back, True)
        problem = self._reask(session, form.get("password", ""))
        if problem:
            return self._done(session, problem, back, True)
        return self._call_helper(session, action, args, back, then=(
            " The server restarts now: log in again in a minute."
            if action == "set-log" else ""))

    def _post_admin_networks(self, session, form, path):
        """Allowed networks: a new admin_networks list, through the helper
        (it writes sync.env, the firewall, and restarts the server). Never
        one without the admin's own address in it."""
        back = "/admin/network"
        text = ",".join(part.strip() for part in
                        str(form.get("networks", "")).strip().split(","))
        try:
            networks = check_admin_networks(text)
        except ValueError as e:
            return self._done(session, f"{e} Nothing was done.", back, True)
        if not admin_address_allowed(self.address, networks):
            return self._done(
                session, f"You would lock yourself out: your address "
                f"{self.address} is in none of these networks. Nothing was "
                "done.", back, True)
        problem = self._reask(session, form.get("password", ""))
        if problem:
            return self._done(session, problem, back, True)
        listed = ",".join(str(n) for n in networks)
        self._audit(session, "admin_networks_set", networks=listed)
        return self._call_helper(session, "set-admin-networks", [listed], back,
                                 then=" The server restarts now: log in "
                                      "again in a minute.")

    def _call_helper(self, session, action, args, back, then=""):
        """Ask the helper (``args`` already checked), audit, say its answer;
        ``then`` is added to the answer when it is done."""
        try:
            reply = self.state.helper.call({"action": action, "args": args,
                                            "admin": session["name"],
                                            "address": self._logged_address()})
        except HelperError as e:
            self._audit(session, "admin_helper", action=action, args=args,
                        ok=False)
            return self._done(session, str(e), back, True)
        ok = reply.get("ok") is True
        self._audit(session, "admin_helper", action=action, args=args, ok=ok)
        message = str(reply.get("message", "") or "")[:4000]
        message = message or ("Done." if ok else "The helper refused.")
        return self._done(session, message + (then if ok else ""), back,
                          not ok)

    # -- Accounts ------------------------------------------------------------------
    def _query(self) -> dict:
        """The page address's ?fields: {name: first value}."""
        try:
            found = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query,
                                          max_num_fields=10)
        except ValueError:
            return {}
        return {key: values[0] for key, values in found.items()}

    def _accounts(self, session):
        found = self.state.accounts.admin_accounts()
        # ?q= (Find an account): a part of a name, at most 64 characters.
        text = self._query().get("q", "").strip()[:ADMIN_QUERY_MAX]
        shown = [a for a in found if text.lower() in a["username"].lower()]
        off = sum(1 for a in found if a["disabled"])
        here = "/admin/accounts" + (
            "?" + urllib.parse.urlencode({"q": text}) if text else "")
        # Who disabled each disabled account, and when: the newest line.
        disabled_by = {}
        if off:
            for line in self.state.accounts.login_log(ADMIN_LOG_LINES * 10):
                if line.get("event") == "admin_disable":
                    disabled_by.setdefault(str(line.get("account", "")), line)
        rows = ""
        for a in shown:
            name = a["username"]
            meta = [_e(_plural(a["vaults"], "vault"))]
            meta.append(f"last login {_time(a['last_login'], _said)}"
                        if a["last_login"] else "never logged in")
            badges = ""
            if a["disabled"]:
                badges += " " + _badge("Disabled")
                line = disabled_by.get(name)
                if line:
                    meta.append(f"disabled by {_e(line.get('by') or '?')} "
                                f"{_time(line.get('at', ''), _on_day)}")
            elif a["created_at"]:
                meta.append(f"since {_time(a['created_at'], _bare_day)}")
            if not a["pq_keys"]:
                badges += " " + _badge("Not post-quantum yet", "warn")
                if not a["disabled"]:
                    meta.append(f"updates when {_e(name)} next logs in")
            toggle = self._post_form(
                session, "/admin/accounts/" + ("enable" if a["disabled"]
                                               else "disable"),
                self._hidden("name", name),
                "Enable" if a["disabled"] else "Disable",
                confirm="" if a["disabled"] else
                f"Disable {name}? Its devices are logged out at once.",
                klass="act")
            vaults = "/admin/vaults?" + urllib.parse.urlencode({"q": name})
            menu = _row_menu(
                f"Actions for {name}",
                f'<a href="{_e(vaults)}">Show its vaults</a>{toggle}<hr>' +
                _toggle("Delete account…", red=True))
            delete = self._post_form(
                session, "/admin/accounts/delete",
                self._hidden("name", name) +
                f'<input name="confirm" required autocomplete="off" '
                f'placeholder="{_e(name)}" aria-label="Type {_e(name)} to '
                'confirm">', f"Delete {name}", danger=True,
                confirm=f"Delete the account {name}, its personal vault and "
                        "its place in every shared vault?")
            rows += (
                f'<div class="item hold"><div class="info"><strong>{_e(name)}'
                f'{badges}</strong><span>{" · ".join(meta)}</span></div>{menu}'
                + _panel(
                    f"<p>Deleting <b>{_e(name)}</b> moves its personal vault, "
                    "and every vault only it is in, to <b>_v2/deleted</b> on "
                    "the server, and takes it out of every shared vault. It "
                    "is refused while it is the only owner of a vault that "
                    "others are in. Type the name to confirm.</p>" + delete,
                    cancel=here) + "</div>")
        if not rows:
            rows = ('<p class="muted">' + (
                f"No account name has “{_e(text)}” in it." if text
                else "No accounts yet.") + "</p>")
        counts = (f"{_plural(len(found), 'account')} · "
                  f"{len(found) - off} active · {off} disabled")
        if text:
            counts += (f" · showing {len(shown)} with “{_e(text)}” "
                       '<a href="/admin/accounts">Show all</a>')
        find = ('<form class="find" method="get" action="/admin/accounts" '
                'role="search"><input type="search" name="q" '
                f'value="{_e(text)}" maxlength="{ADMIN_QUERY_MAX}" '
                'placeholder="Find an account" aria-label="Find an account">'
                "</form>")
        body = (f'<div class="list">{rows}</div><p class="foot">Every account '
                "here uses post-quantum keys unless it says otherwise.</p>")
        return self._page("Accounts", body, session, "accounts", action=find,
                          sub=counts)

    def _post_account(self, session, form, path):
        what = path.rsplit("/", 1)[1]
        name = str(form.get("name", ""))
        accounts = self.state.accounts
        if not valid_username(name) or accounts.account(name) is None:
            return self._done(session, "There is no such account.",
                              "/admin/accounts", True)
        if what == "delete":
            if form.get("confirm", "") != name:
                return self._done(session, f"Type {name} to delete it. "
                                           "Nothing was deleted.",
                                  "/admin/accounts", True)
            done = accounts.delete_account(name)
            self._audit(session, "admin_delete", account=name)
            return self._done(session, (
                f"Deleted {name}: {done['vaults_deleted']} vault(s) moved to "
                f"_v2/deleted, taken out of {done['vaults_left']} shared "
                "vault(s)."), "/admin/accounts")
        accounts.set_disabled(name, what == "disable")
        self._audit(session, "admin_" + what, account=name)
        return self._done(session, f"{name} is {what}d" + (
            "; its devices were logged out." if what == "disable" else "."),
            "/admin/accounts")

    # -- Vaults --------------------------------------------------------------------
    def _vaults(self, session):
        accounts = self.state.accounts
        # Shared vaults first (what an admin acts on), then the personal.
        vaults = sorted(accounts.admin_vaults(),
                        key=lambda v: v["kind"] == "personal")
        labels = accounts.admin_labels.all()
        # ?q= (Find a vault): a part of its label, its id or a member's name.
        text = self._query().get("q", "").strip()[:ADMIN_QUERY_MAX]
        wanted = text.lower()

        def matches(v):
            return (not wanted or wanted in v["id"] or
                    wanted in labels.get(v["id"], "").lower() or
                    any(wanted in m["username"].lower() for m in v["members"]))
        shown = [v for v in vaults if matches(v)]
        here = "/admin/vaults" + (
            "?" + urllib.parse.urlencode({"q": text}) if text else "")
        now = datetime.now(timezone.utc)
        rows = ""
        for v in shown:
            short = v["id"][:8]
            label = labels.get(v["id"], "")
            personal = v["kind"] == "personal"
            members = v["members"]
            if personal:
                owners = [m["username"] for m in members[:1]]
                owner = accounts.account(owners[0]) if owners else None
                classic = not (owner and owner.get("mlkem_public"))
                kind = "personal"
            else:
                owners = [m["username"] for m in members if m["role"] == "owner"]
                classic = v["post_quantum"] != "yes"
                others = [m for m in members if m["username"] not in owners]
                kind = ("shared with " + _names(
                    f"{_e(m['username'])} ({_e(m['role'])})" for m in others)
                        if others else "shared with nobody else yet")
            who = f"<b>{_e(', '.join(owners) or 'no owner')}</b>"
            at = _parse_at(v["updated_at"])
            if at is None:
                changed = "never changed"
            elif (now.date() - at.date()).days > 7:
                changed = "not changed since " + _time(v["updated_at"],
                                                       _bare_day)
            else:
                changed = "changed " + _time(v["updated_at"], _said)
            meta = f"{who} · {kind} · {_e(_size(v['bytes']))} · {changed}"
            badge = ""
            if classic:
                behind = [m["username"] for m in members
                          if m["wrap"] == "classic"] if not personal else []
                badge = (' <span class="badge warn"' +
                         (f' title="{_e("A classic key for " + ", ".join(behind))}"'
                          if behind else "") + ">Not post-quantum yet</span>")
            code = f'<code title="{_e(v["id"])}">{_e(short)}</code>'
            name = (f'<span class="label">{_e(label)}</span>' if label else
                    '<span class="nolabel">No label</span>')
            labeller = _panel(
                f'<p class="title">Label for {_e(short)}</p>' + self._post_form(
                    session, "/admin/vaults/label",
                    self._hidden("vault", v["id"]) +
                    f'<input name="label" value="{_e(label)}" '
                    f'maxlength="{ADMIN_LABEL_MAX}" autocomplete="off" '
                    'placeholder="Label, e.g. Family" '
                    f'aria-label="Label for vault {_e(short)}">',
                    "Save label") +
                '<a class="btn plain" href="' + _e(here) + '" data-close>'
                "Cancel</a><p>Only seen here, on the admin page: the label is "
                "not sent to anyone's apps. Each app shows the vault's short "
                f"id (<b>{_e(short)}</b>) in the vault's settings, which is "
                "how to tell which vault is which. Leave it empty to take the "
                "label away.</p>", 3)
            if personal:
                account = "/admin/accounts?" + urllib.parse.urlencode(
                    {"q": owners[0] if owners else ""})
                menu = _row_menu(
                    f"More for vault {short}",
                    "<p>A personal vault goes with its account.</p>"
                    f'<a href="{_e(account)}">Show its account</a>')
                panels = labeller
            else:
                options = "".join(f'<option value="{_e(m["username"])}">'
                                  f'{_e(m["username"])} ({_e(m["role"])})'
                                  "</option>" for m in members)
                remove = self._post_form(
                    session, "/admin/vaults/remove-member",
                    self._hidden("vault", v["id"]) +
                    f'<select name="member" aria-label="Member">{options}'
                    "</select>", "Remove member",
                    confirm="Take this member out of the vault? Its key is "
                            "not changed: an owner should give the vault a "
                            "new key from a device afterwards.")
                delete = self._post_form(
                    session, "/admin/vaults/delete",
                    self._hidden("vault", v["id"]) +
                    f'<input name="confirm" required autocomplete="off" '
                    f'placeholder="{_e(short)}" aria-label="Type {_e(short)} '
                    'to delete the vault">', "Delete vault", danger=True,
                    confirm="Delete this vault for every member? It is kept "
                            "in _v2/deleted on the server.")
                menu = _row_menu(f"More for vault {short}",
                                 _toggle("Remove a member…", 1) + "<hr>" +
                                 _toggle("Delete vault…", 2, red=True))
                panels = (
                    _panel("<p>The member no longer gets the vault. Its key "
                           "is not changed (the server cannot): an owner "
                           "should give the vault a new key from a device "
                           "afterwards.</p>" + remove, 1, here) +
                    _panel(f"<p>Deletes vault <b>{_e(short)}</b> for every "
                           "member. It is kept in <b>_v2/deleted</b> on the "
                           "server. Type its short id to confirm.</p>" +
                           delete, 2, here) + labeller)
            rows += (
                f'<div class="item hold"><div class="info"><strong>{name}'
                f"{code}{badge}</strong><span>{meta}</span></div>"
                f'<div class="acts">{_toggle("Label…", 3)}{menu}</div>'
                f"{panels}</div>")
        shared = sum(1 for v in vaults if v["kind"] != "personal")
        sub = (f"{_plural(len(vaults), 'vault')} · {shared} shared. Names and "
               "contents are encrypted; your label is only seen here.")
        if text:
            sub += (f" Showing {len(shown)} with “{_e(text)}”: "
                    '<a href="/admin/vaults">Show all</a>')
        if not rows:
            rows = ('<p class="muted">' + (
                f"No vault has “{_e(text)}” in its label, id or members."
                if text else "No vaults yet.") + "</p>")
        find = ('<form class="find" method="get" action="/admin/vaults" '
                'role="search"><input type="search" name="q" '
                f'value="{_e(text)}" maxlength="{ADMIN_QUERY_MAX}" '
                'placeholder="Find a label, id or owner" '
                'aria-label="Find a vault"></form>')
        body = f'<div class="list">{rows}</div>'
        return self._page("Vaults", body, session, "vaults", action=find,
                          sub=sub)

    def _post_remove_member(self, session, form, path):
        vault_id = str(form.get("vault", ""))
        member = str(form.get("member", ""))
        self.state.accounts.admin_remove_member(vault_id, member)
        self.state.accounts.audit(vault_id, "member_removed_by_admin",
                                  session["name"], self.address, member=member)
        self._audit(session, "admin_member_removed", vault=vault_id,
                    member=member)
        return self._done(session, f"{member} is no longer in vault "
                                   f"{vault_id[:8]}. Give the vault a new key "
                                   "from an owner's device.", "/admin/vaults")

    def _post_label_vault(self, session, form, path):
        vault_id = str(form.get("vault", ""))
        try:
            label = self.state.accounts.admin_labels.set(
                vault_id, str(form.get("label", "")))
        except ValueError as e:
            return self._done(session, str(e), "/admin/vaults", True)
        self._audit(session, "admin_vault_labelled", vault=vault_id,
                    label=label)
        return self._done(session, f"Vault {vault_id[:8]} is now labelled "
                                   f"“{label}”." if label else
                          f"Vault {vault_id[:8]} has no label now.",
                          "/admin/vaults")

    def _post_delete_vault(self, session, form, path):
        vault_id = str(form.get("vault", ""))
        if not VAULT_ID.fullmatch(vault_id) or form.get("confirm", "") != vault_id[:8]:
            return self._done(session, "Type the vault's short id to delete "
                                       "it. Nothing was deleted.",
                              "/admin/vaults", True)
        accounts = self.state.accounts
        if not os.path.isdir(os.path.join(accounts.vaults.root, vault_id)):
            return self._done(session, "There is no such vault.",
                              "/admin/vaults", True)
        members = accounts._read_json(accounts._members_path(vault_id)) or {}
        if members.get("kind", "personal") == "personal":
            return self._done(session, "A personal vault goes with its "
                                       "account: delete the account instead.",
                              "/admin/vaults", True)
        # Logged in the vault first: the line then leaves with its folder.
        accounts.audit(vault_id, "vault_deleted_by_admin", session["name"],
                       self.address)
        accounts.admin_delete_vault(vault_id)
        self._audit(session, "admin_vault_deleted", vault=vault_id)
        return self._done(session, f"Deleted vault {vault_id[:8]} (kept in "
                                   "_v2/deleted).", "/admin/vaults")

    # -- Sign-up ------------------------------------------------------------------
    def _last_event(self, event: str):
        """The newest line of ``event`` in the log of logins, or None."""
        for line in self.state.accounts.login_log(ADMIN_LOG_LINES * 10):
            if line.get("event") == event:
                return line
        return None

    def _signup(self, session):
        signup = self.state.accounts.signup()
        close = self._post_form(session, "/admin/signup/close", "",
                                "Close sign-up", confirm="Close sign-up?",
                                klass="act", red=True)
        new = self._post_form(session, "/admin/signup/new", "",
                              "Make a new code",
                              confirm="Make a new sign-up code? The old "
                                      "one (or the token) stops working "
                                      "for sign-up.", main=True, klass="act")
        if signup is None:
            look, title = "", "Sign-up is open"
            text = ("People sign up with the server's token: the server's "
                    "token is the sign-up code until an admin makes a code "
                    "here. Make a new code to give people one of their own, "
                    "or close sign-up.")
            buttons = close + new
        elif signup["open"]:
            look, title = "", "Sign-up is open"
            made = self._last_event("admin_signup_new")
            by = (f", made by <b>{_e(made.get('by') or '?')}</b> "
                  f"{_time(made.get('at', ''), _on_day)}" if made else "")
            text = (f'People sign up with the code <span class="code">'
                    f'{_e(signup["code"])}</span>{by}. Anyone with it can make '
                    "an account until you make a new code or close sign-up.")
            copy = (f'<button type="button" data-copy="{_e(signup["code"])}" '
                    "hidden>Copy code</button>")
            buttons = copy + close + new
        else:
            look, title = "bad", "Sign-up is closed"
            text = ("Nobody can make an account on this server. Open sign-up "
                    "to make a new code.")
            # Opening is making a new code, as Make a new code does.
            buttons = self._post_form(
                session, "/admin/signup/new", "", "Open sign-up",
                confirm="Open sign-up with a new code?", main=True,
                klass="act")
        body = (f'<section class="card health"><div class="title">'
                f'<span class="lamp {look}" aria-hidden="true"></span>'
                f'<h2>{_e(title)}</h2><div class="acts">{buttons}</div></div>'
                f'<p class="muted state">{text}</p></section>')
        if signup is None:              # else the token opens nothing
            body += ('<section class="card"><h2>Server token</h2>'
                     '<p class="muted">The sign-up code for now. It stays '
                     "hidden until you type your password.</p>")
            body += self._post_form(session, "/admin/signup/token",
                                    self._password_field(), "Show the token")
            body += "</section>"
        return self._page("Sign-up", body, session, "signup",
                          sub="Who may make an account on this server.")

    def _post_signup(self, session, form, path):
        accounts = self.state.accounts
        if path.endswith("/new"):
            accounts.new_signup_code()
            self._audit(session, "admin_signup_new")
            return self._done(session, "Made a new sign-up code.",
                              "/admin/signup")
        accounts.close_signup()
        self._audit(session, "admin_signup_off")
        return self._done(session, "Sign-up is closed.", "/admin/signup")

    def _post_show_token(self, session, form, path):
        problem = self._reask(session, form.get("password", ""))
        if problem:
            return self._done(session, problem, "/admin/signup", True)
        if self.state.accounts.signup() is not None:
            return self._done(session, "The server's token is not used any "
                                       "more: sign-up has its own code, or "
                                       "is closed.", "/admin/signup", True)
        self._audit(session, "admin_token_shown")
        return self._done(session, "The server's token: " +
                          str(self.state.sync.token), "/admin/signup")

    # -- Web admins -----------------------------------------------------------------
    def _admins(self, session):
        users = self.state.accounts.admin_users
        records = users.records()
        names = users.names()
        logins = self.state.accounts._last_login_lines("admin_login")
        rows = ""
        for name in names:
            you = name == session["name"]
            now = self.state.sessions.addresses(name)
            last = logins.get(name)
            if now:
                seen = "Logged in now from " + _e(", ".join(now))
            elif last:
                seen = (f"Last logged in {_time(last.get('at', ''), _said)}" +
                        (f" from {_e(last.get('address'))}"
                         if last.get("address") else ""))
            else:
                seen = "Never logged in"
            changed = records[name]["changed_at"]
            if changed:
                seen += f" · password set {_time(changed, _bare_day)}"
            if you or len(names) <= 1:
                why = ("You cannot remove yourself: another admin can, or "
                       "the setup on the server." if you else
                       "The last web admin stays.")
                items = (f'<button class="red" disabled type="button" '
                         f'title="{_e(why)}">Remove…</button>'
                         f"<p>{_e(why)}</p>")
                panel = ""
            else:
                items = _toggle("Remove…", red=True)
                panel = _panel(
                    f"<p>Remove the web admin <b>{_e(name)}</b>? It is logged "
                    "out at once. Type your password to confirm.</p>" +
                    self._post_form(session, "/admin/admins/remove",
                                    self._hidden("name", name) +
                                    self._password_field(), "Remove",
                                    danger=True,
                                    confirm=f"Remove the web admin {name}?"),
                    cancel="/admin/admins")
            rows += (f'<div class="item hold"><div class="info"><strong>'
                     f'{_e(name)}{" " + _badge("You", "you") if you else ""}'
                     f"</strong><span>{seen}</span></div>"
                     f'{_row_menu(f"Actions for {name}", items)}{panel}</div>')
        form = self._post_form(
            session, "/admin/admins/set",
            '<div class="fields">'
            '<label>Name<input name="name" required placeholder="e.g. maria" '
            'autocomplete="off"></label>'
            '<label>Your password<input type="password" name="password" '
            'required autocomplete="current-password" placeholder="To '
            'confirm it is you"></label>'
            '<label>New password<input type="password" name="new" required '
            'autocomplete="new-password" placeholder="At least '
            f'{ADMIN_PASSWORD_MIN} characters"></label>'
            '<label>New password again<input type="password" name="again" '
            'required autocomplete="new-password" placeholder="The same '
            'again"></label></div>', "Save web admin", main=True,
            klass="stack")
        body = (f'<div class="list">{rows}</div>'
                '<section class="card"><h2>Add or change a web admin</h2>'
                '<p class="muted">A name that exists gets the new password, '
                "and is logged out everywhere else.</p>" + form +
                '<p class="muted">Forgot a password? On the server: <code>' +
                _e(admin_password_command("NAME")) + "</code></p></section>")
        return self._page("Web admins", body, session, "admins",
                          sub="Who can log in to this page. They are not "
                              "SecretSpace accounts.")

    def _post_set_admin(self, session, form, path):
        name = str(form.get("name", "")).strip()
        problem = admin_password_problem(form.get("new", ""), form.get("again", ""))
        if problem:
            return self._done(session, problem + " Nothing changed.",
                              "/admin/admins", True)
        problem = self._reask(session, form.get("password", ""))
        if problem:
            return self._done(session, problem, "/admin/admins", True)
        try:
            added = self.state.accounts.admin_users.set_password(name, form["new"])
        except ValueError as e:
            return self._done(session, f"{e} Nothing changed.", "/admin/admins",
                              True)
        self.state.sessions.end_for(name, keep=session)
        self._audit(session, "admin_web_admin_added" if added
                    else "admin_web_password_changed", admin=name)
        return self._done(session, f"Added the web admin {name}." if added else
                          f"Changed the password of {name}.", "/admin/admins")

    def _post_remove_admin(self, session, form, path):
        name = str(form.get("name", ""))
        users = self.state.accounts.admin_users
        if name == session["name"]:
            return self._done(session, "You cannot remove yourself here: "
                                       "another admin can, or the setup on "
                                       "the server.", "/admin/admins", True)
        if name not in users.names():
            return self._done(session, "There is no such web admin.",
                              "/admin/admins", True)
        if len(users.names()) <= 1:
            return self._done(session, "The last web admin stays.",
                              "/admin/admins", True)
        problem = self._reask(session, form.get("password", ""))
        if problem:
            return self._done(session, problem, "/admin/admins", True)
        users.remove(name)
        self.state.sessions.end_for(name)
        self._audit(session, "admin_web_admin_removed", admin=name)
        return self._done(session, f"Removed the web admin {name}.",
                          "/admin/admins")

    # -- Log ------------------------------------------------------------------------
    LOG_KINDS = {"all": "Everything", "logins": "Sign-ins",
                 "failed": "Failed", "admin": "Admin actions"}

    #: How many of the page's own web requests the Log shows, folded.
    REQUESTS_SHOWN = 50

    #: What each event of the log of logins says, after who did it. {field}
    #: is a field of the line (shown escaped); anything a line has beyond
    #: these is shown after it. A failure is marked "failed" beside it.
    LOG_TEXT = {
        "login": "signed in",
        "login_failed": "tried to sign in",
        "password_changed": "changed the account's password",
        "login_key_added": "added the signature to the account's login",
        "account_created": "made an account (signed up)",
        "account_converted": "moved the account to post-quantum keys",
        "account_recovered": "recovered the account",
        "recovery_failed": "tried to recover the account",
        "recovery_phrase_changed": "changed the recovery phrase",
        "device_added": "signed in with a new device ({device})",
        "device_removed": "removed the device {device}",
        "device_wiped": "deleted the account from the removed device "
                        "{device} (so the device says)",
        "address_paused": "too many tries from one address: it has to wait",
        "admin_login": "logged in to this page",
        "admin_login_failed": "tried to log in to this page",
        "admin_login_paused": "was paused: too many failed logins to this page",
        "admin_logout": "logged out of this page",
        "admin_reask_failed": "typed a wrong admin password",
        "admin_disable": "disabled the account {account}",
        "admin_enable": "enabled the account {account}",
        "admin_delete": "deleted the account {account}",
        "admin_member_removed": "took {member} out of vault {vault}",
        "admin_vault_deleted": "deleted vault {vault}",
        "admin_vault_labelled": "labelled vault {vault}",
        "admin_signup_new": "made a new sign-up code",
        "admin_signup_off": "closed sign-up",
        "admin_token_shown": "showed the server's token",
        "admin_web_admin_added": "added the web admin {admin}",
        "admin_web_admin_removed": "removed the web admin {admin}",
        "admin_web_password_changed": "changed the password of {admin}",
        "admin_networks_set": "changed who may open this page",
        "admin_log_downloaded": "downloaded the log",
        "admin_update_check": "checked for an update",
        "admin_helper": "asked the admin helper to {action}",
        "admin_backup_made": "made a backup",
        "admin_backup_deleted": "deleted the backup {backup}",
    }

    #: The admin helper's actions, as the Log says them.
    HELPER_WORDS = {"update": "update the server", "restart": "restart the server",
                    "set-port": "change a port",
                    "set-admin-networks": "change who may open this page",
                    "set-log": "change what the logs keep",
                    "firewall-allow": "let an address in",
                    "firewall-remove": "stop letting an address in",
                    "tls-new": "make a new certificate"}

    @classmethod
    def _log_what(cls, line) -> tuple:
        """(what the line says, escaped HTML; "bad" for a failure, else "")."""
        event = str(line.get("event", ""))
        rest = {k: v for k, v in line.items()
                if k not in ("at", "event", "by", "address")}
        failed = event.endswith(("_failed", "_paused")) or \
            rest.get("ok") is False
        rest.pop("ok", None)            # the "failed" mark says it
        pattern = cls.LOG_TEXT.get(event)
        if pattern is None:
            what = _e(event.replace("_", " "))
        else:
            used = set(re.findall(r"\{(\w+)\}", pattern))

            def field(found):
                value = rest.get(found.group(1), "?")
                if found.group(1) == "vault" and isinstance(value, str):
                    value = value[:8]
                if found.group(1) == "action" and event == "admin_helper":
                    value = cls.HELPER_WORDS.get(str(value), value)
                return _e(value)
            what = re.sub(r"\{(\w+)\}", field, _e(pattern))
            rest = {k: v for k, v in rest.items() if k not in used}

        def shown(value):
            if isinstance(value, list):
                return " ".join(str(v) for v in value)
            return value if isinstance(value, str) else json.dumps(value)
        if rest:
            what += " <small>" + _e(", ".join(
                f"{k}: {shown(v)}" for k, v in sorted(rest.items()))) + \
                "</small>"
        return what, "bad" if failed else ""

    def _log_lines(self):
        query = self._query()
        kind = query.get("kind", "all")
        kind = kind if kind in self.LOG_KINDS else "all"
        text = query.get("q", "").strip()[:ADMIN_QUERY_MAX]
        lines = []
        for line in self.state.accounts.login_log(ADMIN_LOG_LINES):
            event = str(line.get("event", ""))
            if kind == "logins" and event not in ("login", "admin_login"):
                continue
            if kind == "failed" and not event.endswith(("_failed", "_paused")):
                continue
            if kind == "admin" and not event.startswith("admin_"):
                continue
            if text and text.lower() not in json.dumps(line).lower() and \
                    text.lower() not in html.unescape(
                        re.sub("<[^>]+>", "", self._log_what(line)[0])).lower():
                continue
            lines.append(line)
        return kind, text, lines

    #: The log_addresses settings, as the Log page says them.
    ADDRESS_WORDS = {
        "full": "In full",
        "short": "Shortened: the network only (192.168.1.0)",
        "off": "Not written"}

    def _log_settings(self, session) -> str:
        """What the logs keep: the addresses in them, and for how long."""
        accounts = self.state.accounts
        mode, days = accounts.log_addresses, accounts.log_days
        options = "".join(
            f'<option value="{key}"{" selected" if key == mode else ""}>'
            f"{_e(words)}</option>" for key, words in self.ADDRESS_WORDS.items())
        kept = _plural(days, "day") if days else \
            "No limit of days (only the size of the files)"
        return (
            '<section class="card hold" id="keeps"><h2>What the logs keep</h2>'
            '<dl class="kv"><dt>Addresses of devices</dt>'
            f"<dd>{_e(self.ADDRESS_WORDS[mode])}</dd>"
            "<dt>Lines of this log and of the vaults' logs</dt>"
            f"<dd>{_e(kept)}</dd></dl>"
            f'<div class="acts">{_toggle("Change…")}</div>' +
            _panel(
                "<p>Addresses: for every log line written from now on. "
                "<b>Older lines are not rewritten.</b> The limits on failed "
                "logins and this page's own logins still use the real "
                "address, in memory only.</p>"
                "<p>Days: older lines are <b>removed for good</b> when the "
                "server starts and then once a day; 0 keeps them until the "
                "files reach their size. Backups made earlier keep their "
                "copy.</p>"
                "<p>Saving restarts the server: log in again in a minute. "
                "Asks for your password.</p>" +
                self._helper_form(
                    session, "set-log",
                    '<label>Addresses in the logs <select name="arg1">'
                    f"{options}</select></label>"
                    '<label>Days to keep lines (0: no limit) <input '
                    'name="arg2" required inputmode="numeric" size="7" '
                    f'maxlength="4" value="{days}"></label>',
                    "Save",
                    confirm="Save what the logs keep? Log lines older than "
                            "the days you typed are removed for good (0: "
                            "none). The server restarts."),
                cancel="/admin/log") + "</section>")

    def _log(self, session):
        kind, text, lines = self._log_lines()
        query = urllib.parse.urlencode({"kind": kind, "q": text})
        seg = ""
        for key, label in self.LOG_KINDS.items():
            where = "/admin/log?" + urllib.parse.urlencode(
                {"kind": key, **({"q": text} if text else {})})
            on = ' class="on" aria-current="true"' if key == kind else ""
            seg += f'<a href="{_e(where)}"{on}>{_e(label)}</a>'
        # The events by day, newest first; only a failure is marked.
        rows, day = "", None
        for line in lines[:ADMIN_LOG_SHOWN]:
            at = line.get("at", "")
            this = _day(at)
            if this != day:
                rows += f"<h2>{_e(this)}</h2>"
                day = this
            what, look = self._log_what(line)
            rows += (f'<div class="ev" data-event="{_e(line.get("event", ""))}">'
                     f"{_time(at, _clock)}"
                     f"<p><b>{_e(line.get('by', '') or '-')}</b> {what}</p>"
                     f'<span class="addr">{_e(line.get("address", ""))}</span>'
                     f'<em>{"failed" if look == "bad" else ""}</em></div>')
        if not rows:
            rows = '<p class="muted">Nothing.</p>'
        elif len(lines) > ADMIN_LOG_SHOWN:
            rows += (f'<p class="muted">The newest {ADMIN_LOG_SHOWN} of '
                     f"{len(lines)}: download the CSV for all of them.</p>")
        access = list(getattr(self.state.sync, "recent_log", []))[::-1][
            :self.REQUESTS_SHOWN]
        body = ('<div class="bar">'
                f'<nav class="seg" aria-label="Show">{seg}</nav>'
                '<form method="get" action="/admin/log" role="search">'
                f'{self._hidden("kind", kind)}'
                f'<input type="search" name="q" value="{_e(text)}" '
                f'maxlength="{ADMIN_QUERY_MAX}" placeholder="Find a name, '
                'address or action" aria-label="Find in the log"></form></div>'
                f'<div class="list days">{rows}</div>'
                '<details class="fold"><summary>Technical: the last '
                f"{self.REQUESTS_SHOWN} web requests</summary><p>The raw "
                "request lines, newest first, for troubleshooting.</p>"
                f"<pre>{_e(chr(10).join(access)) or 'None yet.'}</pre></details>"
                '<p class="foot">Times are UTC; hover a time for the exact '
                "second.</p>" + self._log_settings(session))
        csv_link = (f'<a class="btn" href="/admin/log.csv?{_e(query)}">'
                    "Download CSV</a>")
        return self._page("Log", body, session, "log", action=csv_link,
                          sub="What happened on this server: sign-ins, "
                              "account changes and admin actions.")

    def _log_csv(self, session):
        _, _, lines = self._log_lines()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["at", "event", "by", "address", "details"])

        def cell(value):
            # A spreadsheet must not run what a name or a detail says.
            text = str(value)
            return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") \
                else text
        for line in lines:
            rest = {k: v for k, v in line.items()
                    if k not in ("at", "event", "by", "address")}
            writer.writerow([cell(line.get("at", "")), cell(line.get("event", "")),
                             cell(line.get("by", "")), cell(line.get("address", "")),
                             cell(json.dumps(rest, sort_keys=True) if rest else "")])
        self._audit(session, "admin_log_downloaded")
        return self._respond(200, out.getvalue().encode("utf-8"),
                             "text/csv; charset=utf-8",
                             [("Content-Disposition", "attachment; "
                               'filename="secretspace-server-log.csv"')])

    # -- Network & HTTPS --------------------------------------------------------------
    def _helper_form(self, session, action, inner, button, confirm="",
                     danger=False, main=False):
        return self._post_form(session, "/admin/helper",
                               self._hidden("action", action) + inner +
                               self._password_field(), button, confirm, danger,
                               main=main)

    def _network(self, session):
        state, sync = self.state, self.state.sync
        allow = [a.strip() for a in state.setting("ALLOW_FROM").split(",")
                 if a.strip()]
        ports = (
            '<section class="card hold"><h2>Ports</h2><dl class="kv">'
            f"<dt>Sync (apps)</dt><dd>{_e(sync.server_address[1])}</dd>"
            f"<dt>This admin page</dt><dd>{_e(state.port)}</dd></dl>"
            '<p class="muted">A new sync port means every device must use the '
            "new address in Settings, Sync.</p>"
            f'<div class="acts">{_toggle("Change a port…")}</div>' +
            _panel("<p>A new sync port: every device must then use the new "
                   "address in Settings → Sync. A new admin page port moves "
                   "this page there (0 turns it off). Both ask for your "
                   "password.</p>" +
                   self._helper_form(
                       session, "set-port", self._hidden("arg1", "sync") +
                       '<input name="arg2" required inputmode="numeric" '
                       'size="7" placeholder="1024-65535" '
                       'aria-label="New sync port">',
                       "Change the sync port",
                       confirm="Change the sync port? Every device must then "
                               "use the new address in Settings -> Sync.") +
                   self._helper_form(
                       session, "set-port", self._hidden("arg1", "admin") +
                       '<input name="arg2" required inputmode="numeric" '
                       'size="7" placeholder="443, 0 = off" '
                       'aria-label="New admin page port">',
                       "Change the admin page port",
                       confirm="Change the admin page's port? This page then "
                               "moves there (0 turns it off)."),
                   cancel="/admin/network") + "</section>")
        cert = getattr(sync, "tls_cert", None)
        facts = certificate_facts(cert) if cert else {}
        if cert:
            left = facts.get("expires_at")
            expires = facts.get("expires", "?")
            on = (f'<time datetime="{_e(expires)}" title="{_e(expires)}">'
                  f"{_e(_full_date(expires))}</time>")
            names = facts.get("names") or []
            also = (" · for " + _names(_e(n) for n in names)) if names else ""
            if left is None:
                look = "warn"
                said = ('<p><b>On</b> <span class="muted">· its expiry is not '
                        f"known{also}</span></p>")
            else:
                left -= time.time()
                # Red from 30 days before it runs out, as on Status.
                look = "ok" if left > CERT_SOON_DAYS * 86400 else "bad"
                if left <= 0:
                    said = (f'<p><b class="bad">Expired</b> <span class="muted">'
                            f"on {on}{also}</span></p>")
                elif look == "bad":
                    said = (f'<p><b class="bad">Expires in {_e(_time_left(left))}'
                            f'</b> <span class="muted">· on {on}{also}</span></p>')
                else:
                    said = (f'<p><b>On</b> <span class="muted">· valid until '
                            f"{on} ({_e(_time_left(left))} left){also}</span></p>")
            sha = str(facts.get("sha256", "?"))
            pairs = [sha[i:i + 2].upper() for i in range(0, len(sha), 2)]
            short = (":".join(pairs[:2]) + ":…:" + ":".join(pairs[-2:])
                     if len(pairs) > 4 else sha)
            details = (
                f'<p class="muted">Fingerprint <code title="{_e(sha)}">'
                f"{_e(short)}</code>. A new certificate means every device "
                "needs the new certificate file, or it stops syncing.</p>"
                '<details class="more"><summary>The whole fingerprint and the '
                'file</summary><dl class="kv"><dt>SHA-256 (devices pin this)'
                f"</dt><dd><code>{_e(sha)}</code></dd><dt>File</dt><dd><code>"
                f"{_e(cert)}</code></dd></dl></details>")
        else:
            look = "bad"
            said = ('<p><b class="bad">HTTPS is off.</b> <span class="muted">'
                    "Turn it on on the server: <code>" +
                    _e(setup_command("tls on")) + "</code></span></p>")
            details = ""
        certificate = (
            '<section class="card hold"><h2>HTTPS certificate<span class="lamp '
            f'{look}" aria-hidden="true"></span></h2>{said}{details}'
            '<div class="acts">' +
            _toggle("Make a new certificate…", red=True) + "</div>" +
            _panel("<p class=warn>A new certificate replaces this one: every "
                   "device must then be given the new certificate file "
                   "(Settings → Sync), or it stops syncing. This page also "
                   "shows a new certificate warning.</p>" +
                   self._helper_form(
                       session, "tls-new",
                       '<input name="arg1" size="18" placeholder="also for '
                       '(optional)" aria-label="Also for this address or '
                       'host name">', "Make a new certificate", danger=True,
                       confirm="Make a new certificate? Every device then "
                               "needs the new certificate file."),
                   cancel="/admin/network") + "</section>")
        # The addresses of a reverse proxy: shown, and changed by the setup.
        urls = [u for u in getattr(sync, "public_urls", ()) if u]
        command = setup_command("public-urls " + (
            ",".join(urls) or "https://pass.example.com"))
        proxy = (
            '<section class="card"><h2>Behind a reverse proxy</h2>'
            '<p class="muted state">A login is good for one server only: the '
            "app signs which certificate it sees. Behind a reverse proxy that "
            "is not this server's, so the addresses the apps use are entered "
            "here. Without a proxy there is nothing to do.</p>" +
            ('<div class="chips">' + "".join(
                f'<span class="chip">{_e(u)}</span>' for u in urls) + "</div>"
             if urls else '<p class="state">No address is entered.</p>') +
            '<p class="muted">Change it on the server: <code>'
            f"{_e(command)}</code> (<code>none</code> clears it).</p></section>")
        # Who may open this page: admin_networks, one chip each. A chip's x
        # sends the list without it; the one that lets you in has none.
        listed = [str(n) for n in state.networks]
        mine = [n for n in state.networks
                if admin_address_allowed(self.address, [n])]
        chips = ""
        for network in state.networks:
            rest = [n for n in state.networks if n != network]
            if not rest or not admin_address_allowed(self.address, rest):
                chips += (f'<span class="chip" title="Your own way in: it '
                          f'stays">{_e(network)}</span>')
                continue
            chips += (
                f'<details class="src"><summary aria-label="Remove '
                f'{_e(network)}…">{_e(network)}<i aria-hidden="true">×</i>'
                '</summary><div class="panel">'
                f"<p>Stop letting <b>{_e(network)}</b> open this page? Saving "
                "restarts the server: log in again in a minute. Type your "
                "password to confirm.</p>" +
                self._post_form(
                    session, "/admin/network/admin-networks",
                    self._hidden("networks", ",".join(str(n) for n in rest)) +
                    self._password_field(), "Remove", danger=True,
                    confirm=f"Stop letting {network} open this page? The "
                            "server restarts; log in again in a minute.") +
                '<a class="btn plain" href="/admin/network" data-close>'
                "Cancel</a></div></details>")
        where = (f"is in <b>{_e(mine[0])}</b>" if mine else
                 "is in none of them")
        admins = (
            '<section class="card hold"><h2>Who may open this page</h2>'
            f'<p class="muted state">Your address, <b>{_e(self.address)}</b>, '
            f"{where}. Saving a change restarts the server; log in again "
            "after a minute.</p>"
            f'<div class="chips">{chips}{_toggle("Add a network…", 2)}</div>' +
            _panel("<p>Who may open this page: up to "
                   f"{ADMIN_NETWORKS_MAX} networks, separated by commas. Add "
                   "one at the end, or change the list. Your address, "
                   f"<b>{_e(self.address)}</b>, must be in one of them. "
                   "Saving restarts the server: log in again in a minute. "
                   "Asks for your password.</p>" +
                   self._post_form(
                       session, "/admin/network/admin-networks",
                       '<input class="wide" name="networks" required '
                       'autocomplete="off" spellcheck="false" value="' +
                       _e(", ".join(listed)) +
                       '" aria-label="Allowed networks, separated by commas">'
                       + self._password_field(), "Save networks",
                       confirm="Save the allowed networks? The server "
                               "restarts; log in again in a minute.",
                       klass="row wide"),
                   2, cancel="/admin/network") + "</section>")
        sources = ""
        for source in allow:
            sources += (
                f'<details class="src"><summary aria-label="Remove '
                f'{_e(source)}…">{_e(source)}<i aria-hidden="true">×</i>'
                '</summary><div class="panel">'
                f"<p>Stop letting <b>{_e(source)}</b> in? Type your password "
                "to confirm.</p>" +
                self._helper_form(session, "firewall-remove",
                                  self._hidden("arg1", source), "Remove",
                                  danger=True,
                                  confirm=f"Stop letting {source} in?") +
                '<a class="btn plain" href="/admin/network" data-close>'
                "Cancel</a></div></details>")
        if not sources:
            sources = ('<p class="muted">Only the networks the server is on '
                       "(no extra addresses).</p>")
        firewall = (
            '<section class="card"><h2>Who can reach the server</h2>'
            '<p class="muted state">Besides the networks the server is on, the '
            "firewall lets these in, for sync and this page. Everything else "
            f'is refused.</p><div class="chips">{sources}</div>' +
            self._helper_form(
                session, "firewall-allow",
                '<input name="arg1" required size="18" placeholder="e.g. '
                '10.20.0.0/24" aria-label="Address or network to allow">',
                "Allow") + "</section>")
        body = f'<div class="grid2">{ports}{certificate}</div>{proxy}{admins}{firewall}'
        return self._page("Network and HTTPS", body, session, "network",
                          sub="Ports, who may reach the server, and its "
                              "certificate. Every change asks for your "
                              "password.")

    # -- Backups ----------------------------------------------------------------------
    def _backups(self, session):
        state = self.state
        backups = list_backups(state.backup_dir)
        # Who made each backup on this page (the log says it).
        made_by = {}
        if backups:
            for line in state.accounts.login_log(ADMIN_LOG_LINES * 10):
                if line.get("event") == "admin_backup_made":
                    made_by.setdefault(str(line.get("backup", "")),
                                       line.get("by") or "?")
        rows = ""
        for b in backups:
            by = made_by.get(b["name"])
            meta = (f"Made by {_e(by)} · " if by else "") + _e(_size(b["bytes"]))
            menu = _row_menu(
                f"Actions for the backup of {_stamp(b['at'])}",
                f"<p><code>{_e(b['name'])}</code></p>" +
                self._post_form(session, "/admin/backups/delete",
                                self._hidden("name", b["name"]),
                                "Delete this backup",
                                confirm=f"Delete {b['name']}?", klass="act",
                                red=True))
            rows += (f'<div class="item"><div class="info"><strong>'
                     f"{_time(b['at'], _stamp)}</strong><span>{meta}</span>"
                     f"</div>{menu}</div>")
        if not rows:
            rows = '<p class="muted">No backups yet.</p>'

        def stat(label, value):
            return (f"<div><span>{_e(label)}</span>"
                    f"<strong>{value}</strong></div>")
        last = _time(backups[0]["at"], _stamp) if backups else "None yet"
        body = ('<section class="card stats">' + stat("Last backup", last) +
                stat("Kept", _e(_plural(len(backups), "backup"))) +
                stat("Space used", _e(_size(sum(b["bytes"] for b in backups))))
                + f'</section><div class="list">{rows}</div>'
                f'<p class="foot">Kept in <code>{_e(state.backup_dir)}</code> '
                "on the server, readable by the server's own account only.</p>")
        make = self._post_form(session, "/admin/backups/make", "",
                               "Make a backup now", main=True, klass="act")
        return self._page("Backups", body, session, "backups", action=make,
                          sub="Copies of the store on the server. Vault "
                              "contents stay encrypted in them.")

    def _post_make_backup(self, session, form, path):
        try:
            name = make_backup(self.state.sync.store.root, self.state.backup_dir)
        except OSError as e:
            return self._done(session, f"The backup could not be made: {e}",
                              "/admin/backups", True)
        self._audit(session, "admin_backup_made", backup=name)
        return self._done(session, f"Made {name}.", "/admin/backups")

    def _post_delete_backup(self, session, form, path):
        name = str(form.get("name", ""))
        delete_backup(self.state.backup_dir, name)
        self._audit(session, "admin_backup_deleted", backup=name)
        return self._done(session, f"Deleted {name}.", "/admin/backups")


def setup_command(words: str) -> str:
    """The setup's command ``words`` ("tls on"), as typed on this server."""
    if os.name == "nt":
        return (f'"C:\\Program Files\\SecretSpace Server\\'
                f'SecretSpace-Server-Setup.exe" {words}')
    return f"sudo secretspace-setup {words}"


def admin_password_command(name: str) -> str:
    """What sets a web admin's password, typed on this server."""
    return setup_command(f"admin password {name}")


def make_admin_server(sync, host: str, state: AdminState) -> "SyncServer":
    """The admin page's listener beside ``sync``, with its certificate."""
    httpd = SyncServer((host, state.port), AdminHandler)
    httpd.max_connections = ADMIN_MAX_CONNECTIONS
    httpd.max_per_address = ADMIN_MAX_CONNECTIONS_PER_ADDRESS
    # Before TLS: who is not on these networks costs no handshake and no
    # thread. (AdminHandler._gate asks again, for every request.)
    httpd.serves = lambda address: admin_address_allowed(address,
                                                         state.networks)
    httpd.admin = state
    httpd.ssl_context = sync.ssl_context
    httpd.tls_cert = getattr(sync, "tls_cert", None)
    httpd.log_addresses = getattr(sync, "log_addresses", "full")
    return httpd


def resolve_admin(args, environ=None):
    """(port, networks) of the admin page: a flag wins, then
    $SECRETSPACE_ADMIN_PORT / $SECRETSPACE_ADMIN_NETWORKS, then 443 and the
    private ranges. A bad value turns the page off with a note, never the
    sync server."""
    environ = os.environ if environ is None else environ
    text = args.admin_port if getattr(args, "admin_port", None) is not None \
        else env_setting(environ, "ADMIN_PORT")
    try:
        port = int(text) if str(text).strip() != "" else DEFAULT_ADMIN_PORT
    except ValueError:
        port = -1
    if not 0 <= port <= 65535:
        print(f"The admin port {text!r} is not a port number: the admin page "
              "is off.")
        return 0, []
    nets = args.admin_networks if getattr(args, "admin_networks", None) \
        is not None else env_setting(environ, "ADMIN_NETWORKS")
    try:
        networks = parse_admin_networks(nets)
    except ValueError as e:
        print(f"{e} The admin page is off.")
        return 0, []
    return port, networks


def resolve_log(args, environ=None):
    """(addresses, days) the logs keep: a flag wins, then
    $SECRETSPACE_LOG_ADDRESSES / $SECRETSPACE_LOG_DAYS, then "full" and 0.
    A bad value never stops the server, and is taken as the one that does no
    harm: no addresses written, no lines removed."""
    environ = os.environ if environ is None else environ

    def value(flag, name):
        given = getattr(args, flag, None)
        return given if given is not None else env_setting(environ, name)
    try:
        addresses = check_log_addresses(value("log_addresses", "LOG_ADDRESSES"))
    except ValueError as e:
        print(f"{e} Until that is set right, the logs hold no addresses.")
        addresses = "off"
    try:
        days = check_log_days(value("log_days", "LOG_DAYS"))
    except ValueError as e:
        print(f"{e} Until that is set right, no log lines are removed.")
        days = 0
    return addresses, days


def resolve_public_urls(args, environ=None) -> list:
    """The addresses the apps reach this server at when that is not its own
    (a reverse proxy): the flag wins, then $SECRETSPACE_PUBLIC_URLS. A bad
    value never stops the server, and never makes it take more than it
    should: it then counts as an address nobody uses."""
    environ = os.environ if environ is None else environ
    given = getattr(args, "public_urls", None)
    text = given if given is not None else env_setting(environ, "PUBLIC_URLS")
    try:
        return check_public_urls(text)
    except ValueError as e:
        print(f"{e} Until that is set right, no login by a public address "
              "works.")
        return [""]


def start_pruning(accounts, sleep=time.sleep) -> None:
    """With log_days set: remove older audit lines now and once a day, in a
    thread of its own."""
    def run():
        while True:
            try:
                removed = accounts.prune_audit()
                if removed:
                    print(f"Removed {_plural(removed, 'audit log line')} "
                          f"older than {_plural(accounts.log_days, 'day')}.")
                    sys.stdout.flush()
            except Exception:           # never the end of the thread
                traceback.print_exc()
            sleep(LOG_PRUNE_SECONDS)
    if accounts.log_days:
        threading.Thread(target=run, daemon=True, name="log-days").start()


def start_admin(httpd, args) -> None:
    """Start the admin page beside the sync server, when it can be: HTTPS
    on, a port, not the sync port. Never stops the sync server."""
    port, networks = resolve_admin(args)
    httpd.admin_port = port
    if not port:
        print("Admin page: off (admin port 0).")
        return
    if httpd.ssl_context is None:
        print("Admin page: off until HTTPS is on (secretspace-setup tls).")
        httpd.admin_port = 0
        return
    if port == httpd.server_address[1]:
        print(f"Admin page: off, its port {port} is the sync port.")
        httpd.admin_port = 0
        return
    state = AdminState(httpd, port, networks,
                       settings_path=getattr(args, "settings", None),
                       backup_dir=getattr(args, "backup_dir", None))
    try:
        admin = make_admin_server(httpd, args.host, state)
    except OSError as e:
        print(f"Admin page: cannot listen on {args.host}:{port} "
              f"({e.strerror or e}); it is off. The sync server runs on.")
        httpd.admin_port = 0
        return
    threading.Thread(target=admin.serve_forever, daemon=True,
                     name="admin-page").start()
    httpd.admin_httpd = admin
    print(f"Admin page on https://{args.host}:{port}/admin (answers "
          f"{', '.join(str(n) for n in networks)})")


def load_token(args) -> str:
    """
    The token, from --token-file, $SECRETSPACE_TOKEN, or server/token: the
    sign-up code for new accounts until an admin sets one on the admin page.

    Deliberately not a command-line --token: arguments are visible in `ps` to
    every user on the box.
    """
    if args.token_file:
        try:
            with open(args.token_file, encoding="utf-8") as f:
                return f.read().strip()
        except OSError as e:
            # A traceback here is what a first-time systemd setup most often
            # ends in, so say what to check instead.
            sys.exit(f"Cannot read the token file {args.token_file}: "
                     f"{e.strerror}. Check that it exists and that the user "
                     f"running the server can read it.")

    env = env_setting(os.environ, "TOKEN")
    if env:
        return env

    default = os.path.join(os.path.dirname(os.path.abspath(__file__)), "token")
    if os.path.exists(default):
        with open(default, encoding="utf-8") as f:
            return f.read().strip()

    sys.exit("No token. Create one with:\n"
             "    python3 -c \"import secrets;print(secrets.token_urlsafe(32))\""
             " > server/token\n"
             "then chmod 600 server/token. It is the sign-up code for new "
             "accounts.")


def parse_port(value: str, source: str) -> int:
    """A TCP port from text, or exit naming where the bad value came from."""
    try:
        port = int(value)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        sys.exit(f"{source} must be a port number from 1 to 65535, "
                 f"not {value!r}.")
    return port


def resolve_listen(args, environ=None):
    """
    Where to listen: a flag wins, then $SECRETSPACE_HOST / $SECRETSPACE_PORT,
    then 127.0.0.1:8787.

    The environment is how the systemd unit gets them: it loads
    /etc/secretspace/sync.env, which secretspace_setup.py writes, so changing
    the port never means editing the unit.
    """
    environ = os.environ if environ is None else environ
    host = args.host
    if host is None:
        host = env_setting(environ, "HOST") or DEFAULT_HOST
    port = args.port
    if port is None:
        env = env_setting(environ, "PORT")
        port = parse_port(env, ENV_PREFIX + "PORT") if env else DEFAULT_PORT
    else:
        port = parse_port(str(port), "--port")
    return host, port


#: A log file this size is moved to <name>.1 at start-up, replacing the last.
LOG_ROTATE_BYTES = 5 * 1024 * 1024


class StampedLog:
    """A text stream that starts every line with a UTC timestamp."""

    def __init__(self, stream):
        self.stream = stream
        self.at_line_start = True
        self.lock = threading.Lock()

    def write(self, text):
        with self.lock:
            for part in text.splitlines(keepends=True):
                if self.at_line_start:
                    self.stream.write(utc_now() + " ")
                self.stream.write(part)
                self.at_line_start = part.endswith("\n")
            self.stream.flush()
        return len(text)

    def flush(self):
        self.stream.flush()


def open_log(path):
    """The log file, appended to, rotated once it is large."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    try:
        if os.path.getsize(path) >= LOG_ROTATE_BYTES:
            os.replace(path, path + ".1")
    except OSError:
        pass
    return StampedLog(open(path, "a", encoding="utf-8"))


#: How long a client may take over the TLS handshake before it is dropped.
TLS_HANDSHAKE_SECONDS = 15


class SyncServer(ThreadingHTTPServer):
    """
    The HTTP server, and with ``ssl_context`` set the HTTPS one. The TLS
    handshake happens in the connection's own thread, not in the one that
    accepts connections: wrapping the listening socket would make every
    client wait while one slow (or hostile) client takes its time.
    """

    ssl_context = None
    tls_cert = None
    #: The addresses the admin entered (resolve_public_urls).
    public_urls = ()
    _certificate = (None, "")       # an ssl_context, and what it shows
    #: What the logs keep (resolve_log).
    log_addresses = "full"
    log_days = 0
    #: How many connections are answered at once (MAX_CONNECTIONS), and
    #: whether an address is served at all (None: every one is).
    max_connections = MAX_CONNECTIONS
    max_per_address = MAX_CONNECTIONS_PER_ADDRESS
    serves = None
    #: Connections the system keeps waiting while others are accepted.
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        self._held = collections.Counter()  # counted_address -> connections
        self._held_lock = threading.Lock()
        # One line in the log per address and minute about connections that
        # were closed unanswered.
        self._refusals = NameLimit(1, 1)
        super().__init__(*args, **kwargs)
        self.started_at = utc_now()
        self.started = time.time()
        self.recent_log = collections.deque(maxlen=RECENT_LOG_LINES)
        # Connections open now (MAX_KEEPALIVE_CONNECTIONS).
        self.open_connections = 0
        self._open_lock = threading.Lock()

    def identity(self) -> Identity:
        """What a login's signature must be for."""
        context, shown = self.ssl_context, ""
        if context is not None:
            known, shown = self._certificate
            if known is not context:
                shown = hashlib.sha256(loaded_certificate(context)).hexdigest()
                self._certificate = (context, shown)
        return Identity(shown, tuple(self.public_urls))

    def handle_error(self, request, client_address):
        """An error in a connection's thread, to the log. (Not the standard
        one, which writes the address whatever log_addresses says.)"""
        address = logged_address(client_address[0], self.log_addresses) or "-"
        sys.stderr.write(f"Error while answering {address}:\n"
                         f"{traceback.format_exc()}")
        sys.stderr.flush()

    # -- who gets a connection ------------------------------------------------
    def get_request(self):
        try:
            return super().get_request()
        except OSError as e:
            if e.errno in (errno.EMFILE, errno.ENFILE):
                time.sleep(0.1)         # out of files: do not spin
            raise

    def _let_in(self, address) -> str:
        """Count a new connection of ``address``, or say why not."""
        if self.serves is not None and not self.serves(address):
            return "it is not on the admin page's networks (admin_networks)"
        key, ip = counted_address(address), _ip(address)
        with self._held_lock:
            if sum(self._held.values()) >= self.max_connections:
                return "too many connections are open"
            if self._held[key] >= self.max_per_address and \
                    not (ip is not None and ip.is_loopback):
                return "too many connections from this address are open"
            self._held[key] += 1
        return ""

    def _let_out(self, address) -> None:
        key = counted_address(address)
        with self._held_lock:
            self._held[key] -= 1
            if self._held[key] <= 0:
                del self._held[key]

    def process_request(self, request, client_address):
        """In the thread that accepts connections: nothing here may wait."""
        why = self._let_in(client_address[0])
        if not why:
            try:
                return super().process_request(request, client_address)
            except RuntimeError as e:       # no thread to be had
                self._let_out(client_address[0])
                why = str(e)
        try:
            request.close()
        except OSError:
            pass
        if self._refusals.take(counted_address(client_address[0])):
            shown = logged_address(client_address[0], self.log_addresses) or "-"
            sys.stderr.write(f"Closed a connection from {shown}: {why}.\n")
            sys.stderr.flush()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._let_out(client_address[0])

    def finish_request(self, request, client_address):
        with self._open_lock:
            self.open_connections += 1
        try:
            self._finish_request(request, client_address)
        finally:
            with self._open_lock:
                self.open_connections -= 1

    def _finish_request(self, request, client_address):
        if self.ssl_context is not None:
            request.settimeout(TLS_HANDSHAKE_SECONDS)
            try:
                request = self.ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                # Plain HTTP to an HTTPS port, a scanner, a client that
                # does not trust the certificate: nothing to answer.
                try:
                    request.close()
                except OSError:
                    pass
                return
            request.settimeout(None)
            try:
                super().finish_request(request, client_address)
            finally:
                # The plain socket was handed to TLS; shutdown_request below
                # gets only its empty shell, so the TLS one is ended here.
                self._end_gracefully(request)
            return
        super().finish_request(request, client_address)

    #: What is read away from a client at the end of its connection, at most.
    DRAIN_BYTES = MAX_BODY
    DRAIN_SECONDS = 2

    def _end_gracefully(self, request):
        """
        Half-close, read away what the client still sends, then close. A
        close while unread data waits (a body the server refused without
        reading it) is a reset, and a reset can destroy the answer that was
        already sent before the client has read it.
        """
        try:
            request.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            left = self.DRAIN_BYTES
            ends = time.monotonic() + self.DRAIN_SECONDS
            while left > 0 and time.monotonic() < ends:
                request.settimeout(self.DRAIN_SECONDS)
                chunk = request.recv(min(65536, left))
                if not chunk:
                    break
                left -= len(chunk)
                # A client still sending in earnest is read to its end.
                ends = min(ends + len(chunk) / MIN_BYTES_PER_SECOND,
                           time.monotonic() + UNREAD_BODY_SECONDS)
        except (OSError, ValueError):
            pass
        try:
            request.close()
        except OSError:
            pass

    def shutdown_request(self, request):
        if request.fileno() == -1:       # handed to TLS and ended already
            return
        self._end_gracefully(request)


def certificate_facts(path: str) -> dict:
    """The server certificate's expiry, SHA-256 and names, for the admin
    page."""
    facts = {}
    try:
        with open(path, encoding="ascii") as f:
            pem = f.read()
        der = ssl.PEM_cert_to_DER_cert(pem)
        facts["sha256"] = hashlib.sha256(der).hexdigest()
    except (OSError, ValueError):
        return facts
    try:
        # The only standard-library reader of a certificate's dates.
        decoded = ssl._ssl._test_decode_cert(path)
        expires = ssl.cert_time_to_seconds(decoded["notAfter"])
        facts["expires"] = datetime.fromtimestamp(
            expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        facts["expires_at"] = expires
        # The names it is for (Network and HTTPS shows them).
        facts["names"] = [str(value) for kind, value in
                          decoded.get("subjectAltName", ())
                          if kind in ("DNS", "IP Address")][:8]
    except Exception:
        pass
    return facts


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    """The server's TLS settings: its certificate and key, TLS 1.2 or newer."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context


def resolve_tls(args, environ=None):
    """
    (certificate, key) to serve HTTPS with, or (None, None) for plain HTTP:
    the flags win, then $SECRETSPACE_CERT / $SECRETSPACE_KEY -- which is how
    the setup tool's `tls` command turns HTTPS on without the unit file
    changing.
    """
    environ = os.environ if environ is None else environ
    cert = args.cert or env_setting(environ, "CERT") or None
    key = args.key or env_setting(environ, "KEY") or None
    if cert and not key:
        sys.exit("A TLS certificate also needs its key (--key or "
                 f"{ENV_PREFIX}KEY).")
    if key and not cert:
        sys.exit("A TLS key also needs its certificate (--cert or "
                 f"{ENV_PREFIX}CERT).")
    return cert, key


def bind(host, port, retry_seconds=0, sleep=None):
    """
    The listening server. With retry_seconds, an address that is not there
    yet -- a network that comes up after the server at boot -- is retried
    rather than ending the server; anything else still fails at once.
    """
    sleep = sleep or time.sleep
    warned = False
    while True:
        try:
            return SyncServer((host, port), Handler)
        except OSError as e:
            if not retry_seconds:
                raise
            if not warned:
                print(f"Cannot listen on {host}:{port} yet ({e.strerror}); "
                      f"retrying every {retry_seconds} s.")
                sys.stdout.flush()
                warned = True
            sleep(retry_seconds)


def main(argv=None):
    here =os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.strip().split("\n")[0])
    parser.add_argument("--host",
                        help="address to listen on (default: $SECRETSPACE_HOST, "
                             "else 127.0.0.1, this machine only). Use 0.0.0.0 "
                             "for every network, or one of this machine's own "
                             "addresses (see `ip -4 addr show`) for just that "
                             "network.")
    parser.add_argument("--port", type=int,
                        help=f"port to listen on (default: $SECRETSPACE_PORT, "
                             f"else {DEFAULT_PORT})")
    parser.add_argument("--store", default=os.path.join(here, "store"),
                        help="directory for the encrypted blobs")
    parser.add_argument("--token-file", help="file holding the token (the sign-up "
                        "code until an admin sets one)")
    parser.add_argument("--cert", help="TLS certificate, PEM (enables HTTPS; "
                        "default: $SECRETSPACE_CERT, which the setup's `tls` "
                        "command writes)")
    parser.add_argument("--key", help="TLS private key, PEM (default: "
                        "$SECRETSPACE_KEY)")
    parser.add_argument("--log-file",
                        help="write the log here, with timestamps, instead "
                             "of to the console (Windows: nothing reads the "
                             "console of a scheduled task)")
    parser.add_argument("--admin-port", metavar="PORT",
                        help="port of the admin web page (default: "
                             "$SECRETSPACE_ADMIN_PORT, else 443; 0 turns it "
                             "off). It needs HTTPS.")
    parser.add_argument("--admin-networks", metavar="CIDRS",
                        help="who may open the admin page, comma-separated "
                             "(default: $SECRETSPACE_ADMIN_NETWORKS, else "
                             "loopback and the private ranges)")
    parser.add_argument("--log-addresses", metavar="HOW",
                        help="the clients' addresses in every log: full, "
                             "short (the network only) or off (default: "
                             "$SECRETSPACE_LOG_ADDRESSES, else full)")
    parser.add_argument("--log-days", metavar="N",
                        help="remove lines of the audit logs older than N "
                             "days (default: $SECRETSPACE_LOG_DAYS, else 0: "
                             "never)")
    parser.add_argument("--public-urls", metavar="URLS",
                        help="behind a reverse proxy: the addresses the apps "
                             "use, comma-separated (default: "
                             "$SECRETSPACE_PUBLIC_URLS, else none)")
    parser.add_argument("--settings", metavar="FILE",
                        help="sync.env, read by the admin page to show the "
                             "firewall settings")
    parser.add_argument("--backup-dir", metavar="DIR",
                        help="where the admin page keeps backups (default: "
                             "backups beside the store)")
    parser.add_argument("--retry-bind", type=int, default=0, metavar="SECONDS",
                        help="if the address cannot be bound yet, retry this "
                             "often instead of exiting (a network that comes "
                             "up after the server at boot)")
    args = parser.parse_args(argv)

    if args.log_file:
        sys.stdout = sys.stderr = open_log(args.log_file)
    args.host, args.port = resolve_listen(args)
    token = load_token(args)
    if len(token) < 16:
        sys.exit("Token is too short to be worth having; use at least 16 "
                 "characters.")

    httpd = bind(args.host, args.port, args.retry_bind)
    httpd.store = Store(args.store)
    httpd.token = token
    os.makedirs(httpd.store.root, exist_ok=True)
    httpd.log_addresses, httpd.log_days = resolve_log(args)
    httpd.public_urls = resolve_public_urls(args)

    scheme = "http"
    cert, key = resolve_tls(args)
    if cert:
        try:
            httpd.ssl_context = tls_context(cert, key)
            httpd.tls_cert = cert
            httpd.identity()        # reads the certificate back, or says so
        except (OSError, ssl.SSLError) as e:
            sys.exit(f"Cannot use the TLS certificate {cert} with the key "
                     f"{key}: {e}. Make them again with the setup's `tls` "
                     "command, or check that this user can read them.")
        scheme = "https"
    start_admin(httpd, args)
    start_pruning(accounts_of(httpd))

    # flush: under systemd stdout is a pipe and fully buffered, so without it
    # these lines never reach the journal while the server is running -- and
    # a silent journal after `systemctl start` reads as a failure.
    print(f"SecretSpace sync on {scheme}://{args.host}:{args.port}")
    print(f"Vault store: {httpd.store.root}")
    if any(httpd.public_urls):
        print("Public addresses (reverse proxy): " +
              ", ".join(httpd.public_urls))
    if scheme == "http" and args.host not in ("127.0.0.1", "localhost"):
        print("NOTE: plain HTTP on a network address. Vaults are encrypted "
              "either way, but logins travel in the clear -- fine on "
              "a home network or VPN you trust; the setup's `tls` command "
              "turns HTTPS on.")
    if (httpd.log_addresses, httpd.log_days) != ("full", 0):
        print(f"Logs: addresses {httpd.log_addresses}, audit log lines kept " +
              (_plural(httpd.log_days, "day") if httpd.log_days else
               "with no limit of days") + ".")
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
