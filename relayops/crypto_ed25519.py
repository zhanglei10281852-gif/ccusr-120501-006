"""Pure-stdlib Ed25519 (RFC 8032) signing and verification.

The fixture issuer key in ``fixtures/field-issuer.pub`` is an Ed25519
SPKI PEM public key; the detached ``*.sig`` files are raw 64-byte
signatures over the exact envelope bytes -- the same convention
``compat/check_delivery.py`` exercises through
``openssl pkeyutl -verify -rawin``.  Keeping the implementation in the
standard library lets the whole integration run without third-party
packages while still cross-checking against OpenSSL in the drill.
"""
from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, P - 2, P) % P


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _xrecover(y: int) -> int:
    # Twisted Edwards curve  -x^2 + y^2 = 1 + d x^2 y^2
    xx = (y * y - 1) * _inv(_D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x % 2 != 0:
        x = P - x
    return x


_BY = 4 * _inv(5) % P
_B = (_xrecover(_BY), _BY)


def _edadd(p, q):
    x1, y1 = p
    x2, y2 = q
    k = _D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + k) % P
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - k) % P
    return x3, y3


def _scmul(k: int, point):
    result = (0, 1)
    k %= L
    while k:
        if k & 1:
            result = _edadd(result, point)
        point = _edadd(point, point)
        k >>= 1
    return result


def _encode(point) -> bytes:
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(raw: bytes):
    integer = int.from_bytes(raw, "little")
    y = integer & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != (integer >> 255):
        x = P - x
    return x, y


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class KeyPair:
    seed: bytes
    public: bytes

    def sign(self, message: bytes) -> bytes:
        return sign(self.seed, message)


def generate_keypair(seed: bytes | None = None) -> KeyPair:
    """Generate an Ed25519 keypair.  Pass a 32-byte seed for reproducibility."""
    if seed is None:
        seed = os.urandom(32)
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    return KeyPair(seed=seed, public=public_from_seed(seed))


def _clamped_scalar(seed: bytes) -> int:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= ~7
    a &= ~(1 << 255)
    a |= 1 << 254
    return a


def public_from_seed(seed: bytes) -> bytes:
    return _encode(_scmul(_clamped_scalar(seed), _B))


def sign(seed: bytes, message: bytes) -> bytes:
    """Deterministic RFC 8032 Ed25519 signature (64 raw bytes)."""
    h = hashlib.sha512(seed).digest()
    a = _clamped_scalar(seed)
    a_enc = _encode(_scmul(a, _B))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % L
    r_enc = _encode(_scmul(r, _B))
    k = int.from_bytes(
        hashlib.sha512(r_enc + a_enc + message).digest(), "little"
    ) % L
    s = (r + k * a) % L
    return r_enc + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is a valid Ed25519 signature of ``message``."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s_int = int.from_bytes(signature[32:], "little")
    if s_int >= L:
        return False
    try:
        a_point = _decode(public_key)
        r_point = _decode(r_bytes)
    except Exception:
        return False
    h = int.from_bytes(
        hashlib.sha512(r_bytes + public_key + message).digest(), "little"
    ) % L
    expected = _encode(_scmul(s_int, _B))
    actual = _encode(_edadd(r_point, _scmul(h, a_point)))
    return expected == actual


def verify_or_raise(public_key: bytes, message: bytes, signature: bytes) -> None:
    if not verify(public_key, message, signature):
        raise InvalidSignature("Ed25519 signature verification failed")


class InvalidSignature(ValueError):
    pass


def load_spki_public_pem(path: str | os.PathLike) -> bytes:
    """Load an Ed25519 public key from an SPKI PEM file (raw 32 bytes)."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    lines = [ln.strip() for ln in text.splitlines() if ln and not ln.startswith("-----")]
    der = base64.b64decode("".join(lines))
    if len(der) < 32:
        raise ValueError(f"not an SPKI Ed25519 public key: {path}")
    # Ed25519 SPKI DER is 44 bytes with the raw key as the final 32.
    return der[-32:]


def load_public_key(path: str | os.PathLike) -> bytes:
    """Load either an SPKI PEM or a raw 32-byte public key file."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw.startswith(b"-----BEGIN"):
        return load_spki_public_pem(path)
    if len(raw.strip()) == 64:
        try:
            return bytes.fromhex(raw.strip().decode("ascii"))
        except ValueError:
            pass
    if len(raw) == 32:
        return raw
    raise ValueError(f"unsupported public key format: {path}")


# Ed25519 SubjectPublicKeyInfo DER prefix (RFC 8410):
#   SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING { <32 raw key> } }
_SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


def spki_pem(public_key: bytes) -> str:
    """Encode a raw 32-byte Ed25519 public key as an SPKI PEM string."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    der = _SPKI_ED25519_PREFIX + public_key
    b64 = base64.b64encode(der).decode("ascii")
    body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n"


def write_spki_pem(path: str | os.PathLike, public_key: bytes) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(spki_pem(public_key), encoding="utf-8")
    return path
