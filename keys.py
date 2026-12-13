"""WireGuard key helpers: generate private/public/preshared keys.

Implements the Curve25519 (X25519) scalar multiplication from RFC 7748 in
pure Python, so no third-party packages are required. WireGuard private keys
are 32 random bytes with bit-clamping applied, exactly like ``wg genkey``;
public keys are the X25519 result of that key with the base point.
"""

from __future__ import annotations

import base64
import os

_P = 2**255 - 19
_A24 = 121665  # (486662 - 2) / 4, per RFC 7748


def _clamp(scalar: bytes) -> bytes:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519(scalar: bytes, u_point: bytes) -> bytes:
    """Return the X25519 shared point for *scalar* and *u_point* (32 bytes each)."""
    if len(scalar) != 32 or len(u_point) != 32:
        raise ValueError("X25519 scalar and u-coordinate must be 32 bytes each")

    k = int.from_bytes(_clamp(scalar), "little")
    x1 = int.from_bytes(u_point, "little") % _P

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P

        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = (aa * bb) % _P
        z2 = e * (aa + _A24 * e) % _P

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    result = x2 * pow(z2, _P - 2, _P) % _P
    return result.to_bytes(32, "little")


_BASE_POINT = b"\x09" + b"\x00" * 31


def public_from_private(private_b64: str) -> str:
    """Derive a base64 public key from a base64 private key."""
    raw = base64.b64decode(private_b64, validate=True)
    if len(raw) != 32:
        raise ValueError("private key must be 32 bytes (base64)")
    return base64.b64encode(x25519(raw, _BASE_POINT)).decode("ascii")


def generate_private_key() -> str:
    """Generate a clamped WireGuard private key (base64)."""
    return base64.b64encode(_clamp(os.urandom(32))).decode("ascii")


def generate_keypair() -> tuple[str, str]:
    """Return ``(private_key_b64, public_key_b64)``."""
    private = generate_private_key()
    return private, public_from_private(private)


def generate_preshared_key() -> str:
    """Generate a 32-byte preshared key (base64)."""
    return base64.b64encode(os.urandom(32)).decode("ascii")


if __name__ == "__main__":
    import sys

    # RFC 7748 section 6.1 test vectors (validated when run directly).
    vectors = [
        (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ),
        (
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ),
    ]
    ok = True
    for priv_hex, want_hex in vectors:
        got = x25519(bytes.fromhex(priv_hex), _BASE_POINT).hex()
        status = "ok" if got == want_hex else "FAIL"
        ok &= got == want_hex
        print(f"RFC vector: {status}")
    if not ok:
        sys.exit(1)

    priv, pub = generate_keypair()
    print(f"PrivateKey = {priv}")
    print(f"PublicKey  = {pub}")
    print(f"PresharedKey = {generate_preshared_key()}")
