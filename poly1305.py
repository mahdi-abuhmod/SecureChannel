"""Poly1305 one-time authenticator."""

from __future__ import annotations

from .utils import int_from_little, int_to_little, require_bytes

P = (1 << 130) - 5


def _clamp_r(r: bytes) -> int:
    r_list = bytearray(r)
    r_list[3] &= 15
    r_list[7] &= 15
    r_list[11] &= 15
    r_list[15] &= 15
    r_list[4] &= 252
    r_list[8] &= 252
    r_list[12] &= 252
    return int_from_little(bytes(r_list))


def poly1305_mac(message: bytes | bytearray, key: bytes | bytearray) -> bytes:
    message = require_bytes("message", message)
    key = require_bytes("key", key)
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")

    r = _clamp_r(key[:16])
    s = int_from_little(key[16:])
    accumulator = 0

    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        n = int_from_little(block + b"\x01")
        accumulator = (accumulator + n) % P
        accumulator = (accumulator * r) % P

    tag = (accumulator + s) % (1 << 128)
    return int_to_little(tag, 16)
