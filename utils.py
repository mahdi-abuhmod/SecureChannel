"""Small utility helpers for the from-scratch cryptographic code."""

from __future__ import annotations

import os


def require_bytes(name: str, value: bytes | bytearray) -> bytes:
    """Validate and normalize bytes-like values."""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def int_from_little(data: bytes) -> int:
    return int.from_bytes(data, "little")


def int_to_little(value: int, length: int) -> bytes:
    return int(value).to_bytes(length, "little")


def int_from_big(data: bytes) -> int:
    return int.from_bytes(data, "big")


def int_to_big(value: int, length: int) -> bytes:
    return int(value).to_bytes(length, "big")


def rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def rotr32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor_bytes inputs must have equal length")
    return bytes(x ^ y for x, y in zip(a, b))


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time comparison for equal-length secrets/tags."""
    a = require_bytes("a", a)
    b = require_bytes("b", b)
    diff = len(a) ^ len(b)
    max_len = max(len(a), len(b))
    aa = a.ljust(max_len, b"\x00")
    bb = b.ljust(max_len, b"\x00")
    for x, y in zip(aa, bb):
        diff |= x ^ y
    return diff == 0


def random_bytes(length: int) -> bytes:
    if length < 0:
        raise ValueError("length must be non-negative")
    return os.urandom(length)


def pad16(data: bytes) -> bytes:
    """Return the RFC 8439 zero padding needed to reach a 16-byte boundary."""
    rem = len(data) % 16
    if rem == 0:
        return b""
    return b"\x00" * (16 - rem)
