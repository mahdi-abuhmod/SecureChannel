"""HKDF extract and expand using local HMAC-SHA-256."""

from __future__ import annotations

from .hmac_sha256 import DIGEST_SIZE, hmac_sha256
from .utils import require_bytes


def hkdf_extract(salt: bytes | bytearray | None, ikm: bytes | bytearray) -> bytes:
    ikm = require_bytes("ikm", ikm)
    if salt is None:
        salt_b = b"\x00" * DIGEST_SIZE
    else:
        salt_b = require_bytes("salt", salt)
    return hmac_sha256(salt_b, ikm)


def hkdf_expand(prk: bytes | bytearray, info: bytes | bytearray, length: int) -> bytes:
    prk = require_bytes("prk", prk)
    info = require_bytes("info", info)
    if length < 0:
        raise ValueError("length must be non-negative")
    if length > 255 * DIGEST_SIZE:
        raise ValueError("cannot expand to more than 255 hash-length blocks")

    okm = b""
    previous = b""
    counter = 1
    while len(okm) < length:
        previous = hmac_sha256(prk, previous + info + bytes([counter]))
        okm += previous
        counter += 1
    return okm[:length]


def hkdf(salt: bytes | bytearray | None, ikm: bytes | bytearray,
         info: bytes | bytearray, length: int) -> bytes:
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)
