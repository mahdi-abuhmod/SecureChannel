"""HMAC-SHA-256 using the local SHA-256 implementation."""

from __future__ import annotations

from .sha256 import sha256
from .utils import require_bytes

BLOCK_SIZE = 64
DIGEST_SIZE = 32


def hmac_sha256(key: bytes | bytearray, message: bytes | bytearray) -> bytes:
    key = require_bytes("key", key)
    message = require_bytes("message", message)

    if len(key) > BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")

    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return sha256(opad + sha256(ipad + message))


def hmac_sha256_hex(key: bytes | bytearray, message: bytes | bytearray) -> str:
    return hmac_sha256(key, message).hex()
