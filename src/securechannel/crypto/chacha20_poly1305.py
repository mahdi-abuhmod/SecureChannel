"""ChaCha20-Poly1305 AEAD construction."""

from __future__ import annotations

from .chacha20 import chacha20_block, chacha20_xor
from .poly1305 import poly1305_mac
from .utils import constant_time_compare, int_to_little, pad16, require_bytes

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


def _poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    return chacha20_block(key, 0, nonce)[:32]


def _mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    return (
        aad + pad16(aad) +
        ciphertext + pad16(ciphertext) +
        int_to_little(len(aad), 8) +
        int_to_little(len(ciphertext), 8)
    )


def encrypt(key: bytes | bytearray, nonce: bytes | bytearray, aad: bytes | bytearray,
            plaintext: bytes | bytearray) -> tuple[bytes, bytes]:
    key = require_bytes("key", key)
    nonce = require_bytes("nonce", nonce)
    aad = require_bytes("aad", aad)
    plaintext = require_bytes("plaintext", plaintext)
    if len(key) != KEY_SIZE:
        raise ValueError("AEAD key must be 32 bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("AEAD nonce must be 12 bytes")

    otk = _poly1305_key_gen(key, nonce)
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    tag = poly1305_mac(_mac_data(aad, ciphertext), otk)
    return ciphertext, tag


def decrypt(key: bytes | bytearray, nonce: bytes | bytearray, aad: bytes | bytearray,
            ciphertext: bytes | bytearray, tag: bytes | bytearray) -> bytes:
    key = require_bytes("key", key)
    nonce = require_bytes("nonce", nonce)
    aad = require_bytes("aad", aad)
    ciphertext = require_bytes("ciphertext", ciphertext)
    tag = require_bytes("tag", tag)
    if len(tag) != TAG_SIZE:
        raise ValueError("AEAD tag must be 16 bytes")

    otk = _poly1305_key_gen(key, nonce)
    expected = poly1305_mac(_mac_data(aad, ciphertext), otk)
    if not constant_time_compare(expected, tag):
        raise ValueError("authentication failed")
    return chacha20_xor(key, 1, nonce, ciphertext)
