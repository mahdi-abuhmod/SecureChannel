"""ChaCha20 stream cipher implementation with 96-bit nonce."""

from __future__ import annotations

from .utils import int_from_little, int_to_little, require_bytes, rotl32

SIGMA = b"expand 32-byte k"


def quarter_round(a: int, b: int, c: int, d: int) -> tuple[int, int, int, int]:
    a = (a + b) & 0xFFFFFFFF
    d ^= a
    d = rotl32(d, 16)

    c = (c + d) & 0xFFFFFFFF
    b ^= c
    b = rotl32(b, 12)

    a = (a + b) & 0xFFFFFFFF
    d ^= a
    d = rotl32(d, 8)

    c = (c + d) & 0xFFFFFFFF
    b ^= c
    b = rotl32(b, 7)
    return a, b, c, d


def _initial_state(key: bytes, counter: int, nonce: bytes) -> list[int]:
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    if not (0 <= counter <= 0xFFFFFFFF):
        raise ValueError("counter must fit in 32 bits")

    constants = [int_from_little(SIGMA[i:i + 4]) for i in range(0, 16, 4)]
    key_words = [int_from_little(key[i:i + 4]) for i in range(0, 32, 4)]
    nonce_words = [int_from_little(nonce[i:i + 4]) for i in range(0, 12, 4)]
    return constants + key_words + [counter] + nonce_words


def chacha20_block(key: bytes | bytearray, counter: int, nonce: bytes | bytearray) -> bytes:
    key = require_bytes("key", key)
    nonce = require_bytes("nonce", nonce)
    state = _initial_state(key, counter, nonce)
    working = state.copy()

    for _ in range(10):
        working[0], working[4], working[8], working[12] = quarter_round(working[0], working[4], working[8], working[12])
        working[1], working[5], working[9], working[13] = quarter_round(working[1], working[5], working[9], working[13])
        working[2], working[6], working[10], working[14] = quarter_round(working[2], working[6], working[10], working[14])
        working[3], working[7], working[11], working[15] = quarter_round(working[3], working[7], working[11], working[15])

        working[0], working[5], working[10], working[15] = quarter_round(working[0], working[5], working[10], working[15])
        working[1], working[6], working[11], working[12] = quarter_round(working[1], working[6], working[11], working[12])
        working[2], working[7], working[8], working[13] = quarter_round(working[2], working[7], working[8], working[13])
        working[3], working[4], working[9], working[14] = quarter_round(working[3], working[4], working[9], working[14])

    result_words = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return b"".join(int_to_little(word, 4) for word in result_words)


def chacha20_xor(key: bytes | bytearray, counter: int, nonce: bytes | bytearray,
                 data: bytes | bytearray) -> bytes:
    key = require_bytes("key", key)
    nonce = require_bytes("nonce", nonce)
    data = require_bytes("data", data)
    out = bytearray()
    block_counter = counter
    for offset in range(0, len(data), 64):
        if block_counter > 0xFFFFFFFF:
            raise OverflowError("ChaCha20 block counter overflow")
        block = chacha20_block(key, block_counter, nonce)
        chunk = data[offset:offset + 64]
        out.extend(bytes(x ^ y for x, y in zip(chunk, block)))
        block_counter += 1
    return bytes(out)


def encrypt(key: bytes | bytearray, counter: int, nonce: bytes | bytearray,
            plaintext: bytes | bytearray) -> bytes:
    return chacha20_xor(key, counter, nonce, plaintext)


def decrypt(key: bytes | bytearray, counter: int, nonce: bytes | bytearray,
            ciphertext: bytes | bytearray) -> bytes:
    return chacha20_xor(key, counter, nonce, ciphertext)
