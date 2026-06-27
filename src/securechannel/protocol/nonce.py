"""Nonce construction for SecureChannel records."""

from __future__ import annotations

from ..crypto.utils import require_bytes
from .constants import AEAD_NONCE_SIZE


def nonce_for_sequence(base_nonce: bytes | bytearray, sequence_number: int) -> bytes:
    """Derive a 96-bit AEAD nonce by XORing a base nonce with the sequence number.

    The sequence number is encoded into the rightmost 64 bits of a 96-bit value.
    The same sequence number is also included in AAD, binding the header to the nonce.
    """
    base_nonce = require_bytes("base_nonce", base_nonce)
    if len(base_nonce) != AEAD_NONCE_SIZE:
        raise ValueError("base nonce must be 12 bytes")
    if not (0 <= sequence_number < 2 ** 64):
        raise ValueError("sequence number must fit in 64 bits")
    seq_nonce = b"\x00" * 4 + sequence_number.to_bytes(8, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, seq_nonce))
