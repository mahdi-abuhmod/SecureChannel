"""HKDF-based SecureChannel key schedule."""

from __future__ import annotations

from dataclasses import dataclass

from ..crypto.hkdf import hkdf
from ..crypto.utils import require_bytes
from .constants import AEAD_KEY_SIZE, AEAD_NONCE_SIZE, KEY_SCHEDULE_LABEL
from .transcript import transcript_hash


@dataclass(frozen=True)
class SessionKeys:
    client_to_server_key: bytes
    server_to_client_key: bytes
    client_to_server_nonce: bytes
    server_to_client_nonce: bytes


def derive_session_keys(shared_secret: bytes | bytearray, psk: bytes | bytearray,
                        transcript: bytes | bytearray) -> SessionKeys:
    shared_secret = require_bytes("shared_secret", shared_secret)
    psk = require_bytes("psk", psk)
    transcript = require_bytes("transcript", transcript)

    total_len = 2 * AEAD_KEY_SIZE + 2 * AEAD_NONCE_SIZE
    info = KEY_SCHEDULE_LABEL + transcript_hash(transcript)
    okm = hkdf(salt=psk, ikm=shared_secret, info=info, length=total_len)

    c2s_key = okm[0:32]
    s2c_key = okm[32:64]
    c2s_nonce = okm[64:76]
    s2c_nonce = okm[76:88]
    return SessionKeys(c2s_key, s2c_key, c2s_nonce, s2c_nonce)
