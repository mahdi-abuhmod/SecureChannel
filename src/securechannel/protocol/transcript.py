"""Handshake transcript construction."""

from __future__ import annotations

from ..crypto.sha256 import sha256
from ..crypto.utils import require_bytes
from .constants import PROTOCOL_NAME, PROTOCOL_VERSION, TRANSCRIPT_LABEL


def _lp(data: bytes) -> bytes:
    if len(data) > 0xFFFFFFFF:
        raise ValueError("transcript field too long")
    return len(data).to_bytes(4, "big") + data


def build_transcript(client_identity: bytes | bytearray,
                     server_identity: bytes | bytearray,
                     client_public_key: bytes | bytearray,
                     server_public_key: bytes | bytearray) -> bytes:
    client_identity = require_bytes("client_identity", client_identity)
    server_identity = require_bytes("server_identity", server_identity)
    client_public_key = require_bytes("client_public_key", client_public_key)
    server_public_key = require_bytes("server_public_key", server_public_key)
    return b"".join([
        _lp(TRANSCRIPT_LABEL),
        _lp(PROTOCOL_NAME),
        bytes([PROTOCOL_VERSION]),
        _lp(client_identity),
        _lp(server_identity),
        _lp(client_public_key),
        _lp(server_public_key),
    ])


def transcript_hash(transcript: bytes | bytearray) -> bytes:
    return sha256(require_bytes("transcript", transcript))
