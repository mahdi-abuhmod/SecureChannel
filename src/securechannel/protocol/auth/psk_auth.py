"""PSK-based HMAC authentication for the handshake transcript."""

from __future__ import annotations

from ...crypto.hmac_sha256 import hmac_sha256
from ...crypto.utils import constant_time_compare, require_bytes

CLIENT_AUTH_LABEL = b"SecureChannel-v1 client handshake authentication"
SERVER_AUTH_LABEL = b"SecureChannel-v1 server handshake authentication"


def client_auth_tag(psk: bytes | bytearray, transcript: bytes | bytearray) -> bytes:
    return hmac_sha256(require_bytes("psk", psk), CLIENT_AUTH_LABEL + require_bytes("transcript", transcript))


def server_auth_tag(psk: bytes | bytearray, transcript: bytes | bytearray) -> bytes:
    return hmac_sha256(require_bytes("psk", psk), SERVER_AUTH_LABEL + require_bytes("transcript", transcript))


def verify_client_auth(psk: bytes | bytearray, transcript: bytes | bytearray, tag: bytes | bytearray) -> bool:
    return constant_time_compare(client_auth_tag(psk, transcript), require_bytes("tag", tag))


def verify_server_auth(psk: bytes | bytearray, transcript: bytes | bytearray, tag: bytes | bytearray) -> bool:
    return constant_time_compare(server_auth_tag(psk, transcript), require_bytes("tag", tag))
