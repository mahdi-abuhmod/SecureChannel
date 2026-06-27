"""PSK-authenticated X25519 handshake."""

from __future__ import annotations

import socket
from dataclasses import dataclass

from ..crypto.utils import require_bytes
from ..network.framing import recv_frame, send_frame
from .auth.psk_auth import client_auth_tag, server_auth_tag, verify_client_auth, verify_server_auth
from .constants import (
    HANDSHAKE_CLIENT_AUTH,
    HANDSHAKE_CLIENT_HELLO,
    HANDSHAKE_SERVER_AUTH,
    HANDSHAKE_SERVER_HELLO,
    HMAC_TAG_SIZE,
    MAX_IDENTITY_LEN,
    PROTOCOL_VERSION,
    ROLE_CLIENT,
    ROLE_SERVER,
    X25519_PUBLIC_KEY_SIZE,
)
from .key_schedule import SessionKeys, derive_session_keys
from .kex.x25519_kex import agree, generate_keypair
from .transcript import build_transcript


@dataclass(frozen=True)
class HandshakeResult:
    role: str
    local_identity: bytes
    peer_identity: bytes
    transcript: bytes
    client_public_key: bytes
    server_public_key: bytes
    session_keys: SessionKeys


def _pack_hello(message_type: int, identity: bytes, public_key: bytes) -> bytes:
    if len(identity) > MAX_IDENTITY_LEN:
        raise ValueError("identity too long")
    if len(public_key) != X25519_PUBLIC_KEY_SIZE:
        raise ValueError("bad X25519 public key length")
    return bytes([message_type, PROTOCOL_VERSION, len(identity)]) + identity + public_key


def _unpack_hello(data: bytes, expected_type: int) -> tuple[bytes, bytes]:
    if len(data) < 3 + X25519_PUBLIC_KEY_SIZE:
        raise ValueError("hello message too short")
    msg_type = data[0]
    version = data[1]
    id_len = data[2]
    if msg_type != expected_type:
        raise ValueError("unexpected handshake message type")
    if version != PROTOCOL_VERSION:
        raise ValueError("unsupported protocol version")
    expected_len = 3 + id_len + X25519_PUBLIC_KEY_SIZE
    if len(data) != expected_len:
        raise ValueError("bad hello message length")
    identity = data[3:3 + id_len]
    public_key = data[3 + id_len:]
    return identity, public_key


def _pack_auth(message_type: int, tag: bytes) -> bytes:
    if len(tag) != HMAC_TAG_SIZE:
        raise ValueError("bad auth tag length")
    return bytes([message_type, PROTOCOL_VERSION]) + tag


def _unpack_auth(data: bytes, expected_type: int) -> bytes:
    if len(data) != 2 + HMAC_TAG_SIZE:
        raise ValueError("bad auth message length")
    if data[0] != expected_type:
        raise ValueError("unexpected auth message type")
    if data[1] != PROTOCOL_VERSION:
        raise ValueError("unsupported protocol version")
    return data[2:]


def client_handshake(sock: socket.socket, psk: bytes | bytearray,
                     client_identity: bytes | bytearray = b"client",
                     expected_server_identity: bytes | bytearray | None = None) -> HandshakeResult:
    psk = require_bytes("psk", psk)
    client_identity = require_bytes("client_identity", client_identity)
    expected_server_identity_b = None if expected_server_identity is None else require_bytes(
        "expected_server_identity", expected_server_identity
    )

    keypair = generate_keypair()
    send_frame(sock, _pack_hello(HANDSHAKE_CLIENT_HELLO, client_identity, keypair.public_key))

    server_identity, server_public_key = _unpack_hello(recv_frame(sock), HANDSHAKE_SERVER_HELLO)
    if expected_server_identity_b is not None and server_identity != expected_server_identity_b:
        raise ValueError("server identity mismatch")

    transcript = build_transcript(client_identity, server_identity, keypair.public_key, server_public_key)
    send_frame(sock, _pack_auth(HANDSHAKE_CLIENT_AUTH, client_auth_tag(psk, transcript)))

    server_tag = _unpack_auth(recv_frame(sock), HANDSHAKE_SERVER_AUTH)
    if not verify_server_auth(psk, transcript, server_tag):
        raise ValueError("server handshake authentication failed")

    shared = agree(keypair.private_key, server_public_key)
    keys = derive_session_keys(shared, psk, transcript)
    return HandshakeResult(
        role=ROLE_CLIENT,
        local_identity=client_identity,
        peer_identity=server_identity,
        transcript=transcript,
        client_public_key=keypair.public_key,
        server_public_key=server_public_key,
        session_keys=keys,
    )


def server_handshake(sock: socket.socket, psk: bytes | bytearray,
                     server_identity: bytes | bytearray = b"server",
                     expected_client_identity: bytes | bytearray | None = None) -> HandshakeResult:
    psk = require_bytes("psk", psk)
    server_identity = require_bytes("server_identity", server_identity)
    expected_client_identity_b = None if expected_client_identity is None else require_bytes(
        "expected_client_identity", expected_client_identity
    )

    client_identity, client_public_key = _unpack_hello(recv_frame(sock), HANDSHAKE_CLIENT_HELLO)
    if expected_client_identity_b is not None and client_identity != expected_client_identity_b:
        raise ValueError("client identity mismatch")

    keypair = generate_keypair()
    send_frame(sock, _pack_hello(HANDSHAKE_SERVER_HELLO, server_identity, keypair.public_key))

    transcript = build_transcript(client_identity, server_identity, client_public_key, keypair.public_key)
    client_tag = _unpack_auth(recv_frame(sock), HANDSHAKE_CLIENT_AUTH)
    if not verify_client_auth(psk, transcript, client_tag):
        raise ValueError("client handshake authentication failed")

    send_frame(sock, _pack_auth(HANDSHAKE_SERVER_AUTH, server_auth_tag(psk, transcript)))

    shared = agree(keypair.private_key, client_public_key)
    keys = derive_session_keys(shared, psk, transcript)
    return HandshakeResult(
        role=ROLE_SERVER,
        local_identity=server_identity,
        peer_identity=client_identity,
        transcript=transcript,
        client_public_key=client_public_key,
        server_public_key=keypair.public_key,
        session_keys=keys,
    )
