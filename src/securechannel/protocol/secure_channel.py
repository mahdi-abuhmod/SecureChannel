"""SecureChannel record encryption/decryption and socket send/receive."""

from __future__ import annotations

import socket
from dataclasses import dataclass

from ..crypto.chacha20_poly1305 import decrypt as aead_decrypt
from ..crypto.chacha20_poly1305 import encrypt as aead_encrypt
from ..crypto.utils import require_bytes
from ..network.framing import recv_frame, send_frame
from .constants import MSG_TYPE_CHAT, ROLE_CLIENT, ROLE_SERVER
from .handshake import HandshakeResult
from .message_format import Header, build_header, pack_record, parse_header, parse_record
from .nonce import nonce_for_sequence
from .replay import StrictReplayProtector


@dataclass(frozen=True)
class ReceivedMessage:
    header: Header
    plaintext: bytes


class SecureChannel:
    def __init__(self, sock: socket.socket | None, local_identity: bytes, peer_identity: bytes,
                 send_key: bytes, recv_key: bytes, send_base_nonce: bytes, recv_base_nonce: bytes) -> None:
        self.sock = sock
        self.local_identity = require_bytes("local_identity", local_identity)
        self.peer_identity = require_bytes("peer_identity", peer_identity)
        self.send_key = require_bytes("send_key", send_key)
        self.recv_key = require_bytes("recv_key", recv_key)
        self.send_base_nonce = require_bytes("send_base_nonce", send_base_nonce)
        self.recv_base_nonce = require_bytes("recv_base_nonce", recv_base_nonce)
        self.send_sequence = 0
        self.replay = StrictReplayProtector()

    @classmethod
    def from_handshake(cls, sock: socket.socket | None, result: HandshakeResult) -> "SecureChannel":
        keys = result.session_keys
        if result.role == ROLE_CLIENT:
            return cls(
                sock=sock,
                local_identity=result.local_identity,
                peer_identity=result.peer_identity,
                send_key=keys.client_to_server_key,
                recv_key=keys.server_to_client_key,
                send_base_nonce=keys.client_to_server_nonce,
                recv_base_nonce=keys.server_to_client_nonce,
            )
        if result.role == ROLE_SERVER:
            return cls(
                sock=sock,
                local_identity=result.local_identity,
                peer_identity=result.peer_identity,
                send_key=keys.server_to_client_key,
                recv_key=keys.client_to_server_key,
                send_base_nonce=keys.server_to_client_nonce,
                recv_base_nonce=keys.client_to_server_nonce,
            )
        raise ValueError("unknown handshake role")

    def encrypt_message(self, plaintext: bytes | bytearray, message_type: int = MSG_TYPE_CHAT) -> bytes:
        plaintext = require_bytes("plaintext", plaintext)
        seq = self.send_sequence
        header = build_header(self.local_identity, seq, message_type)
        nonce = nonce_for_sequence(self.send_base_nonce, seq)
        ciphertext, tag = aead_encrypt(self.send_key, nonce, header, plaintext)
        self.send_sequence += 1
        return pack_record(header, ciphertext, tag)

    def decrypt_message(self, record: bytes | bytearray) -> ReceivedMessage:
        record = require_bytes("record", record)
        header_bytes, ciphertext, tag = parse_record(record)
        header = parse_header(header_bytes)
        if header.sender_id != self.peer_identity:
            raise ValueError("message sender identity mismatch")
        self.replay.validate(header.sequence_number)
        nonce = nonce_for_sequence(self.recv_base_nonce, header.sequence_number)
        plaintext = aead_decrypt(self.recv_key, nonce, header_bytes, ciphertext, tag)
        self.replay.mark_accepted(header.sequence_number)
        return ReceivedMessage(header, plaintext)

    def send(self, plaintext: bytes | bytearray, message_type: int = MSG_TYPE_CHAT) -> None:
        if self.sock is None:
            raise ValueError("SecureChannel has no socket")
        send_frame(self.sock, self.encrypt_message(plaintext, message_type))

    def receive(self) -> ReceivedMessage:
        if self.sock is None:
            raise ValueError("SecureChannel has no socket")
        return self.decrypt_message(recv_frame(self.sock))
