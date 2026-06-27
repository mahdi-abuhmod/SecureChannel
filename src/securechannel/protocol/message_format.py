"""Binary message/header format for SecureChannel records."""

from __future__ import annotations

from dataclasses import dataclass

from .constants import AEAD_TAG_SIZE, MAX_IDENTITY_LEN, MSG_TYPE_CHAT, PROTOCOL_VERSION

MAGIC = b"SC01"


@dataclass(frozen=True)
class Header:
    version: int
    message_type: int
    sender_id: bytes
    sequence_number: int


def build_header(sender_id: bytes, sequence_number: int, message_type: int = MSG_TYPE_CHAT) -> bytes:
    if not isinstance(sender_id, (bytes, bytearray)):
        raise TypeError("sender_id must be bytes-like")
    sender_id = bytes(sender_id)
    if len(sender_id) > MAX_IDENTITY_LEN:
        raise ValueError("sender_id too long")
    if not (0 <= sequence_number < 2 ** 64):
        raise ValueError("sequence_number must fit in 64 bits")
    if not (0 <= message_type <= 255):
        raise ValueError("message_type must fit in one byte")

    return (
        MAGIC +
        bytes([PROTOCOL_VERSION]) +
        bytes([message_type]) +
        bytes([len(sender_id)]) +
        sender_id +
        sequence_number.to_bytes(8, "big")
    )


def parse_header(header: bytes) -> Header:
    if len(header) < 4 + 1 + 1 + 1 + 8:
        raise ValueError("header too short")
    if header[:4] != MAGIC:
        raise ValueError("bad message magic")
    version = header[4]
    if version != PROTOCOL_VERSION:
        raise ValueError("unsupported protocol version")
    msg_type = header[5]
    sid_len = header[6]
    expected_len = 4 + 1 + 1 + 1 + sid_len + 8
    if len(header) != expected_len:
        raise ValueError("bad header length")
    sender_id = header[7:7 + sid_len]
    seq = int.from_bytes(header[7 + sid_len:7 + sid_len + 8], "big")
    return Header(version, msg_type, sender_id, seq)


def pack_record(header: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if len(header) > 0xFFFF:
        raise ValueError("header too long")
    if len(tag) != AEAD_TAG_SIZE:
        raise ValueError("bad tag length")
    return len(header).to_bytes(2, "big") + header + ciphertext + tag


def parse_record(record: bytes) -> tuple[bytes, bytes, bytes]:
    if len(record) < 2 + AEAD_TAG_SIZE:
        raise ValueError("record too short")
    header_len = int.from_bytes(record[:2], "big")
    if len(record) < 2 + header_len + AEAD_TAG_SIZE:
        raise ValueError("truncated record")
    header = record[2:2 + header_len]
    body = record[2 + header_len:]
    ciphertext = body[:-AEAD_TAG_SIZE]
    tag = body[-AEAD_TAG_SIZE:]
    return header, ciphertext, tag
