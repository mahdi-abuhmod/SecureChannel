"""Length-prefixed TCP framing."""

from __future__ import annotations

import socket

MAX_FRAME_SIZE = 16 * 1024 * 1024


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if chunk == b"":
            raise ConnectionError("socket closed while receiving data")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, data: bytes) -> None:
    if len(data) > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_frame(sock: socket.socket) -> bytes:
    length = int.from_bytes(recv_exact(sock, 4), "big")
    if length > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    return recv_exact(sock, length)
