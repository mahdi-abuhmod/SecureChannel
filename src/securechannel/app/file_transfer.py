"""Bonus file-transfer mode using chunked SecureChannel AEAD records.

A file is split into chunks. Each chunk is sent as a SecureChannel message
with MSG_TYPE_FILE_CHUNK. SecureChannel encrypts the chunk and authenticates
its header as AAD, so tampering or replay is detected by the existing channel.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..network.framing import recv_frame, send_frame
from ..protocol.constants import MSG_TYPE_FILE_CHUNK
from ..protocol.secure_channel import SecureChannel

DEFAULT_CHUNK_SIZE = 4096
_META_LEN_SIZE = 4


@dataclass(frozen=True)
class FileChunk:
    filename: str
    total_size: int
    chunk_index: int
    total_chunks: int
    data: bytes


def _safe_filename(filename: str) -> str:
    name = Path(filename).name
    if not name or name in {".", ".."}:
        raise ValueError("invalid filename")
    return name


def pack_file_chunk(chunk: FileChunk) -> bytes:
    filename = _safe_filename(chunk.filename)
    if chunk.total_size < 0:
        raise ValueError("total_size must be non-negative")
    if chunk.total_chunks <= 0:
        raise ValueError("total_chunks must be positive")
    if not (0 <= chunk.chunk_index < chunk.total_chunks):
        raise ValueError("bad chunk index")

    meta = {
        "filename": filename,
        "total_size": chunk.total_size,
        "chunk_index": chunk.chunk_index,
        "total_chunks": chunk.total_chunks,
        "chunk_length": len(chunk.data),
    }
    meta_bytes = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return len(meta_bytes).to_bytes(_META_LEN_SIZE, "big") + meta_bytes + chunk.data


def unpack_file_chunk(payload: bytes | bytearray) -> FileChunk:
    payload = bytes(payload)
    if len(payload) < _META_LEN_SIZE:
        raise ValueError("file chunk payload too short")

    meta_len = int.from_bytes(payload[:_META_LEN_SIZE], "big")
    meta_start = _META_LEN_SIZE
    meta_end = meta_start + meta_len
    if len(payload) < meta_end:
        raise ValueError("truncated file chunk metadata")

    meta = json.loads(payload[meta_start:meta_end].decode("utf-8"))
    data = payload[meta_end:]

    if len(data) != int(meta["chunk_length"]):
        raise ValueError("chunk length mismatch")

    return FileChunk(
        filename=_safe_filename(str(meta["filename"])),
        total_size=int(meta["total_size"]),
        chunk_index=int(meta["chunk_index"]),
        total_chunks=int(meta["total_chunks"]),
        data=data,
    )


def _chunks_from_file(input_path: str | Path, chunk_size: int) -> list[FileChunk]:
    path = Path(input_path)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    file_data = path.read_bytes()
    total_size = len(file_data)
    total_chunks = max(1, (total_size + chunk_size - 1) // chunk_size)

    chunks: list[FileChunk] = []
    for index in range(total_chunks):
        start = index * chunk_size
        end = min(start + chunk_size, total_size)
        chunks.append(
            FileChunk(
                filename=path.name,
                total_size=total_size,
                chunk_index=index,
                total_chunks=total_chunks,
                data=file_data[start:end],
            )
        )
    return chunks


def _write_chunks(chunks: list[FileChunk], output_dir: str | Path) -> Path:
    if not chunks:
        raise ValueError("no file chunks provided")

    first = chunks[0]
    filename = _safe_filename(first.filename)
    total_size = first.total_size
    total_chunks = first.total_chunks

    if len(chunks) != total_chunks:
        raise ValueError("missing file chunks")

    chunks_by_index = {chunk.chunk_index: chunk for chunk in chunks}
    if len(chunks_by_index) != len(chunks):
        raise ValueError("duplicate chunk indexes")
    if set(chunks_by_index) != set(range(total_chunks)):
        raise ValueError("missing chunk indexes")

    ordered = [chunks_by_index[i] for i in range(total_chunks)]
    for chunk in ordered:
        if chunk.filename != filename:
            raise ValueError("mixed filenames in file transfer")
        if chunk.total_size != total_size:
            raise ValueError("mixed total sizes in file transfer")
        if chunk.total_chunks != total_chunks:
            raise ValueError("mixed chunk counts in file transfer")

    file_data = b"".join(chunk.data for chunk in ordered)
    if len(file_data) != total_size:
        raise ValueError("reconstructed file size mismatch")

    output_path_dir = Path(output_dir)
    output_path_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_path_dir / filename
    output_path.write_bytes(file_data)
    return output_path


def file_to_records(channel: SecureChannel, input_path: str | Path,
                    chunk_size: int = DEFAULT_CHUNK_SIZE) -> list[bytes]:
    records: list[bytes] = []
    for chunk in _chunks_from_file(input_path, chunk_size):
        payload = pack_file_chunk(chunk)
        records.append(channel.encrypt_message(payload, MSG_TYPE_FILE_CHUNK))
    return records


def records_to_file(channel: SecureChannel, records: list[bytes],
                    output_dir: str | Path) -> Path:
    chunks: list[FileChunk] = []
    for record in records:
        received = channel.decrypt_message(record)
        if received.header.message_type != MSG_TYPE_FILE_CHUNK:
            raise ValueError("expected file chunk message")
        chunks.append(unpack_file_chunk(received.plaintext))
    return _write_chunks(chunks, output_dir)


def send_file(channel: SecureChannel, input_path: str | Path,
              chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    if channel.sock is None:
        raise ValueError("SecureChannel has no socket")

    records = file_to_records(channel, input_path, chunk_size)
    for record in records:
        send_frame(channel.sock, record)
    return len(records)


def receive_file(channel: SecureChannel, output_dir: str | Path) -> Path:
    if channel.sock is None:
        raise ValueError("SecureChannel has no socket")

    chunks: list[FileChunk] = []
    expected_total: int | None = None

    while expected_total is None or len(chunks) < expected_total:
        record = recv_frame(channel.sock)
        received = channel.decrypt_message(record)
        if received.header.message_type != MSG_TYPE_FILE_CHUNK:
            raise ValueError("expected file chunk message")
        chunk = unpack_file_chunk(received.plaintext)
        expected_total = chunk.total_chunks
        chunks.append(chunk)

    return _write_chunks(chunks, output_dir)
