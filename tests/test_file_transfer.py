import pytest

from securechannel.app.file_transfer import file_to_records, records_to_file
from securechannel.protocol.constants import MSG_TYPE_FILE_CHUNK
from securechannel.protocol.message_format import parse_header, parse_record
from securechannel.protocol.secure_channel import SecureChannel


def make_channels():
    c2s_key = bytes.fromhex("00" * 32)
    s2c_key = bytes.fromhex("11" * 32)
    c2s_nonce = bytes.fromhex("22" * 12)
    s2c_nonce = bytes.fromhex("33" * 12)
    client = SecureChannel(None, b"client", b"server", c2s_key, s2c_key, c2s_nonce, s2c_nonce)
    server = SecureChannel(None, b"server", b"client", s2c_key, c2s_key, s2c_nonce, c2s_nonce)
    return client, server


def test_file_transfer_round_trip_chunked_aead(tmp_path):
    client, server = make_channels()

    data = (
        b"SecureChannel file transfer bonus test.\n"
        b"This file is split into chunks and each chunk is protected by AEAD.\n"
    ) * 8

    input_file = tmp_path / "sample.txt"
    output_dir = tmp_path / "received"
    input_file.write_bytes(data)

    records = file_to_records(client, input_file, chunk_size=37)

    assert len(records) > 1

    header_bytes, _, _ = parse_record(records[0])
    header = parse_header(header_bytes)
    assert header.message_type == MSG_TYPE_FILE_CHUNK

    output_file = records_to_file(server, records, output_dir)

    assert output_file.name == "sample.txt"
    assert output_file.read_bytes() == data


def test_file_transfer_detects_tampered_chunk(tmp_path):
    client, server = make_channels()

    input_file = tmp_path / "tamper.txt"
    output_dir = tmp_path / "received"
    input_file.write_bytes(b"This file chunk will be tampered with.")

    records = file_to_records(client, input_file, chunk_size=12)

    tampered = bytearray(records[0])
    tampered[-1] ^= 1
    records[0] = bytes(tampered)

    with pytest.raises(ValueError):
        records_to_file(server, records, output_dir)
