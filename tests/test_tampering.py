import pytest
from .test_secure_channel import make_channels


def flipped(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 1
    return bytes(b)


def test_ciphertext_tampering_is_rejected():
    client, server = make_channels()
    record = client.encrypt_message(b"hello")
    tampered = flipped(record, len(record) - 17)  # near end of ciphertext/tag area
    with pytest.raises(ValueError):
        server.decrypt_message(tampered)


def test_header_tampering_is_rejected():
    client, server = make_channels()
    record = client.encrypt_message(b"hello")
    tampered = flipped(record, 5)  # inside authenticated header bytes
    with pytest.raises(ValueError):
        server.decrypt_message(tampered)


def test_tag_tampering_is_rejected():
    client, server = make_channels()
    record = client.encrypt_message(b"hello")
    tampered = flipped(record, len(record) - 1)
    with pytest.raises(ValueError):
        server.decrypt_message(tampered)
