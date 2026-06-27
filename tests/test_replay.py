import pytest
from .test_secure_channel import make_channels


def test_replay_is_rejected():
    client, server = make_channels()
    record = client.encrypt_message(b"hello")
    assert server.decrypt_message(record).plaintext == b"hello"
    with pytest.raises(ValueError):
        server.decrypt_message(record)
