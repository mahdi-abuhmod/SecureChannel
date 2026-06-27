from securechannel.protocol.secure_channel import SecureChannel


def make_channels():
    c2s_key = bytes.fromhex("00" * 32)
    s2c_key = bytes.fromhex("11" * 32)
    c2s_nonce = bytes.fromhex("22" * 12)
    s2c_nonce = bytes.fromhex("33" * 12)
    client = SecureChannel(None, b"client", b"server", c2s_key, s2c_key, c2s_nonce, s2c_nonce)
    server = SecureChannel(None, b"server", b"client", s2c_key, c2s_key, s2c_nonce, c2s_nonce)
    return client, server


def test_secure_channel_round_trip():
    client, server = make_channels()
    record = client.encrypt_message(b"hello")
    received = server.decrypt_message(record)
    assert received.plaintext == b"hello"
    assert received.header.sender_id == b"client"

    response = server.encrypt_message(b"world")
    received2 = client.decrypt_message(response)
    assert received2.plaintext == b"world"
    assert received2.header.sender_id == b"server"
