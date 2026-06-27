import socket
import threading

from securechannel.protocol.handshake import client_handshake, server_handshake
from securechannel.protocol.secure_channel import SecureChannel


def test_handshake_and_socket_secure_message():
    psk = b"test-psk-for-handshake"
    a, b = socket.socketpair()
    results = {}
    errors = []

    def server_thread():
        try:
            result = server_handshake(b, psk, b"server", b"client")
            channel = SecureChannel.from_handshake(b, result)
            msg = channel.receive()
            results["server_received"] = msg.plaintext
            channel.send(b"pong")
        except Exception as exc:
            errors.append(exc)
        finally:
            b.close()

    t = threading.Thread(target=server_thread)
    t.start()
    try:
        result = client_handshake(a, psk, b"client", b"server")
        channel = SecureChannel.from_handshake(a, result)
        channel.send(b"ping")
        reply = channel.receive()
        assert reply.plaintext == b"pong"
    finally:
        a.close()
        t.join(timeout=5)

    assert not errors
    assert results["server_received"] == b"ping"
