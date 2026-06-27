"""Interactive SecureChannel server."""

from __future__ import annotations

import argparse
import sys
import threading

from ..network.server_socket import listen
from ..protocol.handshake import server_handshake
from ..protocol.secure_channel import SecureChannel
from .config import add_common_args, psk_from_text


def _receive_loop(channel: SecureChannel) -> None:
    while True:
        try:
            msg = channel.receive()
        except Exception as exc:
            print(f"\n[receive stopped: {exc}]", file=sys.stderr)
            return
        print(f"\n{msg.header.sender_id.decode(errors='replace')}: {msg.plaintext.decode(errors='replace')}")
        print("> ", end="", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureChannel server")
    add_common_args(parser)
    parser.add_argument("--server-id", default="server")
    parser.add_argument("--client-id", default="client")
    args = parser.parse_args()

    psk = psk_from_text(args.psk)
    server_sock = listen(args.host, args.port)
    print(f"Listening on {args.host}:{args.port} ...")
    sock, addr = server_sock.accept()
    print(f"Accepted connection from {addr}")

    result = server_handshake(sock, psk, args.server_id.encode(), args.client_id.encode())
    channel = SecureChannel.from_handshake(sock, result)
    print("SecureChannel established. Type messages, Ctrl+C to quit.")

    thread = threading.Thread(target=_receive_loop, args=(channel,), daemon=True)
    thread.start()
    try:
        while True:
            text = input("> ")
            channel.send(text.encode("utf-8"))
    except (KeyboardInterrupt, EOFError):
        print("\nclosing")
    finally:
        sock.close()
        server_sock.close()
