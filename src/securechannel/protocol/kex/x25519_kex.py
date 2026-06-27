"""X25519 key exchange wrapper."""

from __future__ import annotations

from dataclasses import dataclass

from ...crypto.x25519 import generate_private_key, public_from_private, shared_secret


@dataclass(frozen=True)
class X25519KeyPair:
    private_key: bytes
    public_key: bytes


def generate_keypair() -> X25519KeyPair:
    private = generate_private_key()
    return X25519KeyPair(private_key=private, public_key=public_from_private(private))


def agree(private_key: bytes, peer_public_key: bytes) -> bytes:
    return shared_secret(private_key, peer_public_key)
