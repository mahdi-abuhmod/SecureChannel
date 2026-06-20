from securechannel.crypto.x25519 import public_from_private, shared_secret
from .helpers import load_vectors


def test_x25519_vectors():
    for v in load_vectors("x25519_vectors.json"):
        alice_private = bytes.fromhex(v["alice_private_hex"])
        bob_private = bytes.fromhex(v["bob_private_hex"])
        alice_public = bytes.fromhex(v["alice_public_hex"])
        bob_public = bytes.fromhex(v["bob_public_hex"])
        assert public_from_private(alice_private) == alice_public
        assert public_from_private(bob_private) == bob_public
        assert shared_secret(alice_private, bob_public).hex() == v["shared_secret_hex"]
        assert shared_secret(bob_private, alice_public).hex() == v["shared_secret_hex"]
