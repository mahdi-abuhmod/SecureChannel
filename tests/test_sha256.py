from securechannel.crypto.sha256 import sha256
from .helpers import load_vectors


def test_sha256_vectors():
    for v in load_vectors("sha256_vectors.json"):
        assert sha256(bytes.fromhex(v["message_hex"])).hex() == v["digest_hex"]
