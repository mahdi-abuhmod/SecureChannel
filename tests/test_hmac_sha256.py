from securechannel.crypto.hmac_sha256 import hmac_sha256
from .helpers import load_vectors


def test_hmac_sha256_vectors():
    for v in load_vectors("hmac_vectors.json"):
        assert hmac_sha256(bytes.fromhex(v["key_hex"]), bytes.fromhex(v["message_hex"])).hex() == v["tag_hex"]
