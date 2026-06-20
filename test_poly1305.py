from securechannel.crypto.poly1305 import poly1305_mac
from .helpers import load_vectors


def test_poly1305_vectors():
    for v in load_vectors("poly1305_vectors.json"):
        assert poly1305_mac(bytes.fromhex(v["message_hex"]), bytes.fromhex(v["key_hex"])).hex() == v["tag_hex"]
