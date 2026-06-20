import pytest
from securechannel.crypto.chacha20_poly1305 import decrypt, encrypt
from .helpers import load_vectors


def test_chacha20_poly1305_vectors():
    for v in load_vectors("chacha20_poly1305_vectors.json"):
        key = bytes.fromhex(v["key_hex"])
        nonce = bytes.fromhex(v["nonce_hex"])
        aad = bytes.fromhex(v["aad_hex"])
        plaintext = bytes.fromhex(v["plaintext_hex"])
        ciphertext, tag = encrypt(key, nonce, aad, plaintext)
        assert ciphertext.hex() == v["ciphertext_hex"]
        assert tag.hex() == v["tag_hex"]
        assert decrypt(key, nonce, aad, ciphertext, tag) == plaintext
        with pytest.raises(ValueError):
            decrypt(key, nonce, aad + b"!", ciphertext, tag)
