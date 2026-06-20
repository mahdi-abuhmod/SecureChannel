from securechannel.crypto.chacha20 import chacha20_block, chacha20_xor, quarter_round
from .helpers import load_vectors


def test_quarter_round_vector():
    assert quarter_round(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567) == (
        0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb
    )


def test_chacha20_vectors():
    for v in load_vectors("chacha20_vectors.json"):
        key = bytes.fromhex(v["key_hex"])
        nonce = bytes.fromhex(v["nonce_hex"])
        if v["type"] == "block":
            assert chacha20_block(key, v["counter"], nonce).hex() == v["block_hex"]
        else:
            pt = bytes.fromhex(v["plaintext_hex"])
            ct = chacha20_xor(key, v["counter"], nonce, pt)
            assert ct.hex() == v["ciphertext_hex"]
            assert chacha20_xor(key, v["counter"], nonce, ct) == pt
