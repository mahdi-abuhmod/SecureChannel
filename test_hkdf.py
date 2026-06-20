from securechannel.crypto.hkdf import hkdf_extract, hkdf_expand
from .helpers import load_vectors


def test_hkdf_vectors():
    for v in load_vectors("hkdf_vectors.json"):
        prk = hkdf_extract(bytes.fromhex(v["salt_hex"]), bytes.fromhex(v["ikm_hex"]))
        assert prk.hex() == v["prk_hex"]
        okm = hkdf_expand(prk, bytes.fromhex(v["info_hex"]), v["length"])
        assert okm.hex() == v["okm_hex"]
