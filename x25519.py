"""X25519 Diffie-Hellman key exchange."""

from __future__ import annotations

from .utils import constant_time_compare, int_from_little, int_to_little, random_bytes, require_bytes

P = 2 ** 255 - 19
A24 = 121665
BASE_POINT_U = 9
SCALAR_SIZE = 32
PUBLIC_KEY_SIZE = 32


def clamp_scalar(scalar: bytes | bytearray) -> bytes:
    scalar = bytearray(require_bytes("scalar", scalar))
    if len(scalar) != SCALAR_SIZE:
        raise ValueError("X25519 scalar must be 32 bytes")
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return bytes(scalar)


def _decode_u_coordinate(u: bytes) -> int:
    if len(u) != PUBLIC_KEY_SIZE:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    u = bytearray(u)
    u[31] &= 127
    return int_from_little(bytes(u))


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    # Constant-time with respect to the integer bit length is not guaranteed by Python,
    # but this follows the RFC ladder structure and avoids secret-dependent branches.
    dummy = swap * ((x_2 - x_3) % P)
    x_2 = (x_2 - dummy) % P
    x_3 = (x_3 + dummy) % P
    return x_2, x_3


def scalar_mult(scalar: bytes | bytearray, u_coordinate: bytes | bytearray) -> bytes:
    k = int_from_little(clamp_scalar(scalar))
    u = _decode_u_coordinate(require_bytes("u_coordinate", u_coordinate))

    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % P
        aa = (a * a) % P
        b = (x_2 - z_2) % P
        bb = (b * b) % P
        e = (aa - bb) % P
        c = (x_3 + z_3) % P
        d = (x_3 - z_3) % P
        da = (d * a) % P
        cb = (c * b) % P
        x_3 = ((da + cb) ** 2) % P
        z_3 = (x_1 * ((da - cb) ** 2)) % P
        x_2 = (aa * bb) % P
        z_2 = (e * (aa + A24 * e)) % P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)

    result = (x_2 * pow(z_2, P - 2, P)) % P
    return int_to_little(result, 32)


def generate_private_key() -> bytes:
    return random_bytes(32)


def public_from_private(private_key: bytes | bytearray) -> bytes:
    base = bytes([BASE_POINT_U]) + b"\x00" * 31
    return scalar_mult(private_key, base)


def shared_secret(private_key: bytes | bytearray, peer_public_key: bytes | bytearray,
                  reject_all_zero: bool = True) -> bytes:
    secret = scalar_mult(private_key, peer_public_key)
    if reject_all_zero and constant_time_compare(secret, b"\x00" * 32):
        raise ValueError("invalid X25519 shared secret: all-zero output")
    return secret
