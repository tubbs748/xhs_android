"""X25519 scalar multiplication for protocol reconstruction (not constant-time)."""

BASE_POINT = bytes([9]) + bytes(31)


def x25519(secret: bytes, public: bytes = BASE_POINT) -> bytes:
    if len(secret) != 32 or len(public) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    p = 2**255 - 19
    k = (int.from_bytes(secret, "little") & ((1 << 255) - 8)) | (1 << 254)
    u = int.from_bytes(public, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for bit in range(254, -1, -1):
        b = (k >> bit) & 1
        swap ^= b
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = b
        a, d = (x2 + z2) % p, (x2 - z2) % p
        aa, dd = a * a % p, d * d % p
        e = (aa - dd) % p
        da, cb = (x3 - z3) * a % p, (x3 + z3) * d % p
        x3, z3 = (da + cb) ** 2 % p, u * (da - cb) ** 2 % p
        x2, z2 = aa * dd % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")
