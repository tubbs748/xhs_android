"""x-mini-sig: SHA-256 + libtiny digest transform, using only the standard library.

All inputs are bytes. Preserve raw query encoding/order and the complete
x-mini-mua (including its trailing dot). The body is the exact request bytes.
See docs/07-x-mini-sig-layers.md for the analyzed build and native validation.
"""

import hashlib

# Row i contains the GF(2^8) coefficients for output byte i.
MATRIX = tuple(
    bytes.fromhex(row)
    for row in """\
d3aa71b06e000000c000000085000000
1d27bec427170000a5e40000f78b0000
8054868056c2d4dd0ad81000f22c8800
bcb22cddf4203076773a930aa46c89e9
3e5abae37d4ee48bd05f000007400000
b3b73b206a26e52aa45800009e680000
0264ad4ca05e08c7ad664400ffacd200
bb35272120b23b0f661aa715b0473442
3683e9b5ca2954199f363a8874df6500
40a249f4adc35ea91f186bd2e6425d00
3137050fbe477170abd6d3b9c7b2fe00
2016aabfc765a977e8af165ca7e82317
276695753eff2206fc9f0fa37e38058e
ee2b9659259529d779c5a046d93542f8
c4c25bc1e9f71151fc139e5a52bcf134
c80b4bb6c98154116e0a5a3791d17257
""".splitlines()
)


def gf_mul(a: int, b: int) -> int:
    """Multiply bytes modulo x^8+x^4+x^3+x+1 (0x11B)."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return result


def postprocess_digest(digest: bytes) -> bytes:
    """Transform the first 16 bytes; retain the last 16 bytes exactly."""
    if len(digest) != 32:
        raise ValueError("SHA-256 digest must contain exactly 32 bytes")
    source = bytearray(digest[:16])
    source[0] |= 0x80
    result = bytearray()
    for row in MATRIX:
        value = 0
        for coefficient, byte in zip(row, source):
            value ^= gf_mul(coefficient, byte)
        result.append(value)
    return bytes(result) + digest[16:]


def signature_message(
    method: bytes, path: bytes, raw_query: bytes, body: bytes, x_mini_mua: bytes
) -> bytes:
    """Construct the observed message, without normalization or trailing LF."""
    body_hex = hashlib.sha256(body).hexdigest().encode("ascii")
    return b"\n".join((method, path, raw_query, body_hex, x_mini_mua))


def x_mini_sig(method: bytes, path: bytes, raw_query: bytes, body: bytes, x_mini_mua: bytes) -> str:
    message = signature_message(method, path, raw_query, body, x_mini_mua)
    return postprocess_digest(hashlib.sha256(message).digest()).hex()
