"""Pure-python NIST P-256 ECDSA with SHA-256, matching the native Java signer.

The app signs via AndroidKeyStore "SHA256withECDSA" (docs/x303-generator.md);
key material never leaves the device, so offline reconstruction needs its own
software key pair. DER signature bytes feed Base64 (with padding, no wrap).
"""

import hashlib
import secrets

# NIST P-256 (secp256r1) domain parameters.
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _inv(value, mod):
    return pow(value, -1, mod)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] + A) * _inv(2 * p[1], P) % P
    else:
        slope = (q[1] - p[1]) * _inv((q[0] - p[0]) % P, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def _mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def public_key(private: int) -> tuple[int, int]:
    if not 0 < private < N:
        raise ValueError("private key out of range")
    return _mul(private, (GX, GY))


def generate_private_key(rng=secrets) -> int:
    return rng.randbelow(N - 1) + 1


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_int(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + _der_len(len(body)) + body


def _decode_der_ints(signature: bytes) -> tuple[int, int]:
    if signature[0] != 0x30:
        raise ValueError("signature must be a DER sequence")
    total = signature[1]
    pos = 2
    values = []
    while pos < 2 + total:
        if signature[pos] != 0x02:
            raise ValueError("expected DER integer")
        length = signature[pos + 1]
        values.append(int.from_bytes(signature[pos + 2 : pos + 2 + length], "big"))
        pos += 2 + length
    if len(values) != 2:
        raise ValueError("signature needs exactly two integers")
    return tuple(values)


def encode_der(r: int, s: int) -> bytes:
    body = _der_int(r) + _der_int(s)
    return b"\x30" + _der_len(len(body)) + body


def _message_z(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big") % N


def sign(message: bytes, private: int, nonce: int | None = None) -> bytes:
    z = _message_z(message)
    while True:
        k = nonce if nonce is not None else secrets.randbelow(N - 1) + 1
        if not 0 < k < N:
            raise ValueError("nonce out of range")
        x, _ = _mul(k, (GX, GY))
        r = x % N
        if r:
            s = _inv(k, N) * (z + private * r) % N
            if s:
                return encode_der(r, s)
        if nonce is not None:
            raise ValueError("nonce produced an invalid signature")
        nonce = None


def verify(message: bytes, signature: bytes, public: tuple[int, int]) -> bool:
    r, s = _decode_der_ints(signature)
    if not (0 < r < N and 0 < s < N):
        return False
    z = _message_z(message)
    w = _inv(s, N)
    point = _add(
        _mul(z * w % N, (GX, GY)),
        _mul(r * w % N, public),
    )
    return point is not None and point[0] % N == r
