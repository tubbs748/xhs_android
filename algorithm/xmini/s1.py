"""x-mini-s1 for the analyzed libtiny build; see docs/x-mini-s1-layers.md.

Inputs are raw bytes, exactly as for xmini_sig. Time and permutations are
explicit because native code reads time three times and uses shared libc RNG.
"""

import base64
import hashlib
import struct
import zlib

from ..crypto.aes import cbc_encrypt
from .sig import signature_message

KEY = b"xiaohongshu20247"
IV = bytes.fromhex("6e2052fb01f05fd238ad54534bd00831")
NIBBLES = (11, 2, 15, 6, 8, 9, 14, 3, 1, 13, 7, 5, 12, 10, 0, 4)


def _rotate_nibbles(x):
    return ((x << 4) | (x >> 4)) & 255


def _transform(block, kind):
    if kind == 1:
        nibbles = bytes(NIBBLES[n] for x in block for n in (x >> 4, x & 15))
        mask = (zlib.crc32(nibbles) ^ 0xFFFFFFFF) & 255
    elif kind == 2:
        block = bytes(map(_rotate_nibbles, block))
        mask = (zlib.crc32(block) ^ 0xFFFFFFFF) & 255
    elif kind == 3:
        mask = (((block[0] << 4) | (block[7] >> 4)) ^ ((block[6] << 4) | (block[1] >> 4))) & 255
    else:  # kind == 4, checked by build_plaintext
        a = _rotate_nibbles(block[0] ^ 0xAE)
        mask = a ^ _rotate_nibbles(a ^ block[1] ^ 0xAE) ^ 0xAE
    out = bytes(x ^ mask for x in block)
    if kind == 3:
        out = bytes(_rotate_nibbles(x) if i not in (3, 5) else x for i, x in enumerate(out))
    return out


def permutations(seed8: int, seed4: int | None = None) -> tuple[tuple, tuple]:
    """Reproduce Android libc's default BSD RNG + the two native shuffles.

    Seeds are the two srand(time(NULL)) results, not necessarily the timestamp
    later stored in the plaintext. Assumes no intervening libc RNG calls.
    """

    def shuffle(initial, seed):
        if not 0 <= seed < 0x80000000:
            raise ValueError("this helper accepts nonnegative 31-bit time seeds")
        state = [seed or 1]
        for _ in range(30):
            state.append(16807 * state[-1] % 2147483647)
        state += state[:3]
        for i in range(34, 344 + len(initial) - 1):
            state.append((state[i - 31] + state[i - 3]) & 0xFFFFFFFF)
        out = list(initial)
        for i, value in zip(range(len(out) - 1, 0, -1), state[344:]):
            j = (value >> 1) % (i + 1)
            out[i], out[j] = out[j], out[i]
        return tuple(out)

    return (
        shuffle((2, 4, 1, 6, 7, 3, 8, 5), seed8),
        shuffle((2, 1, 3, 4), seed8 if seed4 is None else seed4),
    )


def build_plaintext(digest: bytes, seconds: int, perm8, perm4) -> bytes:
    """32-byte SHA-256 -> 44-byte record. Permutations contain 1-based indices."""
    if len(digest) != 32:
        raise ValueError("digest must contain 32 bytes")
    if sorted(perm8) != list(range(1, 9)) or sorted(perm4) != list(range(1, 5)):
        raise ValueError("perm8 and perm4 must permute 1..8 and 1..4")
    shuffled = b"".join(digest[4 * (i - 1) : 4 * i] for i in perm8)
    transformed = b"".join(_transform(shuffled[8 * i : 8 * i + 8], k) for i, k in enumerate(perm4))

    def pack_pairs(p):
        return bytes(10 * p[i] + p[i + 1] for i in range(0, len(p), 2))

    return (
        struct.pack("<I", seconds) + pack_pairs(perm8) + b"\0\0" + transformed + pack_pairs(perm4)
    )


def encode_message(message: bytes, *, counter: int, seconds: int, perm8, perm4) -> str:
    """Complete message -> SHA-256 -> plaintext -> AES/CRC framing -> Base64."""
    count = struct.pack("<I", counter)
    digest = hashlib.sha256(message + count).digest()
    plain = build_plaintext(digest, seconds, perm8, perm4)
    inner = b"\x01" + cbc_encrypt(plain, KEY, IV) + struct.pack(">I", zlib.crc32(plain))
    packet = b"\x00" + count + inner + struct.pack(">I", zlib.crc32(inner))
    return base64.b64encode(packet).decode("ascii")


def x_mini_s1(
    method: bytes,
    path: bytes,
    raw_query: bytes,
    body: bytes,
    x_mini_mua: bytes,
    *,
    counter: int,
    seconds: int,
    perm8,
    perm4,
) -> str:
    message = signature_message(method, path, raw_query, body, x_mini_mua)
    return encode_message(message, counter=counter, seconds=seconds, perm8=perm8, perm4=perm4)
