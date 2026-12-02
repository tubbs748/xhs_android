"""AES-256-GCM for the account SSK envelope (pure stdlib).

Contract (docs/xy-headers-sources.md §7, AccountSskClient / X25519KeyExchange):
the server encrypts the 32-byte account SSK with AES-256-GCM under the raw
X25519 shared secret (no KDF), a 96-bit nonce and a 128-bit tag. Wire layout
of the response ssk field: enc[0:12] = nonce, enc[12:] = ciphertext||tag.
Decrypt-only plus the block core the tag verification needs; AES state uses
the same column-major byte order as algorithm.crypto.aes.
"""

from .aes import SBOX, _xtime


def expand_key_256(key: bytes) -> bytes:
    """AES-256 key schedule: 240 bytes, 14 rounds (FIPS-197)."""
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    out = bytearray(key)
    rcon = 1
    while len(out) < 240:
        word = out[-4:]
        if len(out) % 32 == 0:
            word = bytearray(SBOX[x] for x in word[1:] + word[:1])
            word[0] ^= rcon
            rcon = _xtime(rcon)
        elif len(out) % 32 == 16:
            word = bytearray(SBOX[x] for x in word)
        for x in word:
            out.append(x ^ out[-32])
    return bytes(out)


def encrypt_block(keys: bytes, block: bytes, rounds: int = 14) -> bytes:
    """One AES block; keys from expand_key_256, rounds 14 for AES-256."""
    if len(keys) != 16 * (rounds + 1):
        raise ValueError("round keys must match the round count")
    if len(block) != 16:
        raise ValueError("AES encrypts 16-byte blocks")
    state = [a ^ b for a, b in zip(block, keys)]
    for rnd in range(1, rounds + 1):
        state = [SBOX[state[4 * ((c + r) % 4) + r]] for c in range(4) for r in range(4)]
        if rnd != rounds:
            for c in range(0, 16, 4):
                a, b, d, e = state[c : c + 4]
                t = a ^ b ^ d ^ e
                state[c : c + 4] = [
                    a ^ t ^ _xtime(a ^ b),
                    b ^ t ^ _xtime(b ^ d),
                    d ^ t ^ _xtime(d ^ e),
                    e ^ t ^ _xtime(e ^ a),
                ]
        state = [x ^ k for x, k in zip(state, keys[16 * rnd : 16 * rnd + 16])]
    return bytes(state)


def _gf_mul(x: int, y: int) -> int:
    """Multiplication in GF(2^128) with the GCM polynomial (NIST SP 800-38D)."""
    r = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (r if v & 1 else 0)
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    y = 0

    def feed(buf: bytes) -> None:
        nonlocal y
        for i in range(0, len(buf), 16):
            y = _gf_mul(y ^ int.from_bytes(buf[i : i + 16].ljust(16, b"\0"), "big"), h)

    feed(aad)
    feed(ct)
    return _gf_mul(y ^ (((len(aad) * 8) << 64) | (len(ct) * 8)), h)


def gcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes, *, aad: bytes = b"") -> bytes:
    """Decrypt ciphertext||16B tag; 96-bit nonce; verifies the tag first."""
    if len(nonce) != 12:
        raise ValueError("GCM with a 96-bit nonce expected")
    if len(ct_and_tag) < 16:
        raise ValueError("ciphertext must carry a 16-byte tag")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    keys = expand_key_256(key)
    h = int.from_bytes(encrypt_block(keys, bytes(16)), "big")
    ek_j0 = encrypt_block(keys, nonce + (1).to_bytes(4, "big"))
    plain = bytearray()
    for idx, i in enumerate(range(0, len(ct), 16)):
        cb = encrypt_block(keys, nonce + (idx + 2).to_bytes(4, "big"))
        plain.extend(a ^ b for a, b in zip(ct[i : i + 16], cb))
    calc = (_ghash(h, aad, ct) ^ int.from_bytes(ek_j0, "big")).to_bytes(16, "big")
    if calc != tag:
        raise ValueError(f"GCM tag mismatch: calc={calc.hex()} tag={tag.hex()}")
    return bytes(plain)
