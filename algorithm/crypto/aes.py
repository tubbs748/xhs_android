"""Small AES-128-CBC implementation (standard library only)."""

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)


def _xtime(x):
    return ((x << 1) ^ (0x11B if x & 0x80 else 0)) & 255


def expand_key(key: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key")
    out = bytearray(key)
    rcon = 1
    while len(out) < 176:
        word = out[-4:]
        if len(out) % 16 == 0:
            word = bytearray(SBOX[x] for x in word[1:] + word[:1])
            word[0] ^= rcon
            rcon = _xtime(rcon)
        for x in word:
            out.append(x ^ out[-16])
    return bytes(out)


def cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Encrypt with PKCS#7 padding; AES state uses column-major byte order."""
    return _cbc_encrypt(data, expand_key(key), iv)


def _cbc_encrypt(data: bytes, keys: bytes, iv: bytes) -> bytes:
    """CBC using an already expanded 11-round AES-128 key schedule."""
    if len(iv) != 16:
        raise ValueError("CBC requires a 16-byte IV")
    if len(keys) != 176:
        raise ValueError("expected 176 bytes of round keys")
    padding = 16 - len(data) % 16
    data += bytes([padding]) * padding
    result = bytearray()
    for offset in range(0, len(data), 16):
        state = [a ^ b ^ k for a, b, k in zip(data[offset : offset + 16], iv, keys)]
        for rnd in range(1, 11):
            state = [SBOX[state[4 * ((c + r) % 4) + r]] for c in range(4) for r in range(4)]
            if rnd != 10:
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
        iv = bytes(state)
        result.extend(iv)
    return bytes(result)


def cbc_decrypt(data: bytes, key: bytes, iv: bytes, *, unpad: bool = True) -> bytes:
    """Decrypt CBC; validate PKCS#7 padding unless raw blocks are requested."""
    return _cbc_decrypt(data, expand_key(key), iv, unpad=unpad)


def _cbc_decrypt(data: bytes, keys: bytes, iv: bytes, *, unpad: bool = True) -> bytes:
    """CBC inverse using expanded keys, including protocol-specific schedules."""
    if len(iv) != 16 or not data or len(data) % 16:
        raise ValueError("CBC requires a 16-byte IV and nonempty whole blocks")
    if len(keys) != 176:
        raise ValueError("expected 176 bytes of round keys")
    inverse = bytes(SBOX.index(i) for i in range(256))
    result = bytearray()
    for offset in range(0, len(data), 16):
        block = data[offset : offset + 16]
        state = [a ^ b for a, b in zip(block, keys[160:176])]
        for rnd in range(9, -1, -1):
            state = [inverse[state[4 * ((c - r) % 4) + r]] for c in range(4) for r in range(4)]
            state = [a ^ b for a, b in zip(state, keys[16 * rnd : 16 * rnd + 16])]
            if rnd:
                for c in range(0, 16, 4):
                    a, b, d, e = state[c : c + 4]
                    u, v = _xtime(_xtime(a ^ d)), _xtime(_xtime(b ^ e))
                    a, b, d, e = a ^ u, b ^ v, d ^ u, e ^ v
                    t = a ^ b ^ d ^ e
                    state[c : c + 4] = [
                        a ^ t ^ _xtime(a ^ b),
                        b ^ t ^ _xtime(b ^ d),
                        d ^ t ^ _xtime(d ^ e),
                        e ^ t ^ _xtime(e ^ a),
                    ]
        result.extend(a ^ b for a, b in zip(state, iv))
        iv = block
    if not unpad:
        return bytes(result)
    padding = result[-1]
    if not 1 <= padding <= 16 or result[-padding:] != bytes([padding]) * padding:
        raise ValueError("invalid PKCS#7 padding")
    return bytes(result[:-padding])
