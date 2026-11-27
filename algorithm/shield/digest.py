#!/usr/bin/env python3
"""Mode-4 shield digest: H'(opad64 || H'(ipad64 || message)).

H' uses the libxyass 0x87148 modified-MD5 compression and MD5 padding.
Tables are effective round constants/sources, verified against the original ELF.
State is in native memory order D,C,B,A; digest is four little-endian words.
The native HMAC workspace has capacity 128, but its hash block size is 64.
For the supported 64-byte SSK this is ordinary HMAC structure over H'.
"""

import json
import struct
from importlib.resources import files

M32 = 0xFFFFFFFF
_TABLES = files(__package__).joinpath("tables.json")


def _rol(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & M32 if n else x


# ---------------------------------------------------------------- tables ----
_T = json.loads(_TABLES.read_text())
KP: list[int] = [int(k, 16) for k in _T["kp"]]  # 64 tweaked constants
ROT: list[int] = _T["rot"]  # 64 true rotation amounts
ROLES: dict[int, tuple] = {int(k): tuple(v) for k, v in _T["roles"].items()}
BSRC_DEV: dict[int, int] = {int(k): v for k, v in _T["bsrc_dev"].items()}


def _fn(g: int, b: int, c: int, d: int) -> int:
    if g == 0:
        return d ^ (b & (c ^ d))
    if g == 1:
        return c ^ (d & (b ^ c))
    if g == 2:
        return b ^ c ^ d
    return c ^ (b | (~d & M32))


def md5p_compress(mw: list[int], state: list[int]) -> tuple[list[int], list[int]]:
    """One 64-round block. mw = 16 message words (as fed), state = 4 words."""
    nw = {}

    def source_value(source):
        return state[source[1]] if source[0] == "I" else nw[source[1]]

    for i in range(64):
        asrc, csrc, dsrc, mi = ROLES[i]
        bsrc = BSRC_DEV.get(i, i - 1)
        b = state[1] if i == 0 else nw[bsrc]
        tot = (
            source_value(asrc)
            + _fn(i // 16, b, source_value(csrc), source_value(dsrc))
            + mw[mi]
            + KP[i]
        ) & M32
        nw[i] = (b + _rol(tot, ROT[i])) & M32
    comp = [nw[60], nw[63], nw[62], nw[61]]
    return [(state[w] + comp[w]) & M32 for w in range(4)], comp


STD_IV = [0x10325476, 0x98BADCFE, 0xEFCDAB89, 0x67452301]  # D,C,B,A (ctx reversed)


def md5p_stream(blocks: list[list[int]]):
    """Feed 64B blocks (as 16-word lists, packing already applied) through MD5'."""
    st = list(STD_IV)
    out = []
    for mw in blocks:
        st, _ = md5p_compress(mw, st)
        out.append(st)
    return out


def _pad_words_le(data: bytes, nbits: int) -> list[list[int]]:
    """Standard MD5 padding, words little-endian; nbits = fed-byte count * 8."""
    buf = data + b"\x80"
    buf += b"\x00" * ((56 - len(buf)) % 64)
    buf += struct.pack("<Q", nbits)
    assert len(buf) % 64 == 0
    return [list(struct.unpack("<16I", buf[i : i + 64])) for i in range(0, len(buf), 64)]


def shield_digest(ssk64: bytes, msg: bytes) -> bytes:
    """Full shield digest from the session key (64B) and the hashed message.

    ssk64: native HMAC key (legacy parameter name); this sample is restored
           from s.xml/main_hmac and device_id, not proven from updateCachedSsk.
    msg:   exact signed bytes, including selected header VALUES (not a URL).
    """
    if len(ssk64) != 64:
        raise ValueError("mode 4 requires a 64-byte SSK")
    ipad = bytes(b ^ 0x36 for b in ssk64)
    opad = bytes(b ^ 0x5C for b in ssk64)

    # inner stream
    nbits_in = (64 + len(msg)) * 8  # counters count fed bytes
    blocks = [list(struct.unpack("<16I", ipad))]  # pad words little-endian
    blocks += [
        list(struct.unpack("<16I", msg[i : i + 64])) for i in range(0, len(msg) // 64 * 64, 64)
    ]
    tail = msg[len(msg) // 64 * 64 :]
    blocks += _pad_words_le(tail, nbits_in)
    states = md5p_stream(blocks)
    inner = struct.pack("<4I", *states[-1])

    # outer stream
    nbits_out = (64 + 16) * 8  # = 0x280, matches trace
    blocks = [list(struct.unpack("<16I", opad))] + _pad_words_le(inner, nbits_out)
    digest = md5p_stream(blocks)[-1]
    return struct.pack("<4I", *digest)
