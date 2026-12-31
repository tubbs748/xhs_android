#!/usr/bin/env python3
"""Function-level structural metrics of JNI_OnLoad across arm64 versions (diff_9458.py pattern)."""
import json, collections, difflib
from elftools.elf.elffile import ELFFile
import capstone

FNS = {
    '954': ('libtiny_954_arm64.so', 0x199df4, 3724),
    '958': ('libtiny_958_arm64.so', 0x19aefc, 3836),
    '9602': ('libtiny_9602_arm64.so', 0x19e014, 3716),
    '9610': ('libtiny_9610_arm64.so', 0x19eaa4, 3800),
}
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

def load(so, va, size):
    f = open(so, 'rb')
    f.seek(va)
    code = f.read(size)
    return list(md.disasm(code, va)), code

def consts(ins):
    c = set()
    for i in ins:
        if i.mnemonic in ('mov', 'movk', 'movz') and '#' in i.op_str:
            try:
                c.add(int(i.op_str.split('#')[1].split(',')[0], 0))
            except ValueError:
                pass
    return c

info = {}
for v, (so, va, size) in FNS.items():
    ins, blob = load(so, va, size)
    blt = collections.Counter()
    for i in ins:
        if i.mnemonic == 'bl':
            blt[int(i.op_str.lstrip('#'), 16)] += 1
    info[v] = {
        'entry': hex(va), 'size': size,
        'sha256_fn': __import__('hashlib').sha256(blob).hexdigest()[:16],
        'n_ins': len(ins), 'n_br': sum(1 for i in ins if i.mnemonic == 'br'),
        'n_bl': len([i for i in ins if i.mnemonic == 'bl']),
        'n_csel': sum(1 for i in ins if i.mnemonic == 'csel'),
        'n_ret': sum(1 for i in ins if i.mnemonic == 'ret'),
        'bl_targets': {hex(t): c for t, c in blt.most_common(8)},
        'n_const': len(consts(ins)),
    }

pairs = [('954','958'), ('958','9602'), ('9602','9610')]
for a, b in pairs:
    ia, _ = load(*FNS[a]); ib, _ = load(*FNS[b])
    sm = difflib.SequenceMatcher(a=[i.mnemonic for i in ia], b=[i.mnemonic for i in ib])
    ca, cb = consts(ia), consts(ib)
    info[f'sim_{a}_{b}'] = {
        'mnemonic_similarity': round(sm.ratio(), 4),
        'const_overlap': len(ca & cb), f'const_{a}_only': len(ca - cb), f'const_{b}_only': len(cb - ca),
    }
json.dump(info, open('out/jni_metrics.json', 'w'), indent=1)
print(json.dumps(info, indent=1))
