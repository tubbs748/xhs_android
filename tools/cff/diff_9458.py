#!/usr/bin/env python3
"""Function-level diff: JNI_OnLoad neighborhood, 9.58.0 vs 9.54.0."""
import json, struct, hashlib, collections
from elftools.elf.elffile import ELFFile
import capstone

SO_958 = '/var/lib/openbot/OpenBot/Shared/xhs_libtiny_pcode/libtiny_9.58.0_apkpure.so'
SO_954 = '/var/lib/openbot/OpenBot/Shared/xhs_libtiny_pcode/libtiny_9.54.0_apkpure.so'
FNS = {'9.58.0': (SO_958, 0x19aefc, 3836), '9.54.0': (SO_954, 0x199df4, 3724)}

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

def load(so, va, size):
    f = open(so, 'rb')
    f.seek(va)
    code = f.read(size)
    out = []
    for i in md.disasm(code, va):
        out.append({'addr': i.address, 'mn': i.mnemonic, 'op': i.op_str,
                    'bytes': code[i.address - va:i.address - va + i.size].hex()})
    return out

info = {}
for ver, (so, va, size) in FNS.items():
    ins = load(so, va, size)
    f = open(so, 'rb')
    f.seek(va); blob = f.read(size)
    brs = [i for i in ins if i['mn'] == 'br']
    bls = [i for i in ins if i['mn'] == 'bl']
    # bl targets
    blt = collections.Counter()
    for i in bls:
        t = int(i['op'].lstrip('#'), 16)
        blt[t] += 1
    info[ver] = {
        'file': so, 'entry': hex(va), 'size': size,
        'sha256_fn': hashlib.sha256(blob).hexdigest(),
        'n_ins': len(ins), 'n_br': len(brs), 'n_bl': len(bls),
        'bl_targets': {hex(t): c for t, c in blt.most_common()},
        'mn_counts': dict(collections.Counter(i['mn'] for i in ins)),
    }

# mnemonic-sequence similarity (difflib)
import difflib
a = [i['mn'] for i in load(*FNS['9.58.0'])]
b = [i['mn'] for i in load(*FNS['9.54.0'])]
sm = difflib.SequenceMatcher(a=a, b=b)
info['mnemonic_similarity'] = round(sm.ratio(), 4)
# op-level similarity on matched blocks
info['matched_blocks'] = sum(1 for blk in sm.get_matching_blocks() if blk.size > 0)
# longest common run of identical mnemonics
best = max((blk.size for blk in sm.get_matching_blocks()), default=0)
info['longest_common_mn_run'] = best

# immediate-constant pool overlap (obfuscation constants)
def consts(ins_list):
    c = set()
    for i in ins_list:
        if i['mn'] in ('mov', 'movk', 'movz') and '#' in i['op']:
            try:
                c.add(int(i['op'].split('#')[1].split(',')[0], 0))
            except ValueError:
                pass
    return c
c958, c954 = consts(load(*FNS['9.58.0'])), consts(load(*FNS['9.54.0']))
info['const_overlap'] = len(c958 & c954)
info['const_958_only'] = len(c958 - c954)
info['const_954_only'] = len(c954 - c958)

# RegisterNatives native fn offsets (from captures)
for ver, f in (('9.58.0', 'capture_958_raw.json'), ('9.54.0', 'capture_954_raw.json')):
    d = json.load(open(f))
    for reg in d.get('registrations', []):
        for m in reg.get('methods', []):
            info[ver].setdefault('register_natives', []).append(
                {'class': reg.get('class'), **m,
                 'fnOffset_hex': hex(m['fnOffset'])})

json.dump(info, open('diff_9458.json', 'w'), indent=2, ensure_ascii=False)
print(json.dumps({k: v for k, v in info.items() if k != 'mn_counts'}, indent=2, ensure_ascii=False))
