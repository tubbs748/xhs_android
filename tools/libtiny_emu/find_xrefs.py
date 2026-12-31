#!/usr/bin/env python3
"""Find who consumes the decrypted sdsw* marker strings: pointer globals + code xrefs."""
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from init_emu import InitEmu, BASE
import capstone

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
md.detail = False

SO = sys.argv[1] if len(sys.argv) > 1 else 'libtiny_9602_arm64.so'
TARGETS = ['sdswncxqwcbt2', 'sdswncxqwcgg', 'sdswncxqwcgst',
           'api/v1/profile/android', 'android.hardware.camera.flash']

emu = InitEmu(SO)
emu.run_init()

# locate buffers
bufs = {}
for addr, sz in sorted(emu.allocs.items()):
    if sz < 4 or sz > 256:
        continue
    try:
        data = bytes(emu.uc.mem_read(addr, sz))
    except Exception:
        continue
    for t in TARGETS:
        if data.startswith(t.encode()):
            bufs[t] = addr

print('buffers found:', {k: hex(v) for k, v in bufs.items()})

# scan loaded image for pointer globals (u64 == buf addr)
img_end = BASE + 0x900000
ptr_globals = {}   # target -> [global addrs]
PAGE = 0x1000
for t, a in bufs.items():
    hits = []
    for page in range(0, 0x900000, PAGE):
        try:
            block = emu.uc.mem_read(BASE + page, PAGE)
        except Exception:
            continue
        for off in range(0, PAGE, 8):
            v = int.from_bytes(block[off:off + 8], 'little')
            if v == a:
                hits.append(BASE + page + off)
    ptr_globals[t] = hits
    print(f'{t}: pointer globals {[hex(x) for x in hits]}')

# disasm .text and find ADRP+ADD / ADRP+LDR pairs hitting those globals
text = emu.elf.get_section_by_name('.text')
tva = BASE + text.header.sh_addr
tsz = text.header.sh_size
code = bytes(emu.uc.mem_read(tva, tsz))

want = set()
for hits in ptr_globals.values():
    want.update(hits)

# ADRP page tracking per register, linear scan
refs = {}   # global -> set of insn addrs
cur_page = {}  # reg -> (page_base, insn_addr)
insns = list(md.disasm(code, tva))
for i in insns:
    if i.mnemonic == 'adrp':
        parts = i.op_str.split(', ')
        if len(parts) == 2:
            cur_page[parts[0]] = (int(parts[1].lstrip('#'), 16), i.address)
    elif i.mnemonic == 'add' and ', ' in i.op_str:
        p = i.op_str.split(', ')
        if len(p) == 3 and p[0] == p[1] and p[1] in cur_page and p[2].startswith('#'):
            tgt = cur_page[p[1]][0] + int(p[2].lstrip('#'), 0)
            if tgt in want:
                refs.setdefault(tgt, set()).add(i.address)
    elif i.mnemonic == 'ldr' and i.op_str.startswith('#'):
        # pc-relative literal load pointing at the global itself
        try:
            tgt = int(i.op_str.lstrip('#'), 16)
        except ValueError:
            continue
        if tgt in want:
            refs.setdefault(tgt, set()).add(i.address)
    elif i.mnemonic in ('ldr',) and '[' in i.op_str:
        # ldr x0, [x1] where x1 = page base (12-bit imm zero)
        p = i.op_str.replace('[', '').replace(']', '').split(', ')
        if len(p) == 2 and p[0] in cur_page and (p[1].lstrip('#') == '0'):
            tgt = cur_page[p[0]][0]
            if tgt in want:
                refs.setdefault(tgt, set()).add(i.address)

print()
for t, hits in ptr_globals.items():
    for g in hits:
        r = refs.get(g, set())
        print(f'{t}: global {hex(g)} -> {len(r)} code refs', [hex(x) for x in sorted(r)[:10]])

json.dump({t: {'buf': hex(a), 'globals': [hex(x) for x in gl],
               'refs': [hex(x) for x in sorted(refs.get(gl[0], set()))] if gl else []}
           for t, (a, gl) in ((t, (bufs.get(t), ptr_globals[t])) for t in ptr_globals)},
          open('out/xrefs_%s.json' % os.path.basename(SO).split('_')[1].split('.')[0], 'w'), indent=1)
