#!/usr/bin/env python3
"""Stage-1 structural triage of libtiny/libtinyd across versions (skill: 先 diff 后分析)."""
import hashlib, json, sys, glob, os
from elftools.elf.elffile import ELFFile

FILES = sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'libtiny*.so')))

def section_fingerprint(elf):
    out = []
    for s in elf.iter_sections():
        h = s.header
        if h.sh_type == 'SHT_NOBITS':
            data_sha = None
        else:
            d = s.data()
            data_sha = hashlib.sha256(d).hexdigest()[:16] if d else '-'
        out.append((s.name, h.sh_type, hex(h.sh_addr), h.sh_size, data_sha))
    return out

def dynamic_tags(elf):
    dt = {}
    for seg in elf.iter_segments():
        if seg['p_type'] != 'PT_DYNAMIC':
            continue
        for t in seg.iter_tags():
            if t.entry.d_tag in ('DT_INIT', 'DT_INIT_ARRAY', 'DT_INIT_ARRAYSZ', 'DT_SONAME'):
                dt[str(t.entry.d_tag)] = hex(t.entry.d_val) if 'd_val' in t.entry else None
    return dt

def triage(path):
    info = {'file': os.path.basename(path)}
    info['sha256'] = hashlib.sha256(open(path, 'rb').read()).hexdigest()
    with open(path, 'rb') as f:
        elf = ELFFile(f)
        info['class'] = elf.elfclass  # 32/64
        info['machine'] = elf.header['e_machine']
        # exported dynsym
        dynsym = elf.get_section_by_name('.dynsym')
        syms = []
        for s in dynsym.iter_symbols():
            if s['st_value'] and s['st_info']['type'] == 'STT_FUNC' and s.name:
                syms.append((s.name, hex(s['st_value']), s['st_size']))
        info['dynsym_total'] = dynsym.num_symbols()
        info['exported_funcs'] = syms
        info['sections'] = section_fingerprint(elf)
        info['dynamic'] = dynamic_tags(elf)
        # init_array entries
        ia = elf.get_section_by_name('.init_array')
        if ia is not None and ia.header.sh_type != 'SHT_NOBITS':
            d = ia.data()
            fmt = '<Q' if elf.elfclass == 64 else '<I'
            n = len(d) // (8 if elf.elfclass == 64 else 4)
            info['init_array'] = {'n': n, 'first': [hex(x) for x in struct_unpack(d, fmt, 5)]}
        else:
            info['init_array'] = {'n': ia.header.sh_size // (8 if elf.elfclass == 64 else 4) if ia else 0, 'first': []}
    return info

def struct_unpack(d, fmt, k):
    import struct as _s
    sz = _s.calcsize(fmt)
    return [_s.unpack_from(fmt, d, i * sz)[0] for i in range(min(k, len(d) // sz))]

def main():
    allinfo = {}
    for p in FILES:
        info = triage(p)
        allinfo[info['file']] = info
        print(f"== {info['file']}  size={os.path.getsize(p)}  sha={info['sha256'][:16]}  class={info['class']} machine={info['machine']}")
        print(f"   dynsym={info['dynsym_total']}  exported_funcs={len(info['exported_funcs'])}  init_array={info['init_array']['n']} entries  dynamic={info['dynamic']}")
        for nm, va, sz in info['exported_funcs']:
            print(f"     exp {nm} @ {va} ({sz}B)")
        print()
    json.dump(allinfo, open('out_triage.json', 'w'), indent=1)
    # section-level cross diff between consecutive arm64 libtiny versions
    order = ['libtiny_954_arm64.so', 'libtiny_958_arm64.so', 'libtiny_9602_arm64.so', 'libtiny_9610_arm64.so']
    for a, b in zip(order, order[1:]):
        sa = {s[0]: s for s in allinfo[a]['sections']}
        sb = {s[0]: s for s in allinfo[b]['sections']}
        print(f"--- section diff {a} -> {b}")
        for nm in sorted(set(sa) | set(sb)):
            x, y = sa.get(nm), sb.get(nm)
            if x is None:
                print(f"   + {nm} size={y[3]} sha={y[4]}")
            elif y is None:
                print(f"   - {nm} (was size={x[3]})")
            elif x[3] != y[3] or x[4] != y[4]:
                print(f"   ~ {nm}: size {x[3]}->{y[3]}  sha {x[4]}->{y[4]}")

if __name__ == '__main__':
    main()
