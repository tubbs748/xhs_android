#!/usr/bin/env python3
"""
Trace-guided fallback emitter for libtiny JNI_OnLoad CFF cleanup.

The pure-static p-code engine breaks on non-ABI callees (the nested string
decryptor clobbers callee-saved regs like x24), so dispatcher constants
diverge. This emitter takes the ground truth from an emulator run instead:
every executed dispatch edge (BR site -> runtime target) inside JNI_OnLoad is
materialized as a direct B. Each executed run is cloned per occurrence, so the
traced (success) path becomes straight-line code with dispatches removed.

Limitations: only traced paths exist in the emitted CFG (error paths uncovered
by the trace are dropped); loops are unrolled.
"""
import json, struct, argparse
from elftools.elf.elffile import ELFFile

import jni_emu
import unicorn.arm64_const as uconst
from unicorn import UC_HOOK_CODE

RT_BASE = 0x400000      # emulator load base
NEW_BASE = 0x2000000    # base-0 VA of the emitted region (runtime = +RT_BASE)
ENTRY = 0x19aefc
SIZE = 3836


def scan_run(word_at, start, lo, hi):
    """Scan a straight-line run from start until a terminator."""
    a = start
    while lo <= a < hi:
        w = word_at(a)
        if w is None:
            return a, 'oob'
        if (w & 0xFFFFFC1F) == 0xD61F0000:      # br xN -> dispatch
            return a, 'br'
        if (w & 0xFFFFFC1F) == 0xD65F0000:      # ret x30
            return a, 'ret'
        if (w & 0xFC000000) == 0x14000000:      # B (not BL - calls return)
            imm = w & 0x3FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            tgt = a + (imm << 2)
            if not (lo <= tgt < hi):
                return a, 'tailcall'
        a += 4
    return a, 'oob'


def build_runs(word_at, starts, lo, hi):
    runs = {}
    for s in sorted(starts):
        if s in runs:
            continue
        runs[s] = scan_run(word_at, s, lo, hi)
    return runs



COMBOS = [
    ('success',              dict()),
    ('getenv=-1',            dict(getenv_ret=(-1) & 0xFFFFFFFFFFFFFFFF)),
    ('getenv=-2',            dict(getenv_ret=(-2) & 0xFFFFFFFFFFFFFFFF)),
    ('getenv=+1',            dict(getenv_ret=1)),
    ('findclass=NULL',       dict(findclass_null=True)),
    ('registernatives=-1',   dict(reg_ret=(-1) & 0xFFFFFFFFFFFFFFFF)),
    ('registernatives=+1',   dict(reg_ret=1)),
    ('registernatives=INT_MIN', dict(reg_ret=(-2**31) & 0xFFFFFFFFFFFFFFFF)),
]


def trace_chain(so_path, word_at, combo, run_idx=0):
    """Run one traced JNI_OnLoad invocation; return occurrence chain."""
    emu = jni_emu.Emu(so_path)
    if combo.get('findclass_null'):
        emu.findclass_ret = 0
    if 'reg_ret' in combo:
        emu.registernatives_ret = combo['reg_ret']
    uc = emu.uc
    events = []
    for _ in range(run_idx):
        emu.run_jni_onload(ENTRY, getenv_ret=combo.get('getenv_ret', 0))
    def hk(uc, address, size, data):
        off = address - RT_BASE
        if not (ENTRY <= off < ENTRY + SIZE):
            return
        w = struct.unpack('<I', bytes(uc.mem_read(address, 4)))[0]
        if (w & 0xFFFFFC1F) != 0xD61F0000:
            return
        n = (w >> 5) & 0x1F
        val = uc.reg_read(getattr(uconst, 'UC_ARM64_REG_X%d' % n))
        regs = tuple(uc.reg_read(getattr(uconst, 'UC_ARM64_REG_X%d' % i))
                     for i in range(31))
        events.append((off, val - RT_BASE, regs))
    uc.hook_add(UC_HOOK_CODE, hk)
    x0 = emu.run_jni_onload(ENTRY, getenv_ret=combo.get('getenv_ret', 0))
    assert not emu.aborted, 'combo %s aborted: %s' % (combo, emu.aborted_msg)

    starts = {ENTRY} | set(t for _, t, _ in events if ENTRY <= t < ENTRY + SIZE)
    runs = build_runs(word_at, starts, ENTRY, ENTRY + SIZE)

    def find_run(site):
        for s in sorted(runs):
            e, kind = runs[s]
            if s <= site <= e:
                return s
        return None

    chain = []
    cur = None   # current run start; None = resolve first from ENTRY run
    for site, tgt, regs in events:
        if cur is None:
            rs = find_run(site)
            assert rs is not None, 'first event site %#x not in any run' % site
        else:
            rs = cur
            assert runs[rs][0] == runs[rs][0]
        e, kind = runs[rs]
        assert kind == 'br' and e == site, \
            'run %#x ends at %#x (%s), event site %#x' % (rs, e, kind, site)
        chain.append({'run': rs, 'end': e, 'kind': 'br',
                      'site': site, 'target': tgt, 'regs': regs})
        cur = tgt
        if cur not in runs:   # target never scanned (e.g. outside func? no)
            runs[cur] = scan_run(word_at, cur, ENTRY, ENTRY + SIZE)
    # final run (ends in RET) closes the chain
    fe, fkind = runs[cur]
    assert fkind == 'ret', 'final run kind=%s' % fkind
    chain.append({'run': cur, 'end': fe, 'kind': 'ret',
                  'site': None, 'target': None, 'regs': None})
    return chain


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('--out-report', default='trace_unroll_report.json')
    ap.add_argument('--patch-out', default='patch_trace.json')
    args = ap.parse_args()

    f = open(args.so, 'rb')
    def word_at(va):
        f.seek(va)
        b = f.read(4)
        return struct.unpack('<I', b)[0] if len(b) == 4 else None

    # ---------- trace ----------
    chains = {}   # combo name -> list of chains
    for name, combo in COMBOS:
        chains[name] = [trace_chain(args.so, word_at, combo, run_idx)
                        for run_idx in (0, 1)]  # cold + hot
        print('trace %-24s events=%s' % (
            name, [len(c) for c in chains[name]]))

    # ---------- CFG from merged chains: node = run, edge = BR target ----------
    edges = {}     # run_start -> set of targets
    order = []
    def add_node(r):
        if r not in edges:
            edges[r] = set()
            order.append(r)
    for name, chain_list in chains.items():
      for chain in chain_list:
        for k, o in enumerate(chain):
            add_node(o['run'])
            if o['kind'] == 'br':
                nxt = chain[k + 1]
                assert nxt['run'] == o['target'], 'chain discontinuity'
                edges[o['run']].add(o['target'])
            else:
                edges[o['run']].add('RET')

    # static scan of all run bodies
    all_starts = set(order)
    runs_static = build_runs(word_at, all_starts, ENTRY, ENTRY + SIZE)
    for r in order:
        assert runs_static[r][0] >= r

    # branch runs: >1 distinct observed target -> find register discriminator
    branch = {}    # run -> (reg_idx, [ (value, target) ... ])
    for r in order:
        tgts = set(t for t in edges[r] if t != 'RET')
        if len(tgts) <= 1:
            continue
        samples = []
        for name, chain_list in chains.items():
          for chain in chain_list:
            for k, o in enumerate(chain):
                    if o['run'] == r and o['kind'] == 'br':
                        samples.append((chain[k + 1]['run'], o['regs']))
        disc = None
        for ri in range(31):
            v2t = {}
            ok = True
            for t, regs in samples:
                v = regs[ri]
                if v2t.setdefault(v, t) != t:
                    ok = False
                    break
            if ok and len(v2t) >= 2:
                disc = (ri, sorted(v2t.items()))
                break
        if disc is None:
            print('NO REGISTER DISCRIMINATOR for run %#x targets %s'
                  % (r, [hex(t) for t in sorted(tgts)]))
            return
        branch[r] = disc
        print('branch run %#x: x%d -> %s' % (
            r, disc[0], {hex(v): hex(t) for v, t in disc[1]}))

    # ---------- instruction encoders ----------
    def mov_imm_x16(v):
        out = []
        chunks = [(hw, (v >> (16 * hw)) & 0xFFFF) for hw in range(4)]
        first = True
        for hw, c in chunks:
            if c == 0 and first:
                continue
            if first:
                # movz x16, #c, lsl #hw*16   (sf=1, hw field)
                out.append(0xD2800000 | ((hw << 21)) | (c << 5) | 16)
                first = False
            elif c:
                out.append(0xF2800000 | ((hw << 21)) | (c << 5) | 16)  # movk
        if first:  # v == 0
            out.append(0xD2800000 | (0 << 5) | 16)  # movz x16, #0
        return out

    def cmp_xreg_x16(ri):
        # cmp x_ri, x16 == subs xzr, x_ri, x16
        return 0xEB000000 | ((16 & 0x1F) << 16) | ((ri & 0x1F) << 5) | 31

    def b_eq(pc, tgt_va):
        delta = (node_va[tgt_va] - pc) >> 2
        return 0x54000000 | ((delta & 0x7FFFF) << 5)  # cond=EQ

    def b_al(pc, tgt_va):
        delta = (node_va[tgt_va] - pc) >> 2
        return 0x14000000 | (delta & 0x3FFFFFF)

    # ---------- emit ----------
    tail_insns = {}    # run -> list of ('enc', word) resolved at write time
    sizes = {}
    for r in order:
        kind = runs_static[r][1]
        if r in branch:
            ri, groups = branch[r]
            ins = []
            for v, t in groups:
                ins += [('mov', m) for m in mov_imm_x16(v)]
                ins.append(('cmp', cmp_xreg_x16(ri)))
                ins.append(('beq', t))
            ins.append(('b', groups[0][1]))   # default: first target
            tail_insns[r] = ins
            sizes[r] = 4 * len(ins)
        elif kind == 'br':
            tail_insns[r] = [('b', next(iter(edges[r])))]
            sizes[r] = 4
        else:
            tail_insns[r] = []
            sizes[r] = 0

    node_va = {}
    off = 0
    for r in order:
        node_va[r] = NEW_BASE + off
        off += (runs_static[r][0] - r) + sizes[r]
    total = off

    code = bytearray(total)
    for r in order:
        va = node_va[r]
        bend, kind = runs_static[r]
        drop_last = (kind == 'br')
        for a in range(r, bend + 1, 4):
            if drop_last and a == bend:
                continue
            word = relocate(a, va + (a - r), word_at(a))
            code[va + (a - r) - NEW_BASE:va + (a - r) - NEW_BASE + 4] = \
                struct.pack('<I', word)
        # tail: first insn goes into the dropped BR slot
        pc = tail = va + (bend - r)
        for j, (op, arg) in enumerate(tail_insns[r]):
            if op == 'b':
                w = b_al(pc, arg)
            elif op == 'beq':
                w = b_eq(pc, arg)
            else:
                w = arg
            code[pc - NEW_BASE:pc - NEW_BASE + 4] = struct.pack('<I', w)
            pc += 4

    # entry redirect: start node = head of the success chain
    entry_node = node_va[chains['success'][0][0]['run']]
    patch = {
        'map_region': {'va': NEW_BASE + RT_BASE, 'size': total},
        'code_va': NEW_BASE + RT_BASE,
        'code_hex': code.hex(),
        'patches': [
            {'va': ENTRY, 'kind': 'b', 'to': entry_node + RT_BASE,
             'desc': 'entry redirect (trace-guided, multi-trace merged)'},
        ],
        'new_entry': entry_node,
    }
    json.dump(patch, open(args.patch_out, 'w'), indent=2)

    json.dump([{'run': hex(r), 'va': hex(node_va[r]),
                'end': hex(runs_static[r][0]), 'kind': runs_static[r][1],
                'targets': sorted(str(hex(t)) if t != 'RET' else 'RET' for t in edges[r]),
                'branch': branch.get(r)}
               for r in order],
              open('occ_table.json', 'w'), indent=1)
    report = {
        'traces': {n: [len(c) for c in cl] for n, cl in chains.items()},
        'nodes': len(order),
        'total_bytes': total,
        'new_entry': hex(entry_node),
    }
    json.dump(report, open(args.out_report, 'w'), indent=2)
    print(json.dumps(report))


def relocate(orig_va, new_va, word):
    """ADRP/BL/LDR-literal relocation with runtime base adjustment."""
    if (word & 0x1F000000) == 0x10000000 and (word >> 31) & 1:
        pass
    op = (word >> 24) & 0x1F
    # ADRP: bit31=1, bits28-24=10000
    if (word & 0x9F000000) == 0x90000000:
        immlo = (word >> 29) & 0x3
        immhi = (word >> 5) & 0x7FFFF
        imm = immlo | (immhi << 2)
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = (orig_va & ~0xFFF) + (imm << 12) + RT_BASE
        # new_va is base-0; the runtime PC is new_va + RT_BASE
        nimm = ((page & ~0xFFF) - ((new_va + RT_BASE) & ~0xFFF)) >> 12
        return (word & ~((0x3 << 29) | (0x7FFFF << 5))) | \
            ((nimm & 3) << 29) | (((nimm >> 2) & 0x7FFFF) << 5)
    if (word & 0xFC000000) == 0x94000000:  # BL
        imm26 = word & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        delta = ((orig_va + RT_BASE + (imm26 << 2)) - (new_va + RT_BASE)) >> 2
        return 0x94000000 | (delta & 0x3FFFFFF)
    if (word & 0x3B000000) == 0x18000000:  # LDR literal
        imm19 = (word >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= (1 << 19)
        delta = ((orig_va + RT_BASE + (imm19 << 2)) - (new_va + RT_BASE)) >> 2
        return (word & ~(0x7FFFF << 5)) | ((delta & 0x7FFFF) << 5)
    return word


if __name__ == '__main__':
    main()
