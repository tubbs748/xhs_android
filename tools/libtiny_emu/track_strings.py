#!/usr/bin/env python3
"""Per-init-entry string attribution: which entry decrypts which new strings."""
import json, sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from init_emu import InitEmu, MAGIC_RET, BASE, REGS
from unicorn.arm64_const import UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_LR

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('--tag', required=True)
    ap.add_argument('--out', default='out')
    args = ap.parse_args()

    emu = InitEmu(args.so)
    entries = emu.read_init_array()
    prev = set()
    attribution = {}   # string -> entry idx (first producer)
    timeline = []
    for k, fn in enumerate(entries):
        emu.aborted = False
        emu.aborted_msg = None
        uc = emu.uc
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x20500000)
        uc.mem_write(0x20500000, (0x54494E59BADC0DE).to_bytes(8, 'little'))
        uc.reg_write(REGS['sp'], 0x7F00000000 + 0x400000 - 0x1000)
        uc.reg_write(REGS['x0'], 0)
        uc.reg_write(UC_ARM64_REG_LR, MAGIC_RET)
        try:
            uc.emu_start(fn, MAGIC_RET, count=10_000_000)
        except Exception:
            pass
        cur = set(emu.collect()[0])
        new = cur - prev
        for s in new:
            attribution[s] = k
        if new:
            timeline.append({'entry': k, 'fn_off': hex(fn - BASE), 'n_new': len(new),
                             'sample': sorted(new)[:8]})
        prev = cur
    out = {'tag': args.tag, 'attribution': attribution, 'timeline': timeline}
    os.makedirs(args.out, exist_ok=True)
    json.dump(out, open(os.path.join(args.out, 'attr_%s.json' % args.tag), 'w'), ensure_ascii=False)
    print('tag=%s strings=%d producing_entries=%d' % (args.tag, len(attribution), len(timeline)))
    for kw in ('sdswncxqwcgst', '2.10'):
        for s, k in attribution.items():
            if kw in s:
                print('  %r -> entry %d' % (s, k))

if __name__ == '__main__':
    main()
