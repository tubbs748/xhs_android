#!/usr/bin/env python3
"""Dump structured per-instruction pcode (with register names + opcode names)
for a function range, for the offline cleanup engine.

Needs Ghidra 11+/12 with pyghidra: set GHIDRA_INSTALL_DIR to the Ghidra
install directory before running. Project dir defaults to ./.ghidra_proj
(override with CFF_GHIDRA_PROJ)."""
import os, sys, json, argparse

import pyghidra
pyghidra.start(verbose=False)


def build_opcode_map():
    from ghidra.program.model.pcode import PcodeOp
    m = {}
    for n in dir(PcodeOp):
        if n.isupper() and isinstance(getattr(PcodeOp, n), int):
            m[getattr(PcodeOp, n)] = n
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('--entry', type=lambda x: int(x, 0), required=True)
    ap.add_argument('--size', type=lambda x: int(x, 0), required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    from ghidra.program.model.pcode import PcodeOp

    opmap = build_opcode_map()
    with pyghidra.open_program(a.so, project_location=os.environ.get('CFF_GHIDRA_PROJ', './.ghidra_proj'),
                               project_name='xhs', analyze=False,
                               language='AARCH64:LE:64:v8A') as flat:
        program = flat.getCurrentProgram()
        ibase = program.getImageBase().getOffset()
        listing = program.getListing()
        fm = program.getFunctionManager()
        entry_addr = flat.toAddr(ibase + a.entry)
        end_addr = flat.toAddr(ibase + a.entry + a.size)
        addrset = AddressSet(entry_addr, end_addr)
        cur = entry_addr
        limit = ibase + a.entry + a.size
        while cur is not None and cur.getOffset() < limit:
            if listing.getInstructionAt(cur) is None:
                DisassembleCommand(cur, addrset, True).applyTo(program, flat.monitor)
            cur = cur.add(4)

        f = fm.getFunctionAt(entry_addr)
        if f is None:
            f = fm.createFunction('JNI_OnLoad', None, entry_addr, addrset, SourceType.ANALYSIS)

        out = []
        for ins in listing.getInstructions(addrset, True):
            va = ins.getAddress().getOffset() - ibase
            def vn_rec(vn):
                sp = vn.getAddress().getAddressSpace().getName()
                rec = {'space': sp, 'offset': vn.getOffset(), 'size': vn.getSize()}
                if sp == 'register':
                    r = program.getRegister(vn.getAddress(), vn.getSize())
                    rec['reg'] = r.getName() if r else None
                return rec
            ops = []
            for op in ins.getPcode():
                o = {'op': opmap.get(op.getOpcode(), str(op.getOpcode()))}
                if op.getOutput() is not None:
                    o['out'] = vn_rec(op.getOutput())
                o['in'] = [vn_rec(v) for v in op.getInputs()]
                if op.getOpcode() == PcodeOp.CBRANCH:
                    # target Address if constant
                    t = op.getInput(0)
                    o['target_va'] = t.getOffset() - ibase if t.isAddress() else None
                    o['cond'] = vn_rec(op.getInput(1))
                ops.append(o)
            out.append({
                'addr': va,
                'bytes': bytes(ins.getBytes()).hex(),
                'mnemonic': ins.getMnemonicString(),
                'ops': ops,
            })
        with open(a.out, 'w') as fh:
            for rec in out:
                fh.write(json.dumps(rec) + '\n')
        print('dumped', len(out), 'instructions to', a.out)


if __name__ == '__main__':
    main()
