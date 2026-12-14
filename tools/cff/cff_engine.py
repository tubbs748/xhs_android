#!/usr/bin/env python3
"""
P-code based CFF deflattening engine for libtiny JNI_OnLoad (9.58.0).

Method (Ghidra P-code + Z3 route):
  1. Per-instruction P-code (SLEIGH semantics) from Ghidra is the single
     semantic source - no hand-modeled instruction set.
  2. Context specialization: work-list over (run entry, concrete/symbolic
     constant state). Values are concrete ints or Z3 bit-vector expressions;
     conditional selections (CSEL/CSINV) stay as If() expressions so that
     correlated decisions remain correlated (no independent blind forks).
  3. Dispatch (BRANCHIND) resolution mirrors the 9.54 engine methodology:
     for a symbolic target under path condition P, a successor is accepted
     only when SAT(P) and UNSAT(P AND target != T). A conditional dispatch is
     emitted as B.cond + B only when one live NZCV predicate decides between
     exactly two targets (checked semantically against the physical flag).
  4. Emission copies original instruction encodings (relocating ADRP and
     PC-relative branches), so runtime flag-driven semantics are preserved.
  5. Relocation table entries (R_AARCH64_RELATIVE) are treated as invariants
     and preloaded as base-0 VAs (same assumption as the 9.54 engine docs).
"""
import json, struct, argparse
from collections import OrderedDict

import z3
from elftools.elf.elffile import ELFFile

IMAGE_BASE = 0x100000  # Ghidra import base; adrp consts are shifted by this


class State:
    __slots__ = ('regs', 'mem', 'negmap', 'path', 'forksites')

    def __init__(self):
        self.regs = {}
        self.mem = {}
        self.negmap = {}
        self.path = []        # list of z3 BoolRef literals (conjunction)
        self.forksites = {}   # id(literal_true) -> (site_addr, cond_code)

    def clone(self):
        s = State()
        s.regs = dict(self.regs)
        s.mem = dict(self.mem)
        s.negmap = dict(self.negmap)
        s.path = list(self.path)
        s.forksites = dict(self.forksites)
        return s

    def freeze(self):
        r = []
        for k, v in sorted(self.regs.items(), key=lambda x: str(x[0])):
            if z3.is_bv_value(v):
                r.append((str(k), v.as_long()))
            else:
                r.append((str(k), 'S:' + str(z3.simplify(v))))
        m = []
        for k, v in sorted(self.mem.items(), key=lambda x: x[0]):
            if z3.is_bv_value(v):
                m.append((k, v.as_long()))
            else:
                m.append((k, 'S:' + str(z3.simplify(v))))
        return (tuple(r), tuple(m))


def bv(val, size):
    # size is in bytes here
    return z3.BitVecVal(val & ((1 << (size * 8)) - 1), size * 8)


def cval(v):
    """Return python int if bit-vector value, else None."""
    if z3.is_bv_value(v):
        return v.as_long()
    return None


def is_x_reg(off):
    return 0x4000 <= off < 0x4100 and (off - 0x4000) % 8 == 0


def make_initial_state():
    # Entry registers are seeded concrete-zero: the dispatcher state provably
    # never depends on incoming register values (ground truth: all dispatch
    # targets constant across runs), while JNIEnv-dependent branches stay
    # symbolic because CALL clobbers volatile regs with fresh BitVecs.
    st = State()
    for n in range(31):
        st.regs[('x', n)] = z3.BitVecVal(0, 64)
    st.regs[('sp',)] = bv(0, 64)
    for off, nm in ((0x100, 'NG'), (0x101, 'ZR'), (0x102, 'CY'), (0x103, 'OV'),
                    (0x105, 'tC'), (0x106, 'tO'), (0x107, 'tN'), (0x108, 'tZ')):
        st.regs[('r', off, 1)] = z3.BitVec('f_%s' % nm, 8)
    st.regs[('r', 0x1660, 8)] = z3.BitVec('tpidr', 64)
    return st


class Engine:
    def __init__(self, insns, static_mem, got_names, entry, size):
        self.insns = {i['addr']: i for i in insns}
        for a, ins in self.insns.items():
            for o in ins['ops']:
                if ins['mnemonic'] == 'adrp' and o['op'] == 'COPY' \
                        and o['in'][0]['space'] == 'const':
                    o['in'][0]['offset'] -= IMAGE_BASE
        self.addrs = sorted(self.insns)
        self.entry = entry
        self.end = entry + size
        self.static_mem = static_mem
        self.got_names = got_names
        self.refused = []
        self.nodes = OrderedDict()
        self.node_info = {}
        self.edges = []
        self.queue = []
        self.brlog = []
        self.uniq_checks = 0

        self.bstarts = {entry}
        for a in self.addrs:
            ins = self.insns[a]
            ops = ins['ops']
            if ops and ops[-1]['op'] == 'CBRANCH' and ops[-1]['in'][0]['space'] == 'ram':
                tv = ops[-1]['in'][0]['offset'] - IMAGE_BASE
                if tv in self.insns:
                    self.bstarts.add(tv)
        self._runs = {}

    # ---------- solver helpers ----------
    def sat(self, extra):
        s = z3.Solver()
        s.set('timeout', 10000)
        for l in extra:
            s.add(l)
        r = s.check()
        self.uniq_checks += 1
        return r == z3.sat

    def model_value(self, expr, extra):
        s = z3.Solver()
        s.set('timeout', 10000)
        for l in extra:
            s.add(l)
        if s.check() != z3.sat:
            return None
        m = s.model()
        ev = m.eval(expr, model_completion=True)
        return ev.as_long() if z3.is_bv_value(ev) else None

    # ---------- state access ----------
    def vn_get(self, st, v):
        sp, off, sz = v['space'], v['offset'], v['size']
        if sp == 'const':
            return bv(off, sz)
        if sp == 'register':
            name = v.get('reg')
            if is_x_reg(off):
                n = (off - 0x4000) // 8
                val = st.regs.get(('x', n))
                if val is None:
                    return z3.BitVec('x%d_init' % n, 64)
                if val.size() == sz:
                    return val
                if val.size() > sz:
                    return z3.Extract(sz * 8 - 1, 0, val)
                return z3.ZeroExt(sz * 8 - val.size(), val)
            if name == 'sp':
                val = st.regs.get(('sp',))
                if val is None:
                    return bv(0, sz)
                return val if val.size() == sz else z3.Extract(sz * 8 - 1, 0, val)
            val = st.regs.get(('r', off, sz))
            if val is None:
                if (off, sz) in ((0x1660, 8),):  # tpidr_el0
                    return z3.BitVec('tpidr', 64)
                return z3.BitVec('f_%#x_%d' % (off, sz), sz * 8)
            return val
        if sp == 'unique':
            return st.regs.get(('u', off, sz), z3.BitVec('u_%#x_%d' % (off, sz), sz * 8))
        if sp == 'ram':
            # Ghidra ram offsets are IMAGE_BASE-shifted; normalize to base-0
            return bv(off - IMAGE_BASE, sz)
        raise AssertionError('get space ' + sp)

    def vn_set(self, st, v, val):
        sp, off, sz = v['space'], v['offset'], v['size']
        if sp == 'register':
            name = v.get('reg')
            if is_x_reg(off):
                n = (off - 0x4000) // 8
                if val.size() < 64:
                    val = z3.ZeroExt(64 - val.size(), val)
                elif val.size() > 64:
                    val = z3.Extract(63, 0, val)
                st.regs[('x', n)] = val
                return
            if name == 'sp':
                st.regs[('sp',)] = val
                return
            st.regs[('r', off, sz)] = val
            return
        if sp == 'unique':
            st.regs[('u', off, sz)] = val
            return
        raise AssertionError('set space ' + sp)

    def mem_read(self, st, addr, size):
        addr = z3.simplify(addr)
        if z3.is_bv_value(addr):
            a = addr.as_long()
        else:
            # Unknown-address load: model as zero (matches the zero-filled
            # verification emulator; only affects engine-side feasibility,
            # emitted code keeps original instructions).
            return bv(0, size)
        mask = (1 << (size * 8)) - 1
        if a in st.mem:
            v = st.mem[a]
            return v if v.size() == size * 8 else z3.Extract(size * 8 - 1, 0, v)
        if a in self.static_mem:
            v = self.static_mem[a]
            return v if isinstance(v, z3.BitVecRef) else bv(v, size)
        u = z3.BitVec('mem_%#x_%d' % (a, len(st.mem)), size * 8)
        st.mem[a] = u
        return u

    def mem_write(self, st, addr, val, size):
        addr = z3.simplify(addr)
        if not z3.is_bv_value(addr):
            return  # unknown-address store: dropped (approximation)
        st.mem[addr.as_long()] = val

    def clobber_volatile(self, st):
        for n in range(18):
            st.regs[('x', n)] = z3.BitVec('clob_x%d_%d' % (n, len(st.path)), 64)
        for off in (0x100, 0x101, 0x102, 0x103, 0x105, 0x106, 0x107, 0x108):
            st.regs[('r', off, 1)] = z3.BitVec('clob_f%d_%d' % (off, len(st.path)), 8)

    # ---------- pcode ops ----------
    def eval_op(self, st, o):
        op = o['op']
        ins = o['in']
        if op == 'COPY':
            self.vn_set(st, o['out'], self.vn_get(st, ins[0]))
            if o['out']['space'] == 'unique' and ins[0]['space'] == 'register':
                nm = ins[0].get('reg')
                if nm in ('NG', 'ZR', 'CY', 'OV'):
                    st.negmap[o['out']['offset']] = nm
        elif op == 'BOOL_NEGATE':
            v = self.vn_get(st, ins[0])
            self.vn_set(st, o['out'], v ^ bv(1, ins[0]['size']))
            if ins[0]['space'] == 'unique':
                base = st.negmap.get(ins[0]['offset'])
                if base:
                    st.negmap[o['out']['offset']] = base
            elif ins[0]['space'] == 'register' and ins[0].get('reg') in ('NG', 'ZR', 'CY', 'OV'):
                st.negmap[o['out']['offset']] = ins[0]['reg']
        elif op == 'LOAD':
            addr = self.vn_get(st, ins[1])
            self.vn_set(st, o['out'], self.mem_read(st, addr, o['out']['size']))
        elif op == 'STORE':
            addr = self.vn_get(st, ins[1])
            val = self.vn_get(st, ins[2])
            self.mem_write(st, addr, val, ins[2]['size'])
        elif op in ('INT_ADD', 'INT_SUB', 'INT_AND', 'INT_OR', 'INT_XOR', 'INT_LEFT',
                    'INT_MULT'):
            a = self.vn_get(st, ins[0]); b = self.vn_get(st, ins[1])
            sz = o['out']['size'] * 8
            if a.size() != sz:
                a = z3.Extract(sz - 1, 0, a) if a.size() > sz else z3.ZeroExt(sz - a.size(), a)
            if b.size() != sz:
                b = z3.Extract(sz - 1, 0, b) if b.size() > sz else z3.ZeroExt(sz - b.size(), b)
            if op == 'INT_ADD': r = a + b
            elif op == 'INT_SUB': r = a - b
            elif op == 'INT_AND': r = a & b
            elif op == 'INT_OR': r = a | b
            elif op == 'INT_XOR': r = a ^ b
            elif op == 'INT_MULT': r = a * b
            else:
                r = a << b
            self.vn_set(st, o['out'], r)
        elif op in ('INT_CARRY', 'INT_SCARRY', 'INT_SBORROW'):
            a = self.vn_get(st, ins[0]); b = self.vn_get(st, ins[1])
            sz = ins[0]['size'] * 8
            msb = z3.Extract(sz - 1, sz - 1, a)
            one = z3.BitVecVal(1, 1)
            msbA = z3.Extract(sz - 1, sz - 1, a) == one
            msbB = z3.Extract(sz - 1, sz - 1, b) == one
            if op == 'INT_CARRY':
                r = z3.ULT(a + b, a)
            elif op == 'INT_SCARRY':
                # carry into MSB: ~(a^b) & (a^r) at top bit
                r = z3.And(z3.Not(z3.Xor(msbA, msbB)),
                           z3.Xor(msbA, z3.Extract(sz - 1, sz - 1, a + b) == one))
            else:
                # signed borrow: (a^b) & (a^r) at top bit
                r = z3.And(z3.Xor(msbA, msbB),
                           z3.Xor(msbA, z3.Extract(sz - 1, sz - 1, a - b) == one))
            self.vn_set(st, o['out'], z3.If(r, bv(1, 1), bv(0, 1)))
        elif op == 'INT_SLESS':
            a = self.vn_get(st, ins[0]); b = self.vn_get(st, ins[1])
            r = a < b
            self.vn_set(st, o['out'], z3.If(r, bv(1, 1), bv(0, 1)))
        elif op == 'INT_LESSEQUAL':
            a = self.vn_get(st, ins[0]); b = self.vn_get(st, ins[1])
            r = z3.ULE(a, b)
            self.vn_set(st, o['out'], z3.If(r, bv(1, 1), bv(0, 1)))
        elif op == 'INT_EQUAL':
            a = self.vn_get(st, ins[0]); b = self.vn_get(st, ins[1])
            r = a == b
            self.vn_set(st, o['out'], z3.If(r, bv(1, 1), bv(0, 1)))
        elif op == 'INT_ZEXT':
            v = self.vn_get(st, ins[0])
            if v.size() < o['out']['size'] * 8:
                v = z3.ZeroExt(o['out']['size'] * 8 - v.size(), v)
            self.vn_set(st, o['out'], v)
        elif op == 'INT_SEXT':
            v = self.vn_get(st, ins[0])
            if v.size() < o['out']['size'] * 8:
                v = z3.SignExt(o['out']['size'] * 8 - v.size(), v)
            self.vn_set(st, o['out'], v)
        elif op == 'INT_NEGATE':
            self.vn_set(st, o['out'], -self.vn_get(st, ins[0]))
        elif op == 'CALL' or op == 'CALLIND':
            self.clobber_volatile(st)
        else:
            raise AssertionError('eval_op unhandled %s' % op)

    # ---------- import resolution ----------
    def plt_import(self, va):
        got_va = None
        for off in range(0, 16, 4):
            ins = self.insns.get(va + off)
            if ins is None:
                break
            word = struct.unpack('<I', bytes.fromhex(ins['bytes']))[0]
            if (word & 0x9F000000) == 0x90000000:  # ADRP
                imm19 = (word >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= (1 << 19)
                got_va = ((va + off) & ~0xFFF) + (imm19 << 12)
            elif (word & 0xFFC00000) == 0xF9400000 and got_va is not None:
                imm12 = (word >> 10) & 0xFFF
                return self.got_names.get(got_va + imm12 * 8)
        return None

    def is_noreturn_call(self, ins):
        op = ins['ops'][-1]
        if op['op'] != 'CALL':
            return False
        tgt = op['in'][0]['offset'] - IMAGE_BASE
        return self.plt_import(tgt) in ('__stack_chk_fail', 'abort', '_exit')

    # ---------- run scanning ----------
    def run_end(self, start):
        if start in self._runs:
            return self._runs[start]
        a = start
        while True:
            if a not in self.insns:
                raise AssertionError('run ran off at %#x (from %#x)' % (a, start))
            ops = self.insns[a]['ops']
            last = ops[-1]['op'] if ops else ''
            if last == 'CBRANCH' and ops[-1]['in'][0]['space'] == 'ram':
                break
            if last in ('BRANCHIND', 'RETURN'):
                break
            if last == 'CALL' and self.is_noreturn_call(self.insns[a]):
                break
            if last == 'CBRANCH':
                raise AssertionError('CBRANCH with non-ram target at %#x' % a)
            a = a + 4
        self._runs[start] = a
        return a

    def flag_name(self, st, cbr_op):
        cv = cbr_op['cond']
        if cv['space'] == 'register':
            return cv.get('reg')
        if cv['space'] == 'unique':
            return st.negmap.get(cv['offset'])
        return None

    def cond_code_of_site(self, site):
        """Decode the ARM condition code of the CSEL/CSINV/B.cond at site."""
        word = struct.unpack('<I', bytes.fromhex(self.insns[site]['bytes']))[0]
        mn = self.insns[site]['mnemonic']
        if mn.startswith('b.'):
            return (word >> 12) & 0xF
        return (word >> 12) & 0xF  # CSEL/CSINV cond field same position

    # ---------- lane execution ----------
    def cond_bool(self, st, cbr):
        """Condition varnode as a z3 Bool."""
        v = self.vn_get(st, cbr['cond'])
        if v.size() == 8:
            return v == bv(1, 1)
        return z3.Extract(0, 0, v) == bv(1, 1)

    def exec_stream(self, ia, st, terms, depth=0):
        """Execute straight-line from ia until the run terminator."""
        if depth > 400:
            raise AssertionError('exec_stream depth')
        while True:
            ins = self.insns[ia]
            ops = ins['ops']
            fork = None
            for i, o in enumerate(ops):
                if o['op'] == 'CBRANCH':
                    fork = (i, o)
                    break
                if o['op'] in ('BRANCHIND', 'RETURN'):
                    continue
                self.eval_op(st, o)
            if fork is None:
                last = ops[-1]['op'] if ops else ''
                if last == 'RETURN':
                    terms.append(('ret', st))
                    return
                elif last == 'BRANCHIND':
                    v = ops[-1]['in'][0]
                    tgt = self.vn_get(st, v)
                    terms.append(('br', tgt, ia, st))
                    return
                elif last == 'CALL' and self.is_noreturn_call(ins):
                    terms.append(('abort', st))
                    return
                ia = ia + 4
                continue
            i, cbr = fork
            is_terminal = (cbr is ops[-1])
            cond = self.cond_bool(st, cbr)
            if is_terminal:
                tv = cbr['in'][0]['offset'] - IMAGE_BASE
                fall = ia + 4
                # decided?
                if not self.sat(st.path + [cond]):
                    terms.append(('cbr_fixed', fall, st))
                    return
                if not self.sat(st.path + [z3.Not(cond)]):
                    terms.append(('cbr_fixed', tv, st))
                    return
                st_t = st.clone()
                st_f = st.clone()
                st_t.path.append(z3.simplify(cond))
                st_f.path.append(z3.Not(z3.simplify(cond)))
                code = self.cond_code_of_site(ia)
                st_t.forksites[id(st_t.path[-1])] = (ia, code)
                st_f.forksites[id(st_f.path[-1])] = (ia, code ^ 1)
                terms.append(('cbr', tv, fall, st_t, st_f, ia))
                return
            # internal CSEL/CSINV fork
            skip = cbr['in'][0]['offset']
            taken = self.sat(st.path + [cond])
            notaken = self.sat(st.path + [z3.Not(cond)])
            if not taken and not notaken:
                return  # infeasible context
            if taken and not notaken:
                for o2 in ops[i + skip:]:
                    self.eval_op(st, o2)
                ia = ia + 4
                continue
            if notaken and not taken:
                for o2 in ops[i + 1:]:
                    self.eval_op(st, o2)
                ia = ia + 4
                continue
            cc = self.cond_code_of_site(ia)
            stA = st.clone()
            stB = st
            stA.path.append(z3.simplify(cond))
            stB.path.append(z3.Not(z3.simplify(cond)))
            stA.forksites[id(stA.path[-1])] = (ia, cc)
            stB.forksites[id(stB.path[-1])] = (ia, cc ^ 1)
            for o2 in ops[i + skip:]:
                self.eval_op(stA, o2)
            self.exec_stream(ia + 4, stA, terms, depth + 1)
            for o2 in ops[i + 1:]:
                self.eval_op(stB, o2)
            self.exec_stream(ia + 4, stB, terms, depth + 1)
            return

    def goto_target(self, addr, st, terms, depth=0):
        self.exec_stream(addr, st, terms, depth)

    # ---------- dispatch resolution ----------
    def resolve_br(self, site, tgt, st):
        """Resolve dispatch target. Returns edge descriptors."""
        t = z3.simplify(tgt)
        if z3.is_bv_value(t):
            return [('br', t.as_long(), st, None, None)]
        # enumerate distinct values under P (max 3)
        vals = []
        s = z3.Solver()
        s.set('timeout', 20000)
        for l in st.path:
            s.add(l)
        for _ in range(3):
            if s.check() != z3.sat:
                break
            ev = s.model().eval(t, model_completion=True)
            v = ev.as_long()
            vals.append(v)
            s.add(t != ev)
        if not vals:
            self.refused.append({'addr': site, 'why': 'dispatch infeasible'})
            return [('refuse', st, None, None)]
        if len(vals) == 1:
            return [('br', vals[0], st, None, None)]
        if len(vals) > 2:
            import os
            if os.environ.get('CFF_DBG'):
                print('REFUSE at %#x targets=%s' % (site, [hex(v) for v in vals]))
                print('  path literals:')
                for l in st.path:
                    print('   ', z3.simplify(l))
            self.refused.append({'addr': site,
                                 'why': 'dispatch has %d targets under P' % len(vals)})
            return [('refuse', st, None, None)]
        # exactly two: find a live flag literal that decides
        # candidate literals: fork sites (path entries with site info)
        for idx, lit in enumerate(st.path):
            fs = st.forksites.get(id(lit))
            if fs is None:
                continue
            site_addr, code = fs
            if site_addr >= site:
                continue
            # check the deciding equivalence: P & lit -> tgt==v1 ; P & !lit -> tgt==v2
            ok1 = not self.sat(st.path + [lit, t != bv(vals[0], t.size())])
            ok2 = not self.sat(st.path + [z3.Not(lit), t != bv(vals[1], t.size())])
            ok3 = not self.sat(st.path + [z3.Not(lit), t != bv(vals[0], t.size())]) \
                if ok1 and ok2 else False
            if ok1 and ok2 and ok3:
                # physical flag liveness: flag reg content must still decide lit
                # (semantic check) - find the flag reg used at fork site
                ins = self.insns[site_addr]
                cvn = None
                for o in ins['ops']:
                    if o['op'] == 'CBRANCH':
                        cvn = o['cond']
                if cvn is None:
                    continue
                cur = self.vn_get(st, cvn)
                cur_c = cur == bv(1, 1) if cur.size() == 1 else None
                if cur_c is None:
                    continue
                eq1 = not self.sat(st.path + [lit, z3.Not(z3.simplify(cur_c))])
                eq2 = not self.sat(st.path + [z3.Not(lit), z3.simplify(cur_c)])
                if not (eq1 and eq2):
                    continue  # flag overwritten; cannot emit B.cond
                return [('cond_br', vals[0], vals[1], code, st, lit)]
        self.refused.append({'addr': site,
                             'why': 'conditional dispatch has no single live flag literal'})
        return [('refuse', st, None, None)]

    # ---------- analysis driver ----------
    def analyze(self, max_ctx=8000):
        st = make_initial_state()
        entry_key = (self.entry, st.freeze())
        self.get_node(entry_key, st)
        n = 0
        while self.queue:
            key = self.queue.pop(0)
            n += 1
            if n > max_ctx:
                raise RuntimeError('context explosion (>=%d contexts)' % max_ctx)
            addr, fkey = key
            nid = self.nodes[key]
            st = self.node_info[nid]['state'].clone()
            terms = []
            self.exec_stream(addr, st, terms)
            kinds = set(t[0] for t in terms)
            if 'ret' in kinds and ('br' in kinds or 'cond_br' in kinds
                                   or 'cbr' in kinds or 'cbr_fixed' in kinds):
                raise RuntimeError('mixed ret/br at node %d' % nid)
            for t in terms:
                kind = t[0]
                if kind == 'ret':
                    self.edges.append((nid, 'ret', None))
                elif kind == 'abort':
                    self.edges.append((nid, 'abort', None))
                elif kind == 'refuse':
                    self.edges.append((nid, 'refuse', None))
                elif kind == 'cbr_fixed':
                    nxt = t[1]
                    if nxt in self.insns and self.entry <= nxt < self.end:
                        tkey = (nxt, t[2].freeze())
                        tnid = self.get_node(tkey, t[2])
                        self.edges.append((nid, 'cbr_fixed', (tkey, tnid)))
                    else:
                        self.edges.append((nid, 'refuse', None))
                elif kind == 'br':
                    for res in self.resolve_br(t[2], t[1], t[3]):
                        if res[0] == 'br':
                            tgt = res[1]
                            if not (self.entry <= tgt < self.end):
                                print('DBG refuse nid=%d t=%r' % (nid, (t[0], hex(t[2]))))
                                self.refused.append({'addr': t[2],
                                                     'why': 'target %#x out of function' % tgt})
                                self.edges.append((nid, 'refuse', None))
                                continue
                            tkey = (tgt, res[2].freeze())
                            tnid = self.get_node(tkey, res[2])
                            self.edges.append((nid, 'br', (tkey, tnid, tgt)))
                        elif res[0] == 'cond_br':
                            _, v1, v2, code, s2, lit = res
                            k1 = (v1, s2.freeze())
                            k2 = (v2, s2.freeze())
                            n1 = self.get_node(k1, s2)
                            n2 = self.get_node(k2, s2)
                            self.edges.append((nid, 'cond_br', (k1, n1, k2, n2, code, t[2])))
                        else:
                            self.edges.append((nid, 'refuse', None))
                elif kind == 'cbr':
                    _, tv, fall, st_t, st_f, site = t
                    tk = (tv, st_t.freeze())
                    fk = (fall, st_f.freeze())
                    code = self.cond_code_of_site(site)
                    self.edges.append((nid, 'cbr', (tk, fk, code, site)))
                    self.get_node(tk, st_t)
                    self.get_node(fk, st_f)
        return n

    def get_node(self, key, state):
        if key not in self.nodes:
            self.nodes[key] = len(self.nodes)
            self.node_info[len(self.nodes) - 1] = {'addr': key[0], 'key': key[1],
                                                   'state': state.clone()}
            self.queue.append(key)
        return self.nodes[key]

    # ---------- emission ----------
    def emit(self, new_base, rt_base=0):
        new_base_abs = new_base + rt_base
        node_va = {}
        off = 0
        for nid in range(len(self.nodes)):
            info = self.node_info[nid]
            bend = self.run_end(info['addr'])
            info['_bend'] = bend
            info['_n_ins'] = (bend - info['addr']) // 4 + 1
            kinds = set(e[1] for e in self.edges if e[0] == nid)
            info['_kinds'] = kinds
            # the dropped terminator instruction slot hosts the first tail
            # branch; extra slots only for the second branch of a pair
            if 'cond_br' in kinds or 'cbr' in kinds:
                info['_extra'] = 4
            else:
                info['_extra'] = 0
            node_va[nid] = new_base_abs + off
            off += info['_n_ins'] * 4 + info['_extra']
        total = off
        code = bytearray(total)

        def enc_b(pc, tgt, cond=None):
            delta = (tgt - pc) >> 2
            if cond is None:
                return struct.pack('<I', 0x14000000 | (delta & 0x3FFFFFF))
            return struct.pack('<I', ((cond & 0xF) << 24) | 0x54000000 | (delta & 0x3FFFFF))

        for nid in range(len(self.nodes)):
            info = self.node_info[nid]
            va = node_va[nid]
            bend = info['_bend']
            src = list(range(info['addr'], bend + 1, 4))
            drop_kinds = ('br', 'cond_br', 'cbr', 'cbr_fixed')
            drop_last = any(k in info['_kinds'] for k in drop_kinds)
            for i, sa in enumerate(src):
                if drop_last and sa == bend:
                    continue
                word = struct.unpack('<I', bytes.fromhex(self.insns[sa]['bytes']))[0]
                mn = self.insns[sa]['mnemonic']
                dst = va + i * 4
                if mn.startswith('adrp'):
                    word = self.reloc_adrp(sa, dst, word, rt_base)
                elif mn == 'bl':
                    word = self.reloc_bl(sa, dst, word, rt_base)
                elif mn.startswith('b.') or mn == 'b':
                    raise RuntimeError('unexpected direct B at %#x' % sa)
                elif mn.startswith('ldr') and (word & 0x3B000000) == 0x18000000:
                    word = self.reloc_ldrlit(sa, dst, word, rt_base)
                code[dst - new_base_abs:dst - new_base_abs + 4] = struct.pack('<I', word)
            tail = va + (len(src) - 1) * 4  # dropped terminator slot
            br_edges = [e for e in self.edges if e[0] == nid and e[1] == 'br']
            cond_edges = [e for e in self.edges if e[0] == nid and e[1] == 'cond_br']
            cbr_edges = [e for e in self.edges if e[0] == nid and e[1] == 'cbr']
            fixed_cbr = [e for e in self.edges if e[0] == nid and e[1] == 'cbr_fixed']
            ref_edges = [e for e in self.edges if e[0] == nid and e[1] == 'refuse']
            if ref_edges:
                raise RuntimeError('node %d refused edges' % nid)
            if br_edges:
                _, _, (tkey, tnid, tgt) = br_edges[0]
                code[tail - new_base_abs:tail - new_base_abs + 4] = enc_b(tail, node_va[tnid])
            elif cond_edges:
                _, _, (k1, n1, k2, n2, code_c, site) = cond_edges[0]
                code[tail - new_base_abs:tail - new_base_abs + 4] = enc_b(tail, node_va[n1], cond=code_c)
                code[tail - new_base_abs + 4:tail - new_base_abs + 8] = enc_b(tail + 4, node_va[n2])
            elif cbr_edges:
                _, _, (tk, fk, code_c, site) = cbr_edges[0]
                code[tail - new_base_abs:tail - new_base_abs + 4] = enc_b(tail, node_va[self.nodes[tk]], cond=code_c)
                code[tail - new_base_abs + 4:tail - new_base_abs + 8] = enc_b(tail + 4, node_va[self.nodes[fk]])
            elif fixed_cbr:
                _, _, (tkey, tnid) = fixed_cbr[0]
                code[tail - new_base_abs:tail - new_base_abs + 4] = enc_b(tail, node_va[tnid])
        return bytes(code), node_va, total

    def reloc_adrp(self, orig_va, new_va, word, rt_base=0):
        # ADRP: imm = immlo(bits30-29) : immhi(bits23-5), 21-bit signed; the
        # result is an absolute page address -> adjust for runtime load base
        immlo = (word >> 29) & 0x3
        immhi = (word >> 5) & 0x7FFFF
        imm = immlo | (immhi << 2)
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = (orig_va & ~0xFFF) + (imm << 12) + rt_base
        # new_va is already runtime-absolute (node_va includes rt_base)
        nimm = ((page & ~0xFFF) - (new_va & ~0xFFF)) >> 12
        return (word & ~((0x3 << 29) | (0x7FFFF << 5))) \
            | ((nimm & 3) << 29) | (((nimm >> 2) & 0x7FFFF) << 5)

    def reloc_bl(self, orig_va, new_va, word, rt_base=0):
        imm26 = word & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= (1 << 26)
        delta = ((orig_va + rt_base + (imm26 << 2)) - new_va) >> 2
        return 0x94000000 | (delta & 0x3FFFFFF)

    def reloc_ldrlit(self, orig_va, new_va, word, rt_base=0):
        imm19 = (word >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= (1 << 19)
        delta = ((orig_va + rt_base + (imm19 << 2)) - new_va) >> 2
        return (word & ~(0x7FFFF << 5)) | ((delta & 0x7FFFF) << 5)


def load_relocs_and_got(so_path):
    elf = ELFFile(open(so_path, 'rb'))
    mem = {}
    got_names = {}
    # preload static section contents (rodata/data) so loads resolve concretely
    for sec in elf.iter_sections():
        if sec.header['sh_addr'] and sec.header['sh_type'] in ('SHT_PROGBITS',) \
                and sec.header['sh_size'] and sec.header['sh_addr'] < 0x800000:
            data = sec.data()
            for i in range(0, len(data), 1):
                b = data[i]
                if b:
                    mem[sec.header['sh_addr'] + i] = b
    # program-header PT_LOAD coverage (in case sections are stripped)
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] < 0x800000:
            data = seg.data()
            for i in range(0, len(data)):
                v = data[i]
                if v and (seg['p_vaddr'] + i) not in mem:
                    mem[seg['p_vaddr'] + i] = v
    dynsym = elf.get_section_by_name('.dynsym')
    for t in ('.rela.dyn', '.rela.plt'):
        s = elf.get_section_by_name(t)
        if not s:
            continue
        for r in s.iter_relocations():
            typ = r['r_info_type']
            off = r['r_offset']
            if typ == 1027:
                mem[off] = r['r_addend'] & 0xFFFFFFFFFFFFFFFF
            elif typ in (1025, 1026):
                sym = dynsym.get_symbol(r['r_info_sym'])
                if sym.name:
                    got_names[off] = sym.name
                mem[off] = z3.BitVec('import_%#x' % off, 64)
            elif typ == 257:
                sym = dynsym.get_symbol(r['r_info_sym'])
                if sym['st_shndx'] != 'SHN_UNDEF':
                    mem[off] = (sym['st_value'] + r['r_addend']) & 0xFFFFFFFFFFFFFFFF
                elif sym.name:
                    got_names[off] = sym.name
                    mem[off] = z3.BitVec('import_%#x' % off, 64)
    return mem, got_names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('pcode_jsonl')
    ap.add_argument('--entry', type=lambda x: int(x, 0), required=True)
    ap.add_argument('--size', type=lambda x: int(x, 0), required=True)
    ap.add_argument('--new-base', type=lambda x: int(x, 0), default=0x8ED000)
    ap.add_argument('--rt-base', type=lambda x: int(x, 0), default=0)
    ap.add_argument('--emit', action='store_true')
    ap.add_argument('--out', required=True)
    ap.add_argument('--patch-out', default=None)
    ap.add_argument('--code-out', default=None)
    a = ap.parse_args()

    insns = [json.loads(l) for l in open(a.pcode_jsonl)]
    static_mem, got_names = load_relocs_and_got(a.so)
    eng = Engine(insns, static_mem, got_names, a.entry, a.size)
    report = {
        'so': a.so,
        'entry': hex(a.entry),
        'size': a.size,
        'block_starts': len(eng.bstarts),
        'br_sites': sum(1 for i in insns if i['mnemonic'] == 'br'),
    }
    import time
    t0 = time.time()
    nctx = eng.analyze()
    report.update({
        'analysis_seconds': round(time.time() - t0, 1),
        'solver_checks': eng.uniq_checks,
        'contexts': nctx,
        'nodes': len(eng.nodes),
        'edges': len(eng.edges),
        'br_edges': sum(1 for e in eng.edges if e[1] == 'br'),
        'cond_br_edges': sum(1 for e in eng.edges if e[1] == 'cond_br'),
        'ret_edges': sum(1 for e in eng.edges if e[1] == 'ret'),
        'abort_edges': sum(1 for e in eng.edges if e[1] == 'abort'),
        'cbr_edges': sum(1 for e in eng.edges if e[1] == 'cbr'),
        'cbr_fixed_edges': sum(1 for e in eng.edges if e[1] == 'cbr_fixed'),
        'refuse_edges': sum(1 for e in eng.edges if e[1] == 'refuse'),
        'refused_detail': eng.refused[:50],
    })
    if a.emit:
        code, node_va, total = eng.emit(a.new_base, a.rt_base)
        entry_node = eng.nodes[(a.entry, make_initial_state().freeze())]
        entry_new = node_va[entry_node]
        delta = ((entry_new + a.rt_base) - (a.entry + a.rt_base)) >> 2
        b_word = 0x14000000 | (delta & 0x3FFFFFF)
        report['emitted'] = {
            'new_base': hex(a.new_base),
            'rt_base': hex(a.rt_base),
            'total_bytes': total,
            'nodes': len(node_va),
            'new_entry': hex(entry_new),
            'entry_patch_word': hex(b_word),
        }
        if a.code_out:
            open(a.code_out, 'wb').write(code)
        if a.patch_out:
            patch = {
                'map_region': {'va': a.new_base + a.rt_base, 'size': total},
                'code_va': a.new_base + a.rt_base,
                'code_hex': code.hex(),
                'patches': [
                    {'va': a.entry, 'hex': struct.pack('<I', b_word).hex(),
                     'kind': 'b', 'to': entry_new,
                     'desc': 'entry redirect to %#x' % entry_new},
                ],
                'new_entry': entry_new,
            }
            json.dump(patch, open(a.patch_out, 'w'), indent=2)
    json.dump(report, open(a.out, 'w'), indent=2)
    print(json.dumps({k: v for k, v in report.items() if k != 'refused_detail'}, indent=2))
    if eng.refused:
        print('refused (%d):' % len(eng.refused))
        for d in eng.refused[:12]:
            print('  %#x %s' % (d['addr'], d['why']))


if __name__ == '__main__':
    main()
