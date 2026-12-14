#!/usr/bin/env python3
"""
Emulate JNI_OnLoad of a libtiny .so under Unicorn (AArch64), capture RegisterNatives.
Method mirrors the cff-jni-onload-cleanup.md approach: real ELF load + relocations,
fake JavaVM/JNIEnv function tables, emulator-implemented libc imports, no init_array.
"""
import json, struct, sys, argparse
from elftools.elf.elffile import ELFFile

import unicorn.arm64_const as _a64c
from unicorn import *
from unicorn.arm64_const import *

BASE = 0x400000
STACK = 0x7F00000000
STACK_SZ = 0x200000
HEAP = 0x10000000
HEAP_SZ = 0x800000
SCRATCH = 0x20000000          # env/vm tables, fake objects, strings
SCRATCH_SZ = 0x100000
MAGIC_IMP = 0x30000000        # import stubs
MAGIC_JNI = 0x31000000        # jni function table stubs
MAGIC_RET = 0x32000000        # exit trampoline

TLS = 0x20500000              # TPIDR_EL0 target page
CANARY = 0x54494E59BADC0DE    # 'TINY' pattern

REGS = {n: getattr(_a64c, 'UC_ARM64_REG_X%d' % n) for n in range(31)}
REGS.update({'x%d' % n: getattr(_a64c, 'UC_ARM64_REG_X%d' % n) for n in range(31)})
REGS['sp'] = UC_ARM64_REG_SP
REGS['lr'] = UC_ARM64_REG_LR


def rd_cstr(uc, addr, maxn=256):
    if addr == 0:
        return None
    out = b''
    while len(out) < maxn:
        c = uc.mem_read(addr + len(out), 1)
        if c == b'\x00':
            break
        out += c
    return out.decode('utf-8', 'replace')


class Emu:
    def __init__(self, so_path, log=None, base=BASE):
        self.so_path = so_path
        self.base = base
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.log = log if log else []
        self.heap_ptr = HEAP + 0x1000
        self.allocs = {}
        self.jni_calls = []
        self.registrations = []
        self.stack_chk_fail = False
        self.aborted = False
        self.aborted_msg = None
        self.mem_writes = []   # (addr, bytes) ordered, non-stack
        self._setup_memory()
        self._load_elf()
        self._setup_env()
        self._hook()

    # ---------- memory regions ----------
    def _setup_memory(self):
        uc = self.uc
        uc.mem_map(SCRATCH, SCRATCH_SZ, UC_PROT_ALL)
        uc.mem_map(MAGIC_IMP, 0x10000, UC_PROT_ALL)
        uc.mem_map(MAGIC_JNI, 0x10000, UC_PROT_ALL)
        uc.mem_map(MAGIC_RET, 0x1000, UC_PROT_ALL)
        uc.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        uc.mem_map(HEAP, HEAP_SZ, UC_PROT_ALL)
        uc.mem_map(TLS & ~0xFFF, 0x2000, UC_PROT_ALL)

    # ---------- ELF loading ----------
    def _load_elf(self):
        uc = self.uc
        self.elf = ELFFile(open(self.so_path, 'rb'))
        # map file image
        segs = []
        for seg in self.elf.iter_segments():
            if seg['p_type'] != 'PT_LOAD':
                continue
            va = self.base + (seg['p_vaddr'] & ~0xFFF)
            end = self.base + ((seg['p_vaddr'] + seg['p_memsz'] + 0xFFF) & ~0xFFF)
            segs.append((va, end, seg))
        # merge overlapping
        merged = []
        for va, end, seg in sorted(segs):
            if merged and va < merged[-1][1]:
                pv, pe, pseg = merged[-1]
                merged[-1] = (pv, max(pe, end), pseg)
            else:
                merged.append((va, end, seg))
        self.mapped = []
        for va, end, seg in merged:
            sz = end - va
            uc.mem_map(va, sz, UC_PROT_ALL)
            self.mapped.append((va, sz))
        for va, end, seg in sorted(segs):
            uc.mem_write(self.base + seg['p_vaddr'], seg.data())
        self._apply_relocs()

    def _apply_relocs(self):
        uc = self.uc
        self.import_addrs = {}
        for t in ('.rela.dyn', '.rela.plt'):
            s = self.elf.get_section_by_name(t)
            if not s:
                continue
            for r in s.iter_relocations():
                typ = r['r_info_type']
                off = r['r_offset']
                addend = r['r_addend']
                symidx = r['r_info_sym']
                if typ == 1027:  # R_AARCH64_RELATIVE
                    uc.mem_write(self.base + off, struct.pack('<Q', (self.base + addend) & 0xFFFFFFFFFFFFFFFF))
                elif typ in (1025, 1026):  # GLOB_DAT / JUMP_SLOT -> import
                    sym = self.elf.get_section_by_name('.dynsym').get_symbol(symidx)
                    a = self._get_import(sym.name)
                    uc.mem_write(self.base + off, struct.pack('<Q', a))
                elif typ == 257:  # ABS64
                    sym = self.elf.get_section_by_name('.dynsym').get_symbol(symidx)
                    if sym['st_shndx'] != 'SHN_UNDEF' and sym['st_value']:
                        val = self.base + sym['st_value'] + addend
                    elif sym.name:
                        val = self._get_import(sym.name)
                    else:
                        val = self.base + addend
                    uc.mem_write(self.base + off, struct.pack('<Q', val))
                # TLS relocations left untouched (init skipped)

    # ---------- imports ----------
    def _get_import(self, name):
        if not hasattr(self, '_imp_order'):
            self._imp_order = {}
        if name not in self._imp_order:
            idx = len(self._imp_order)
            addr = MAGIC_IMP + idx * 8
            self._imp_order[name] = addr
            # stub: BRK-like jmp to itself; hook intercepts PC in magic range
            self.uc.mem_write(addr, struct.pack('<I', 0xD4200000))  # BRK #0
        return self._imp_order[name]

    def _imp_name(self, addr):
        for n, a in self._imp_order.items():
            if a <= addr < a + 8:
                return n
        return None

    # ---------- JNI environment ----------
    def _setup_env(self):
        uc = self.uc

        # JNIEnv: env** -> table[232]
        env_tbl = SCRATCH + 0x100
        env_ptr = SCRATCH + 0x10
        for i in range(232):
            a = MAGIC_JNI + i * 8
            uc.mem_write(a, struct.pack('<I', 0xD4200000))
            uc.mem_write(env_tbl + i * 8, struct.pack('<Q', a))
        uc.mem_write(env_ptr, struct.pack('<Q', env_tbl))

        # JavaVM: vm** -> table[8]
        vm_tbl = SCRATCH + 0x800
        vm_ptr = SCRATCH + 0x18
        for i in range(8):
            a = MAGIC_JNI + 232 * 8 + i * 8
            uc.mem_write(a, struct.pack('<I', 0xD4200000))
            uc.mem_write(vm_tbl + i * 8, struct.pack('<Q', a))
        uc.mem_write(vm_ptr, struct.pack('<Q', vm_tbl))

        self.env_ptr, self.vm_ptr = env_ptr, vm_ptr
        self.fake_class = SCRATCH + 0x40     # fake jclass
        self.fake_job = SCRATCH + 0x48       # fake jobject
        uc.mem_write(self.fake_class, struct.pack('<Q', 0xC1A55))
        uc.mem_write(self.fake_job, struct.pack('<Q', 0x0B0E))

        self.vm_getenv_ret = 0               # configurable
        self.findclass_ret = self.fake_class
        self.registernatives_ret = 0

    # ---------- hooks ----------
    def _hook(self):
        uc = self.uc
        uc.hook_add(UC_HOOK_CODE, self._hk_code)
        uc.hook_add(UC_HOOK_MEM_INVALID, self._hk_mem_invalid)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._hk_mem_write)

    def _hk_mem_write(self, uc, access, address, size, value, data):
        # record non-stack writes for differential comparison
        if not (STACK <= address < STACK + STACK_SZ):
            try:
                self.mem_writes.append((address, bytes(uc.mem_read(address, size))))
            except Exception:
                pass

    def _hk_mem_invalid(self, uc, access, address, size, value, data):
        self.log.append('MEMFAULT access=%d addr=%#x size=%d pc=%#x' %
                        (access, address, size, uc.reg_read(UC_ARM64_REG_PC)))
        self.aborted = True
        self.aborted_msg = 'mem fault at %#x' % address
        return False

    def _hk_code(self, uc, address, size, data):
        pc = address
        if pc == MAGIC_RET:
            uc.emu_stop()
            return
        if MAGIC_IMP <= pc < MAGIC_IMP + 0x10000:
            self._do_import(uc, pc)
            return
        if MAGIC_JNI <= pc < MAGIC_JNI + 0x10000:
            self._do_jni(uc, pc)
            return
        # watch for BRK crashes inside lib code
        if BASE <= pc < BASE + 0x900000:
            code = bytes(uc.mem_read(pc, 4))
            if code == b'\x00\x00\x20\xd4':  # BRK #0
                self.log.append('BRK at %#x' % pc)
                self.aborted = True
                self.aborted_msg = 'BRK hit at %#x' % pc
                uc.emu_stop()

    def _do_import(self, uc, pc):
        name = self._imp_name(pc)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        args = [uc.reg_read(REGS['x%d' % i]) for i in range(4)]
        ret = 0
        n = name
        if n in ('malloc', 'calloc'):
            sz = args[0] * args[1] if n == 'calloc' else args[0]
            ret = self._alloc(sz)
            if n == 'calloc':
                uc.mem_write(ret, b'\x00' * args[0])
        elif n == 'realloc':
            old, sz = args[0], args[1]
            new = self._alloc(sz)
            if old:
                oldsz = self.allocs.get(old, 0)
                uc.mem_write(new, bytes(uc.mem_read(old, min(oldsz, sz))))
            ret = new
        elif n == 'free':
            pass
        elif n in ('memcpy', 'memmove'):
            src, cnt = args[1], args[2]
            if cnt:
                uc.mem_write(args[0], bytes(uc.mem_read(src, cnt)))
            ret = args[0]
        elif n == 'memset':
            cnt = args[2]
            if cnt:
                uc.mem_write(args[0], bytes([args[1] & 0xFF]) * cnt)
            ret = args[0]
        elif n == 'strlen':
            s = rd_cstr(uc, args[0], 4096)
            ret = len(s.encode()) if s else 0
        elif n in ('pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_mutex_init',
                   'pthread_mutex_destroy', 'pthread_once', 'pthread_key_create',
                   'pthread_key_delete', 'pthread_cond_init', 'pthread_cond_destroy',
                   'pthread_cond_signal', 'pthread_cond_broadcast', 'pthread_detach',
                   'pthread_cond_wait', 'pthread_cond_timedwait', 'pthread_mutexattr_settype',
                   'flockfile', 'funlockfile', 'close', 'syslog', 'openlog', 'closelog'):
            ret = 0
        elif n == 'pthread_self':
            ret = 0x5E1F
        elif n == '__errno':
            ret = SCRATCH + 0x60
        elif n == 'getenv':
            ret = 0
        elif n == '__android_log_print' or n.startswith('__android_log'):
            ret = 0
        elif n in ('abort', '_exit', 'pthread_exit'):
            self.aborted = True
            self.aborted_msg = 'abort/_exit via %s' % n
            uc.emu_stop()
            return
        elif n == '__stack_chk_fail':
            self.stack_chk_fail = True
            self.aborted = True
            self.aborted_msg = '__stack_chk_fail'
            uc.emu_stop()
            return
        elif n in ('pthread_create', 'pthread_join', 'pthread_setspecific',
                   'pthread_getspecific'):
            ret = 0 if n in ('pthread_setspecific', 'pthread_getspecific') else 0
            if n == 'pthread_setspecific':
                ret = 0
            self.log.append('import %s (stubbed ret=0)' % n)
        else:
            self.log.append('unimplemented import %s args=%s -> 0' %
                            (n, [hex(a) for a in args]))
            ret = 0
        if not self.aborted:
            self.log.append('import %s(%s) = %#x' % (n, [hex(a) for a in args], ret))
            uc.reg_write(REGS['x0'], ret & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, lr)

    def _alloc(self, sz):
        sz = (sz + 0xF) & ~0xF
        a = self.heap_ptr
        self.heap_ptr += sz + 0x10
        self.allocs[a] = sz
        return a

    def _do_jni(self, uc, pc):
        lr = uc.reg_read(UC_ARM64_REG_LR)
        raw_idx = (pc - MAGIC_JNI) // 8
        args = [uc.reg_read(REGS['x%d' % i]) for i in range(4)]
        if raw_idx >= 232:  # JavaVM table per JNI spec: reserved0-2, DestroyJavaVM=3,
            # AttachCurrentThread=4, DetachCurrentThread=5, GetEnv=6, AttachAsDaemon=7
            vmidx = raw_idx - 232
            rec = {'vm_index': vmidx, 'args': [hex(a) for a in args]}
            ret = 0
            if vmidx == 6:  # GetEnv(vm, void**, version)
                outptr = args[1]
                uc.mem_write(outptr, struct.pack('<Q', self.env_ptr))
                rec['GetEnv'] = 'ret=%#x' % self.vm_getenv_ret
                ret = self.vm_getenv_ret
            else:
                rec['stub'] = 'default ret 0'
            self.jni_calls.append(rec)
            if not self.aborted:
                uc.reg_write(REGS['x0'], ret & 0xFFFFFFFFFFFFFFFF)
                uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        idx = raw_idx
        args = args
        ret = 0
        rec = {'index': idx, 'args': [hex(a) for a in args]}
        if idx == 4:      # GetVersion
            ret = 0x10006
        elif idx == 6:    # FindClass
            name = rd_cstr(uc, args[1])
            rec['FindClass'] = name
            ret = self.findclass_ret
        elif idx == 215:  # RegisterNatives
            cls, methods, n = args[1], args[2], args[3]
            rec['RegisterNatives'] = {'count': n}
            items = []
            for i in range(n):
                ent = uc.mem_read(methods + i * 24, 24)
                nm, sg, fn = struct.unpack('<QQQ', bytes(ent))
                items.append({
                    'name': rd_cstr(uc, nm),
                    'signature': rd_cstr(uc, sg),
                    'fnPtr': fn,
                    'fnOffset': fn - self.base if fn >= self.base else None,
                })
            self.registrations.append({'class_ptr': cls, 'methods': items})
            rec['RegisterNatives']['methods'] = items
            ret = self.registernatives_ret
        elif idx == 219:  # GetJavaVM
            outptr = args[1]
            uc.mem_write(outptr, struct.pack('<Q', self.vm_ptr))
            rec['GetJavaVM'] = 'out=%#x' % outptr
            ret = 0
        else:
            rec['stub'] = 'default ret 0'
        self.jni_calls.append(rec)
        if not self.aborted:
            uc.reg_write(REGS['x0'], ret & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, lr)

    # ---------- patch support (CFF-cleaned code) ----------
    def apply_patch(self, patch):
        """Apply a cff_engine emission patch: map new code region, write code,
        apply entry/other redirects."""
        uc = self.uc
        r = patch['map_region']
        va, sz = r['va'], r['size']
        va_page = va & ~0xFFF
        end = (va + sz + 0xFFF) & ~0xFFF
        uc.mem_map(va_page, end - va_page, UC_PROT_ALL)
        uc.mem_write(va, bytes.fromhex(patch['code_hex']))
        for p in patch.get('patches', []):
            if p.get('kind') == 'b':
                # 'to' is the runtime-absolute target (rt_base included)
                pc = self.base + p['va']
                tgt = p['to']
                delta = (tgt - pc) >> 2
                word = 0x14000000 | (delta & 0x3FFFFFF)
                uc.mem_write(pc, struct.pack('<I', word))
            else:
                uc.mem_write(self.base + p['va'], bytes.fromhex(p['hex']))
        self.patched = True

    # ---------- run ----------
    def run_jni_onload(self, entry_off, getenv_ret=0):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
        uc.mem_write(TLS, struct.pack('<Q', CANARY))
        uc.reg_write(REGS['sp'], STACK + STACK_SZ - 0x1000)
        uc.reg_write(REGS['x0'], self.vm_ptr)
        uc.reg_write(REGS['x1'], 0)
        # GetEnv behavior config: vm table index 6 (GetEnv) currently points to a
        # JNI stub at MAGIC_JNI + 232*8 + 6*8; reroute to configured behavior
        self.vm_getenv_ret = getenv_ret
        lr = MAGIC_RET
        uc.reg_write(UC_ARM64_REG_LR, lr)
        try:
            uc.emu_start(self.base + entry_off, MAGIC_RET, count=200_000_000)
        except UcError as e:
            self.log.append('UCERROR %s pc=%#x' % (e, uc.reg_read(UC_ARM64_REG_PC)))
            self.aborted = True
            self.aborted_msg = str(e)
        return uc.reg_read(REGS['x0'])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('--entry', type=lambda x: int(x, 0), required=True)
    ap.add_argument('--out', default=None)
    ap.add_argument('--base', type=lambda x: int(x, 0), default=BASE)
    args = ap.parse_args()

    emu = Emu(args.so, base=args.base)
    x0 = emu.run_jni_onload(args.entry)
    out = {
        'so': args.so,
        'base': hex(args.base),
        'entry': hex(args.entry),
        'return': hex(x0),
        'aborted': emu.aborted,
        'abort_reason': emu.aborted_msg,
        'stack_chk_fail': emu.stack_chk_fail,
        'registrations': emu.registrations,
        'jni_calls': emu.jni_calls,
        'log_tail': emu.log[-60:],
    }
    js = json.dumps(out, indent=2, ensure_ascii=False)
    print(js)
    if args.out:
        open(args.out, 'w').write(js)


if __name__ == '__main__':
    main()
