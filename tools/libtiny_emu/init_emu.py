#!/usr/bin/env python3
"""
Emulate the full .init_array of libtiny (AArch64) under Unicorn, based on the
proven jni_emu.py loader. Goal: decode the embedded Lua bootstrap package and
heap string set per version, then cross-version diff (payload-level proof).
Pure local emulation: no network, no requests of any kind.
"""
import json, struct, sys, argparse, os, hashlib, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elftools.elf.elffile import ELFFile

import unicorn.arm64_const as _a64c
from unicorn import *
from unicorn.arm64_const import *

BASE = 0x400000
STACK = 0x7F00000000
STACK_SZ = 0x400000
HEAP = 0x10000000
HEAP_SZ = 0xF000000           # 240MB: Lua VM + WAMR init, stays below SCRATCH 0x20000000
SCRATCH = 0x20000000
SCRATCH_SZ = 0x100000
MAGIC_IMP = 0x30000000
MAGIC_JNI = 0x31000000
MAGIC_RET = 0x32000000
TLS = 0x20500000
CANARY = 0x54494E59BADC0DE

REGS = {n: getattr(_a64c, 'UC_ARM64_REG_X%d' % n) for n in range(31)}
REGS.update({'x%d' % n: getattr(_a64c, 'UC_ARM64_REG_X%d' % n) for n in range(31)})
REGS['sp'] = UC_ARM64_REG_SP
REGS['lr'] = UC_ARM64_REG_LR

def rd_cstr(uc, addr, maxn=4096):
    if addr == 0:
        return None
    out = b''
    while len(out) < maxn:
        try:
            c = uc.mem_read(addr + len(out), 1)
        except UcError:
            break
        if c == b'\x00':
            break
        out += c
    return out.decode('utf-8', 'replace')

class InitEmu:
    """Same loader as jni_emu.Emu; runs DT_INIT_ARRAY entries with per-entry budget."""
    def __init__(self, so_path, log_cap=4000):
        self.so_path = so_path
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.log = []
        self.log_cap = log_cap
        self.heap_ptr = HEAP + 0x1000
        self.allocs = {}           # addr -> size
        self.jni_calls = []
        self.registrations = []
        self.stack_chk_fail = False
        self.aborted = False
        self.aborted_msg = None
        self.last_pc = 0
        self._setup_memory()
        self._load_elf()
        self._setup_env()
        self._hook()

    def _setup_memory(self):
        uc = self.uc
        uc.mem_map(SCRATCH, SCRATCH_SZ, UC_PROT_ALL)
        uc.mem_map(MAGIC_IMP, 0x10000, UC_PROT_ALL)
        uc.mem_map(MAGIC_JNI, 0x10000, UC_PROT_ALL)
        uc.mem_map(MAGIC_RET, 0x1000, UC_PROT_ALL)
        uc.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        uc.mem_map(HEAP, HEAP_SZ, UC_PROT_ALL)
        uc.mem_map(TLS & ~0xFFF, 0x2000, UC_PROT_ALL)

    def _load_elf(self):
        uc = self.uc
        self.elf = ELFFile(open(self.so_path, 'rb'))
        segs = []
        for seg in self.elf.iter_segments():
            if seg['p_type'] != 'PT_LOAD':
                continue
            va = self.base_of(seg)
            end = BASE + ((seg['p_vaddr'] + seg['p_memsz'] + 0xFFF) & ~0xFFF)
            segs.append((va, end, seg))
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
            uc.mem_write(BASE + seg['p_vaddr'], seg.data())
        self._apply_relocs()

    def base_of(self, seg):
        return BASE + (seg['p_vaddr'] & ~0xFFF)

    def _apply_relocs(self):
        uc = self.uc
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
                    uc.mem_write(BASE + off, struct.pack('<Q', (BASE + addend) & 0xFFFFFFFFFFFFFFFF))
                elif typ in (1025, 1026):  # GLOB_DAT / JUMP_SLOT
                    sym = self.elf.get_section_by_name('.dynsym').get_symbol(symidx)
                    uc.mem_write(BASE + off, struct.pack('<Q', self._get_import(sym.name)))
                elif typ == 1028:  # R_AARCH64_IRELATIVE
                    uc.mem_write(BASE + off, struct.pack('<Q', (BASE + addend) & 0xFFFFFFFFFFFFFFFF))
                elif typ == 257:  # ABS64
                    sym = self.elf.get_section_by_name('.dynsym').get_symbol(symidx)
                    if sym['st_shndx'] != 'SHN_UNDEF' and sym['st_value']:
                        val = BASE + sym['st_value'] + addend
                    elif sym.name:
                        val = self._get_import(sym.name)
                    else:
                        val = BASE + addend
                    uc.mem_write(BASE + off, struct.pack('<Q', val))
                # TLS relocs left untouched; patch only if init faults on them

    def _get_import(self, name):
        if not hasattr(self, '_imp_order'):
            self._imp_order = {}
        if name not in self._imp_order:
            addr = MAGIC_IMP + len(self._imp_order) * 8
            self._imp_order[name] = addr
            self.uc.mem_write(addr, struct.pack('<I', 0xD4200000))
        return self._imp_order[name]

    def _imp_name(self, addr):
        for n, a in self._imp_order.items():
            if a <= addr < a + 8:
                return n
        return None

    def _setup_env(self):
        uc = self.uc
        env_tbl = SCRATCH + 0x100
        env_ptr = SCRATCH + 0x10
        for i in range(232):
            a = MAGIC_JNI + i * 8
            uc.mem_write(a, struct.pack('<I', 0xD4200000))
            uc.mem_write(env_tbl + i * 8, struct.pack('<Q', a))
        uc.mem_write(env_ptr, struct.pack('<Q', env_tbl))
        vm_tbl = SCRATCH + 0x800
        vm_ptr = SCRATCH + 0x18
        for i in range(8):
            a = MAGIC_JNI + 232 * 8 + i * 8
            uc.mem_write(a, struct.pack('<I', 0xD4200000))
            uc.mem_write(vm_tbl + i * 8, struct.pack('<Q', a))
        uc.mem_write(vm_ptr, struct.pack('<Q', vm_tbl))
        self.env_ptr, self.vm_ptr = env_ptr, vm_ptr
        self.fake_class = SCRATCH + 0x40
        self.fake_job = SCRATCH + 0x48
        uc.mem_write(self.fake_class, struct.pack('<Q', 0xC1A55))
        uc.mem_write(self.fake_job, struct.pack('<Q', 0x0B0E))
        self.findclass_ret = self.fake_class
        self.registernatives_ret = 0

    def _hook(self):
        uc = self.uc
        uc.hook_add(UC_HOOK_CODE, self._hk_code)
        uc.hook_add(UC_HOOK_MEM_INVALID, self._hk_mem_invalid)

    def _hk_mem_invalid(self, uc, access, address, size, value, data):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        self.log.append('MEMFAULT access=%d addr=%#x size=%d pc=%#x' % (access, address, size, pc))
        self.aborted = True
        self.aborted_msg = 'mem fault at %#x (pc %#x)' % (address, pc)
        self.last_pc = pc
        return False

    def _hk_code(self, uc, address, size, data):
        pc = address
        self.last_pc = pc
        if pc == MAGIC_RET:
            uc.emu_stop()
            return
        if MAGIC_IMP <= pc < MAGIC_IMP + 0x10000:
            self._do_import(uc, pc)
            return
        if MAGIC_JNI <= pc < MAGIC_JNI + 0x10000:
            self._do_jni(uc, pc)
            return
        if BASE <= pc < BASE + 0xA00000:
            code = bytes(uc.mem_read(pc, 4))
            if code == b'\x00\x00\x20\xd4':
                self.log.append('BRK at %#x' % pc)
                self.aborted = True
                self.aborted_msg = 'BRK hit at %#x' % pc
                uc.emu_stop()

    def _do_import(self, uc, pc):
        name = self._imp_name(pc)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        args = [uc.reg_read(REGS['x%d' % i]) for i in range(6)]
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
            s = rd_cstr(uc, args[0], 65536)
            ret = len(s.encode()) if s else 0
        elif n == 'strcmp':
            a = rd_cstr(uc, args[0], 4096) or ''
            b = rd_cstr(uc, args[1], 4096) or ''
            ret = 0 if a == b else (-1 if a < b else 1)
        elif n == 'strncmp':
            a = rd_cstr(uc, args[0], 4096) or ''
            b = rd_cstr(uc, args[1], 4096) or ''
            k = args[2]
            ret = 0 if a[:k] == b[:k] else (-1 if a[:k] < b[:k] else 1)
        elif n == 'memcmp':
            try:
                a = bytes(uc.mem_read(args[0], args[2]))
                b = bytes(uc.mem_read(args[1], args[2]))
                ret = 0 if a == b else 1
            except UcError:
                ret = 1
        elif n in ('pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_mutex_init',
                   'pthread_mutex_destroy', 'pthread_once', 'pthread_key_create',
                   'pthread_key_delete', 'pthread_cond_init', 'pthread_cond_destroy',
                   'pthread_cond_signal', 'pthread_cond_broadcast', 'pthread_detach',
                   'pthread_mutexattr_settype', 'pthread_mutexattr_init',
                   'flockfile', 'funlockfile', 'close', 'syslog', 'openlog', 'closelog',
                   'sigaction', 'sigprocmask', 'prctl'):
            ret = 0
        elif n in ('pthread_cond_wait', 'pthread_cond_timedwait'):
            ret = 0
        elif n == 'pthread_self':
            ret = 0x5E1F
        elif n == 'sysconf':
            ret = 4096 if args[0] in (30, 39, 41) else 1  # pagesize/nprocessors guess
        elif n == '__errno':
            ret = SCRATCH + 0x60
        elif n == '__errno_location':
            ret = SCRATCH + 0x60
        elif n == 'getenv':
            ret = 0
        elif n.startswith('__android_log'):
            ret = 0
        elif n in ('abort', '_exit', 'pthread_exit', 'exit'):
            self.aborted = True
            self.aborted_msg = 'abort/_exit via %s' % n
            self.log.append('ABORT via %s at pc=%#x' % (n, uc.reg_read(UC_ARM64_REG_PC)))
            uc.emu_stop()
            return
        elif n == '__stack_chk_fail':
            self.stack_chk_fail = True
            self.aborted = True
            self.aborted_msg = '__stack_chk_fail'
            uc.emu_stop()
            return
        elif n in ('pthread_create', 'pthread_join', 'pthread_setspecific',
                   'pthread_getspecific', 'dl_iterate_phdr', 'dlopen', 'dlsym',
                   'open', 'read', 'write', 'readlink', 'stat', 'access', 'opendir',
                   'readdir', 'closedir', 'fopen', 'fclose', 'fread'):
            ret = 0
            self.log.append('import %s (stubbed ret=0)' % n)
        else:
            self.log.append('unimplemented import %s args=%s -> 0' % (n, [hex(a) for a in args]))
            ret = 0
        if not self.aborted:
            self.log.append('import %s(%s) = %#x' % (n, [hex(a) for a in args[:4]], ret))
            if len(self.log) > self.log_cap:
                del self.log[:len(self.log) - self.log_cap]
            uc.reg_write(REGS['x0'], ret & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, lr)

    def _do_jni(self, uc, pc):
        lr = uc.reg_read(UC_ARM64_REG_LR)
        raw_idx = (pc - MAGIC_JNI) // 8
        args = [uc.reg_read(REGS['x%d' % i]) for i in range(4)]
        ret = 0
        if raw_idx >= 232:
            vmidx = raw_idx - 232
            rec = {'vm_index': vmidx}
            if vmidx == 6:  # GetEnv
                uc.mem_write(args[1], struct.pack('<Q', self.env_ptr))
                ret = 0  # JNI_OK
            self.jni_calls.append(rec)
            uc.reg_write(REGS['x0'], 0)
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        idx = raw_idx
        rec = {'index': idx}
        if idx == 4:
            ret = 0x10006
        elif idx == 6:
            rec['FindClass'] = rd_cstr(uc, args[1])
            ret = self.findclass_ret
        elif idx == 215:
            cls, methods, n = args[1], args[2], args[3]
            items = []
            for i in range(n):
                ent = uc.mem_read(methods + i * 24, 24)
                nm, sg, fn = struct.unpack('<QQQ', bytes(ent))
                items.append({'name': rd_cstr(uc, nm), 'signature': rd_cstr(uc, sg),
                              'fnOffset': fn - BASE if fn >= BASE else None})
            self.registrations.append({'class': rd_cstr(uc, cls), 'methods': items})
            rec['RegisterNatives'] = items
        elif idx == 219:
            uc.mem_write(args[1], struct.pack('<Q', self.vm_ptr))
        self.jni_calls.append(rec)
        uc.reg_write(REGS['x0'], ret & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def _alloc(self, sz):
        sz = (sz + 0xF) & ~0xF
        a = self.heap_ptr
        self.heap_ptr += sz + 0x10
        self.allocs[a] = sz
        return a

    # ---------- init run ----------
    def read_init_array(self):
        ia = self.elf.get_section_by_name('.init_array')
        d = bytes(self.uc.mem_read(BASE + ia.header.sh_addr, ia.header.sh_size))
        return [struct.unpack_from('<Q', d, i * 8)[0] for i in range(len(d) // 8)]

    def run_init(self, budget=10_000_000):
        entries = self.read_init_array()
        results = []
        for k, fn in enumerate(entries):
            off = fn - BASE
            self.aborted = False
            self.aborted_msg = None
            t0 = time.time()
            uc = self.uc
            uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
            uc.mem_write(TLS, struct.pack('<Q', CANARY))
            uc.reg_write(REGS['sp'], STACK + STACK_SZ - 0x1000)
            uc.reg_write(REGS['x0'], 0)
            uc.reg_write(UC_ARM64_REG_LR, MAGIC_RET)
            stopped_by = 'returned'
            try:
                uc.emu_start(fn, MAGIC_RET, count=budget)
                if uc.reg_read(UC_ARM64_REG_PC) == MAGIC_RET:
                    stopped_by = 'returned'
                elif not self.aborted:
                    stopped_by = 'budget-exhausted'
            except UcError as e:
                stopped_by = 'ucerror:%s' % e
                self.aborted_msg = str(e)
            results.append({
                'idx': k, 'fn_off': hex(off),
                'status': 'ok' if (not self.aborted and stopped_by == 'returned') else stopped_by,
                'reason': self.aborted_msg,
                'insn_budget_left': None,
                'secs': round(time.time() - t0, 2),
            })
            if len(self.log) > self.log_cap:
                del self.log[:len(self.log) - self.log_cap]
        return entries, results

    # ---------- heap collection ----------
    def collect(self, blob_dir=None, tag=None):
        uc = self.uc
        strings = set()
        blobs = []
        for addr, sz in sorted(self.allocs.items()):
            if sz == 0:
                continue
            try:
                data = bytes(uc.mem_read(addr, sz))
            except UcError:
                continue
            # C strings inside this alloc
            cur = bytearray()
            for b in data:
                if b == 0:
                    if len(cur) >= 4:
                        try:
                            strings.add(cur.decode('utf-8'))
                        except UnicodeDecodeError:
                            pass
                    cur = bytearray()
                else:
                    cur.append(b)
            # big non-zero blobs
            nz = sum(1 for b in data if b)
            if sz >= 512 and nz > sz // 4:
                sha = hashlib.sha256(data).hexdigest()
                blobs.append({'addr': hex(addr), 'size': sz, 'sha256': sha,
                              'head': data[:32].hex(), 'nonzero_frac': round(nz / sz, 3)})
                if blob_dir and sz >= 2048:
                    os.makedirs(blob_dir, exist_ok=True)
                    with open(os.path.join(blob_dir, 'blob_%s_%#x.bin' % (tag, addr)), 'wb') as f:
                        f.write(data)
        return sorted(strings), blobs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('so')
    ap.add_argument('--tag', required=True)
    ap.add_argument('--out', default='.')
    ap.add_argument('--budget', type=int, default=10_000_000)
    args = ap.parse_args()

    emu = InitEmu(args.so)
    entries, results = emu.run_init(budget=args.budget)
    strings, blobs = emu.collect(blob_dir=os.path.join(args.out, 'blobs'), tag=args.tag)
    out = {
        'so': args.so, 'tag': args.tag,
        'init_entries': len(entries),
        'per_entry': results,
        'ok': sum(1 for r in results if r['status'] == 'ok'),
        'strings': strings,
        'blobs': blobs,
        'registrations': emu.registrations,
        'log_tail': emu.log[-80:],
    }
    os.makedirs(args.out, exist_ok=True)
    js = json.dumps(out, ensure_ascii=False)
    with open(os.path.join(args.out, 'init_%s.json' % args.tag), 'w') as f:
        f.write(js)
    print('tag=%s entries=%d ok=%d strings=%d blobs=%d' %
          (args.tag, len(entries), out['ok'], len(strings), len(blobs)))
    bad = [r for r in results if r['status'] != 'ok']
    for r in bad[:15]:
        print('  !', r['idx'], r['fn_off'], r['status'], r['reason'])

if __name__ == '__main__':
    main()
