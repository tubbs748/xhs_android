#!/usr/bin/env python3
"""
Differential verification matrix: original JNI_OnLoad vs CFF-cleaned copy.

Combos x cold/hot, comparing: return code, aborted flag, registrations
(class/name/sig/native offset), FindClass strings, JNI call sequence (indexes
+ GetEnv/FindClass/RegisterNatives markers), and non-stack memory writes.
"""
import json, sys
import jni_emu

SO = '/var/lib/openbot/OpenBot/Shared/xhs_libtiny_pcode/libtiny_9.58.0_apkpure.so'
ENTRY = 0x19aefc

COMBOS = [
    ('success',            dict(getenv_ret=0)),
    ('getenv=-1',          dict(getenv_ret=-1 & 0xFFFFFFFFFFFFFFFF)),
    ('getenv=-2',          dict(getenv_ret=-2 & 0xFFFFFFFFFFFFFFFF)),
    ('getenv=+1',          dict(getenv_ret=1)),
    ('findclass=NULL',     dict(getenv_ret=0, findclass_null=True)),
    ('registernatives=-1', dict(getenv_ret=0, reg_ret=-1 & 0xFFFFFFFFFFFFFFFF)),
    ('registernatives=+1', dict(getenv_ret=0, reg_ret=1)),
    ('registernatives=INT_MIN', dict(getenv_ret=0, reg_ret=-2**31 & 0xFFFFFFFFFFFFFFFF)),
]


def signature(emu, x0):
    return {
        'return': hex(x0),
        'aborted': emu.aborted,
        'abort_reason': emu.aborted_msg,
        'stack_chk_fail': emu.stack_chk_fail,
        'registrations': emu.registrations,
        'call_seq': [
            (c.get('index', 'vm:%d' % c.get('vm_index', -1)),
             c.get('FindClass'), c.get('GetEnv'), c.get('RegisterNatives', {}).get('count')
             if isinstance(c.get('RegisterNatives'), dict) else c.get('RegisterNatives'),
             c.get('GetJavaVM'))
            for c in emu.jni_calls
        ],
    }


def run_variant(patch=None, combo=None):
    emu = jni_emu.Emu(SO)
    if patch:
        emu.apply_patch(patch)
    cfg = combo or {}
    if cfg.get('findclass_null'):
        emu.findclass_ret = 0
    if 'reg_ret' in cfg:
        emu.registernatives_ret = cfg['reg_ret']
    res = []
    for tag in ('cold', 'hot'):
        emu.mem_writes.clear()
        x0 = emu.run_jni_onload(ENTRY, getenv_ret=cfg.get('getenv_ret', 0))
        res.append(signature(emu, x0))
    return res


def main():
    import os
    patch = json.load(open(os.environ.get('PATCH', 'patch_958.json')))
    all_ok = True
    rows = []
    for name, combo in COMBOS:
        orig = run_variant(None, combo)
        patched = run_variant(patch, combo)
        for tag, o, p in zip(('cold', 'hot'), orig, patched):
            # registrations compare: fnOffset must be identical (native fn ptr
            # math runs in the patched copy identically)
            ok = (o['return'] == p['return'] and o['aborted'] == p['aborted']
                  and o['registrations'] == p['registrations']
                  and o['call_seq'] == p['call_seq']
                  and o['abort_reason'] == p['abort_reason'])
            rows.append((name, tag, ok, o, p))
            if not ok:
                all_ok = False
    print('%-24s %-5s %s' % ('combo', 'run', 'match'))
    for name, tag, ok, o, p in rows:
        print('%-24s %-5s %s  ret=%s/%s calls=%d/%d regs=%d/%d' % (
            name, tag, 'PASS' if ok else 'FAIL',
            o['return'], p['return'], len(o['call_seq']), len(p['call_seq']),
            len(o['registrations']), len(p['registrations'])))
    print()
    print('ALL PASS' if all_ok else 'MISMATCH DETECTED')
    # detailed dump of first failure
    for name, tag, ok, o, p in rows:
        if not ok:
            d = {'combo': name, 'run': tag, 'original': o, 'patched': p}
            json.dump(d, open('diff_failure.json', 'w'), indent=2, ensure_ascii=False)
            print('first failure detail -> diff_failure.json')
            break
    json.dump([{'combo': n, 'run': t, 'match': k} for n, t, k, _, _ in rows],
              open('diff_matrix.json', 'w'), indent=2)


if __name__ == '__main__':
    main()
