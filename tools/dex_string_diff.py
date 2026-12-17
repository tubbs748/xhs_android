#!/usr/bin/env python3
"""Symmetric dex string-pool diff between two APKs (endpoints/domains/headers).

Pure stdlib replacement for the androguard-based diff used for 9.54→9.58:
parses each dex string_ids table directly (ULEB128 length + MUTF-8). ASCII
protocol strings are byte-identical under MUTF-8, so decoding with
errors=replace is faithful for endpoint/header/domain comparison. Base APK
only; include assets/*.dex (both top-level and assets/) as in api-diff-958.

Usage:
  python3 tools/dex_string_diff.py OLD.apk NEW.apk [--all /tmp/out]
Prints per-category added/removed; --all dumps the full symmetric diff.
Exit 0 always (report tool, not a gate).
"""

from __future__ import annotations

import argparse
import re
import zipfile

CATEGORIES = {
    'api_paths': re.compile(r'^api/[\w/.\-]+$|api/sns/[\w/.\-]+'),
    'domains': re.compile(
        r'^(?:[a-z0-9\-]+\.)*(?:xiaohongshu|rnote|fegine|xhscdn)'
        r'\.(?:com|cn|net)(?:[:/].*)?$'),
    'urls': re.compile(r'^https?://'),
    'headers': re.compile(r'^x-|^xy-'),
    'ips': re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$'),
    'shCommon': re.compile(
        r'cold_start_config|system_service|/activate|device/register|shield|s.xml'),
}

PARAMS = ['xsec_token', 'search_id', 'session_id', 'xy-direction',
          'xy-common-1', 'x-legacy-id', 'x-legacy-uid', 'x-legacy-sid',
          'device_id', 'x-b3-traceid', 'shield']


def _uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            return value, pos
        shift += 7


def dex_strings(data: bytes) -> set[str]:
    """String-pool entries of one dex blob."""
    if data[:4] != b'dex\n':
        raise ValueError('not a dex blob')
    n = int.from_bytes(data[0x38:0x3C], 'little')
    table = int.from_bytes(data[0x3C:0x40], 'little')
    out = set()
    for i in range(n):
        off = int.from_bytes(data[table + 4 * i:table + 4 * i + 4], 'little')
        _, pos = _uleb128(data, off)
        out.add(data[pos:data.index(b'\x00', pos)].decode('utf-8',
                                                          errors='replace'))
    return out


def apk_strings(apk_path: str) -> set[str]:
    """All strings from every *.dex in the archive (top level + assets/)."""
    out = set()
    with zipfile.ZipFile(apk_path) as z:
        for name in sorted(z.namelist()):
            if name.endswith('.dex'):
                out.update(dex_strings(z.read(name)))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('old_apk')
    ap.add_argument('new_apk')
    ap.add_argument('--all', metavar='DIR',
                    help='dump full added/removed sets to DIR/*.txt')
    args = ap.parse_args()

    old = apk_strings(args.old_apk)
    new = apk_strings(args.new_apk)
    added, removed = new - old, old - new
    print('%s strings=%d | %s strings=%d | common=%d'
          % (args.old_apk, len(old), args.new_apk, len(new), len(old & new)))
    print('added: %d  removed: %d' % (len(added), len(removed)))

    for cat, pat in CATEGORIES.items():
        a = sorted(s for s in added if pat.search(s))
        r = sorted(s for s in removed if pat.search(s))
        print('\n==== %s: added %d, removed %d ====' % (cat, len(a), len(r)))
        for s in r:
            print('  - %s' % s[:150])
        for s in a:
            print('  + %s' % s[:150])

    print('\n==== param presence ====')
    for p in PARAMS:
        print('  %-20s old=%-5s new=%s' % (p, p in old, p in new))

    if args.all:
        import pathlib
        out_dir = pathlib.Path(args.all)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / 'added.txt').write_text('\n'.join(sorted(added)) + '\n')
        (out_dir / 'removed.txt').write_text('\n'.join(sorted(removed)) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
