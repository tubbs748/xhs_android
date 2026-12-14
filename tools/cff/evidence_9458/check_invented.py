#!/usr/bin/env python3
"""Check teammate's 4 invented-target judgments: engine dispatch target vs
Unicorn ground truth (success-path trace)."""
import json
from cff_engine import Engine, load_relocs_and_got

SO = '/var/lib/openbot/OpenBot/Shared/xhs_libtiny_pcode/libtiny_9.58.0_apkpure.so'
insns = [json.loads(l) for l in open('pcode_958_jni.jsonl')]
sm, gn = load_relocs_and_got(SO)
eng = Engine(insns, sm, gn, 0x19aefc, 3836)
eng.analyze()

# engine site -> resolved targets
eng_t = {}
for nid, kind, payload in eng.edges:
    if kind == 'br':
        site = eng.run_end(eng.node_info[nid]['addr'])
        eng_t.setdefault(site, set()).add(payload[2])
print('engine resolved br sites:', len(eng_t), '/ 54')

truth = {}
for h in json.load(open('br_trace.json'))['br_trace']:
    truth.setdefault(int(h['br'], 16), set()).add(int(h['val'], 16) - 0x400000)
print('truth sites (success path):', len(truth))

for s in sorted(set(eng_t) | set(truth)):
    e, t = eng_t.get(s, set()), truth.get(s, set())
    mark = ''
    if e and t and not (t <= e):
        mark = '  <<< INVENTED (engine %s | truth %s)' % (
            [hex(x) for x in sorted(e)], [hex(x) for x in sorted(t)])
    elif e and not t:
        mark = '  (cold-only in engine)'
    elif t and not e:
        mark = '  (truth-only, engine did not reach)'
    print('%#x eng=%s truth=%s%s' % (s, [hex(x) for x in sorted(e)],
                                     [hex(x) for x in sorted(t)], mark))

print()
for s in (0x19b62c, 0x19b840, 0x19b9ac, 0x19bd78):
    print('%#x engine=%s truth=%s' % (s,
        [hex(x) for x in sorted(eng_t.get(s, set()))],
        [hex(x) for x in sorted(truth.get(s, set()))]))
