#!/usr/bin/env python3
"""Cross-check the P-code engine's static dispatch resolution against the
Unicorn ground-truth BR trace (br_trace.json, aggregated over all runs).

Fair-comparison semantics (static executor is path-bounded by design):
  - reached   : BR sites the engine explored. At those sites every engine
                target must be a real runtime target (subset of truth),
                otherwise the engine INVENTED a target -> hard failure.
                Engine may legitimately miss cold targets at a reached site.
  - unreached : BR sites only hit at runtime (cold/off-seed paths). Reported,
                not a failure: the trace-guided emitter covers them.
  - invented  : engine targets absent from runtime truth. Must be empty for
                a clean static CFG; non-empty means non-ABI value divergence
                (the x24-class problem that motivates trace-guided emission).

Exit code: 0 = no invented targets, 1 = invented targets found.
"""
import json
import sys

from cff_engine import Engine, load_relocs_and_got, make_initial_state

so = sys.argv[1]
pcode_jsonl = sys.argv[2]
br_trace = sys.argv[3]
entry, size = int(sys.argv[4], 0), int(sys.argv[5], 0)
rt_base = int(sys.argv[6], 0) if len(sys.argv) > 6 else 0x400000

insns = [json.loads(l) for l in open(pcode_jsonl)]
static_mem, got_names = load_relocs_and_got(so)
eng = Engine(insns, static_mem, got_names, entry, size)
eng.analyze()

# engine: per-site resolved target sets (run_end maps run start -> BR site)
site_tgts = {}
for e in eng.edges:
    if e[1] == 'br':
        site = eng.run_end(eng.node_info[e[0]]['addr'])
        site_tgts.setdefault(site, set()).add(e[2][2])

# truth: runtime targets per BR site (trace values are runtime VAs)
truth_tgts = {}
for t in json.load(open(br_trace))['br_trace']:
    site = int(t['br'], 16)
    truth_tgts.setdefault(site, set()).add(int(t['val'], 16) - rt_base)

reached = set(site_tgts) & set(truth_tgts)
unreached = sorted(set(truth_tgts) - set(site_tgts))
engine_only = sorted(set(site_tgts) - set(truth_tgts))

invented = {}
for site in sorted(reached):
    extra = site_tgts[site] - truth_tgts[site]
    if extra:
        invented[site] = sorted(extra)
covered = sum(1 for s in reached if truth_tgts[s] <= site_tgts[s])
partial = [s for s in reached
           if truth_tgts[s] - site_tgts[s] and s not in invented]

print('engine reached %d/%d truth sites (unreached %d, engine-only %d)' %
      (len(reached), len(truth_tgts), len(unreached), len(engine_only)))
print('reached sites fully covered: %d/%d' % (covered, len(reached)))
print('reached sites with missed cold targets: %d %s' %
      (len(partial), [hex(s) for s in partial]))
print('INVENTED (wrong concrete target): %d' % len(invented))
for site, tgts in invented.items():
    print('  %#x engine=%s truth=%s' %
          (site, [hex(t) for t in tgts], [hex(t) for t in truth_tgts[site]]))
if unreached:
    print('unreached (cold) sites: %s' % ' '.join(hex(s) for s in unreached))
if engine_only:
    print('engine-only sites: %s' % ' '.join(hex(s) for s in engine_only))

sys.exit(1 if invented else 0)
