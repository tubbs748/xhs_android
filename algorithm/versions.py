"""Declared client identity of the emulated app (single upgrade knob).

These constants are NOT "current app version" metadata to keep fresh. They are
the identity the emulated client declares on the wire, and every wire shape in
this package (xy-common-params key set, mua field template, UA, header set) was
captured from and verified against exactly this version. A live probe proves it
still works: the anonymous-session pipeline (tools/anonymous_session.py) runs
this identity end to end on every daily report.

Upgrade policy: bump these only after a real capture of the target version
confirms its request shapes still match what this package emits (libxyass /
libtiny byte-identity via the release triage covers the algorithms; the
field-level shapes need a capture). Because the risk-control binaries were
byte-identical across 9.54.0 -> 9.58.0 -> 9.59.0, the signature code needs no
re-extraction on a bump -- only the declared pair and shape diff below.

Verified pairs (oldest first):
  9.54.0 / 9540805  -- analysis baseline; wire-verified daily since 2026-12-15
  9.58.0 / 9580905  -- triage 2026-12-14: protocol layer unchanged
  9.59.0 / 9590903  -- triage 2026-12-17: risk libs byte-identical (v7a evidence)
"""

CLIENT_VERSION_NAME = "9.54.0"
CLIENT_BUILD = "9540805"
CLIENT_APP_ID = "ECFAAF01"
CLIENT_APP_ID_INT = 0xECFAAF01

# Wire-proven (version, build) pairs a caller may switch to after its own
# capture verification; EdithClient etc. validate against the declared pair.
SUPPORTED_PAIRS = {
    ("9.54.0", "9540805"),
    ("9.58.0", "9580905"),
    ("9.59.0", "9590903"),
}
