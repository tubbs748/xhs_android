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
  9.54.0 / 9540805  -- analysis baseline; wire-verified daily 2026-12-15..12-30
  9.58.0 / 9580905  -- triage 2026-12-14: protocol layer unchanged
  9.59.0 / 9590903  -- triage 2026-12-17: risk libs byte-identical (v7a evidence)
  9.60.2 / 9602903  -- triage 2026-12-26: libxyass byte-identical; static dex check
  9.61.0 / 9610905  -- triage 2026-12-31: libxyass 3rd consecutive byte-identical;
                       search param set (search_id/session_id/xsec_token/x-legacy-sid)
                       and 35-key xy-common-params pool verified unchanged in dex;
                       shield Java face 26==26

INCIDENT 2026-12-31: after 16 wire-verified days, search/notes started rejecting
the 9.54.0-declared anonymous identity with code=-100 ("登录已过期") on both
fresh sessions, ~0.2 s after a successful activate (fresh sid). register/
profile/activate still accept the 9.54.0 fingerprint; only search refuses.
Prime suspect: server-side client-version gate on search (store rolled
9.59→9.60.2→9.61.0 during 12-17..12-29). Default bumped to 9.61.0 on static
evidence (above) WITHOUT a live capture -- a documented deviation from the
original capture-first policy, because the daily run itself is the only
available probe (one identity per day). First live proof of this pair is the
2027-01-01 daily run. If it fails at activate/step earlier, revert this bump;
if search still -100, next ladder step is the 9.61.0 header set
(xy-platform-info / x-b3-traceid), one variable at a time.
"""

CLIENT_VERSION_NAME = "9.61.0"
CLIENT_BUILD = "9610905"
CLIENT_APP_ID = "ECFAAF01"
CLIENT_APP_ID_INT = 0xECFAAF01

# Tiny SDK (libtiny) version string carried in every x-mini-mua A segment ("v").
# Source: per-version libtiny heap string sets decoded by tools/libtiny_emu
# (init_emu), 2026-12-31. NOTE: the wire-verified 9.54.0-era pair was
# (v=2.10.5, app 9.54.0); APKPure channel builds differ from device builds
# (9.54.0 APKPure decrypts 2.10.4). Bumped together with the 2026-12-31
# declared-version bump so the mua does not contradict the declared app build.
TINY_SDK_VERSION = "2.10.14"

# Wire-proven or statically-verified (version, build) pairs; EdithClient etc.
# validate against the declared pair.
SUPPORTED_PAIRS = {
    ("9.54.0", "9540805"),
    ("9.58.0", "9580905"),
    ("9.59.0", "9590903"),
    ("9.60.2", "9602903"),
    ("9.61.0", "9610905"),
}
