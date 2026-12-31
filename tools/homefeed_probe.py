#!/usr/bin/env python3
"""Edith A/B probe: fresh anonymous session -> homefeed -> search p1, one identity.

Diagnostic companion to the 2026-12-31 search -100 incident: both edith read
endpoints fired back-to-back on the same fresh identity and activation moment.
homefeed ok + search -100 pins the rejection to the search endpoint specifically;
both failing marks the whole anonymous edith surface (session-level mark).

Usage:
  python3 tools/homefeed_probe.py --keyword 作业帮 \
      --out-dir run/2026-12-31_homefeed_probe/
Outputs: config/session dirs (via anonymous_session), homefeed_result.json,
search p1 log lines, summary.json, probe.log.
Exit codes: 0 = homefeed code==0; 2 = session stage failed; 3 = homefeed not ok.
"""

import argparse
import http.client
import json
import sys
import time
from http.cookiejar import MozillaCookieJar
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import anonymous_session  # noqa: E402  (same tools/ dir)
from algorithm.apis import EdithClient  # noqa: E402
from algorithm.apis import params as P  # noqa: E402
from algorithm.homefeed import HomefeedClient  # noqa: E402
from zuoyebang_report import burst_search  # noqa: E402

FIXTURES = Path(__file__).resolve().parents[1] / "algorithm" / "tests" / "fixtures"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keyword", default="作业帮")
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    log_lines = []

    def log(msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        log_lines.append(line)

    log("attempt 1: fresh session")
    if anonymous_session.run(args.out_dir) != 0:
        log("session stage failed")
        (args.out_dir / "probe.log").write_text("\n".join(log_lines) + "\n")
        return 2

    saved = json.loads((args.out_dir / "config.json").read_text())
    golden = json.loads((FIXTURES / "homefeed-golden.json").read_text())
    jar = MozillaCookieJar(saved["cookies"])
    jar.load(ignore_discard=True, ignore_expires=True)
    gid = saved["common"]["gid"]
    telemetry = {"x0": "com.xingin.xhs", "x146": gid}

    hf = HomefeedClient(
        {
            "common": saved["common"],
            "uniform_id": saved["uniform_id"],
            "user_agent": saved["user_agent"],
            "network": saved["network"],
            "known_signal": golden["profile"]["known_signal"],
        },
        saved["prefs"],
    )
    hf.transport.cookies = jar
    t0 = time.time()
    hf_res = hf.fetch(telemetry)
    body = {}
    if hf_res["body"]:
        try:
            body = json.loads(hf_res["body"])
        except ValueError:
            body = {"_raw": hf_res["body"][:400].decode("utf-8", "replace")}
    log(
        f"homefeed: status={hf_res['status']} ok={hf_res['ok']} "
        f"notes={hf_res['note_count']} code={body.get('code')} "
        f"msg={body.get('msg')!r} in {time.time() - t0:.2f}s"
    )
    (args.out_dir / "homefeed_result.json").write_text(
        json.dumps(
            {
                "status": hf_res["status"],
                "ok": hf_res["ok"],
                "note_count": hf_res["note_count"],
                "body": body,
            },
            ensure_ascii=False,
        )
    )

    ed = EdithClient(
        {k: saved[k] for k in ("common", "uniform_id", "user_agent", "network")},
        saved["prefs"],
    )
    ed.transport.cookies = jar
    conn = http.client.HTTPSConnection(P.HOST, timeout=15)
    try:
        notes, _pages = burst_search(
            ed, conn, keyword=args.keyword, pages=1, page_size=20, log=log
        )
    finally:
        conn.close()
    log(f"search p1: notes={len(notes)}")

    summary = {
        "homefeed_ok": hf_res["ok"],
        "homefeed_status": hf_res["status"],
        "homefeed_code": body.get("code"),
        "homefeed_msg": body.get("msg"),
        "homefeed_notes": hf_res["note_count"],
        "search_p1_notes": len(notes),
    }
    (args.out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1)
    )
    (args.out_dir / "probe.log").write_text("\n".join(log_lines) + "\n")
    return 0 if hf_res["ok"] else 3


if __name__ == "__main__":
    sys.exit(main())
