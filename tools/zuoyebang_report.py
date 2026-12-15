#!/usr/bin/env python3
"""Daily keyword report: fresh anonymous session -> burst paged search -> JSON.

The search session window after activate is now seconds-level (server marks the
sid asynchronously within ~1-25 s of issuance; measured 2026-12-15), so this
script pre-opens the TLS connection, runs the register loop (about 2.5 s), then
fires pages 1..N over the pre-warmed keep-alive connection in about one second.
Whichever pages land before the mark takes effect are kept; if page 1 died the
whole attempt is retried once with a new identity.

Usage:
  python3 tools/zuoyebang_report.py --keyword 作业帮 --pages 5 \
      --out-dir run/2026-12-15/
Outputs: notes.json (report payload: metadata + note list with title/desc/
timestamp/likes/author/link), session-<attempt>/ dirs, session.log.
Exit codes: 0 = at least one page of notes, 2 = every attempt failed.
"""

import argparse
import gzip
import http.client
import json
import sys
import time
import uuid
from http.cookiejar import MozillaCookieJar
from pathlib import Path
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import anonymous_session  # noqa: E402  (same tools/ dir)
from algorithm.apis import EdithClient  # noqa: E402
from algorithm.apis import params as P  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from search_monitor import note_fields, iter_note_entries  # noqa: E402


def burst_search(client, conn, *, keyword, pages, page_size, log):
    """Fire pages 1..N over one keep-alive connection; return (notes, pages)."""
    telemetry = {"x0": "com.xingin.xhs", "x146":
                 client.profile["common"]["gid"]}
    search_id, session_id = uuid.uuid4().hex, uuid.uuid4().hex + "-000"
    report_pages, notes, seen = [], [], set()
    for page in range(1, pages + 1):
        try:
            now = int(time.time() * 1000)
            query = P.search_notes_query(
                keyword, known_signal_str=P.known_signal(now),
                geo=P.GEO_PLAIN, page=str(page), page_size=str(page_size),
                sort="time_descending", search_id=search_id,
                session_id=session_id)
            request = client.build(P.PATH_SEARCH_NOTES, query, telemetry)
            headers = dict(request["headers"])
            headers["Accept-Encoding"] = "gzip"
            cookie_req = Request(f"https://{P.HOST}{P.PATH_SEARCH_NOTES}")
            client.transport.cookies.add_cookie_header(cookie_req)
            for k, v in cookie_req.header_items():
                headers.setdefault(k, v)
            conn.request("GET", P.PATH_SEARCH_NOTES + "?" + query,
                         headers=headers)
            response = conn.getresponse()
            raw = response.read()
            if response.getheader("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            payload = json.loads(raw) if raw else {}
        except Exception as exc:
            report_pages.append({"page": page, "error": str(exc)})
            log(f"  p{page} transport error: {exc}")
            break
        code = payload.get("code")
        entries = list(iter_note_entries(payload)) if code == 0 else []
        kept = 0
        for _, note in entries:
            fields = note_fields(note)
            if fields and fields["note_id"] not in seen:
                seen.add(fields["note_id"])
                notes.append(fields)
                kept += 1
        has_more = bool((payload.get("data") or {}).get("has_more"))
        report_pages.append({"page": page, "code": code, "items": len(entries),
                             "new_notes": kept, "has_more": has_more})
        log(f"  p{page} code={code} notes+{kept}")
        if code != 0 or not entries:
            break
        if not has_more:
            break
    return notes, report_pages


def attempt(index, out_root, *, keyword, pages, page_size, log):
    """One full cycle: fresh session + burst; returns (notes, info) or None."""
    out_dir = out_root / f"session-{index}"
    log(f"attempt {index}: fresh session")
    pre_conn = http.client.HTTPSConnection(P.HOST, timeout=15)
    try:  # pre-warm TLS so the first search fires ~0.1 s after activate
        pre_conn.connect()
        if anonymous_session.run(out_dir) != 0:
            return None
        saved = json.loads((out_dir / "config.json").read_text())
        profile = {k: saved[k] for k in
                   ("common", "uniform_id", "user_agent", "network")}
        client = EdithClient(profile, saved["prefs"])
        if saved.get("cookies") and Path(saved["cookies"]).exists():
            jar = MozillaCookieJar(saved["cookies"])
            jar.load(ignore_discard=True, ignore_expires=True)
            client.transport.cookies = jar
        t0 = time.time()
        notes, report_pages = burst_search(
            client, pre_conn, keyword=keyword, pages=pages,
            page_size=page_size, log=log)
        log(f"  burst done in {time.time() - t0:.2f}s, notes={len(notes)}")
        return notes, report_pages, saved
    finally:
        pre_conn.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keyword", required=True)
    ap.add_argument("--pages", type=int, default=5)
    ap.add_argument("--page-size", type=int, default=20)
    ap.add_argument("--attempts", type=int, default=2)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    log_lines = []

    def log(msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        log_lines.append(line)
        print(line, flush=True)

    result = None
    for index in range(1, args.attempts + 1):
        try:
            outcome = attempt(index, args.out_dir, keyword=args.keyword,
                              pages=args.pages, page_size=args.page_size,
                              log=log)
        except Exception as exc:
            log(f"attempt {index} crashed: {exc}")
            outcome = None
        if outcome and outcome[0]:
            result = outcome
            break
        if outcome is None:
            log("attempt failed at session stage")

    if not result:
        log("ALL attempts failed")
        (args.out_dir / "session.log").write_text("\n".join(log_lines) + "\n")
        return 2

    notes, report_pages, saved = result
    timestamps = [n["publish_ts_ms"] for n in notes if n["publish_ts_ms"]]
    report = {
        "keyword": args.keyword,
        "sort": "time_descending",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "generated_at_ms": int(time.time() * 1000),
        "pages": report_pages,
        "notes_with_ts": len(timestamps),
        "time_sorted": (timestamps == sorted(timestamps, reverse=True))
        if len(timestamps) > 1 else None,
        "newest_ts_ms": max(timestamps) if timestamps else None,
        "oldest_ts_ms": min(timestamps) if timestamps else None,
        "sid_tail": saved["common"]["sid"][-8:],
        "notes": notes,
    }
    out_file = args.out_dir / "notes.json"
    out_file.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n")
    (args.out_dir / "session.log").write_text("\n".join(log_lines) + "\n")
    log(f"OK notes={len(notes)} out={out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
