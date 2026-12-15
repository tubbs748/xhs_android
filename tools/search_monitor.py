#!/usr/bin/env python3
"""Paginated note search over an existing anonymous session; JSON report out.

Consumes an activate-config/bare-profile JSON (same shape the CLI edith stage
takes, common.sid filled) and walks v10/search/notes pages inside one query
session (one search_id/session_id across pages, as in the app's pager).

The keyword, page count and sort are arguments; note filtering/classification
happens downstream on the JSON, not here. Exit codes: 0 = at least one page
fetched, 2 = all pages failed/empty, 1 = usage/transport error.
"""

import argparse
import json
import sys
import time
from pathlib import Path

# allow running from a repo checkout without installation
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from algorithm.apis import EdithClient  # noqa: E402


def load_profile(path: Path):
    """Accept a bare profile or the full activate config, like cli._edith."""
    saved = json.loads(path.read_text())
    profile = {k: saved[k] for k in ("common", "uniform_id", "user_agent")}
    if "network" in saved:
        profile["network"] = saved["network"]
    else:
        profile["network"] = {"bandwidth": "5660", "type": "wifi"}
    prefs = saved.get("prefs")
    if not prefs:
        raise ValueError("config JSON needs a prefs path to the mode-4 s.xml")
    cookie_path = saved.get("cookies")
    cookies = None
    if cookie_path and Path(cookie_path).exists():
        from http.cookiejar import MozillaCookieJar
        cookies = MozillaCookieJar(cookie_path)
        cookies.load(ignore_discard=True, ignore_expires=True)
    return profile, Path(prefs), cookies


def iter_note_entries(payload: dict):
    """Yield (model_type, note_dict) for every note-shaped entry, both shapes."""
    data = payload.get("data") or {}
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        model_type = item.get("model_type") or item.get("card_type") or ""
        if model_type == "note" and isinstance(item.get("note"), dict):
            yield model_type, item["note"]
        for n in item.get("note_list") or []:
            if isinstance(n, dict):
                yield model_type or "note", n


def normalize_ts(value) -> int | None:
    """Publish time to milliseconds; tolerate s/ms strings and ints."""
    if value in (None, "", 0):
        return None
    try:
        ts = int(value)
    except (TypeError, ValueError):
        return None
    if ts < 10**12:  # seconds
        ts *= 1000
    return ts if ts > 10**12 else None


def note_fields(note: dict) -> dict | None:
    card = note.get("note_card") or {}
    user = note.get("user") or card.get("user") or {}
    interact = card.get("interact_info") or note.get("interact_info") or {}
    note_id = note.get("id") or card.get("note_id")
    if not note_id:
        return None
    token = note.get("xsec_token") or card.get("xsec_token") or ""
    title = (card.get("display_title") or card.get("title")
             or note.get("display_title") or note.get("title") or "")
    desc = card.get("desc") or note.get("desc") or ""
    ts_ms = normalize_ts(card.get("timestamp") or card.get("time")
                         or note.get("timestamp") or note.get("time"))
    return {
        "note_id": note_id,
        "xsec_token": token,
        "type": card.get("type") or note.get("type") or "",
        "title": title,
        "desc": desc,
        "publish_ts_ms": ts_ms,
        "liked_count": interact.get("liked_count"),
        "user_id": user.get("user_id") or user.get("userid") or "",
        "nickname": user.get("nickname") or user.get("nick_name") or "",
        "link": (f"https://www.xiaohongshu.com/explore/{note_id}"
                 f"?xsec_token={token}&xsec_source=pc_search"),
    }


def run(config: Path, keyword: str, pages: int, page_size: int, sort: str,
        out: Path) -> int:
    profile, prefs, cookies = load_profile(config)
    client = EdithClient(profile, prefs, time_offset_ms=0)
    if cookies is not None:  # continue the launch's cookie session
        client.transport.cookies = cookies
    import uuid
    search_id = uuid.uuid4().hex  # one query session spans all pages, app-style
    session_id = f"{uuid.uuid4().hex}-000"

    report = {
        "keyword": keyword,
        "sort": sort,
        "requested_pages": pages,
        "page_size": page_size,
        "generated_at_ms": int(time.time() * 1000),
        "pages": [],
        "notes": [],
        "non_note_items": {},
    }
    telemetry = {"x0": "com.xingin.xhs", "x146": profile["common"]["gid"]}
    seen = set()
    empty_streak = 0
    for page in range(1, pages + 1):
        try:
            response = client.search_notes(
                keyword, telemetry, page=str(page), page_size=str(page_size),
                sort=sort, search_id=search_id, session_id=session_id,
            )
            payload = response.get("value")
        except Exception as exc:  # keep walking: one bad page must not kill the run
            report["pages"].append({"page": page, "error": str(exc)})
            break
        if not isinstance(payload, dict) or payload.get("code") not in (0, None):
            report["pages"].append(
                {"page": page, "code": payload.get("code") if isinstance(payload, dict) else None,
                 "error": "non-zero business code"})
            break
        entries = list(iter_note_entries(payload))
        kept = 0
        for model_type, note in entries:
            fields = note_fields(note)
            if fields is None:
                label = model_type or "unknown"
                report["non_note_items"][label] = (
                    report["non_note_items"].get(label, 0) + 1)
                continue
            if fields["note_id"] in seen:
                continue
            seen.add(fields["note_id"])
            report["notes"].append(fields)
            kept += 1
        has_more = bool((payload.get("data") or {}).get("has_more"))
        report["pages"].append(
            {"page": page, "status": response.get("status"), "code": payload.get("code"),
             "items": len(entries), "new_notes": kept, "has_more": has_more})
        if not entries:
            empty_streak += 1
            if empty_streak >= 2:
                break
        else:
            empty_streak = 0
        if not has_more:
            break

    timestamps = [n["publish_ts_ms"] for n in report["notes"]
                  if n["publish_ts_ms"]]
    report["notes_with_ts"] = len(timestamps)
    report["time_sorted"] = (timestamps == sorted(timestamps, reverse=True)) \
        if len(timestamps) > 1 else None
    report["newest_ts_ms"] = max(timestamps) if timestamps else None
    report["oldest_ts_ms"] = min(timestamps) if timestamps else None

    out.write_text(json.dumps(report, ensure_ascii=False, indent=1))
    total = len(report["notes"])
    print(f"pages={len(report['pages'])} notes={total} "
          f"time_sorted={report['time_sorted']} out={out}")
    if not report["pages"] or all("error" in p for p in report["pages"]):
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, required=True,
                    help="activate config / bare profile JSON with common.sid")
    ap.add_argument("--keyword", required=True)
    ap.add_argument("--pages", type=int, default=5)
    ap.add_argument("--page-size", type=int, default=20)
    ap.add_argument("--sort", default="time_descending",
                    help="general | popularity | time_descending")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        return run(args.config, args.keyword, args.pages, args.page_size,
                   args.sort, args.out)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
