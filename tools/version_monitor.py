#!/usr/bin/env python3
"""Google Play 版本监控:抓取 com.xingin.xhs 线上最新版本并与基线比对.

仅标准库。数据源是 Google Play 应用详情页(无需登录);当前版本号与最近更新日期
来自页面内嵌的 AF_initDataCallback 数据块,提取方式见 fetch_latest()。

用法:
    python3 tools/version_monitor.py            # 抓取、比对;有新版本时更新基线
    python3 tools/version_monitor.py --check    # 只读比对,不写基线文件
    python3 tools/version_monitor.py --set 9.58.0 [--updated 2026-12-11]
                                                # 手工改写"已通知"水位(不动 analyzed)

退出码:0 = 无变化;2 = 出现新版本;1 = 抓取失败。供定时任务按退出码分支。基线中的
时间戳均为 UTC。
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
from pathlib import Path

PACKAGE = "com.xingin.xhs"
PLAY_URL = f"https://play.google.com/store/apps/details?id={PACKAGE}&hl=en&gl=US"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
BASELINE = Path(__file__).resolve().parent / "version_baseline.json"

VERSION_RE = re.compile(r"\[\[\[\"(\d+\.\d+\.\d+)\"\]\]")
# 页面里"当前版本"槽位后紧跟更新日期槽位,一次匹配两个;失败时退化为只取版本。
VERSION_DATE_RE = re.compile(
    r"\[\[\[\"(\d+\.\d+\.\d+)\"\]\].{0,300}?\[\[\"([A-Z][a-z]{2} \d{1,2}, \d{4})\"",
    re.S,
)


def fetch_latest() -> tuple[str, str | None]:
    """返回 (线上版本号, 更新日期 ISO 或 None)。抓不到版本号时抛 RuntimeError。"""
    request = urllib.request.Request(PLAY_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        html = response.read().decode("utf-8", errors="replace")
    match = VERSION_DATE_RE.search(html)
    if match:
        version, updated = match.group(1), match.group(2)
        parsed = dt.datetime.strptime(updated, "%b %d, %Y")
        return version, parsed.strftime("%Y-%m-%d")
    fallback = VERSION_RE.search(html)
    if fallback:
        return fallback.group(1), None
    raise RuntimeError("Google Play 页面中未找到版本号槽位,页面结构可能已变化")


def load_baseline() -> dict:
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def save_baseline(data: dict) -> None:
    BASELINE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只读比对,不写基线文件")
    parser.add_argument("--set", dest="set_version", metavar="VER", help="手工更新已通知水位")
    parser.add_argument("--updated", dest="set_updated", metavar="YYYY-MM-DD", help="配合 --set")
    args = parser.parse_args()

    baseline = load_baseline()
    now = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S")
    baseline["last_checked"] = now
    if not args.check:
        save_baseline(baseline)

    if args.set_version:
        baseline["last_seen_play_version"] = args.set_version
        if args.set_updated:
            baseline["play_last_updated"] = args.set_updated
        baseline["first_seen"] = now
        save_baseline(baseline)
        print(f"OK: baseline 水位已设为 {args.set_version}")
        return 0

    try:
        version, updated = fetch_latest()
    except Exception as error:  # noqa: BLE001 - 顶层脚本,失败原因直接透出
        print(f"ERROR: {error}")
        return 1

    previous = baseline.get("last_seen_play_version")
    analyzed = baseline.get("analyzed_version", "unknown")
    if version == previous:
        print(f"OK: play={version} ({updated or 'date?'}) analyzed={analyzed} unchanged")
        return 0

    print(f"NEW VERSION: {version} (updated {updated or 'unknown'}), 上次已知 {previous}, 分析基线 {analyzed}")
    print("处理流程见 docs/new-version-triage.md。")
    if not args.check:
        baseline["last_seen_play_version"] = version
        baseline["play_last_updated"] = updated
        baseline["first_seen"] = now
        save_baseline(baseline)
    return 2


if __name__ == "__main__":
    sys.exit(main())
