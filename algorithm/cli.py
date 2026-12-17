"""Command-line I/O for the algorithm package; computation lives in subpackages."""

import argparse
import json
import os
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .activate import ActivateClient
from . import versions
from .apis import EdithClient
from .apis import params as edith_params
from .homefeed import HomefeedClient
from .identity import Identity
from .shield import shield_from_xml


def _edith_query(args: argparse.Namespace, endpoint: str) -> tuple[str, str]:
    """(path, raw_query) for a named edith endpoint from generic CLI fields."""
    ks = edith_params.known_signal(int(time.time() * 1000))
    geo = edith_params.GEO_PLAIN
    if endpoint == "search_notes":
        return (edith_params.PATH_SEARCH_NOTES,
                edith_params.search_notes_query(args.keyword, known_signal_str=ks, geo=geo))
    if endpoint == "search_videos":
        return (edith_params.PATH_SEARCH_VIDEOS,
                edith_params.search_videos_query(args.keyword, geo=geo, known_signal_str=ks))
    if endpoint == "search_user":
        return (edith_params.PATH_SEARCH_USER, edith_params.search_user_query(args.keyword))
    if endpoint == "search_filter":
        return (edith_params.PATH_SEARCH_FILTER, edith_params.search_filter_query(geo=geo))
    if endpoint == "recommend_info":
        return (edith_params.PATH_RECOMMEND_INFO,
                edith_params.recommend_info_query(args.keyword, geo=geo))
    if endpoint == "search_recommend":
        return (edith_params.PATH_SEARCH_RECOMMEND,
                edith_params.search_recommend_query(args.keyword, args.note_id, geo=geo))
    if endpoint == "queryrec_note":
        return (edith_params.PATH_QUERYREC_NOTE,
                edith_params.queryrec_note_query(args.keyword, args.note_id))
    if endpoint == "hot_list":
        return (edith_params.PATH_HOT_LIST, "")
    if endpoint == "preload":
        return (edith_params.PATH_PRELOAD,
                edith_params.preload_query(args.note_id, args.xsec_token, source=args.source))
    if endpoint == "comment_list":
        return (edith_params.PATH_COMMENT_LIST,
                edith_params.comment_list_query(args.note_id, source=args.source))
    if endpoint == "imagefeed":
        return (edith_params.PATH_IMAGEFEED,
                edith_params.imagefeed_query(args.note_id, source=args.source))
    if endpoint == "user_info":
        return (edith_params.PATH_USER_INFO, edith_params.user_info_query(args.user_id))
    if endpoint == "user_posted":
        return (edith_params.PATH_USER_POSTED,
                edith_params.user_posted_query(args.user_id, source=args.source))
    if endpoint == "note_meta":
        return (edith_params.note_meta_path(args.note_id), "")
    raise ValueError(f"unknown edith endpoint: {endpoint}")


def _edith(args: argparse.Namespace) -> int:
    saved = json.loads(args.profile.read_text())
    try:  # accept either a bare profile or the full activate config as input
        profile = {k: saved[k] for k in ("common", "uniform_id", "user_agent")}
    except KeyError as e:
        raise ValueError(f"profile input missing required key: {e}") from e
    if "network" in saved:  # bare profile may carry the measurements itself
        profile["network"] = saved["network"]
    else:
        if not args.network_bandwidth or not args.network_type:
            raise ValueError("network measurements required: --network-bandwidth/--network-type "
                             "(or save xy-live-net-* from a homefeed request into the profile)")
        profile["network"] = {"bandwidth": args.network_bandwidth, "type": args.network_type}
    telemetry = args.telemetry.read_bytes()
    if args.sid:  # profile.common.sid is often saved pre-activate (empty)
        profile["common"]["sid"] = args.sid
    client = EdithClient(
        profile, args.prefs, time_offset_ms=args.time_offset_ms, counter=args.counter
    )
    path, raw_query = _edith_query(args, args.endpoint)
    request = client.build(path, raw_query, telemetry, timestamp_ms=args.timestamp_ms)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "request.json").write_text(json.dumps(request, ensure_ascii=False, indent=2) + "\n")
    if args.stage == "build":
        print(json.dumps({"output": str(args.out), **request["generation"]}, indent=2))
        return 0
    result = client.send(request)
    (args.out / "response.bin").write_bytes(result.pop("body"))
    (args.out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    code = (result.get("value") or {}).get("code") if result.get("value") else None
    print(
        json.dumps(
            {"output": str(args.out), "endpoint": args.endpoint,
             **{k: result[k] for k in ("status", "ok")}, "code": code},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if result["ok"] else 1


def _homefeed(args: argparse.Namespace) -> int:
    client = HomefeedClient(
        json.loads(args.profile.read_text()),
        args.prefs,
        time_offset_ms=args.time_offset_ms,
        counter=args.counter,
    )
    request = client.build(args.telemetry.read_bytes(), timestamp_ms=args.timestamp_ms)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "request.json").write_text(json.dumps(request, ensure_ascii=False, indent=2) + "\n")
    if args.stage == "build":
        print(json.dumps({"output": str(args.out), **request["generation"]}, indent=2))
        return 0
    result = client.send(request)
    (args.out / "response.bin").write_bytes(result.pop("body"))
    (args.out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(
        json.dumps(
            {"output": str(args.out), **{k: result[k] for k in ("status", "ok", "note_count")}},
            indent=2,
        )
    )
    return 0 if result["ok"] and result["note_count"] else 1


def _activate(args: argparse.Namespace) -> int:
    identity = launch = None
    if args.identity is not None:
        # The identity is born in the register stage; here it must already exist.
        identity = Identity.load(args.identity)
        launch = identity.ensure_launch(args.identity.with_suffix(".launch.json"),
                                        new=args.new_launch)
    client = ActivateClient(
        json.loads(args.config.read_text()),
        args.prefs,
        time_offset_ms=args.time_offset_ms,
        counter=args.counter,
        exchange_private_key=launch.private if launch else None,
        session_private_key=launch.private if launch else None,
        session_random_s=launch.random_s if launch else None,
    )
    telemetry = args.telemetry.read_bytes()
    if identity is not None:
        observed = json.loads(telemetry)
        if not isinstance(observed, dict) or observed.get("x146") != client.config["common"]["gid"]:
            raise ValueError("telemetry x146 must match common.gid")
        telemetry = identity.apply(observed, launch)
    # Validate and construct before creating outputs or touching the network.
    if args.stage == "build":
        result = {"ok": False, "attempts": [{"request": client.build(telemetry)}]}
    else:
        observed = json.loads(telemetry)
        if not isinstance(observed, dict) or observed.get("x146") != client.config["common"]["gid"]:
            raise ValueError("telemetry x146 must match common.gid")
        result = None
    args.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Never overwrite an earlier exchange secret in a reused output directory.
    fd = os.open(
        args.out / "account-exchange-private.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
    )
    with os.fdopen(fd, "wb") as stream:
        stream.write(client.exchange_private_key)
    if result is None:
        result = client.fetch(telemetry)
    for index, attempt in enumerate(result["attempts"], 1):
        (args.out / f"request-{index}.json").write_text(
            json.dumps(attempt["request"], ensure_ascii=False, indent=2) + "\n"
        )
        (args.out / f"body-{index}.bin").write_bytes(attempt["request"]["body"].encode("ascii"))
        response = attempt.get("response")
        if response is not None:
            (args.out / f"response-{index}.bin").write_bytes(response.pop("body"))
            if "main_hmac" in response:
                root = ET.Element("map")
                ET.SubElement(root, "string", name="main_hmac").text = response["main_hmac"]
                ET.ElementTree(root).write(
                    args.out / f"challenge-{index}.xml", encoding="utf-8", xml_declaration=True
                )
    (args.out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    final = result["attempts"][-1].get("response", {})
    print(
        json.dumps(
            {
                "output": str(args.out),
                "stage": args.stage,
                **{
                    k: final[k]
                    for k in ("status", "ok", "code", "message", "challenge_error")
                    if k in final
                },
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0 if args.stage == "build" or result["ok"] else 1


def _shield(args: argparse.Namespace) -> int:
    print(
        shield_from_xml(
            args.prefs,
            args.message.read_bytes(),
            device_id=args.device_id,
            build=args.build,
            timestamp_ms=args.timestamp_ms,
            time_offset_ms=args.time_offset_ms,
            app_id=args.app_id,
            token=args.token,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recovered Android algorithms (standard library only)."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    homefeed = commands.add_parser("homefeed", help="build or send a newly signed homefeed request")
    homefeed.add_argument("stage", choices=("build", "send"))
    homefeed.add_argument(
        "--profile", type=Path, required=True, help="unsigned device/config inputs"
    )
    homefeed.add_argument(
        "--telemetry", type=Path, required=True, help="uncompressed device collection JSON"
    )
    homefeed.add_argument("--prefs", type=Path, required=True, help="matching device s.xml")
    homefeed.add_argument("--out", type=Path, required=True)
    homefeed.add_argument(
        "--time-offset-ms", type=int, default=0, help="server minus THIS Python host clock"
    )
    homefeed.add_argument("--counter", type=int, default=2)
    homefeed.add_argument(
        "--timestamp-ms", type=int, help="explicit wall time for offline reproducibility"
    )
    homefeed.set_defaults(run=_homefeed)

    edith = commands.add_parser(
        "edith", help="build or send a signed edith read-endpoint request"
    )
    edith.add_argument("stage", choices=("build", "send"))
    edith.add_argument(
        "--endpoint", required=True,
        choices=("search_notes", "search_videos", "search_user", "search_filter",
                 "recommend_info", "search_recommend", "queryrec_note", "hot_list",
                 "preload", "comment_list", "imagefeed", "user_info", "user_posted",
                 "note_meta"),
        help="edith endpoint; see docs/api-endpoint-inventory.md for the "
             "wire-verified anonymous-sid status of each",
    )
    edith.add_argument("--profile", type=Path, required=True,
                       help="device/config JSON with common/uniform_id/user_agent/network")
    edith.add_argument("--telemetry", type=Path, required=True,
                       help="uncompressed device collection JSON (x146 must match gid)")
    edith.add_argument("--prefs", type=Path, required=True, help="matching device s.xml")
    edith.add_argument("--sid", help="issued session sid (profile.common.sid may be empty)")
    edith.add_argument("--keyword")
    edith.add_argument("--note-id")
    edith.add_argument("--xsec-token", help="required for preload; from a list response")
    edith.add_argument("--user-id")
    edith.add_argument("--source", default="search")
    edith.add_argument("--network-bandwidth", help="xy-live-net-bandwidth value")
    edith.add_argument("--network-type", help="xy-live-net-networktype value")
    edith.add_argument("--out", type=Path, required=True)
    edith.add_argument("--time-offset-ms", type=int, default=0)
    edith.add_argument("--counter", type=int, default=2)
    edith.add_argument(
        "--timestamp-ms", type=int, help="explicit wall time for offline reproducibility"
    )
    edith.set_defaults(run=_edith)

    activate = commands.add_parser(
        "activate", help="build or send an existing-device activation POST"
    )
    activate.add_argument("stage", choices=("build", "send"))
    activate.add_argument("--config", type=Path, required=True)
    activate.add_argument("--telemetry", type=Path, required=True)
    activate.add_argument("--prefs", type=Path, required=True, help="same-device mode-4 s.xml")
    activate.add_argument(
        "--out", type=Path, required=True, help="new output directory per exchange"
    )
    activate.add_argument("--counter", type=int, default=2)
    activate.add_argument("--time-offset-ms", type=int, default=0)
    activate.add_argument(
        "--identity", type=Path,
        help="existing identity JSON (created by the register stage); pins "
             "client_public_key_base64 and the x-mini envelope k to the saved launch "
             "key and replaces telemetry x302/x185/x303 with the pinned values",
    )
    activate.add_argument(
        "--new-launch", action="store_true",
        help="rotate the launch key/x303 even if a saved launch exists",
    )
    activate.set_defaults(run=_activate)

    shield = commands.add_parser(
        "shield", help="compute shield from preferences and exact message bytes"
    )
    shield.add_argument("--prefs", type=Path, required=True)
    shield.add_argument("--message", type=Path, required=True)
    shield.add_argument("--device-id", required=True)
    shield.add_argument("--build", required=True)
    shield.add_argument("--timestamp-ms", type=int, required=True)
    shield.add_argument("--time-offset-ms", type=int, required=True)
    shield.add_argument("--app-id", type=lambda value: int(value, 0),
                        default=versions.CLIENT_APP_ID_INT)
    shield.add_argument("--token", default="main")
    shield.set_defaults(run=_shield)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.run(args)
