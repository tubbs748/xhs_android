"""Command-line I/O for the algorithm package; computation lives in subpackages."""

import argparse
import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path

from .activate import ActivateClient
from .homefeed import HomefeedClient
from .shield import shield_from_xml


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
    client = ActivateClient(
        json.loads(args.config.read_text()),
        args.prefs,
        time_offset_ms=args.time_offset_ms,
        counter=args.counter,
    )
    telemetry = args.telemetry.read_bytes()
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
    shield.add_argument("--app-id", type=lambda value: int(value, 0), default=0xECFAAF01)
    shield.add_argument("--token", default="main")
    shield.set_defaults(run=_shield)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.run(args)
