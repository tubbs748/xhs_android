"""Existing-device activation. Mode-4 signing only; no synthetic device enrollment."""

import base64
import copy
import json
import secrets
import time
from urllib.parse import urlencode

from .. import versions
from ..crypto.x25519 import x25519
from ..shield import get_request_message, load_hmac_key, shield
from ..shield.storage import decode_main_hmac
from ..xmini import Session, permutations, x_mini_s1, x_mini_sig
from .params import HOST, PATH, activate_fields, encode_form
from .transport import ActivateTransport

SIGNED_HEADERS = {
    "xy-business-params",
    "xy-direction",
    "xy-scene",
    "xy-live-net-bandwidth",
    "xy-live-net-networktype",
}


def interpret_response(status, body):
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        value = None
    data = value.get("data") if isinstance(value, dict) else None
    sid = data.get("session") if isinstance(data, dict) else None
    uid = data.get("userid") if isinstance(data, dict) else None
    ok = (
        status == 200
        and isinstance(value, dict)
        and value.get("success") is True
        and type(value.get("code")) is int
        and value["code"] == 0
        and isinstance(sid, str)
        and sid not in ("", "session.")
        and isinstance(uid, str)
        and bool(uid)
    )
    result = {
        "ok": bool(ok),
        "code": value.get("code") if isinstance(value, dict) else None,
        "message": value.get("msg") if isinstance(value, dict) else None,
    }
    if ok:
        result["identity"] = {
            "sid": sid if sid.startswith("session.") else "session." + sid,
            "uid": uid,
        }
    return result


class ActivateClient:
    """Explicit common/unsigned_headers/form inputs, fresh x-mini and account key pairs.

    The account exchange secret is separate from the x-mini session. Response ssk
    is retained in the raw response; it is not used as the mode-4 shield key.
    """

    def __init__(
        self,
        config,
        prefs,
        *,
        clock=time.time,
        time_offset_ms=0,
        counter=2,
        exchange_private_key=None,
        session_private_key=None,
        session_random_s=None,
    ):
        """exchange_private_key pins client_public_key_base64; session_private_key
        and session_random_s pin the x-mini envelope k/s. A native device uses its
        current launch key (libtiny .bss 0x8D68F0) for the exchange and envelope,
        and initializes the session once per launch, so all are launch-scoped."""
        if set(config) != {"common", "unsigned_headers", "user_agent", "uniform_id", "form"}:
            raise ValueError("config requires common/unsigned_headers/user_agent/uniform_id/form")
        self.config = copy.deepcopy(config)
        c = self.config["common"]
        required = {"deviceId", "did", "sid", "fid", "gid", "build", "app_id", "platform"}
        if not required <= c.keys() or any(not isinstance(v, str) for v in c.values()):
            raise ValueError(
                "common requires unencoded identity/build strings, including sid (may be empty)"
            )
        supported_builds = {b for _, b in versions.SUPPORTED_PAIRS}
        if (c["platform"], c["app_id"]) != ("android", versions.CLIENT_APP_ID) or c["build"] not in supported_builds:
            raise ValueError(f"supported build: Android {sorted(supported_builds)} / {versions.CLIENT_APP_ID}")
        if (
            not all(c[k] for k in ("deviceId", "did", "gid"))
            or not isinstance(config["uniform_id"], str)
            or not config["uniform_id"]
        ):
            raise ValueError("provide device identity, registered gid and uniform_id")
        h = self.config["unsigned_headers"]
        if (
            not isinstance(h, dict)
            or not set(h) <= SIGNED_HEADERS
            or any(not isinstance(v, str) for v in h.values())
        ):
            raise ValueError("unsigned_headers accepts only explicit signed xy-* context headers")
        if type(counter) is not int or not 0 <= counter <= 0xFFFFFFFF:
            raise ValueError("counter must be uint32")
        if config["form"].get("did_cur_value") != c["did"]:
            raise ValueError("form did_cur_value must match common.did")
        self.exchange_private_key = (
            secrets.token_bytes(32) if exchange_private_key is None else exchange_private_key
        )
        self.exchange_public_key = base64.b64encode(x25519(self.exchange_private_key)).decode(
            "ascii"
        )
        self.body = encode_form(activate_fields(self.config["form"], self.exchange_public_key))
        self.key = load_hmac_key(prefs, c["deviceId"])
        self.session = Session.create(private_key=session_private_key,
                                      random_s=session_random_s)
        self.clock, self.time_offset_ms, self.counter = clock, time_offset_ms, counter
        self.launch_id = str(int(clock()))
        self.transport = ActivateTransport()

    def build(self, telemetry, *, timestamp_ms=None, stats=None):
        observed = json.loads(telemetry) if isinstance(telemetry, bytes) else telemetry
        common = dict(self.config["common"])
        if not isinstance(observed, dict) or observed.get("x146") != common["gid"]:
            raise ValueError("telemetry x146 must match common.gid")
        if self.counter > 0xFFFFFFFF:
            raise ValueError("session counter exhausted")
        now = int(self.clock() * 1000) if timestamp_ms is None else timestamp_ms
        count = self.counter
        common.update(t=str((now + self.time_offset_ms) // 1000), launch_id=self.launch_id)
        mua = self.session.encode(
            telemetry, counter=count, uniform_id=self.config["uniform_id"], stats=stats
        )
        inputs = (b"POST", PATH.encode(), b"", self.body, mua.encode("ascii"))
        p8, p4 = permutations(now // 1000)
        h = dict(self.config["unsigned_headers"])
        h.update(
            {
                "User-Agent": self.config["user_agent"],
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept-Encoding": "gzip",
                "Content-Length": str(len(self.body)),
                "Referer": "https://app.xhs.cn/",
                "xy-common-params": urlencode(common),
                "xy-platform-info": f"platform=android&build={common['build']}&deviceId={common['deviceId']}",
                "x-legacy-did": common["deviceId"],
                "x-legacy-fid": common["fid"],
                "x-legacy-sid": common["sid"],
                "x-mini-gid": common["gid"],
                "x-mini-mua": mua,
                "x-mini-sig": x_mini_sig(*inputs),
                "x-mini-s1": x_mini_s1(
                    *inputs, counter=count, seconds=now // 1000, perm8=p8, perm4=p4
                ),
            }
        )
        h["shield"] = shield(
            self.key,
            get_request_message(PATH, "", h) + self.body,
            device_id=common["deviceId"],
            build=common["build"],
            timestamp_ms=now,
            time_offset_ms=self.time_offset_ms,
        )
        self.counter += 1
        return {
            "method": "POST",
            "host": HOST,
            "path": PATH,
            "headers": h,
            "body": self.body.decode("ascii"),
            "generation": {
                "counter": count,
                "timestamp_ms": now,
                "time_offset_ms": self.time_offset_ms,
            },
        }

    def fetch(self, telemetry, *, timeout=20):
        """At most two attempts. Preserve challenges; retry only a valid mode-4 record."""
        attempts = []
        for index in range(2):
            request = self.build(telemetry)
            response = self.transport.send(request, timeout=timeout)
            response.update(interpret_response(response["status"], response["body"]))
            attempts.append({"request": request, "response": response})
            h = {k.lower(): v for k, v in response["headers"]}
            if response["status"] != 406 or "xy-ter-str" not in h:
                break
            value = h["xy-ter-str"]
            response["main_hmac"] = value  # exact server text, including unsupported modes
            try:
                record = decode_main_hmac(value, self.config["common"]["deviceId"])
                mode = int.from_bytes(record[:4], "little")
                response["challenge_mode"] = mode
                if mode != 4:
                    raise ValueError(
                        f"unsupported shield mode {mode}; record preserved without conversion"
                    )
            except ValueError as exc:
                response["challenge_error"] = str(exc)
                break
            if index == 1:
                response["challenge_error"] = "retry limit reached"
                break
            self.key = record[16:80]
        return {"ok": attempts[-1]["response"]["ok"], "attempts": attempts}
