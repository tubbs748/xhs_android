"""Session lifecycle and signing orchestration for the analyzed homefeed build."""

import copy
import json
import secrets
import time
import uuid
from urllib.parse import urlencode

from .. import versions
from ..shield import get_request_message, load_hmac_key, shield
from ..xmini import Session, permutations, x_mini_s1, x_mini_sig
from .params import HOST, PATH, homefeed_query
from .transport import HomefeedTransport


class HomefeedClient:
    """One new X25519 session, one shield context, and increasing request counters.

    Profile common parameters are unescaped values. Telemetry is supplied for
    each build; opaque device proof fields are not fabricated or time-shifted.
    Not thread-safe. Build consumes a counter even if sending later fails.
    """

    def __init__(self, profile: dict, prefs, *, time_offset_ms=0, counter=2, clock=time.time):
        if set(profile) != {"common", "uniform_id", "user_agent", "known_signal", "network"}:
            raise ValueError(
                "profile requires exactly common/uniform_id/user_agent/known_signal/network"
            )
        self.profile = copy.deepcopy(profile)
        common = self.profile["common"]
        required = {"deviceId", "did", "sid", "fid", "gid", "build", "app_id", "platform"}
        if not required <= common.keys() or any(not isinstance(v, str) for v in common.values()):
            raise ValueError(
                "common requires device identity, build and app_id as unescaped strings"
            )
        supported_builds = {b for _, b in versions.SUPPORTED_PAIRS}
        if (
            common["platform"] != "android"
            or common["build"] not in supported_builds
            or common["app_id"] != versions.CLIENT_APP_ID
        ):
            raise ValueError("this implementation is verified for Android builds "
                             f"{sorted(supported_builds)} / {versions.CLIENT_APP_ID}")
        if not common["gid"] or not self.profile["uniform_id"]:
            raise ValueError("gid and uniform_id must come from device registration/cache")
        if not isinstance(self.profile["known_signal"], dict):
            raise ValueError("known_signal must contain collected device signals")
        if set(self.profile["network"]) != {"bandwidth", "type"}:
            raise ValueError("network requires bandwidth and type measurements")
        if type(counter) is not int or not 0 <= counter <= 0xFFFFFFFF:
            raise ValueError("counter must be uint32")
        self.clock, self.time_offset_ms, self.counter = clock, time_offset_ms, counter
        self.key = load_hmac_key(prefs, common["deviceId"])
        self.session = Session.create()
        self.launch_ms = int(clock() * 1000)
        self.session_id = uuid.uuid4().hex + "-000"
        self.previous = {"req_id": "", "req_ts": self.launch_ms, "dwell_dur": 0, "notes": ""}
        self.transport = HomefeedTransport()
        self.cookies = self.transport.cookies

    def build(self, telemetry: dict | bytes, *, query=None, timestamp_ms=None, stats=None) -> dict:
        observed = json.loads(telemetry) if isinstance(telemetry, bytes) else telemetry
        if not isinstance(observed, dict) or not observed:
            raise ValueError("telemetry must be a nonempty collected JSON object")
        if observed.get("x146") != self.profile["common"]["gid"]:
            raise ValueError("telemetry x146 must match the registered gid in common")
        if self.counter > 0xFFFFFFFF:
            raise ValueError("session counter exhausted; initialize a new client")
        now = int(self.clock() * 1000) if timestamp_ms is None else timestamp_ms
        counter = self.counter
        common = dict(self.profile["common"])
        common.update(
            launch_id=str(self.launch_ms // 1000),
            t=str((now + self.time_offset_ms) // 1000),
            x_trace_page_current="explore_feed",
        )
        raw_query = homefeed_query(
            self.profile["known_signal"],
            session_id=self.session_id,
            previous=self.previous,
            overrides=query,
        )
        mua = self.session.encode(
            telemetry, counter=counter, uniform_id=self.profile["uniform_id"], stats=stats
        )
        inputs = (b"GET", PATH.encode(), raw_query.encode(), b"", mua.encode("ascii"))
        perm8, perm4 = permutations(now // 1000)
        headers = {
            "xy-direction": "14",
            "xy-business-params": "preferred_content_language=zh_cn",
            "X-B3-TraceId": secrets.token_hex(8),
            "x-xray-traceid": secrets.token_hex(16),
            "xy-scene": "fs=0&point=601",
            "xy-live-net-bandwidth": self.profile["network"]["bandwidth"],
            "xy-live-net-networktype": self.profile["network"]["type"],
            "x-legacy-did": common["deviceId"],
            "x-legacy-fid": common["fid"],
            "x-legacy-sid": common["sid"],
            "x-mini-gid": common["gid"],
            "x-mini-mua": mua,
            "x-mini-sig": x_mini_sig(*inputs),
            "x-mini-s1": x_mini_s1(
                *inputs, counter=counter, seconds=now // 1000, perm8=perm8, perm4=perm4
            ),
            "xy-common-params": urlencode(common),
            "User-Agent": self.profile["user_agent"],
            "Referer": "https://app.xhs.cn/",
            "xy-platform-info": f"platform=android&build={common['build']}&deviceId={common['deviceId']}",
        }
        headers["shield"] = shield(
            self.key,
            get_request_message(PATH, raw_query, headers),
            build=common["build"],
            device_id=common["deviceId"],
            timestamp_ms=now,
            time_offset_ms=self.time_offset_ms,
        )
        self.counter += 1
        self.previous = {
            "req_id": headers["X-B3-TraceId"],
            "req_ts": now,
            "dwell_dur": 0,
            "notes": "",
        }
        return {
            "method": "GET",
            "host": HOST,
            "path": PATH,
            "raw_query": raw_query,
            "headers": headers,
            "generation": {
                "mua": "new-session-encoding",
                "signatures": "computed",
                "counter": counter,
                "timestamp_ms": now,
                "time_offset_ms": self.time_offset_ms,
            },
        }

    def send(self, request: dict, *, timeout=20) -> dict:
        """Send a prepared request through this client's cookie-aware transport."""
        return self.transport.send(request, timeout=timeout)

    def fetch(self, telemetry: dict | bytes, *, query=None) -> dict:
        return self.send(self.build(telemetry, query=query))
