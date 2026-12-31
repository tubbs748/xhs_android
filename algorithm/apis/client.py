"""Session lifecycle, signing and endpoint methods for edith read surface.

The wire shape is the proven clean-cycle stage_search GET envelope (mua from a
new x-mini session with increasing counter, shield mode-4 from the s.xml key,
xy-scene "fs=1&point=-1", x_trace_page_current "explore_feed") — the same shape
that produced the 11-endpoint anonymous 200 matrix on 2026-12-02.
"""

import copy
import json
import secrets
import time
import uuid
from urllib.parse import urlencode

from ..shield import get_request_message, load_hmac_key, shield
from .. import versions
from ..xmini import Session, permutations, x_mini_s1, x_mini_sig
from . import params as P
from .transport import EdithTransport

_XY_SCENE = "fs=1&point=-1"
_PAGE = "explore_feed"


class EdithClient:
    """One new X25519 session, one shield context, and increasing request counters.

    Profile carries the registered identity only (common/uniform_id/user_agent/
    network); search-page signals (known_signal/geo) are per-call since only the
    search family sends them. Not thread-safe. Build consumes a counter even if
    sending later fails.
    """

    def __init__(self, profile: dict, prefs, *, session=None,
                 time_offset_ms=0, counter=2, clock=time.time):
        if set(profile) != {"common", "uniform_id", "user_agent", "network"}:
            raise ValueError(
                "profile requires exactly common/uniform_id/user_agent/network"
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
        if set(self.profile["network"]) != {"bandwidth", "type"}:
            raise ValueError("network requires bandwidth and type measurements")
        if type(counter) is not int or not 0 <= counter <= 0xFFFFFFFF:
            raise ValueError("counter must be uint32")
        self.clock, self.time_offset_ms, self.counter = clock, time_offset_ms, counter
        self.key = load_hmac_key(prefs, common["deviceId"])
        self.session = session if session is not None else Session.create()
        self.launch_ms = int(clock() * 1000)
        self.transport = EdithTransport()
        self.cookies = self.transport.cookies

    # ---------------------------------------------------------------- build

    def build(self, path: str, raw_query: str, telemetry: dict | bytes, *,
              stats=None, timestamp_ms=None) -> dict:
        """Signed GET envelope for one edith path (counter consumed)."""
        observed = json.loads(telemetry) if isinstance(telemetry, bytes) else telemetry
        if not isinstance(observed, dict) or not observed:
            raise ValueError("telemetry must be a nonempty collected JSON object")
        gid = self.profile["common"]["gid"]
        if observed.get("x146") != gid:
            raise ValueError("telemetry x146 must match the registered gid in common")
        if self.counter > 0xFFFFFFFF:
            raise ValueError("session counter exhausted; initialize a new client")
        device_id = self.profile["common"]["deviceId"]
        sid = self.profile["common"]["sid"]
        now = int(self.clock() * 1000) if timestamp_ms is None else timestamp_ms
        now_s = now // 1000
        counter = self.counter
        mua = self.session.encode(
            telemetry, counter=counter, uniform_id=self.profile["uniform_id"], stats=stats
        )
        mua_b = mua.encode("ascii")
        perm8, perm4 = permutations(now_s)
        common = {**self.profile["common"], "sid": sid,
                  "launch_id": str(self.launch_ms // 1000), "t": str(now_s),
                  "x_trace_page_current": _PAGE}
        inputs = (b"GET", path.encode(), raw_query.encode(), b"", mua_b)
        headers = {
            "User-Agent": self.profile["user_agent"],
            "Accept-Encoding": "gzip",
            "Referer": "https://app.xhs.cn/",
            "X-B3-TraceId": secrets.token_hex(8),
            "x-xray-traceid": secrets.token_hex(16),
            "xy-direction": "14",
            "xy-business-params": "preferred_content_language=zh_cn",
            "xy-scene": _XY_SCENE,
            "xy-live-net-bandwidth": self.profile["network"]["bandwidth"],
            "xy-live-net-networktype": self.profile["network"]["type"],
            "xy-platform-info": f"platform=android&build={self.profile['common']['build']}"
                                f"&deviceId={device_id}",
            "xy-common-params": urlencode(common),
            "x-legacy-did": device_id,
            "x-legacy-sid": sid,
            "x-legacy-fid": self.profile["common"]["fid"],
            "x-mini-gid": gid,
            "x-mini-mua": mua,
            "x-mini-sig": x_mini_sig(*inputs),
            "x-mini-s1": x_mini_s1(
                *inputs, counter=counter, seconds=now_s, perm8=perm8, perm4=perm4
            ),
        }
        headers["shield"] = shield(
            self.key,
            get_request_message(path, raw_query, headers),
            build=self.profile["common"]["build"],
            device_id=device_id,
            timestamp_ms=now,
            time_offset_ms=self.time_offset_ms,
        )
        self.counter += 1
        return {
            "method": "GET",
            "host": P.HOST,
            "path": path,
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

    def send(self, request: dict, *, timeout=25) -> dict:
        """Send a prepared request through this client's cookie-aware transport."""
        return self.transport.send(request, timeout=timeout)

    def fetch(self, path: str, raw_query: str, telemetry: dict | bytes, *,
              stats=None) -> dict:
        return self.send(self.build(path, raw_query, telemetry, stats=stats))

    # ------------------------------------------------- endpoint conveniences
    #
    # Each method builds+ sends one endpoint. telemetry is the collected
    # x-mini payload dict; known_signal/geo only go on search-family queries,
    # matching the app's producers. See params.py for the wire-verified
    # per-endpoint status of each path.

    def search_notes(self, keyword: str, telemetry, *, geo=P.GEO_PLAIN,
                     known_signal_str=None, page="1", page_size="20",
                     sort="general", search_id=None, session_id=None) -> dict:
        ks = known_signal_str or P.known_signal(int(self.clock() * 1000))
        return self.fetch(P.PATH_SEARCH_NOTES,
                          P.search_notes_query(keyword, known_signal_str=ks,
                                               geo=geo, page=page,
                                               page_size=page_size, sort=sort,
                                               search_id=search_id,
                                               session_id=session_id),
                          telemetry)

    def search_videos(self, keyword: str, telemetry, *, geo=P.GEO_PLAIN,
                      known_signal_str=None) -> dict:
        ks = known_signal_str or P.known_signal(int(self.clock() * 1000))
        return self.fetch(P.PATH_SEARCH_VIDEOS,
                          P.search_videos_query(keyword, geo=geo, known_signal_str=ks),
                          telemetry)

    def search_user(self, keyword: str, telemetry, *, page="1", page_size="20") -> dict:
        return self.fetch(P.PATH_SEARCH_USER,
                          P.search_user_query(keyword, page=page, page_size=page_size),
                          telemetry)

    def search_filter(self, telemetry, *, geo=P.GEO_PLAIN) -> dict:
        return self.fetch(P.PATH_SEARCH_FILTER, P.search_filter_query(geo=geo), telemetry)

    def recommend_info(self, keyword: str, telemetry, *, geo=P.GEO_PLAIN) -> dict:
        return self.fetch(P.PATH_RECOMMEND_INFO,
                          P.recommend_info_query(keyword, geo=geo), telemetry)

    def search_recommend(self, keyword: str, note_id: str, telemetry, *,
                         geo=P.GEO_PLAIN) -> dict:
        return self.fetch(P.PATH_SEARCH_RECOMMEND,
                          P.search_recommend_query(keyword, note_id, geo=geo), telemetry)

    def queryrec_note(self, keyword: str, note_id: str, telemetry) -> dict:
        return self.fetch(P.PATH_QUERYREC_NOTE,
                          P.queryrec_note_query(keyword, note_id), telemetry)

    def hot_list(self, telemetry) -> dict:
        return self.fetch(P.PATH_HOT_LIST, "", telemetry)

    def preload(self, note_id: str, xsec_token: str, telemetry, *,
                source="search") -> dict:
        return self.fetch(P.PATH_PRELOAD,
                          P.preload_query(note_id, xsec_token, source=source), telemetry)

    def comment_list(self, note_id: str, telemetry, *, num=20, source="search") -> dict:
        return self.fetch(P.PATH_COMMENT_LIST,
                          P.comment_list_query(note_id, num=num, source=source), telemetry)

    def imagefeed(self, note_id: str, telemetry, *, num=6, source="search") -> dict:
        return self.fetch(P.PATH_IMAGEFEED,
                          P.imagefeed_query(note_id, num=num, source=source), telemetry)

    def user_info(self, user_id: str, telemetry) -> dict:
        return self.fetch(P.PATH_USER_INFO, P.user_info_query(user_id), telemetry)

    def user_posted(self, user_id: str, telemetry, *, num=10, source="search") -> dict:
        return self.fetch(P.PATH_USER_POSTED,
                          P.user_posted_query(user_id, num=num, source=source), telemetry)

    def note_meta(self, note_id: str, telemetry) -> dict:
        return self.fetch(P.note_meta_path(note_id), "", telemetry)

    # ------------------------------------------------------------- helpers

    @staticmethod
    def harvest(value: dict) -> dict:
        """note_id/xsec_token/user_id of the first usable search item."""
        return P.harvest_search(value)
