"""Homefeed endpoint and parameter serialization; no I/O or signing."""

import base64
import copy
import json
import uuid
from urllib.parse import quote, urlencode

HOST = "rec.xiaohongshu.com"
PATH = "/api/sns/v6/homefeed"


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def homefeed_query(signal: dict, *, session_id: str, previous: dict, overrides=None) -> str:
    """Serialize request state and supplied device signals; preserve empty values."""
    signal = copy.deepcopy(signal)
    signal["session_id"] = session_id
    signal["req_interval_info"] = dict(previous)
    geo = base64.encodebytes(b'{"latitude":0.000000,"longitude":0.000000}').decode("ascii")
    params = dict(
        oid="homefeed_recommend",
        cursor_score="",
        geo=geo,
        trace_id=str(uuid.uuid4()),
        note_index="0",
        real_note_index="0",
        refresh_type="1",
        last_refresh_type="3",
        client_volume="0.00",
        known_signal=compact(signal),
        unread_begin_note_id="",
        unread_end_note_id="",
        unread_note_count="0",
        preview_ad="",
        preview_type="",
        loaded_ad=compact(
            {
                "ad_extra_info": compact({"last_impression_ad_id": "0", "loaded_ad_count": "0"}),
                "ads_id_list": [],
                "loaded_ad_pos_list": [],
                "loaded_ad_real_pos_list": [],
            }
        ),
        home_ads_id="",
        feed_oaid="",
        user_action="0",
        personalization="1",
        is_break_down="0",
        orientation="portrait",
        last_card_position="-1",
        last_live_position="-1",
        last_live_id="",
        enable_live_shooting="false",
        enable_location_permission="false",
    )
    if overrides:
        unknown = set(overrides) - params.keys()
        if unknown or any(not isinstance(v, str) for v in overrides.values()):
            raise ValueError("query overrides must be known parameter names with string values")
        params.update(overrides)
    return urlencode(params, quote_via=quote, safe="")
