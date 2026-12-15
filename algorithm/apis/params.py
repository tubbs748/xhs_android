"""edith read-endpoint paths and query builders (single-encoded raw queries).

Wire-verified against a fresh activate-issued anonymous sid on 2026-12-02
(8+6 probes, evidence under artifacts/emu_out/gid/forge/experiment-clean-cycle-2/guest-probe/).
Endpoint status for that sid grade:

  guest-ok (code 0)   search/notes, search/videos, hot_list, detailfeed/preload,
                      note/imagefeed, user/info, note/user/posted,
                      search/notes/recommend_info, search/recommend,
                      search/queryrec/note
  gateway wall (460)  search/user, search/filter  (real-login session required)
  business wall (200/-100 "请登录账号")  note/comment/list
  no route (404)      note/{note_id}/meta

Query strings are built with urlencode only; values passed in must be raw
(pre-encoded values would be double-encoded and rejected, e.g. preload data).
"""

import json
import random
import secrets
import string
import uuid
from urllib.parse import urlencode

HOST = "edith.xiaohongshu.com"

PATH_SEARCH_NOTES = "/api/sns/v10/search/notes"
PATH_SEARCH_VIDEOS = "/api/sns/v10/search/videos"
PATH_SEARCH_USER = "/api/sns/v3/search/user"
PATH_SEARCH_FILTER = "/api/sns/v2/search/filter"
PATH_SEARCH_RECOMMEND = "/api/sns/v4/search/recommend"
PATH_RECOMMEND_INFO = "/api/sns/v4/search/notes/recommend_info"
PATH_QUERYREC_NOTE = "/api/sns/v1/search/queryrec/note"
PATH_HOT_LIST = "/api/sns/v1/search/hot_list"
PATH_PRELOAD = "/api/sns/v1/note/detailfeed/preload"
PATH_COMMENT_LIST = "/api/sns/v5/note/comment/list"
PATH_IMAGEFEED = "/api/sns/v1/note/imagefeed"
PATH_USER_INFO = "/api/sns/v3/user/info"
PATH_USER_POSTED = "/api/sns/v4/note/user/posted"

# base64({"latitude":0.000000,"longitude":0.000000}) — synthetic zero location
# as captured from the reference device session.
GEO_PLAIN = "eyJsYXRpdHVkZSI6MC4wMDAwMDAsImxvbmdpdHVkZSI6MC4wMDAwMDB9\n"


def known_signal(now_ms: int) -> str:
    """Compact JSON of page/device state observed before feed-style requests."""
    sig = {
        "session_id": f"{uuid.uuid4().hex}-000",
        "hp_con": 0, "hp_type": 0, "m_active": 0,
        "device_level": 4, "device_model": "Pixel 4", "nqe_level": 6,
        "brightness": 27, "battery": 98, "power_save_mode": False,
        "notification_enable": True, "volume": 0.0,
        "i18n": {"region": "CN", "timezone": "Asia/Shanghai"},
        "req_interval_info": {
            "req_id": "".join(secrets.choice(string.ascii_lowercase + string.digits)
                              for _ in range(22)),
            "req_ts": now_ms - random.randint(3000, 9000),
            "dwell_dur": 0, "notes": ""},
        "s_code": 1, "i28d": 1, "fin": 0, "fcn": 0, "fvin": 0, "fvcn": 0, "scnt": 0,
        "h_status": {"h_ac": "S", "con": 1.0,
                     "time_away_from_now": random.randint(1, 600),
                     "trigger": "force_request"},
        "ug_user": {"diff_act_time": 0, "first_mf_time": 0, "last_act_time": 0,
                    "reg_time": 0, "user_types": []},
        "ug_device": {"device_types": [201],
                      "last_act_time": (now_ms // 86400000) * 86400000, "reg_time": 0},
    }
    return json.dumps(sig, separators=(",", ":"), ensure_ascii=False)


def search_notes_query(keyword: str, *, known_signal_str: str, geo: str = GEO_PLAIN,
                       page: str = "1", page_size: str = "20", sort: str = "general",
                       search_id: str | None = None,
                       session_id: str | None = None) -> str:
    """v10/search/notes; param set/order from the app's search request builder.

    One query session (one search_id/session_id) spans all its pages, as in the
    app's pager; pass the same pair across page calls to keep that shape.
    """
    q = [
        ("keyword", keyword), ("filters", ""), ("sort", sort),
        ("page", page), ("page_size", page_size), ("source", ""),
        ("search_id", search_id or uuid.uuid4().hex),
        ("session_id", session_id or f"{uuid.uuid4().hex}-000"),
        ("api_extra", ""), ("page_pos", "0"), ("ext_params", ""),
        ("pin_note_id", ""), ("allow_rewrite", "0"), ("geo", geo),
        ("loaded_ad", ""), ("query_extra_info", ""), ("rec_extra_params", ""),
        ("scene", ""), ("is_optimize", "0"), ("location_permission", "0"),
        ("device_level", "4"), ("refresh_type", "1"), ("exp_infos", ""),
        ("feed_oaid", ""), ("known_signal", known_signal_str), ("ai_mode", "0"),
        ("search_tab", ""),
    ]
    return urlencode(q)


def search_videos_query(keyword: str, *, geo: str = GEO_PLAIN,
                        known_signal_str: str | None = None) -> str:
    q = [
        ("keyword", keyword), ("search_id", uuid.uuid4().hex),
        ("session_id", f"{uuid.uuid4().hex}-000"), ("tab_id", ""), ("scene", ""),
        ("load_type", ""), ("geo", geo), ("location_permission", "0"),
        ("source", ""), ("ext_params", ""), ("sort", "general"),
        ("filters", ""), ("cursor", "0"),
    ]
    if known_signal_str:
        q.append(("known_signal", known_signal_str))
    return urlencode(q)


def search_user_query(keyword: str, *, page: str = "1", page_size: str = "20") -> str:
    """Gateway-walled (HTTP 460) for guest sids; kept for logged-in reuse."""
    return urlencode([
        ("keyword", keyword), ("page", page), ("page_size", page_size),
        ("search_id", uuid.uuid4().hex), ("source", ""), ("filters", ""),
        ("api_extra", ""), ("exp_infos", ""), ("ext_params", "")])


def search_filter_query(*, geo: str = GEO_PLAIN) -> str:
    """Gateway-walled (HTTP 460) for guest sids; kept for logged-in reuse."""
    return urlencode([
        ("word_request_id", uuid.uuid4().hex), ("search_id", uuid.uuid4().hex),
        ("tab_id", ""), ("geo", geo), ("location_permission", "0"),
        ("filters", ""), ("source", ""), ("api_extra", ""), ("ext_params", "")])


def recommend_info_query(keyword: str, *, geo: str = GEO_PLAIN) -> str:
    return urlencode([
        ("keyword", keyword), ("search_id", uuid.uuid4().hex), ("source", ""),
        ("geo", geo), ("api_extra", ""), ("recommend_info_extra", ""),
        ("preview_ad", ""), ("exp_infos", ""), ("ext_params", "")])


def search_recommend_query(keyword: str, note_id: str, *, geo: str = GEO_PLAIN) -> str:
    return urlencode([
        ("keyword", keyword), ("source", ""), ("ai_mode", "0"),
        ("word_request_id", uuid.uuid4().hex), ("geo", geo),
        ("note_id", note_id), ("note_source", ""), ("exp_infos", ""),
        ("guide_item_id", ""), ("ext_params", "")])


def queryrec_note_query(keyword: str, note_id: str) -> str:
    return urlencode([
        ("type", ""), ("query", keyword), ("note_id", note_id),
        ("search_id", uuid.uuid4().hex), ("source_from", ""),
        ("entire_source_info", ""), ("dwell_time", "0"), ("last_query_time", "0"),
        ("position", "0"), ("last_position", "0"), ("last_related_pos", "0")])


def preload_query(note_id: str, xsec_token: str, *, source: str = "search") -> str:
    """detailfeed/preload: data is a JSON *string* param; urlencode encodes it
    exactly once here. xsec_token must come from a list-response item."""
    data = json.dumps(
        [{"id": note_id, "type": "normal", "ext": "",
          "xsec_token": xsec_token, "biz_ext_json": None}],
        separators=(",", ":"))
    return urlencode([("source", source), ("data", data), ("ext", "")])


def comment_list_query(note_id: str, *, num: int = 20, source: str = "search") -> str:
    return urlencode([
        ("note_id", note_id), ("start", ""), ("num", str(num)),
        ("show_priority_sub_comments", "0"), ("source", source),
        ("top_comment_id", ""), ("top_comment_id_v2", ""),
        ("exclude_comment_ids", ""), ("force_master", "false")])


def imagefeed_query(note_id: str, *, num: int = 6, source: str = "search") -> str:
    return urlencode([
        ("note_id", note_id), ("page", "1"), ("num", str(num)),
        ("has_ads_tag", "false"), ("fetch_mode", "1"), ("source", source),
        ("source_scene", ""), ("from_rec_local", "false"),
        ("extra_params", ""), ("biz_ext_json", "")])


def user_info_query(user_id: str) -> str:
    return urlencode([("user_id", user_id), ("profile_page_head_exp", "")])


def user_posted_query(user_id: str, *, num: int = 10, source: str = "search") -> str:
    return urlencode([
        ("user_id", user_id), ("sub_tag_id", ""), ("cursor", ""),
        ("num", str(num)), ("use_cursor", "false"), ("pin_note_id", ""),
        ("pin_note_ids", ""), ("source", source), ("just_viewed_note_id", ""),
        ("privacy_type", ""), ("empty_state_mode", ""), ("page_strategy", "0")])


def note_meta_path(note_id: str) -> str:
    """404 no-route on 9.54.0 servers; kept for completeness."""
    return f"/api/sns/v1/note/{note_id}/meta"


def harvest_search(value: dict) -> dict:
    """First search item that carries id + xsec_token (the detail-page inputs).

    Handles both observed shapes: items[].model_type=="note" with nested
    note, and items[].note_list flattening.
    """
    flat = []
    for item in (value.get("data") or {}).get("items") or []:
        if not isinstance(item, dict):
            continue
        if item.get("model_type") == "note" and isinstance(item.get("note"), dict):
            flat.append(item["note"])
        flat.extend(n for n in (item.get("note_list") or []))
    for note in flat:
        if note.get("id") and note.get("xsec_token"):
            user = note.get("user") or (note.get("note_card") or {}).get("user") or {}
            return {"note_id": note["id"], "xsec_token": note["xsec_token"],
                    "user_id": str(user.get("userid") or "")}
    return {}
