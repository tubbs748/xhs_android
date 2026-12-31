#!/usr/bin/env python3
"""Fresh anonymous identity end-to-end: cold_start bootstrap -> register ->
profile -> activate; writes an activate config for the edith search clients.

Sequence and wire shapes follow docs/x303-generator.md §8 (D3/D3b), the AS
cluster request construction follows docs/x-mini-gid-layers.md (standalone
client: x-mini-* + xy-common-params, no libxyass shield) and the documented
Pixel 4 sample payloads in gid-register-input.md / x-mini-mua-layers.md.
Device measurement fields are synthetic sample-shaped values from
algorithm.identity (server verified tolerant of synthetic content, D3).

Usage:
  python3 tools/anonymous_session.py --out-dir run/<ts>/
Outputs: config.json (edith profile + paths), s.xml (mode-4 prefs),
session.log (human trace), report.json (per-step status).
Exit 0 only when activate issued sid+uid.
"""

import argparse
import base64
import gzip
import http.client
import json
import secrets
import struct
import sys
import time
import urllib.parse
import uuid
from http.cookiejar import CookieJar
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from algorithm.activate import ActivateClient
from algorithm.activate.params import FIELDS
from algorithm import versions
from algorithm.crypto.x25519 import x25519
from algorithm.identity import Identity
from algorithm.shield import encode_payload, get_request_message, shield
from algorithm.shield.storage import decode_main_hmac
from algorithm.xmini import permutations, x_mini_s1, x_mini_sig
from algorithm.xmini.gid import encode_register_session
from algorithm.xmini.mua import encode_mua

EDITH_HOST = "edith.xiaohongshu.com"
AS_HOST = "as.xiaohongshu.com"
PATH_COLD_START = "/api/sns/v1/system/cold_start_config"
PATH_REGISTER = "/api/v1/register/android"
PATH_PROFILE = "/api/v1/profile/android"

BUILD = versions.CLIENT_BUILD
APP_ID = versions.CLIENT_APP_ID
VERSION_NAME = versions.CLIENT_VERSION_NAME
JAR = CookieJar()  # one cookie jar across the whole launch, as in the app
# Pixel 4 (flame) template from the documented real captures; one consistent
# device series across register/profile/mua/UA (x303-generator.md §8 D3b).
DEVICE = {
    "brand": "google", "model": "Pixel 4", "name": "flame",
    "abi_list": "arm64-v8a,armeabi-v7a,armeabi", "cpu_abi": "arm64-v8a",
    "soc": "msmnile", "kernel": "4.14.276-g8ae7b4ca8564-ab8715030",
    "kernel_build": "#1 SMP PREEMPT Mon Jun 13 10:05:49 UTC 2022",
    "baseband": "g8150-00123-220708-B-8810441", "android": "13", "api": 33,
    "build_id": "TP1A.220624.014", "fingerprint":
        "google/flame/flame:13/TP1A.220624.014/8819323:user/release-keys",
    "build_type": "release-keys", "build_user": "user", "build_host":
        "abfarm-release-rbe-64-00043", "incremental": "8819323",
    "screen": "1080,2280,440", "channel": "BaiDu",
    "x128": ("config: b+zh+Hans+CN,en-rUS-ldltr-sw392dp-w392dp-h774dp-normal-"
             "long-notround-widecg-highdr-port-notnight-440dpi-finger-"
             "keysexposed-nokeys-navhidden-nonav-2214x1080-v33\n"
             "abi: arm64-v8a,armeabi-v7a,armeabi\n"),
    "ua_dalvik": ("Dalvik/2.1.0 (Linux; U; Android 13; Pixel 4 "
                  "Build/TP1A.220624.014)"),
    "apk_path": ("/data/app/~~NhIAoTjnn_f5yEI4DskJDA==/com.xingin.xhs-"
                 "u_3cKoxPJtnHXIViM4DLeg==/base.apk"),
}
USER_AGENT = ("Mozilla/5.0 (Linux; U; Android 13; Pixel 4 Build/TP1A.220624.014) "
              f"App/{VERSION_NAME} com.xingin.xhs")
NETWORK = {"bandwidth": "4625092.0",
           "type": "MiddleSpeed-LowLatency-LowLoss-HighStable"}
X97 = ('{"d1":"130|131|420|421","d11":"7|8|9","d12":"","d13":"","d18":"1",'
       '"d19":"1","d4":"","d6":"","d9":"","s1":"0|0|1|1|0|0|0",'
       '"s10":"0|*|0|*|*","s11":"*|0|1","s2":"1|*|0","s3":"*|0|0|0|0|0|0",'
       '"s4":"*|*|*|*","s5":"0|*|*|*|0|0|0|0|0|*|0|0",'
       '"s6":"*|0|0|*|0|0|0|0|0|*|0|0","s7":"0|0|0|0","s8":"0|0|0|0|0|0|0",'
       '"s9":"*|0|0|0"}')


def http_send(method, host, path_query, headers, body=b"", timeout=25):
    """HTTPS send through the shared launch cookie jar (app-like continuity)."""
    from urllib.request import Request
    req = Request(f"https://{host}{path_query}", method=method)
    JAR.add_cookie_header(req)
    headers = {**headers, **dict(req.header_items())}
    headers.setdefault("Accept-Encoding", "gzip")
    conn = http.client.HTTPSConnection(host, timeout=timeout)
    try:
        conn.request(method, path_query, body=body or None, headers=headers)
        response = conn.getresponse()
        raw = response.read()
        JAR.extract_cookies(response, req)
        if response.getheader("Content-Encoding", "").lower() == "gzip":
            raw = gzip.decompress(raw)
        return {"status": response.status,
                "headers": response.getheaders(),
                "body": raw}
    finally:
        conn.close()


def shield_mode0(*, build, device_id, timestamp_ms, time_offset_ms=0):
    """Fresh-install shield: mode 0, control 5, 16-byte zero digest
    (shield-initialization.md diff table)."""
    def lp(value):
        raw = value.encode("utf-8")
        return bytes([len(raw)]) + raw
    payload = (
        struct.pack("<IBB", 0xECFAAF01, 0, 5)
        + lp(build) + lp(device_id) + b"\x10" + bytes(16)
        + b"\x07\x08" + struct.pack("<q", timestamp_ms)
        + b"\x08\x08" + struct.pack("<q", time_offset_ms)
    )
    return encode_payload(payload)


def common_params(*, device_uuid, did, sid, gid, launch_id, now_s):
    """35-key xy-common-params (mud/e.java), unescaped; urlencode at the edge."""
    return {
        "platform": "android", "versionName": VERSION_NAME,
        "channel": DEVICE["channel"], "origin_channel": DEVICE["channel"],
        "lang": "zh-CN", "deviceId": device_uuid, "fid": "",
        "project_id": "ecfaaf01", "app_id": APP_ID, "build": BUILD,
        "sid": sid, "t": str(now_s), "uis": "", "identifier_flag": "0",
        "x_trace_page_current": "", "tz": "Asia/Shanghai",
        "launch_id": launch_id, "teenager": "0", "cpu_name": "Kryo 485",
        "device_model": DEVICE["model"], "gid": gid, "overseas_channel": "",
        "folder_type": "", "dlang": "zh-CN", "did": did, "holder_ctry": "cn",
        "active_ctry": "cn", "data_ctry": "cn", "auto_trans": "0",
        "mlanguage": "0", "SUE": device_uuid, "device_level": "4",
        "cpu_abi": DEVICE["cpu_abi"], "nqe_score": "", "id_token": "",
    }


def mua_payload(identity, launch, *, gid, boot_ms, now_ms):
    """96-field x-mini-mua B segment: documented template + pinned identity."""
    p = identity.profile
    return identity.apply({
        "x0": "com.xingin.xhs", "x1": VERSION_NAME, "x2": int(BUILD),
        "x3": now_ms - 86400000 * 30, "x4": boot_ms - 60000,
        "x5": DEVICE["channel"], "x6": boot_ms - 400000, "x7": DEVICE["soc"],
        "x8": 1657588961000, "x9": DEVICE["build_id"],
        "x10": DEVICE["fingerprint"], "x11": DEVICE["build_host"],
        "x12": DEVICE["build_id"], "x13": DEVICE["build_type"],
        "x14": DEVICE["build_user"], "x15": DEVICE["incremental"],
        "x16": DEVICE["android"], "x17": DEVICE["api"], "x18": "2022-08-05",
        "x19": DEVICE["name"], "x20": DEVICE["brand"],
        "x21": DEVICE["abi_list"], "x22": DEVICE["name"], "x23": "Google",
        "x24": DEVICE["model"], "x25": DEVICE["name"], "x26": "aarch64",
        "x27": DEVICE["kernel"], "x28": DEVICE["kernel_build"],
        "x29": DEVICE["baseband"], "x30": DEVICE["screen"],
        "x31": 71, "x32": 1, "x33": 2, "x34": 100, "x35": 95, "x36": 1,
        "x37": 0, "x38": 1, "x40": 1, "x41": "", "x42": "", "x43": "wifi",
        "x44": now_ms, "x45": 871, "x70": 269, "x72": boot_ms - 900000,
        "x73": boot_ms - 3600000, "x78": 10317, "x79": 5685, "x80": 1077,
        "x87": boot_ms - 600000, "x92": 36, "x93": 3, "x97": X97,
        "x98": "30", "x99": str(secrets.randbelow(1 << 26)), "x120": "0",
        "x131": "0", "x146": gid, "x185": identity.x185, "x186": boot_ms,
        "x187": boot_ms - 2000, "x194": "1", "x202": "1", "x203": "1",
        "x206": 0, "x207": 0, "x231": p["x231"], "x232": p["x232"],
        "x234": {"1": boot_ms - 5000, "2": boot_ms - 6000,
                 "3": boot_ms - 7000},
        "x235": 1091000, "x236": p["x236"], "x237": p["x237"], "x238": "cn",
        "x242": [], "x243": boot_ms - 30000,
        "x247": {"0": 14.285714285714286, "1": 0.0, "2": 0.0, "3": 0.0,
                 "4": 14.285714285714286, "5": 0.0},
        "x258": 4, "x259": 1, "x260": now_ms, "x261": 1, "x263": 0,
        "x264": 0, "x267": 1, "x269": 1230768000000, "x272": 0,
        "x289": now_ms + 400, "x290": 0, "x293": 6297794, "x296": "",
        "x301": "ABSENT", "x302": identity.x302, "x303": launch.x303,
        "x304": 2, "x305": -3,
    }, launch)


def mua_header(session, *, counter, uniform_id, payload):
    """x-mini-mua with native empty-field semantics (u omitted when empty)."""
    return encode_mua(
        {"a": APP_ID, "c": counter, "k": session.public_key.hex(), "p": "a",
         "s": session.random_s.hex(),
         **({"u": uniform_id} if uniform_id else {}), "v": versions.TINY_SDK_VERSION},
        payload, session.shared_secret[:16], session.shared_secret[16:])


def mini_headers(*, method, path, raw_query, body, mua_value, gid, now_ms,
                 counter):
    """x-mini signature headers for AS-cluster POSTs (libtiny y1.a path)."""
    mua_b = mua_value.encode("ascii")
    inputs = (method.encode(), path.encode(), raw_query.encode(), body, mua_b)
    perm8, perm4 = permutations(now_ms // 1000)
    return {
        "x-mini-gid": gid,
        "x-mini-mua": mua_value,
        "x-mini-sig": x_mini_sig(*inputs),
        "x-mini-s1": x_mini_s1(*inputs, counter=counter,
                               seconds=now_ms // 1000, perm8=perm8, perm4=perm4),
    }


def as_envelope_post(*, session, path, envelope, common, gid, uniform_id,
                     boot_ms, counter):
    """AS-cluster standalone-client POST: json envelope, xy-common-params +
    x-mini four, no shield (x-mini-gid-layers.md §register 是否使用 shield)."""
    body = json.dumps(envelope, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    now_ms = int(time.time() * 1000)
    mua_value = mua_header(session, counter=counter, uniform_id=uniform_id,
                           payload={"x0": "com.xingin.xhs", "x146": gid})
    headers = {
        "User-Agent": USER_AGENT, "Accept-Encoding": "gzip",
        "Content-Type": "application/json; charset=UTF-8",
        "Content-Length": str(len(body)),
        "xy-common-params": urllib.parse.urlencode(common),
    }
    headers.update(mini_headers(method="POST", path=path, raw_query="",
                                body=body, mua_value=mua_value, gid=gid,
                                now_ms=now_ms, counter=counter))
    resp = http_send("POST", AS_HOST, path, headers, body)
    resp["value"] = None
    try:
        resp["value"] = json.loads(resp["body"])
    except (ValueError, UnicodeDecodeError):
        pass
    return resp


def run(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    log = []

    def say(msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        log.append(line)
        print(line, flush=True)

    def save(state_extra=None, code=1):
        report["exit"] = code
        if state_extra:
            report.update(state_extra)
        (out_dir / "session.log").write_text("\n".join(log) + "\n")
        (out_dir / "report.json").write_text(json.dumps(report, indent=1))
        return code

    identity = Identity.generate()
    device_uuid = str(uuid.uuid4())      # app-side SUE UUID (spc.r.e())
    did = secrets.token_hex(16)          # did-manager value, 32 hex
    launch = identity.launch()
    session = launch.session()
    counter = 2
    boot_ms = int(time.time() * 1000) - 400000  # plausible launch moment
    report = {"device_uuid": device_uuid, "did": did, "steps": {}}
    gid, uniform_id, sid, uid = "", "", "", ""

    # ---- step 1: cold_start_config bootstrap (mode-0 -> 406 -> mode-4) ----
    say("step1 cold_start bootstrap")
    exchange_private = secrets.token_bytes(32)
    exchange_public_b64 = base64.b64encode(x25519(exchange_private)).decode()
    query = urllib.parse.urlencode([
        ("need_user_info", "true"),
        ("has_displayed_translation_guide", "false"),
        ("client_public_key_base64", exchange_public_b64),
    ])
    now = int(time.time() * 1000)
    h = {
        "User-Agent": USER_AGENT, "Accept-Encoding": "gzip",
        "Referer": "https://app.xhs.cn/",
        "X-B3-TraceId": secrets.token_hex(8),
        "x-xray-traceid": secrets.token_hex(16),
        "xy-direction": "14",
        "xy-business-params": "preferred_content_language=zh_cn",
        "xy-scene": "fs=0&point=0",
        "xy-live-net-bandwidth": NETWORK["bandwidth"],
        "xy-live-net-networktype": NETWORK["type"],
        "xy-platform-info": f"platform=android&build={BUILD}&deviceId={device_uuid}",
        "xy-common-params": urllib.parse.urlencode(common_params(
            device_uuid=device_uuid, did=did, sid="", gid="",
            launch_id=str(boot_ms // 1000), now_s=now // 1000)),
        "x-legacy-did": device_uuid, "x-legacy-sid": "", "x-legacy-fid": "",
        "x-mini-gid": "",
        "x-mini-mua": mua_header(session, counter=counter, uniform_id="",
                                 payload={"x0": "com.xingin.xhs", "x146": ""}),
    }
    h.update(mini_headers(method="GET", path=PATH_COLD_START, raw_query=query,
                          body=b"", mua_value=h["x-mini-mua"], gid="",
                          now_ms=now, counter=counter))
    h["shield"] = shield_mode0(build=BUILD, device_id=device_uuid,
                               timestamp_ms=now)
    resp = http_send("GET", EDITH_HOST, PATH_COLD_START + "?" + query, h)
    hh = {k.lower(): v for k, v in resp["headers"]}
    challenge = hh.get("xy-ter-str")
    report["steps"]["bootstrap"] = {"status": resp["status"],
                                    "challenge": bool(challenge)}
    if resp["status"] != 406 or not challenge:
        say(f"  FAILED: status={resp['status']} xy-ter-str={bool(challenge)} "
            f"body={resp['body'][:200]!r}")
        return save()
    record = decode_main_hmac(challenge, device_uuid)
    mode = int.from_bytes(record[:4], "little")
    say(f"  406 challenge mode={mode}")
    if mode != 4:
        report["steps"]["bootstrap"]["mode"] = mode
        say("  FAILED: unsupported challenge mode")
        return save()
    key = record[16:80]
    counter += 1
    now = int(time.time() * 1000)
    h["shield"] = shield(key, get_request_message(PATH_COLD_START, query, h),
                         build=BUILD, device_id=device_uuid, timestamp_ms=now,
                         time_offset_ms=0)
    resp = http_send("GET", EDITH_HOST, PATH_COLD_START + "?" + query, h)
    body_text = resp["body"].decode("utf-8", "replace")
    say(f"  retry status={resp['status']} body={body_text[:100]}")
    report["steps"]["bootstrap"]["retry_status"] = resp["status"]
    report["steps"]["bootstrap"]["ok"] = resp["status"] == 200
    if resp["status"] != 200:
        return save()
    xml_attr = challenge.replace("&", "&amp;").replace("<", "&lt;")
    (out_dir / "s.xml").write_text(
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n"
        f"    <string name=\"main_hmac\">{xml_attr}</string>\n</map>\n")

    # ---- step 2: register -> gid ----
    say("step2 register")
    now = int(time.time() * 1000)
    e_block = {
        "cc": 52, "dd": boot_ms - 20000, "device_id": device_uuid,
        "kk": "%032X" % secrets.randbelow(1 << 128), "now": now,
        "rr": "0", "sid": "", "tt": launch.x303, "uid": "", "vv": 2,
    }
    envelope = json.loads(encode_register_session(
        session, register_payload(identity), counter, extra=e_block,
        gid="", uniform_id=None).decode("utf-8"))
    resp = as_envelope_post(session=session, path=PATH_REGISTER,
                            envelope=envelope,
                            common=common_params(
                                device_uuid=device_uuid, did=did, sid="", gid="",
                                launch_id=str(boot_ms // 1000),
                                now_s=now // 1000),
                            gid="", uniform_id="", boot_ms=boot_ms,
                            counter=counter)
    counter += 1
    value = resp.get("value") or {}
    gid = ((value.get("data") or {}).get("g")) if isinstance(value, dict) else None
    report["steps"]["register"] = {"status": resp["status"],
                                   "code": value.get("code"),
                                   "gid": bool(gid)}
    say(f"  status={resp['status']} code={value.get('code')} "
        f"gid={str(gid)[:12]}...")
    if resp["status"] != 200 or not gid:
        report["steps"]["register"]["body"] = resp["body"][:400].decode(
            "utf-8", "replace")
        return save()

    # ---- step 3: profile -> uniform_id ----
    say("step3 profile")
    now = int(time.time() * 1000)
    envelope = json.loads(encode_register_session(
        session, profile_payload(identity), counter,
        extra={"cc": 52, "dd": boot_ms - 20000, "device_id": device_uuid,
               "kk": "%032X" % secrets.randbelow(1 << 128), "now": now,
               "rr": "0", "sid": "", "tt": launch.x303, "uid": "", "vv": 2},
        gid=gid, uniform_id=None).decode("utf-8"))
    resp = as_envelope_post(session=session, path=PATH_PROFILE,
                            envelope=envelope,
                            common=common_params(
                                device_uuid=device_uuid, did=did, sid="", gid=gid,
                                launch_id=str(boot_ms // 1000),
                                now_s=now // 1000),
                            gid=gid, uniform_id="", boot_ms=boot_ms,
                            counter=counter)
    counter += 1
    value = resp.get("value") or {}
    data = value.get("data") if isinstance(value, dict) else None
    uniform_id = None
    if isinstance(data, dict):
        for candidate in ("u", "uniform_id", "uid"):
            candidate_value = data.get(candidate)
            if isinstance(candidate_value, str) and len(candidate_value) >= 32:
                uniform_id = candidate_value
                break
    report["steps"]["profile"] = {"status": resp["status"],
                                  "code": value.get("code"),
                                  "uniform_id": bool(uniform_id)}
    say(f"  status={resp['status']} code={value.get('code')} "
        f"uniform_id={str(uniform_id)[:12]}...")
    if resp["status"] != 200 or not uniform_id:
        report["steps"]["profile"]["body"] = resp["body"][:400].decode(
            "utf-8", "replace")
        return save()

    # ---- step 4: activate exactly once -> sid/uid ----
    say("step4 activate")
    form = {k: "" for k in FIELDS if k != "client_public_key_base64"}
    form.update({
        "android_id": identity.profile["x46"],
        "android_version": DEVICE["android"],
        "channel": DEVICE["channel"],
        "install_time": time.strftime("%Y-%m-%d %H:%M:%S",
                                      time.localtime(boot_ms / 1000)),
        "install_first_open": True,
        "after_register": False,
        "did_cur_value": did,
        "source": "0",
        "extra_data": '{"systemFontSize":"24.0","em":"1.65"}',
    })
    activate_config = {
        "common": {"deviceId": device_uuid, "did": did, "sid": "", "fid": "",
                   "gid": gid, "build": BUILD, "app_id": APP_ID,
                   "platform": "android"},
        "unsigned_headers": {"xy-scene": "fs=0&point=0"},
        "user_agent": USER_AGENT,
        "uniform_id": uniform_id,
        "form": form,
    }
    client = ActivateClient(activate_config, out_dir / "s.xml")
    client.transport.cookies = JAR  # same launch cookie jar as every other step
    telemetry = mua_payload(identity, launch, gid=gid, boot_ms=boot_ms,
                            now_ms=int(time.time() * 1000))
    result = client.fetch(telemetry)
    last = result["attempts"][-1]["response"]
    report["steps"]["activate"] = {
        "ok": result["ok"], "attempts": len(result["attempts"]),
        "code": last.get("code"), "message": last.get("message"),
    }
    if not result["ok"]:
        say(f"  FAILED code={last.get('code')} message={last.get('message')}")
        return save()
    sid = last["identity"]["sid"]
    uid = last["identity"]["uid"]
    say(f"  sid={sid[:18]}... uid={uid}")

    # ---- output: edith search config ----
    from http.cookiejar import MozillaCookieJar
    jar_path = out_dir / "cookies.txt"
    persist = MozillaCookieJar(jar_path)
    for c in JAR:
        persist.set_cookie(c)
    persist.save(ignore_discard=True, ignore_expires=True)
    config = {
        "common": {
            "deviceId": device_uuid, "did": did, "sid": sid, "fid": "",
            "gid": gid, "build": BUILD, "app_id": APP_ID,
            "platform": "android",
        },
        "uniform_id": uniform_id,
        "user_agent": USER_AGENT,
        "network": NETWORK,
        "uid": uid,
        "prefs": str(out_dir / "s.xml"),
        "cookies": str(jar_path),
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    (out_dir / "config.json").write_text(json.dumps(config, indent=1) + "\n")
    report["exit"] = 0
    (out_dir / "session.log").write_text("\n".join(log) + "\n")
    (out_dir / "report.json").write_text(json.dumps(report, indent=1))
    say(f"OK config={out_dir / 'config.json'}")
    return 0


def register_payload(identity):
    """22-field register d plaintext (gid-register-input.md sample shape)."""
    p = identity.profile
    return {
        "x20": DEVICE["brand"], "x21": DEVICE["abi_list"],
        "x25": DEVICE["name"], "x46": p["x46"], "x47": p["x47"],
        "x49": DEVICE["apk_path"], "x76": 8, "x77": DEVICE["name"],
        "x85": p["x85"], "x86": "4BD3DB108CE08BF05DB22701F3A3B6FEBDB4C62D",
        "x110": p["x110"], "x123": DEVICE["ua_dalvik"], "x128": DEVICE["x128"],
        "x137": p["x137"], "x145": {}, "x165": {}, "x180": p["x180"],
        "x189": "1793093510805733614-882-64807-0000fd2700000000-4076150800",
        "x231": p["x231"], "x232": p["x232"], "x236": p["x236"],
        "x237": p["x237"],
    }


def profile_payload(identity):
    """Profile plaintext: register superset from documented collectors (the
    exact 66-field sample was never captured; field sets vary by path per
    gid-register-input.md, server accepts variable sets)."""
    p = identity.profile
    now_ms = int(time.time() * 1000)
    d = register_payload(identity)
    d.update({
        "x0": "com.xingin.xhs", "x1": VERSION_NAME, "x2": int(BUILD),
        "x3": now_ms - 86400000 * 30, "x4": now_ms - 3600000,
        "x5": DEVICE["channel"], "x7": DEVICE["soc"], "x8": 1657588961000,
        "x9": DEVICE["build_id"], "x10": DEVICE["fingerprint"],
        "x11": DEVICE["build_host"], "x12": DEVICE["build_id"],
        "x13": DEVICE["build_type"], "x14": DEVICE["build_user"],
        "x15": DEVICE["incremental"], "x16": DEVICE["android"],
        "x17": DEVICE["api"], "x18": "2022-08-05", "x19": DEVICE["name"],
        "x22": DEVICE["name"], "x23": "Google", "x24": DEVICE["model"],
        "x26": "aarch64", "x27": DEVICE["kernel"],
        "x28": DEVICE["kernel_build"], "x29": DEVICE["baseband"],
        "x30": DEVICE["screen"], "x43": "wifi", "x97": X97,
        "x105": "/system/media/audio/ringtones/PlasticRingtone.ogg",
        "x112": "119.29.29.29,223.5.5.5", "x118": "running",
        "x126": ("/apex/com.android.art/javalib/core-oj.jar;"
                 "/system/framework/framework.jar;" + DEVICE["apk_path"]),
        "x129": "Cannot bind netlink socket: Permission denied",
        "x144": [DEVICE["fingerprint"], DEVICE["fingerprint"]],
        "x198": {"com.xingin.xhs.ui.activity.IndexActivityV2": ["0"]},
        "x208": {"1": 0, "2": 0}, "x213": "unlocked", "x214": "orange",
        "x215": "enforcing",
        "x226": "Cannot bind netlink socket: Permission denied",
        "x234": {"1": now_ms - 5000}, "x235": 1091000,
        "x236": p["x236"], "x237": p["x237"],
    })
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, required=True)
    args = ap.parse_args()
    return run(args.out_dir)


if __name__ == "__main__":
    raise SystemExit(main())
