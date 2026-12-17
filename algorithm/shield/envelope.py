"""libxyass 9.54.0 shield, mode 4: signed bytes -> digest -> RC4 -> XY header.

Key and timestamps are explicit inputs; shield_from_xml loads the stored key.
See docs/shield-algorithm.md for byte layout, input coverage and native tests.
"""

import base64
import struct

from .. import versions
from ..crypto.rc4 import rc4 as _rc4
from .digest import shield_digest
from .storage import load_hmac_key

# Exact 72 bytes at libxyass ELF VA 0x1fe6c; reset RC4 for every header.
RC4_KEY = bytes.fromhex(
    "e98086e59091e8bf9de6b395efbc8ce58db3e588bbe5819ce6ada2efbc81"
    "5265766572736520656e67696e656572696e6720697320696c6c6567616c2e20"
    "4365617365206e6f7721"
)


def get_request_message(path: str, raw_query: str, headers: dict) -> bytes:
    """Observed Android GET input; direction is a separate signed field.

    Preserve encoded path/query bytes. This is not a general POST canonicalizer.
    """
    headers = {k.lower(): v for k, v in headers.items()}
    names = (
        "xy-business-params",
        "xy-common-params",
        "xy-direction",
        "xy-live-net-bandwidth",
        "xy-live-net-networktype",
        "xy-platform-info",
        "xy-scene",
    )
    return (path + raw_query + "".join(headers.get(k, "") for k in names)).encode("utf-8")


def rc4(data: bytes, key: bytes = RC4_KEY) -> bytes:
    """Apply shared RC4 with this build's envelope key by default."""
    return _rc4(data, key)


def pack_payload(
    digest: bytes,
    *,
    build: str,
    device_id: str,
    timestamp_ms: int,
    time_offset_ms: int,
    app_id: int = versions.CLIENT_APP_ID_INT,
) -> bytes:
    """Observed mode=4, caller flag=1 path. Timestamp is unadjusted wall time."""
    if len(digest) != 16:
        raise ValueError("digest must be 16 bytes")

    def lp(value):
        raw = value.encode("utf-8")
        if len(raw) > 255:
            raise ValueError("string exceeds one-byte length")
        return bytes([len(raw)]) + raw

    return (
        struct.pack("<IBB", app_id, 4, 6)
        + lp(build)
        + lp(device_id)
        + b"\x10"
        + digest
        + b"\x07\x08"
        + struct.pack("<q", timestamp_ms)
        + b"\x08\x08"
        + struct.pack("<q", time_offset_ms)
    )


def encode_payload(payload: bytes) -> str:
    if len(payload) < 2:
        raise ValueError("payload too short")
    c = rc4(payload)
    return "XY" + base64.b64encode(c[:2] + b"\x00\x07" + c[2:]).decode("ascii")


def decode_payload(header: str) -> bytes:
    """Offline inspection helper: remove insertion, then decrypt all ciphertext."""
    if not header.startswith("XY"):
        raise ValueError("expected XY prefix")
    b = base64.b64decode(header[2:], validate=True)
    if len(b) < 4 or b[2:4] != b"\x00\x07":
        raise ValueError("unsupported envelope")
    return rc4(b[:2] + b[4:])


def shield(
    ssk64: bytes,
    message: bytes,
    *,
    build: str,
    device_id: str,
    timestamp_ms: int,
    time_offset_ms: int,
    app_id: int = versions.CLIENT_APP_ID_INT,
) -> str:
    return encode_payload(
        pack_payload(
            shield_digest(ssk64, message),
            build=build,
            device_id=device_id,
            timestamp_ms=timestamp_ms,
            time_offset_ms=time_offset_ms,
            app_id=app_id,
        )
    )


def shield_from_xml(
    xml_path,
    message: bytes,
    *,
    build: str,
    device_id: str,
    timestamp_ms: int,
    time_offset_ms: int,
    app_id: int = versions.CLIENT_APP_ID_INT,
    token: str = "main",
) -> str:
    """Complete offline pipeline: stored main_hmac -> key -> shield header."""
    return shield(
        load_hmac_key(xml_path, device_id, token=token),
        message,
        build=build,
        device_id=device_id,
        timestamp_ms=timestamp_ms,
        time_offset_ms=time_offset_ms,
        app_id=app_id,
    )
