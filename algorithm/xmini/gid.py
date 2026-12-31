"""Encode the gid register request; the gid itself is returned by the server.

Device measurements and Java-supplied extra fields are explicit inputs.
Pass captured JSON bytes when exact native serialization must be preserved.
"""

import base64
import zlib

from .. import versions
from ..crypto.aes import cbc_encrypt
from .mua import Session, json_bytes


def encode_register(metadata: dict, payload: dict | bytes, key: bytes, iv: bytes) -> bytes:
    """Return compact HTTP JSON bytes, replacing d without mutating metadata."""
    cipher = cbc_encrypt(zlib.compress(json_bytes(payload)), key, iv)
    d = base64.urlsafe_b64encode(cipher).rstrip(b"=").decode("ascii")
    return json_bytes({**metadata, "d": d})


def encode_register_session(
    session: Session,
    payload: dict | bytes,
    counter: int,
    *,
    extra: dict | None = None,
    gid: str = "",
    uniform_id: str | None = None,
    app_id: str = versions.CLIENT_APP_ID,
    platform: str = "a",
    version: str = versions.TINY_SDK_VERSION,
) -> bytes:
    """Use the same X25519 session as mua; callers supply runtime metadata.

    Empty cached gid is omitted, as in the native builder. None for extra or
    uniform_id means that field is unavailable; explicit values are preserved.
    """
    metadata = {
        "a": app_id,
        "c": counter,
        "k": session.public_key.hex(),
        "p": platform,
        "s": session.random_s.hex(),
        "v": version,
    }
    if extra is not None:
        metadata["e"] = extra
    if gid:
        metadata["g"] = gid
    if uniform_id is not None:
        metadata["u"] = uniform_id
    return encode_register(
        metadata, payload, session.shared_secret[:16], session.shared_secret[16:]
    )
