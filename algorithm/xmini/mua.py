"""Recovered mua encoding: JSON/zlib/AES-CBC plus X25519 session setup.

Runtime measurements, counter and cached uniform_id are explicit inputs.
Use JSON bytes when exact native float formatting must be preserved.
"""

import base64
import json
import secrets
import zlib
from dataclasses import dataclass

from .. import versions

from ..crypto.aes import cbc_encrypt
from ..crypto.x25519 import x25519

SERVER_PUBLIC_KEY = bytes.fromhex(
    "c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637"
)


def json_bytes(value: dict | bytes) -> bytes:
    """Compact, sorted UTF-8 JSON; bytes are already serialized native input."""
    if isinstance(value, bytes):
        return value
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def encode_mua(metadata: dict | bytes, payload: dict | bytes, key: bytes, iv: bytes) -> str:
    """Encode with an already recovered session key/IV; retain the final dot."""
    cipher = cbc_encrypt(zlib.compress(json_bytes(payload)), key, iv)
    return _b64(json_bytes(metadata)) + "." + _b64(cipher) + "."


@dataclass(frozen=True)
class Session:
    """One initialized client session; reuse it across requests."""

    public_key: bytes
    shared_secret: bytes
    random_s: bytes

    def __post_init__(self):
        if (len(self.public_key), len(self.shared_secret), len(self.random_s)) != (32, 32, 64):
            raise ValueError("session requires public=32, shared=32, s=64 bytes")

    @classmethod
    def create(
        cls,
        private_key: bytes | None = None,
        random_s: bytes | None = None,
        server_public: bytes = SERVER_PUBLIC_KEY,
    ):
        # Native initialization draws s first, then the ephemeral private key.
        s = secrets.token_bytes(64) if random_s is None else random_s
        private = secrets.token_bytes(32) if private_key is None else private_key
        return cls(x25519(private), x25519(private, server_public), s)

    def encode(
        self,
        payload: dict | bytes,
        counter: int,
        uniform_id: str,
        stats: dict | None,
        *,
        app_id: str = versions.CLIENT_APP_ID,
        platform: str = "a",
        version: str | None = None,
    ) -> str:
        # Resolve at call time so tests can patch versions.TINY_SDK_VERSION for
        # fixture vectors captured under older Tiny SDK builds.
        if version is None:
            version = versions.TINY_SDK_VERSION
        metadata = {
            "a": app_id,
            "c": counter,
            "k": self.public_key.hex(),
            "p": platform,
            "s": self.random_s.hex(),
            "u": uniform_id,
            "v": version,
        }
        if stats is not None:
            metadata["t"] = stats
        return encode_mua(metadata, payload, self.shared_secret[:16], self.shared_secret[16:])
