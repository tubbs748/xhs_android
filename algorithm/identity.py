"""Persistent forged-device identity; request-side coherence with native lifetimes.

Native semantics proven statically (docs/x303-generator.md):
  - x302/e.kk and x185 are stable across launches and sessions on one device
    (three captured sessions share identical values) — device-install-persistent.
  - The X25519 key pair at libtiny .bss 0x8D68F0 and the register body "k" field
    rotate per app launch; envelope AES key/IV derive from the same key.
  - x303/e.tt is a fresh ECDSA-P256 signature per launch over UTF-8(hex(current
    key)), randomized by the ECDSA nonce; the signing key persists.

A forged identity therefore pins x302/x185 and the P-256 key for its lifetime,
pins the device measurement fields (PROFILE_FIELDS) for the install, and rotates
k/x303 per launch. Regenerating any pinned value per request is a pattern the
native client never produces.
"""

import base64
import hashlib
import json
import secrets
import string
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path

from .crypto.ecdsa_p256 import generate_private_key, public_key, sign, verify
from .crypto.x25519 import x25519
from .xmini.mua import Session

X302_SAMPLE_SHAPE = 32  # uppercase hex characters
X185_SAMPLE_SHAPE = 16  # mixed-case alphanumeric characters

# Collection-JSON fields a fresh device must own consistently across its lifetime;
# everything else (counter, timestamps, cached gid) stays request- or launch-scoped.
PROFILE_FIELDS = (
    "x46",     # ANDROID_ID-shaped
    "x47",     # boot_id-shaped
    "x110",    # /proc random uuid-shaped
    "x180",    # install-time uuid
    "x137",    # MD5 (upper) over 7 concatenated LE u32s
    "x85",     # 32-byte hex blob, input unknown
    "x231", "x232",  # total storage bytes
    "x236", "x237",  # free storage bytes
)


def uuid35() -> str:
    """UUID string minus the final char, matching native's erase-last-char quirk."""
    return str(uuid.uuid4())[:-1]


def fresh_profile(rng=secrets) -> dict:
    """Fresh-device measurement fields with the captured samples' shapes."""
    groups = b"".join(
        struct.pack("<I", 0x6FEC0000 | rng.randbelow(1 << 16)) for _ in range(7)
    )
    total = 53701750784 - rng.randbelow(6) * (1 << 30)
    free = int(total * (0.05 + 0.30 * rng.randbelow(100) / 100))
    return {
        "x46": secrets.token_hex(8),
        "x47": uuid35(),
        "x110": uuid35(),
        "x180": str(uuid.uuid4()),
        "x137": hashlib.md5(groups).hexdigest().upper(),
        "x85": secrets.token_hex(32),
        "x231": total,
        "x232": total,
        "x236": free,
        "x237": free,
    }


def _new_x302(rng=secrets) -> str:
    return "%032X" % (rng.randbelow(1 << 128),)


def _new_x185(rng=secrets) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(rng.choice(alphabet) for _ in range(X185_SAMPLE_SHAPE))


@dataclass(frozen=True)
class LaunchKeys:
    """One native launch: current X25519 key pair, its x303 signature and the
    session randomness. Native session initialization draws s and the ephemeral
    key together once per app process, so all three are launch-scoped."""

    private: bytes
    public_hex: str
    x303: str
    random_s: bytes

    @classmethod
    def create(cls, p256_private: int, *, private_key: bytes | None = None,
               random_s: bytes | None = None, rng=secrets):
        private = secrets.token_bytes(32) if private_key is None else private_key
        s = secrets.token_bytes(64) if random_s is None else random_s
        public_hex = x25519(private).hex()  # lowercase hex = register body "k"
        message = public_hex.encode("utf-8")
        x303 = base64.b64encode(sign(message, p256_private)).decode("ascii")
        return cls(private=private, public_hex=public_hex, x303=x303, random_s=s)

    @property
    def public_bytes(self) -> bytes:
        return x25519(self.private)

    def session(self):
        """x-mini envelope session for this launch: k and s constant."""
        return Session.create(private_key=self.private, random_s=self.random_s)

    def save(self, path: Path) -> None:
        payload = {
            "version": 2,
            "private": self.private.hex(),
            "public_hex": self.public_hex,
            "x303": self.x303,
            "random_s": self.random_s.hex(),
        }
        Path(path).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")

    @classmethod
    def load(cls, path: Path) -> "LaunchKeys":
        payload = json.loads(Path(path).read_text())
        if payload.get("version") != 2:
            raise ValueError("unsupported launch file version")
        launch = cls(
            private=bytes.fromhex(payload["private"]),
            public_hex=payload["public_hex"],
            x303=payload["x303"],
            random_s=bytes.fromhex(payload["random_s"]),
        )
        if launch.public_bytes.hex() != launch.public_hex:
            raise ValueError("launch file private key does not match public_hex")
        if len(launch.random_s) != 64:
            raise ValueError("launch file random_s must be 64 bytes")
        return launch


class Identity:
    """Pinned device constants plus per-launch key material."""

    def __init__(self, profile: dict, p256_private: int, x302: str, x185: str):
        if len(x302) != X302_SAMPLE_SHAPE or any(c not in "0123456789ABCDEF" for c in x302):
            raise ValueError("x302 must be 32 uppercase hex characters")
        if len(x185) != X185_SAMPLE_SHAPE or any(c not in string.ascii_letters + string.digits for c in x185):
            raise ValueError("x185 must be 16 alphanumeric characters")
        unknown = set(profile) - set(PROFILE_FIELDS)
        if unknown:
            raise ValueError(f"profile accepts only {PROFILE_FIELDS}, got {sorted(unknown)}")
        self.profile = dict(profile)
        self.p256_private = p256_private
        self.x302 = x302
        self.x185 = x185

    @classmethod
    def generate(cls, profile: dict | None = None, rng=secrets) -> "Identity":
        """Fresh identity; unspecified measurement fields are generated sample-shaped."""
        measurements = fresh_profile(rng)
        measurements.update(profile or {})
        return cls(
            profile=measurements,
            p256_private=generate_private_key(rng),
            x302=_new_x302(rng),
            x185=_new_x185(rng),
        )

    def launch(self, *, private_key: bytes | None = None, rng=secrets) -> LaunchKeys:
        return LaunchKeys.create(self.p256_private, private_key=private_key, rng=rng)

    def ensure_launch(self, path: Path, *, new: bool = False) -> LaunchKeys:
        """Reuse the saved launch across invocations (one native launch = constant
        k/x303/e.tt), creating it only on the first call or an explicit rotation."""
        path = Path(path)
        if new or not path.exists():
            launch = self.launch()
            launch.save(path)
            return launch
        return LaunchKeys.load(path)

    def p256_public(self) -> tuple[int, int]:
        return public_key(self.p256_private)

    def apply(self, telemetry: dict, launch: LaunchKeys) -> dict:
        """Return telemetry with the pinned fields replaced; x146 is untouched."""
        out = dict(telemetry)
        out["x302"] = self.x302
        out["x185"] = self.x185
        out["x303"] = launch.x303
        return out

    def validate(self, telemetry: dict, launch: LaunchKeys) -> None:
        """Raise unless telemetry carries exactly this identity's pinned values."""
        expected = self.apply(telemetry, launch)
        for key in ("x302", "x185", "x303"):
            if telemetry.get(key) != expected[key]:
                raise ValueError(f"telemetry {key} does not match the pinned identity")
        signature = base64.b64decode(launch.x303)
        if not verify(launch.public_hex.encode("utf-8"), signature, self.p256_public()):
            raise ValueError("x303 does not verify against the identity key")

    def save(self, path: Path) -> None:
        payload = {
            "version": 1,
            "profile": self.profile,
            "p256_private": "%064x" % self.p256_private,
            "x302": self.x302,
            "x185": self.x185,
        }
        Path(path).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")

    @classmethod
    def load(cls, path: Path) -> "Identity":
        payload = json.loads(Path(path).read_text())
        if payload.get("version") != 1:
            raise ValueError("unsupported identity file version")
        return cls(
            profile=payload["profile"],
            p256_private=int(payload["p256_private"], 16),
            x302=payload["x302"],
            x185=payload["x185"],
        )
