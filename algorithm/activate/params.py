"""Activate Retrofit field order and OkHttp FormBody encoding (unencoded inputs)."""

from urllib.parse import quote

HOST = "edith.xiaohongshu.com"
PATH = "/api/sns/v1/user/activate"
FIELDS = (
    "idfa",
    "idfv",
    "android_id",
    "channel",
    "pasteboard",
    "category",
    "oaid",
    "android_version",
    "mac",
    "gaid",
    "attribution_id",
    "imei_encrypted",
    "install_time",
    "install_first_open",
    "open_url",
    "after_register",
    "last_login_user_id",
    "extra_data",
    "source",
    "did_cur_value",
    "did_last_value",
    "did_cur_source",
    "client_public_key_base64",
)


def encode_form(fields):
    """Match FormBody.Builder.add: spaces %20, literal plus %2B, tilde %7E, star *."""

    def encode(value):
        if not isinstance(value, str):
            raise ValueError("form names and values must be unencoded strings")
        return quote(value, safe="*-._", encoding="utf-8", errors="strict").replace("~", "%7E")

    return "&".join(encode(k) + "=" + encode(v) for k, v in fields).encode("ascii")


def activate_fields(values, public_key):
    """Require observed device/application fields; generate only the exchange public key."""
    required = set(FIELDS) - {"client_public_key_base64"}
    if set(values) != required:
        raise ValueError(
            f"form fields: missing={sorted(required - set(values))}, extra={sorted(set(values) - required)}"
        )
    fields = dict(values)
    for key in ("install_first_open", "after_register"):
        if type(fields[key]) is not bool:
            raise ValueError(f"{key} must be a JSON boolean")
        fields[key] = str(fields[key]).lower()
    if any(not isinstance(v, str) for v in fields.values()):
        raise ValueError(
            "other form values must be unencoded strings; serialize extra_data as JSON"
        )
    fields["client_public_key_base64"] = public_key
    return [(name, fields[name]) for name in FIELDS]
