"""Pure-Python s.xml main_hmac unpacking for libxyass mode 4.

AES rounds are standard; initial key words and Rcon are modified. No ELF,
emulator, device, native crypto library, or captured plaintext is required.
"""

import base64
import struct
import xml.etree.ElementTree as ET

from ..crypto.aes import SBOX, _cbc_decrypt

IV = bytes.fromhex("3101323404020861667a666607176639")
KEY_XOR = (0xF1892131, 0xFF001123, 0xF1001356, 0xF1234890)
RCON = (
    0x12310000,
    0x02000100,
    0x04020000,
    0x08020200,
    0x10102000,
    0x30020400,
    0x40002000,
    0x80002000,
    0x1B002000,
    0x36200200,
)


def _round_keys(device_id: str) -> bytes:
    key = device_id.encode("utf-8")[:16].ljust(16, b"\0")
    words = [a ^ b for a, b in zip(struct.unpack(">4I", key), KEY_XOR)]
    for constant in RCON:
        w = words[-1].to_bytes(4, "big")
        sub = int.from_bytes(bytes(SBOX[x] for x in w[1:] + w[:1]), "big")
        words.append(words[-4] ^ sub ^ constant)
        for _ in range(3):
            words.append(words[-4] ^ words[-1])
    return struct.pack(">44I", *words)


def _validate_record(data: bytes) -> None:
    """Bounds/string validation recovered from native 0x86584."""
    if len(data) < 80:
        raise ValueError("main_hmac record shorter than 80 bytes")
    count = data[5]
    if (data[4] <= 3 and count) or 80 + 8 * count > len(data):
        raise ValueError("invalid main_hmac entry table")
    for i in range(count):
        name, _, start, size = struct.unpack_from("<4H", data, 80 + 8 * i)
        if name >= len(data) or data.find(b"\0", name) < 0 or start + size > len(data):
            raise ValueError("invalid main_hmac entry bounds")
    start, size = struct.unpack_from("<2H", data, 12)
    if size and start + size > len(data):
        raise ValueError("invalid main_hmac auxiliary bounds")


def decode_main_hmac(value: str, device_id: str) -> bytes:
    """Return the validated native record, before selecting a signing mode.

    The writer uses PKCS#7. The native reader only tests the LAST byte (0..16),
    then removes that many bytes; it does not verify every padding byte.
    """
    ciphertext = base64.b64decode("".join(value.split()), validate=True)
    data = _cbc_decrypt(ciphertext, _round_keys(device_id), IV, unpad=False)
    padding = data[-1]
    if padding > 16:
        raise ValueError("invalid main_hmac padding length")
    if padding:
        data = data[:-padding]
    _validate_record(data)
    return data


def unpack_main_hmac(value: str, device_id: str) -> bytes:
    """Return the 64-byte key for the implemented mode-4 shield algorithm."""
    record = decode_main_hmac(value, device_id)
    mode = struct.unpack_from("<I", record)[0]
    if mode != 4:
        raise ValueError(f"unsupported shield mode {mode}; expected 4")
    return record[16:80]


def load_hmac_key(xml_path, device_id: str, *, token: str = "main") -> bytes:
    """Read <token>_hmac from an Android SharedPreferences XML snapshot."""
    field = token + "_hmac"
    for entry in ET.parse(xml_path).getroot():
        if entry.tag == "string" and entry.get("name") == field:
            return unpack_main_hmac(entry.text or "", device_id)
    raise ValueError(f"{field} is missing from preferences")
