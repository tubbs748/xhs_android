"""Offline reference checks; run python3 -m unittest algorithm.tests.test_shield."""

import json
import unittest
from pathlib import Path

from ..crypto.aes import cbc_decrypt, cbc_encrypt
from ..shield import decode_payload, encode_payload, pack_payload, rc4, shield, shield_from_xml
from ..shield.digest import shield_digest
from ..shield.storage import load_hmac_key, unpack_main_hmac

FIXTURE = Path(__file__).parent / "fixtures/shield"


class ShieldTest(unittest.TestCase):
    def test_preferences_to_header(self):
        r = json.loads((FIXTURE / "reference.json").read_text())
        key = load_hmac_key(FIXTURE / "s.xml", r["device_id"])
        self.assertEqual(key.hex(), r["ssk_hex"])
        args = {k: r[k] for k in ("build", "device_id", "app_id", "timestamp_ms", "time_offset_ms")}
        self.assertEqual(
            shield_from_xml(FIXTURE / "s.xml", (FIXTURE / "message.bin").read_bytes(), **args),
            r["shield"],
        )

    def test_preferences_binding_and_errors(self):
        r = json.loads((FIXTURE / "reference.json").read_text())
        prefix = r["device_id"][:16]
        self.assertEqual(
            load_hmac_key(FIXTURE / "s.xml", prefix + "changed-suffix").hex(), r["ssk_hex"]
        )
        with self.assertRaises(ValueError):
            load_hmac_key(FIXTURE / "s.xml", "wrong-device-id")
        with self.assertRaisesRegex(ValueError, "missing"):
            load_hmac_key(FIXTURE / "s.xml", r["device_id"], token="absent")
        with self.assertRaises(ValueError):
            unpack_main_hmac("not-base64!", r["device_id"])

    def test_standard_aes_regression(self):
        # One-block CBC known-answer vector, without stripping its raw block.
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes(range(16))
        plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        cipher = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
        self.assertEqual(cbc_encrypt(plain, key, iv)[:16], cipher)
        self.assertEqual(cbc_decrypt(cipher, key, iv, unpad=False), plain)

    def test_trace_end_to_end(self):
        r = json.loads((FIXTURE / "reference.json").read_text())
        key, msg = bytes.fromhex(r["ssk_hex"]), (FIXTURE / "message.bin").read_bytes()
        parts = json.loads((FIXTURE / "message-parts.json").read_text())
        self.assertEqual("".join(p["value"] for p in parts).encode(), msg)
        args = {k: r[k] for k in ("build", "device_id", "app_id", "timestamp_ms", "time_offset_ms")}
        digest = shield_digest(key, msg)
        self.assertEqual(digest.hex(), r["digest_hex"])
        payload = pack_payload(digest, **args)
        self.assertEqual(payload.hex(), r["payload_hex"])
        self.assertEqual(rc4(payload).hex(), r["ciphertext_hex"])
        self.assertEqual(shield(key, msg, **args), r["shield"])
        self.assertEqual(decode_payload(r["shield"]), payload)

    def test_rc4_known_vector(self):
        self.assertEqual(rc4(b"Plaintext", b"Key").hex(), "bbf316e8d940af0ad3")

    def test_observed_headers(self):
        samples = json.loads((FIXTURE / "headers.json").read_text())
        self.assertEqual(len(samples), 48)
        for h in samples:
            p = decode_payload(h)
            self.assertEqual(len(p), 88)
            self.assertEqual(p[:7].hex(), "01affaec040607")
            self.assertEqual(p[68:70], b"\x07\x08")
            self.assertEqual(p[78:80], b"\x08\x08")
            self.assertEqual(encode_payload(p), h)


if __name__ == "__main__":
    unittest.main()
