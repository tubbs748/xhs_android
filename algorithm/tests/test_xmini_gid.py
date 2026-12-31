"""Captured register request and original native encryption regression vectors."""

import base64
import hashlib
import json
import unittest
import zlib
from pathlib import Path

from algorithm.xmini.gid import Session, encode_register, encode_register_session

FIXTURES = Path(__file__).with_name("fixtures")
CAPTURE = json.loads((FIXTURES / "xmini_gid_vectors.json").read_text())
NATIVE = json.loads((FIXTURES / "xmini_mua_vectors.json").read_text())["native_pipeline"]


class MiniGidTests(unittest.TestCase):
    def test_complete_captured_request(self):
        v = CAPTURE
        payload = v["payload_json"].encode()
        compressed = zlib.compress(payload)
        self.assertEqual((len(payload), len(compressed)), (1596, 839))
        self.assertEqual(compressed.hex(), v["compressed_hex"])
        body = encode_register(
            v["metadata"], payload, bytes.fromhex(v["key"]), bytes.fromhex(v["iv"])
        )
        self.assertEqual(body, v["request_json"].encode())
        self.assertEqual(len(body), 1834)
        self.assertEqual(hashlib.sha256(body).hexdigest(), v["source"]["body_sha256"])
        d = json.loads(body)["d"]
        self.assertEqual(len(d), 1131)
        self.assertNotIn("=", d)
        self.assertEqual(base64.urlsafe_b64decode(d + "=").hex(), v["cipher_hex"])
        self.assertNotIn("d", v["metadata"])

    def test_captured_session_and_collected_dict(self):
        v, m = CAPTURE, CAPTURE["metadata"]
        # Restore captured state; the original ephemeral private key is unknown.
        session = Session(
            bytes.fromhex(m["k"]), bytes.fromhex(v["key"] + v["iv"]), bytes.fromhex(m["s"])
        )
        body = encode_register_session(
            session,
            json.loads(v["payload_json"]),
            m["c"],
            extra=m["e"],
            gid=m["g"],
            uniform_id=m["u"],
            version="2.10.5",  # fixture captured on 9.54.0-era Tiny SDK
        )
        self.assertEqual(body, v["request_json"].encode())

    def test_native_encryption_vectors(self):
        # 1BFA48 is the same native wrapper used by mua B and register d.
        for v in NATIVE["cases"]:
            with self.subTest(v["name"]):
                body = encode_register(
                    {},
                    bytes.fromhex(v["payload_hex"]),
                    bytes.fromhex(v["key"]),
                    bytes.fromhex(v["iv"]),
                )
                self.assertEqual(json.loads(body), {"d": v["native_b"]})

    def test_session_metadata_and_optional_fields(self):
        session = Session.create(bytes(range(32)), bytes(range(64)))
        first = json.loads(encode_register_session(session, b"{}", 1))
        second = json.loads(
            encode_register_session(
                session, b"{}", 2, extra={"cc": 52}, gid="cached-gid", uniform_id="cached-u"
            )
        )
        self.assertEqual(first["k"], NATIVE["session"]["public"])
        self.assertEqual(first["s"], NATIVE["session"]["s"])
        self.assertTrue({"e", "g", "u"}.isdisjoint(first))
        self.assertEqual(
            (second["c"], second["e"], second["g"], second["u"]),
            (2, {"cc": 52}, "cached-gid", "cached-u"),
        )
        # These outer fields are not part of d's plaintext input.
        self.assertEqual(first["d"], second["d"])


if __name__ == "__main__":
    unittest.main()
