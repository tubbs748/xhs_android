"""Recovered trace and independently executed native mua regression vectors."""

import base64
import json
import unittest
import zlib
from pathlib import Path

from algorithm.crypto.x25519 import x25519
from algorithm.xmini.mua import SERVER_PUBLIC_KEY, Session, encode_mua, json_bytes

VECTORS = json.loads((Path(__file__).with_name("fixtures") / "xmini_mua_vectors.json").read_text())


class MiniMuaTests(unittest.TestCase):
    def test_complete_capture(self):
        v = VECTORS["trace"]
        key, iv = bytes.fromhex(v["key"]), bytes.fromhex(v["iv"])
        payload = v["payload_json"].encode()
        self.assertEqual(len(payload), 2217)
        self.assertEqual(len(zlib.compress(payload)), 1051)
        self.assertEqual(json_bytes(json.loads(payload)), payload)
        self.assertEqual(encode_mua(v["metadata"], payload, key, iv), v["mua"])
        a, b, end = v["mua"].split(".")
        self.assertEqual((len(a), len(b), end), (467, 1408, ""))
        self.assertEqual(len(base64.urlsafe_b64decode(b)), 1056)

    def test_capture_via_session(self):
        # The original private key predates the signing trace; this restores its
        # observed public/shared state, without pretending to recover that key.
        v = VECTORS["trace"]
        m = v["metadata"]
        session = Session(
            bytes.fromhex(m["k"]), bytes.fromhex(v["key"] + v["iv"]), bytes.fromhex(m["s"])
        )
        self.assertEqual(
            session.encode(v["payload_json"].encode(), m["c"], m["u"], m["t"],
                           version="2.10.5"), v["mua"]  # 9.54.0-era fixture
        )

    def test_native_x25519_vectors(self):
        self.assertEqual(SERVER_PUBLIC_KEY.hex(), VECTORS["session"]["server_public"])
        for v in VECTORS["session"]["cases"]:
            self.assertEqual(
                x25519(bytes.fromhex(v["secret"]), bytes.fromhex(v["public"])).hex(), v["native"]
            )

    def test_native_session_initialization(self):
        session = Session.create(bytes(range(32)), bytes(range(64)))
        v = VECTORS["native_pipeline"]
        self.assertEqual(v["entropy_sizes"], [64, 32])
        self.assertEqual(session.public_key.hex(), v["session"]["public"])
        self.assertEqual(session.shared_secret.hex(), v["session"]["shared"])
        self.assertEqual(session.random_s.hex(), v["session"]["s"])

    def test_native_cipher_and_base64_vectors(self):
        for v in VECTORS["native_pipeline"]["cases"]:
            with self.subTest(v["name"]):
                mua = encode_mua(
                    {},
                    bytes.fromhex(v["payload_hex"]),
                    bytes.fromhex(v["key"]),
                    bytes.fromhex(v["iv"]),
                )
                self.assertEqual(mua, "e30." + v["native_b"] + ".")
        for v in VECTORS["native_pipeline"]["base64_cases"]:
            # Use metadata bytes so the public encoder exercises the A alphabet.
            a = encode_mua(bytes.fromhex(v["input"]), b"{}", bytes(16), bytes(16)).split(".")[0]
            self.assertEqual(a, v["output"])

    def test_session_reuse_and_optional_stats(self):
        session = Session.create(bytes(range(32)), bytes(range(64)))
        one = session.encode({"x0": "com.xingin.xhs"}, 1, "cached-u", None)
        two = session.encode({"x0": "com.xingin.xhs"}, 2, "cached-u", None)
        m = json.loads(base64.urlsafe_b64decode(one.split(".")[0] + "==="))
        self.assertNotIn("t", m)
        self.assertEqual(m["c"], 1)
        self.assertNotEqual(one.split(".")[0], two.split(".")[0])
        self.assertEqual(one.split(".")[1], two.split(".")[1])

    def test_invalid_key_lengths(self):
        with self.assertRaises(ValueError):
            x25519(bytes(31))
        with self.assertRaises(ValueError):
            Session.create(bytes(32), bytes(63))


if __name__ == "__main__":
    unittest.main()
