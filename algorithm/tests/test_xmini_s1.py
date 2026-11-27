"""Offline regression vectors recovered from the app, plus independent AES checks.

Run from the repository root: python3 -m unittest algorithm.tests.test_xmini_s1
"""

import base64
import hashlib
import json
import random
import shutil
import struct
import subprocess
import unittest
import zlib
from pathlib import Path

from algorithm.crypto.aes import cbc_encrypt
from algorithm.xmini.s1 import IV, KEY, build_plaintext, encode_message, permutations, x_mini_s1

FIXTURES = Path(__file__).with_name("fixtures")
VECTORS = json.loads((FIXTURES / "xmini_s1_vectors.json").read_text())


class MiniS1Tests(unittest.TestCase):
    def test_capture_vectors(self):
        for v in VECTORS:
            with self.subTest(counter=v["counter"], seconds=v["seconds"]):
                plain = bytes.fromhex(v["plaintext"])
                if "digest" in v:
                    self.assertEqual(
                        build_plaintext(
                            bytes.fromhex(v["digest"]), v["seconds"], v["perm8"], v["perm4"]
                        ),
                        plain,
                    )
                raw = base64.b64decode(v["s1"])
                self.assertEqual(raw[:6], b"\0" + struct.pack("<I", v["counter"]) + b"\1")
                self.assertEqual(cbc_encrypt(plain, KEY, IV), raw[6:54])
                self.assertEqual(zlib.crc32(plain), int.from_bytes(raw[54:58], "big"))
                self.assertEqual(zlib.crc32(raw[5:58]), int.from_bytes(raw[58:], "big"))

    def test_complete_trace(self):
        v = VECTORS[-1]
        message = (FIXTURES / "xmini_s1_message.bin").read_bytes()
        self.assertEqual(
            hashlib.sha256(message + struct.pack("<I", v["counter"])).hexdigest(), v["digest"]
        )
        p8, p4 = permutations(v["seed8"], v["seed4"])
        self.assertEqual((list(p8), list(p4)), (v["perm8"], v["perm4"]))
        args = dict(counter=v["counter"], seconds=v["seconds"], perm8=p8, perm4=p4)
        self.assertEqual(encode_message(message, **args), v["s1"])
        method, path, query, body_hash, mua = message.split(b"\n")
        self.assertEqual(body_hash, hashlib.sha256(b"").hexdigest().encode())
        self.assertEqual(x_mini_s1(method, path, query, b"", mua, **args), v["s1"])

    def test_nist_first_block(self):
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes(range(16))
        msg = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(cbc_encrypt(msg, key, iv)[:16].hex(), "7649abac8119b246cee98e9b12e9197d")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is an optional independent oracle")
    def test_aes_against_openssl(self):
        rng = random.Random(524)
        for n in (0, 1, 15, 16, 17, 31, 32, 44, 48, 64, 255, 1024):
            key, iv, data = rng.randbytes(16), rng.randbytes(16), rng.randbytes(n)
            expected = subprocess.check_output(
                ["openssl", "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex()], input=data
            )
            self.assertEqual(cbc_encrypt(data, key, iv), expected)

    def test_bad_permutations(self):
        with self.assertRaises(ValueError):
            build_plaintext(bytes(32), 0, range(8), range(1, 5))
        with self.assertRaises(ValueError):
            build_plaintext(bytes(32), 0, range(1, 9), (1, 1, 3, 4))


if __name__ == "__main__":
    unittest.main()
