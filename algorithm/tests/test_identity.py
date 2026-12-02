"""Identity lifetime semantics: pinned x302/x185, per-launch k/x303 rotation."""

import base64
import json
import unittest
from pathlib import Path

from algorithm.crypto.ecdsa_p256 import public_key, sign, verify
from algorithm.crypto.x25519 import x25519
from algorithm.identity import PROFILE_FIELDS, Identity, LaunchKeys, fresh_profile

FIXTURE = json.loads(
    (Path(__file__).with_name("fixtures") / "xmini_mua_vectors.json").read_text()
)


class EcdsaP256Tests(unittest.TestCase):
    def test_sign_verify_roundtrip(self):
        priv = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        pub = public_key(priv)
        signature = sign(b"sample", priv, nonce=0x815C249BD32C07C85E5A5E39EB9BFBA3)
        self.assertTrue(verify(b"sample", signature, pub))
        self.assertFalse(verify(b"other", signature, pub))

    def test_deterministic_signature_bytes(self):
        priv = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        first = sign(b"sample", priv, nonce=0x815C249BD32C07C85E5A5E39EB9BFBA3)
        second = sign(b"sample", priv, nonce=0x815C249BD32C07C85E5A5E39EB9BFBA3)
        self.assertEqual(first, second)
        self.assertGreaterEqual(len(first), 64)
        self.assertEqual(first[0], 0x30)

    def test_der_shape_matches_sample(self):
        signature = sign(b"m", 1)
        self.assertEqual(signature[0], 0x30)
        self.assertLessEqual(len(signature), 72)


class IdentityTests(unittest.TestCase):
    def test_pinned_values_stable_across_launches(self):
        identity = Identity.generate()
        first = identity.launch(private_key=bytes(range(32)))
        second = identity.launch(private_key=bytes(range(1, 33)))
        self.assertNotEqual(first.public_hex, second.public_hex)
        self.assertNotEqual(first.x303, second.x303)
        self.assertEqual(identity.apply({}, first)["x302"], identity.x302)
        self.assertEqual(identity.apply({}, second)["x302"], identity.x302)
        self.assertEqual(identity.apply({}, first)["x185"], identity.x185)

    def test_x303_binds_launch_public_key(self):
        identity = Identity.generate()
        launch = identity.launch(private_key=bytes(range(32)))
        self.assertEqual(launch.public_hex, x25519(bytes(range(32))).hex())
        self.assertEqual(len(launch.public_hex), 64)
        self.assertEqual(launch.public_hex, launch.public_hex.lower())
        # DER length varies 70-72B, so padding chars may or may not appear;
        # a properly padded b64 string is always a multiple of four characters.
        self.assertEqual(len(launch.x303) % 4, 0)
        signature = base64.b64decode(launch.x303)
        self.assertTrue(verify(launch.public_hex.encode(), signature, identity.p256_public()))

    def test_validate_detects_substitution(self):
        identity = Identity.generate()
        launch = identity.launch()
        telemetry = json.loads(FIXTURE["trace"]["payload_json"])
        applied = identity.apply(telemetry, launch)
        identity.validate(applied, launch)
        with self.assertRaises(ValueError):
            identity.validate({**applied, "x302": "0" * 32}, launch)
        with self.assertRaises(ValueError):
            identity.validate({**applied, "x303": telemetry["x303"]}, launch)

    def test_apply_keeps_x146(self):
        identity = Identity.generate()
        launch = identity.launch()
        telemetry = json.loads(FIXTURE["trace"]["payload_json"])
        applied = identity.apply(telemetry, launch)
        self.assertEqual(applied["x146"], telemetry["x146"])
        self.assertEqual(applied["x303"], launch.x303)
        self.assertEqual(applied["x185"], identity.x185)

    def test_save_load_roundtrip(self):
        identity = Identity.generate({"x46": "0123456789abcdef"})
        path = Path(__file__).with_name("fixtures") / "_identity_tmp.json"
        try:
            identity.save(path)
            loaded = Identity.load(path)
            self.assertEqual(loaded.x302, identity.x302)
            self.assertEqual(loaded.x185, identity.x185)
            self.assertEqual(loaded.p256_private, identity.p256_private)
            self.assertEqual(loaded.profile, identity.profile)
            launch = identity.launch(private_key=bytes(32))
            signature = base64.b64decode(launch.x303)
            self.assertTrue(verify(launch.public_hex.encode(), signature, loaded.p256_public()))
        finally:
            path.unlink(missing_ok=True)

    def test_profile_rejects_foreign_keys(self):
        with self.assertRaises(ValueError):
            Identity.generate({"model": "M2012K11AC"})

    def test_generate_fills_measurement_fields(self):
        identity = Identity.generate({"x46": "0123456789abcdef"})
        self.assertEqual(identity.profile["x46"], "0123456789abcdef")
        for key in PROFILE_FIELDS:
            self.assertIn(key, identity.profile)
        self.assertEqual(identity.profile["x137"], identity.profile["x137"].upper())
        self.assertEqual(len(identity.profile["x46"]), 16)
        self.assertEqual(len(identity.profile["x137"]), 32)
        self.assertRegex(identity.profile["x180"], r"^[0-9a-f-]{36}$")

    def test_fresh_profile_shapes_match_samples(self):
        profile = fresh_profile()
        self.assertEqual(len(profile["x46"]), 16)
        self.assertEqual(int(profile["x46"], 16) >= 0, True)
        self.assertEqual(len(profile["x85"]), 64)
        self.assertEqual(profile["x231"], profile["x232"])
        self.assertEqual(profile["x236"], profile["x237"])
        self.assertLess(profile["x236"], profile["x231"])
        self.assertGreater(profile["x236"], 0)
        self.assertEqual(len(profile["x137"]), 32)
        self.assertRegex(profile["x47"], r"^[0-9a-f-]{35}$")
        self.assertNotIn("x145", profile)


class LaunchPersistenceTests(unittest.TestCase):
    TMP = Path(__file__).with_name("fixtures") / "_launch_tmp.json"

    def setUp(self):
        self.identity = Identity.generate()

    def tearDown(self):
        self.TMP.unlink(missing_ok=True)

    def test_launch_save_load_roundtrip(self):
        launch = self.identity.launch(private_key=bytes(range(32)))
        launch.save(self.TMP)
        loaded = LaunchKeys.load(self.TMP)
        self.assertEqual(loaded.private, launch.private)
        self.assertEqual(loaded.public_hex, launch.public_hex)
        self.assertEqual(loaded.x303, launch.x303)
        self.assertEqual(loaded.random_s, launch.random_s)

    def test_launch_session_constant(self):
        launch = self.identity.launch(private_key=bytes(range(32)))
        a, b = launch.session(), launch.session()
        self.assertEqual(a.public_key.hex(), launch.public_hex)
        self.assertEqual(a.random_s, b.random_s)
        self.assertEqual(a.public_key, b.public_key)
        self.assertEqual(a.shared_secret, b.shared_secret)

    def test_launch_tamper_detected(self):
        launch = self.identity.launch()
        launch.save(self.TMP)
        payload = json.loads(self.TMP.read_text())
        payload["public_hex"] = "00" * 32
        self.TMP.write_text(json.dumps(payload))
        with self.assertRaises(ValueError):
            self.identity.ensure_launch(self.TMP)

    def test_ensure_launch_reuses_then_rotates(self):
        first = self.identity.ensure_launch(self.TMP)
        second = self.identity.ensure_launch(self.TMP)
        self.assertEqual(first.private, second.private)
        self.assertEqual(first.x303, second.x303)
        rotated = self.identity.ensure_launch(self.TMP, new=True)
        self.assertNotEqual(first.private, rotated.private)
        self.assertNotEqual(first.x303, rotated.x303)
        reused = self.identity.ensure_launch(self.TMP)
        self.assertEqual(rotated.private, reused.private)

    def test_rotated_x303_still_binds_identity_key(self):
        rotated = self.identity.ensure_launch(self.TMP, new=True)
        signature = base64.b64decode(rotated.x303)
        self.assertTrue(
            verify(rotated.public_hex.encode(), signature, self.identity.p256_public())
        )


if __name__ == "__main__":
    unittest.main()

    def test_shapes_match_samples(self):
        identity = Identity.generate()
        self.assertEqual(len(identity.x302), 32)
        self.assertTrue(all(c in "0123456789ABCDEF" for c in identity.x302))
        self.assertEqual(len(identity.x185), 16)
        launch = identity.launch()
        self.assertNotIn("\n", launch.x303)
        base64.b64decode(launch.x303)


if __name__ == "__main__":
    unittest.main()
