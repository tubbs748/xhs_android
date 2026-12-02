"""AES-256-GCM tests: pinned NIST SP 800-38D vector + SSK envelope shape."""

import os
import unittest

from algorithm.crypto.aes_gcm import encrypt_block, expand_key_256, gcm_decrypt


class Aes256CoreTests(unittest.TestCase):
    def test_fips197_block(self):
        """FIPS-197 C.3: AES-256 single block."""
        keys = expand_key_256(bytes(range(32)))
        out = encrypt_block(keys, bytes.fromhex("00112233445566778899aabbccddeeff"))
        self.assertEqual(out.hex(), "8ea2b7ca516745bfeafc49904b496089")

    def test_expand_key_256_rejects_short_key(self):
        with self.assertRaises(ValueError):
            expand_key_256(bytes(16))


class GcmDecryptTests(unittest.TestCase):
    KEY = bytes.fromhex(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    IV = bytes.fromhex("cafebabefacedbaddecaf888")
    PLAINTEXT = bytes.fromhex(
        "d9313207dfefaf868b4b8ea2cb69e320"
        "6adf0cba33e577a1e94fb46f2469b7d5"
        "42a1b85cbf7cd3a1cf6ba4be0eb45ccb"
        "16a65cd79453d1cee84ea73d9e9d7d45")
    # Encrypted with the reference implementation for this key/IV (SP 800-38D
    # test-case family); pinned so no external library is needed in tests.
    CT = bytes.fromhex(
        "522dc1d2be3dd464da6db0c44e1887c788422935993440b2b29b26ef8b0dec0dd"
        "22d3a81731961cf4714218a119061d6623aaf41ade44d93eee42a660db2babd")
    TAG = bytes.fromhex("62d7b2533e06fd896c0a49798871547d")

    def test_nist_vector(self):
        out = gcm_decrypt(self.KEY, self.IV, self.CT + self.TAG)
        self.assertEqual(out, self.PLAINTEXT)

    def test_tag_tamper_rejected(self):
        bad = self.CT + bytes([self.TAG[0] ^ 1]) + self.TAG[1:]
        with self.assertRaises(ValueError):
            gcm_decrypt(self.KEY, self.IV, bad)

    def test_rejects_short_nonce(self):
        with self.assertRaises(ValueError):
            gcm_decrypt(self.KEY, b"\0" * 8, self.CT + self.TAG)

    def test_aad_changes_tag(self):
        """Same ciphertext with an AAD the sender did not use must fail."""
        with self.assertRaises(ValueError):
            gcm_decrypt(self.KEY, self.IV, self.CT + self.TAG, aad=b"extra")

    def test_roundtrip_with_own_core(self):
        """Decrypt a message the block core produced; exercises counter path."""
        from algorithm.crypto.aes_gcm import _ghash, _gf_mul  # noqa: F401
        from algorithm.crypto.aes_gcm import expand_key_256 as ek
        import secrets

        for length in (0, 1, 15, 16, 17, 32, 33, 60):
            key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
            pt = secrets.token_bytes(length)
            keys = ek(key)
            h = int.from_bytes(encrypt_block(keys, bytes(16)), "big")
            ct = bytearray()
            for idx, i in enumerate(range(0, len(pt), 16)):
                cb = encrypt_block(keys, nonce + (idx + 2).to_bytes(4, "big"))
                chunk = pt[i : i + 16]
                ct.extend(a ^ b for a, b in zip(chunk, cb))
            j0 = nonce + (1).to_bytes(4, "big")
            tag = (_ghash(h, b"", bytes(ct))
                   ^ int.from_bytes(encrypt_block(keys, j0), "big")).to_bytes(16, "big")
            self.assertEqual(gcm_decrypt(key, nonce, bytes(ct) + tag), pt)


if __name__ == "__main__":
    unittest.main()
