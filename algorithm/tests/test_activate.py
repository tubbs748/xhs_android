"""Native POST vectors, business errors, challenge modes and exact transport bytes."""

import base64
import contextlib
import gzip
import io
import json
import stat
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

from algorithm.activate import ActivateClient, interpret_response
from algorithm.activate.params import FIELDS, PATH, encode_form
from algorithm.cli import main
from algorithm.crypto.aes import _cbc_encrypt
from algorithm.shield import get_request_message, shield
from algorithm.shield.storage import IV, _round_keys
from algorithm.xmini import permutations, x_mini_s1, x_mini_sig

FIX = Path(__file__).parent / "fixtures"


def config():
    p = json.loads((FIX / "homefeed-golden.json").read_text())["profile"]
    fields = {k: "" for k in FIELDS if k != "client_public_key_base64"}
    fields.update(
        install_first_open=True,
        after_register=False,
        did_cur_value=p["common"]["did"],
        source="0",
        extra_data='{"a":"空 格+~*"}',
    )
    return dict(
        common=p["common"],
        unsigned_headers={"xy-scene": "fs=0&point=0"},
        user_agent=p["user_agent"],
        uniform_id=p["uniform_id"],
        form=fields,
    )


class ActivateTests(unittest.TestCase):
    def setUp(self):
        self.config = config()
        self.client = ActivateClient(
            self.config, FIX / "shield/s.xml", clock=lambda: 1795758299.781
        )
        self.telemetry = {"x146": self.config["common"]["gid"], "measurement": 12}

    def response(self, status=200, value=None, headers=()):
        return {
            "status": status,
            "headers": list(headers),
            "body": json.dumps(value if value is not None else {}).encode(),
        }

    def test_native_form_message_and_complete_shield(self):
        fixtures = json.loads((FIX / "activate-native.json").read_text())
        for case in fixtures["cases"]:
            with self.subTest(case=case["name"]):
                body = encode_form(case["fields"])
                self.assertEqual(body.decode(), case["body"])
                message = get_request_message(PATH, "", case["headers"]) + body
                self.assertEqual(message.hex(), case["message_hex"])
                self.assertEqual(
                    shield(bytes.fromhex(case["key_hex"]), message, **case["args"]),
                    case["headers"]["shield"],
                )

    def test_request_uses_same_encoded_body_for_every_signature(self):
        req = self.client.build(self.telemetry)
        h = req["headers"]
        self.assertNotIn("xy-direction", h)
        self.assertEqual(h["xy-scene"], "fs=0&point=0")
        inputs = (b"POST", PATH.encode(), b"", req["body"].encode(), h["x-mini-mua"].encode())
        self.assertEqual(h["x-mini-sig"], x_mini_sig(*inputs))
        p8, p4 = permutations(1795758299)
        self.assertEqual(
            h["x-mini-s1"], x_mini_s1(*inputs, counter=2, seconds=1795758299, perm8=p8, perm4=p4)
        )
        self.assertEqual(int(h["Content-Length"]), len(req["body"].encode()))
        form = parse_qs(req["body"], keep_blank_values=True)
        self.assertEqual(form["extra_data"], [self.config["form"]["extra_data"]])
        self.assertEqual(form["install_first_open"], ["true"])
        self.assertEqual(form["client_public_key_base64"], [self.client.exchange_public_key])
        self.assertTrue(h["xy-platform-info"].endswith(self.config["common"]["deviceId"]))

    def test_business_error_is_not_activation_success(self):
        for body in [
            b"{}",
            b"not json",
            b"[]",
            b'{"success":false,"code":-18001,"msg":"login required"}',
            b'{"success":true,"code":0,"data":{}}',
            b'{"success":true,"code":0,"data":{"session":"session.","userid":"u"}}',
        ]:
            self.assertFalse(interpret_response(200, body)["ok"])
        body = b'{"success":true,"code":0,"data":{"session":"123","userid":"user"}}'
        self.assertEqual(
            interpret_response(200, body)["identity"], {"sid": "session.123", "uid": "user"}
        )
        self.assertFalse(interpret_response(406, body)["ok"])

    def test_mode1_preserved_and_never_converted_or_retried(self):
        record = bytes.fromhex("01000000000000000000000000000000") + bytes(range(64))
        value = base64.b64encode(
            _cbc_encrypt(record, _round_keys(self.config["common"]["deviceId"]), IV)
        ).decode()
        self.client.transport.send = Mock(
            return_value=self.response(406, headers=[("XY-TER-STR", value)])
        )
        result = self.client.fetch(self.telemetry)
        self.client.transport.send.assert_called_once()
        response = result["attempts"][0]["response"]
        self.assertEqual(response["main_hmac"], value)
        self.assertEqual(response["challenge_mode"], 1)
        self.assertFalse(result["ok"])

    def test_mode4_retry_is_bounded_and_regenerates_xmini(self):
        value = ET.parse(FIX / "shield/s.xml").find("string[@name='main_hmac']").text
        self.client.transport.send = Mock(
            return_value=self.response(406, headers=[("xy-ter-str", value)])
        )
        result = self.client.fetch(self.telemetry)
        self.assertEqual(self.client.transport.send.call_count, 2)
        a, b = (x["request"] for x in result["attempts"])
        self.assertEqual(a["body"], b["body"])
        self.assertEqual((a["generation"]["counter"], b["generation"]["counter"]), (2, 3))
        self.assertNotEqual(a["headers"]["x-mini-mua"], b["headers"]["x-mini-mua"])
        self.assertEqual(
            result["attempts"][-1]["response"]["challenge_error"], "retry limit reached"
        )

    def test_malformed_challenge_is_retained_without_retry(self):
        for value in ("", "invalid%", "AAAA"):
            self.client.transport.send = Mock(
                return_value=self.response(406, headers=[("xy-ter-str", value)])
            )
            result = self.client.fetch(self.telemetry)
            self.assertEqual(result["attempts"][0]["response"]["main_hmac"], value)
            self.assertIn("challenge_error", result["attempts"][0]["response"])
            self.client.transport.send.assert_called_once()

    def test_transport_exact_bytes_gzip_cookie_and_business_failure(self):
        import http.client

        wire = gzip.compress(b'{"success":false,"code":-18001}')
        raw = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"
            b"Set-Cookie: test_cookie=one; Path=/; Secure\r\nContent-Length: "
            + str(len(wire)).encode()
            + b"\r\n\r\n"
            + wire
        )

        class Socket:
            def makefile(self, *args, **kwargs):
                return io.BytesIO(raw)

        def response():
            r = http.client.HTTPResponse(Socket())
            r.begin()
            return r

        connection = Mock()
        connection.getresponse.side_effect = [response(), response()]
        with patch(
            "algorithm.activate.transport.http.client.HTTPSConnection", return_value=connection
        ):
            first = self.client.fetch(self.telemetry)
            self.assertEqual(first["attempts"][0]["response"]["code"], -18001)
            self.assertFalse(first["ok"])
            self.client.fetch(self.telemetry)
        calls = connection.request.call_args_list
        self.assertEqual(calls[0].kwargs["body"], self.client.body)
        headers = {k.lower(): v for k, v in calls[1].kwargs["headers"].items()}
        self.assertEqual(headers["cookie"], "test_cookie=one")

    def test_cli_build_is_offline_and_private_key_is_protected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "config.json").write_text(json.dumps(self.config))
            (root / "telemetry.json").write_text(json.dumps(self.telemetry))
            args = [
                "activate",
                "build",
                "--config",
                str(root / "config.json"),
                "--telemetry",
                str(root / "telemetry.json"),
                "--prefs",
                str(FIX / "shield/s.xml"),
                "--out",
                str(root / "out"),
            ]
            with (
                patch("algorithm.activate.transport.http.client.HTTPSConnection") as network,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(main(args), 0)
                network.assert_not_called()
            self.assertEqual(
                stat.S_IMODE((root / "out/account-exchange-private.key").stat().st_mode), 0o600
            )
            req = json.loads((root / "out/request-1.json").read_text())
            self.assertEqual((root / "out/body-1.bin").read_bytes(), req["body"].encode())

    def test_device_mismatch_and_counter_overflow_fail(self):
        wrong = config()
        wrong["form"]["did_cur_value"] = "mismatch"
        with self.assertRaises(ValueError):
            ActivateClient(wrong, FIX / "shield/s.xml")
        with self.assertRaises(ValueError):
            self.client.build({"x146": "another-device"})
        self.client.counter = 0x100000000
        with self.assertRaises(ValueError):
            self.client.build(self.telemetry)
