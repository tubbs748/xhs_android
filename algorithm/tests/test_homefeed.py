"""Client integration tests, using explicit offline inputs and native golden bytes."""

import base64
import copy
import gzip
import http.client
import io
import json
import unittest
import uuid
import zlib
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qsl

from ..crypto.aes import cbc_decrypt
from ..homefeed import HomefeedClient
from ..shield import decode_payload, get_request_message, shield_from_xml
from ..xmini import Session

FIXTURE = Path(__file__).parent / "fixtures/shield"


class HomefeedTests(unittest.TestCase):
    def test_complete_request_matches_before_refactor(self):
        golden = json.loads((FIXTURE.parent / "homefeed-golden.json").read_text())
        session = Session.create(private_key=bytes(range(32)), random_s=bytes(range(64)))
        with (
            patch("algorithm.homefeed.client.Session.create", return_value=session),
            patch("uuid.uuid4", return_value=uuid.UUID(int=1)),
            patch("secrets.token_hex", side_effect=lambda n: "ab" * n),
            patch("algorithm.versions.TINY_SDK_VERSION", "2.10.5"),  # golden captured on 9.54.0
        ):
            client = HomefeedClient(
                golden["profile"],
                FIXTURE / "s.xml",
                clock=lambda: 1795758299.781,
                time_offset_ms=914087,
            )
            actual = client.build(golden["telemetry"].encode())
        self.assertEqual(actual, golden["request"])

    def setUp(self):
        self.ref = json.loads((FIXTURE / "reference.json").read_text())
        self.profile = {
            "common": {
                "deviceId": self.ref["device_id"],
                "did": "test-did",
                "sid": "",
                "fid": "",
                "gid": "test-gid",
                "build": "9540805",
                "app_id": "ECFAAF01",
                "platform": "android",
            },
            "uniform_id": "test-uniform-id",
            "user_agent": "test-agent",
            "known_signal": {"battery": 98, "device_model": "test model"},
            "network": {"bandwidth": "1514640.0", "type": "test-network"},
        }
        self.telemetry = b'{"x146":"test-gid","measurement":1.000}'
        self.client = HomefeedClient(
            self.profile, FIXTURE / "s.xml", clock=lambda: 1795758299.781, time_offset_ms=914087
        )

    def metadata(self, req):
        first = req["headers"]["x-mini-mua"].split(".")[0]
        return json.loads(base64.urlsafe_b64decode(first + "=" * (-len(first) % 4)))

    def test_new_session_mua_and_counter_state(self):
        first, second = self.client.build(self.telemetry), self.client.build(self.telemetry)
        a, b = self.metadata(first), self.metadata(second)
        self.assertEqual((a["c"], b["c"]), (2, 3))
        self.assertEqual(a["k"], b["k"])
        self.assertNotIn("t", a)
        other = HomefeedClient(self.profile, FIXTURE / "s.xml")
        self.assertNotEqual(a["k"], other.session.public_key.hex())
        for req, count in ((first, 2), (second, 3)):
            cipher = req["headers"]["x-mini-mua"].split(".")[1]
            cipher = base64.urlsafe_b64decode(cipher + "=" * (-len(cipher) % 4))
            secret = self.client.session.shared_secret
            self.assertEqual(
                zlib.decompress(cbc_decrypt(cipher, secret[:16], secret[16:])), self.telemetry
            )
            s1 = base64.b64decode(req["headers"]["x-mini-s1"])
            self.assertEqual(int.from_bytes(s1[1:5], "little"), count)
        previous = json.loads(dict(parse_qsl(second["raw_query"]))["known_signal"])[
            "req_interval_info"
        ]
        self.assertEqual(previous["req_id"], first["headers"]["X-B3-TraceId"])

    def test_clock_domain_and_final_headers(self):
        request = self.client.build(self.telemetry)
        h = request["headers"]
        cp = dict(parse_qsl(h["xy-common-params"]))
        self.assertEqual(cp["t"], "1795759213")
        self.assertEqual(cp["launch_id"], "1795758299")
        payload = decode_payload(h["shield"])
        self.assertEqual(int.from_bytes(payload[70:78], "little"), 1795758299781)
        self.assertEqual(int.from_bytes(payload[80:88], "little"), 914087)
        self.assertIn("xy-platform-info", h)
        self.assertIn("xy-direction", h)

    def test_independent_native_golden_message_and_shield(self):
        parts = {
            p["name"]: p["value"] for p in json.loads((FIXTURE / "message-parts.json").read_text())
        }
        message = get_request_message(parts["path"], parts["encoded_query"], parts)
        self.assertEqual(message, (FIXTURE / "message.bin").read_bytes())
        self.assertEqual(
            shield_from_xml(
                FIXTURE / "s.xml",
                message,
                **{
                    k: self.ref[k] for k in ("build", "device_id", "timestamp_ms", "time_offset_ms")
                },
            ),
            self.ref["shield"],
        )
        parts.pop("xy-direction")
        self.assertNotEqual(
            get_request_message(parts["path"], parts["encoded_query"], parts), message
        )

    def test_input_binding_and_no_captured_header_configuration(self):
        with self.assertRaisesRegex(ValueError, "x146"):
            self.client.build({"x146": "another-gid"})
        with self.assertRaisesRegex(ValueError, "profile requires exactly"):
            HomefeedClient({**self.profile, "x-mini-mua": "captured"}, FIXTURE / "s.xml")
        self.client.counter = 0x100000000
        with self.assertRaisesRegex(ValueError, "exhausted"):
            self.client.build(self.telemetry)

    def test_query_serialization_preserves_empty_values(self):
        original = copy.deepcopy(self.profile)
        req = self.client.build(self.telemetry, query={"preview_ad": "a+b /中文"})
        self.assertIn("preview_ad=a%2Bb%20%2F%E4%B8%AD%E6%96%87", req["raw_query"])
        self.assertIn("cursor_score=&", req["raw_query"])
        self.assertEqual(dict(parse_qsl(req["raw_query"], keep_blank_values=True))["geo"][-1], "\n")
        self.assertEqual(self.profile, original)

    def response(self, status, value, zipped=False):
        body = json.dumps(value).encode()
        if zipped:
            body = gzip.compress(body)
        head = (
            f"HTTP/1.1 {status} Test\r\nContent-Length: {len(body)}\r\n"
            "Set-Cookie: acw_tc=unit-test; Path=/; Secure; HttpOnly\r\n"
        )
        if zipped:
            head += "Content-Encoding: gzip\r\n"
        socket = Mock()
        socket.makefile.return_value = io.BytesIO(head.encode() + b"\r\n" + body)
        response = http.client.HTTPResponse(socket)
        response.begin()
        return response

    def test_sender_cookie_gzip_and_status(self):
        conn = Mock()
        conn.getresponse.side_effect = [
            self.response(200, {"code": 0, "success": True, "data": [{"id": "test"}]}, True),
            self.response(406, {"code": 0, "success": True, "data": {}}),
        ]
        with patch("algorithm.homefeed.transport.http.client.HTTPSConnection", return_value=conn):
            first = self.client.fetch(self.telemetry)
            second = self.client.fetch(self.telemetry)
        self.assertTrue(first["ok"])
        self.assertEqual(first["note_count"], 1)
        self.assertFalse(second["ok"])
        self.assertEqual(conn.request.call_args.kwargs["headers"]["Cookie"], "acw_tc=unit-test")
        self.assertEqual(conn.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
