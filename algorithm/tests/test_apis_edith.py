"""Offline tests for the edith read-surface package (query builders + client)."""

import base64
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import parse_qsl

from ..apis import EdithClient, GEO_PLAIN, PATH_PRELOAD, harvest_search, known_signal
from ..apis.params import comment_list_query, preload_query
from ..shield import decode_payload
from ..xmini import Session

FIXTURE = Path(__file__).parent / "fixtures/shield"
CLOCK = lambda: 1795758299.781  # noqa: E731
DEVICE_ID = "2261a27b-6e87-4e47-abb9-4d3d5b03bcfc"  # bound to fixtures/shield/s.xml


class QueryTests(unittest.TestCase):
    def test_preload_query_is_single_encoded_json(self):
        raw = preload_query("note-1", "tok-1")
        parsed = dict(parse_qsl(raw, keep_blank_values=True))
        self.assertEqual(parsed["source"], "search")
        data = json.loads(parsed["data"])  # fails on double-encoded bytes
        self.assertEqual(data[0]["id"], "note-1")
        self.assertEqual(data[0]["xsec_token"], "tok-1")
        self.assertNotIn("%25", raw)

    def test_comment_query_keeps_blank_values(self):
        parsed = dict(parse_qsl(comment_list_query("n1"), keep_blank_values=True))
        self.assertEqual(parsed["note_id"], "n1")
        self.assertEqual(parsed["start"], "")
        self.assertEqual(parsed["force_master"], "false")

    def test_geo_base64_with_trailing_newline(self):
        from urllib.parse import urlencode
        raw = urlencode([("geo", GEO_PLAIN)])
        parsed = dict(parse_qsl(raw, keep_blank_values=True))
        self.assertEqual(parsed["geo"][-1], "\n")

    def test_known_signal_shape(self):
        sig = json.loads(known_signal(1795758299781))
        self.assertTrue(sig["session_id"].endswith("-000"))
        self.assertEqual(sig["ug_device"]["last_act_time"], 1795758299781 // 86400000 * 86400000)
        self.assertIn("req_interval_info", sig)
        self.assertIn("h_status", sig)

    def test_harvest_search_both_shapes(self):
        nested = {"data": {"items": [{"model_type": "note", "note": {
            "id": "a", "xsec_token": "t", "user": {"userid": 7}}}]}}

        flat = {"data": {"items": [{"note_list": [
            {"id": "b", "xsec_token": "u", "note_card": {"user": {"userid": "8"}}},
            {"id": "c"}]}]}}  # c lacks token and must be skipped
        self.assertEqual(harvest_search(nested),
                         {"note_id": "a", "xsec_token": "t", "user_id": "7"})
        self.assertEqual(harvest_search(flat),
                         {"note_id": "b", "xsec_token": "u", "user_id": "8"})
        self.assertEqual(harvest_search({}), {})


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.profile = {
            "common": {
                "deviceId": DEVICE_ID,
                "did": "test-did",
                "sid": "session.123",
                "fid": "",
                "gid": "test-gid",
                "build": "9540805",
                "app_id": "ECFAAF01",
                "platform": "android",
            },
            "uniform_id": "test-uniform-id",
            "user_agent": "test-agent",
            "network": {"bandwidth": "1514640.0", "type": "test-network"},
        }
        self.telemetry = b'{"x146":"test-gid","measurement":1.000}'
        self.client = EdithClient(
            self.profile, FIXTURE / "s.xml", clock=CLOCK, time_offset_ms=914087
        )

    def metadata(self, req):
        first = req["headers"]["x-mini-mua"].split(".")[0]
        return json.loads(base64.urlsafe_b64decode(first + "=" * (-len(first) % 4)))

    def test_new_session_mua_and_counter_state(self):
        first, second = (self.client.build(PATH_PRELOAD, "source=search", self.telemetry),
                         self.client.build(PATH_PRELOAD, "source=search", self.telemetry))
        a, b = self.metadata(first), self.metadata(second)
        self.assertEqual((a["c"], b["c"]), (2, 3))
        self.assertEqual(a["k"], b["k"])
        for req, count in ((first, 2), (second, 3)):
            s1 = base64.b64decode(req["headers"]["x-mini-s1"])
            self.assertEqual(int.from_bytes(s1[1:5], "little"), count)
        other = EdithClient(self.profile, FIXTURE / "s.xml")
        self.assertNotEqual(a["k"], other.session.public_key.hex())

    def test_envelope_matches_proven_probe_shape(self):
        req = self.client.build(PATH_PRELOAD, "source=search", self.telemetry)
        h = req["headers"]
        self.assertEqual(h["xy-scene"], "fs=1&point=-1")
        cp = dict(parse_qsl(h["xy-common-params"]))
        # proven probe shape: t/launch_id are raw wall-clock seconds (offset
        # is only applied to the shield timestamp, time_offset_ms=0 in probes)
        self.assertEqual(cp["t"], "1795758299")
        self.assertEqual(cp["launch_id"], "1795758299")
        self.assertEqual(cp["x_trace_page_current"], "explore_feed")
        self.assertEqual(cp["sid"], "session.123")
        self.assertEqual(h["xy-direction"], "14")
        self.assertEqual(h["x-legacy-sid"], "session.123")
        self.assertIn("shield", h)
        payload = decode_payload(h["shield"])
        self.assertEqual(int.from_bytes(payload[70:78], "little"), 1795758299781)
        self.assertEqual(req["generation"]["counter"], 2)

    def test_endpoint_methods_produce_expected_paths_and_queries(self):
        req = self.client.build(PATH_PRELOAD, preload_query("n", "t"), self.telemetry)
        self.assertEqual(req["path"], "/api/sns/v1/note/detailfeed/preload")
        with patch.object(self.client, "fetch", wraps=self.client.fetch) as spy:
            self.client.search_notes("旅行", self.telemetry)
            (path, raw, _), _ = spy.call_args
            parsed = dict(parse_qsl(raw, keep_blank_values=True))
            self.assertEqual(path, "/api/sns/v10/search/notes")
            self.assertEqual(parsed["keyword"], "旅行")
            self.assertIn("known_signal", parsed)
            self.client.preload("n", "t", self.telemetry)
            self.client.hot_list(self.telemetry)
            self.client.search_user("x", self.telemetry)
        self.assertEqual(spy.call_count, 4)

    def test_input_binding_and_no_captured_header_configuration(self):
        with self.assertRaisesRegex(ValueError, "x146"):
            self.client.build(PATH_PRELOAD, "a=1", {"x146": "another-gid"})
        with self.assertRaisesRegex(ValueError, "profile requires exactly"):
            EdithClient({**self.profile, "x-mini-mua": "captured"}, FIXTURE / "s.xml")
        with self.assertRaisesRegex(ValueError, "verified for Android"):
            EdithClient({**self.profile, "common": {**self.profile["common"],
                                                    "build": "1"}}, FIXTURE / "s.xml")
        self.client.counter = 0x100000000
        with self.assertRaisesRegex(ValueError, "exhausted"):
            self.client.build(PATH_PRELOAD, "a=1", self.telemetry)


if __name__ == "__main__":
    unittest.main()
