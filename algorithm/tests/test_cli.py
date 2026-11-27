"""CLI integration checks: offline build never sends and shield matches native bytes."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from algorithm.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


class CliTests(unittest.TestCase):
    def test_homefeed_build_does_not_send(self):
        sample = json.loads((FIXTURES / "homefeed-golden.json").read_text())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "profile.json").write_text(json.dumps(sample["profile"]))
            (root / "telemetry.json").write_text(sample["telemetry"])
            args = [
                "homefeed",
                "build",
                "--profile",
                str(root / "profile.json"),
                "--telemetry",
                str(root / "telemetry.json"),
                "--prefs",
                str(FIXTURES / "shield/s.xml"),
                "--out",
                str(root / "out"),
            ]
            with (
                patch("algorithm.homefeed.transport.http.client.HTTPSConnection") as network,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(main(args), 0)
                network.assert_not_called()
            saved = json.loads((root / "out/request.json").read_text())
            self.assertEqual(saved["generation"]["mua"], "new-session-encoding")
            self.assertFalse((root / "out/response.bin").exists())

    def test_shield_command_matches_native_header(self):
        ref = json.loads((FIXTURES / "shield/reference.json").read_text())
        output = io.StringIO()
        args = [
            "shield",
            "--prefs",
            str(FIXTURES / "shield/s.xml"),
            "--message",
            str(FIXTURES / "shield/message.bin"),
            "--device-id",
            ref["device_id"],
            "--build",
            ref["build"],
            "--timestamp-ms",
            str(ref["timestamp_ms"]),
            "--time-offset-ms",
            str(ref["time_offset_ms"]),
        ]
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(args), 0)
        self.assertEqual(output.getvalue().strip(), ref["shield"])
