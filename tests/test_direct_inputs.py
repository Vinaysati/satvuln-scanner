"""Offline direct-input checks use synthetic fixtures and never access a device."""
import contextlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.gui_server import AppState
from satvuln.mission_example import direct_files
from satvuln.scanners.direct_inputs import CHECKS

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


@unittest.skipUnless(Ed25519PrivateKey, "Install the direct extra to build signed fixtures")
class DirectInputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.mission.zip"
        self.files = direct_files()

    def write(self, changes):
        with zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in {**self.files, **changes}.items():
                if data is not None:
                    archive.writestr(name, data)

    def rows(self, **changes):
        self.write(changes)
        result = run_scan(str(self.path))
        return {r["control"]: r for r in result.metadata.mission_checks}

    def test_combined_direct_and_record_modes(self):
        with patch("socket.create_connection", side_effect=AssertionError("network")), \
                patch("subprocess.run", side_effect=AssertionError("process")):
            rows = self.rows()
        self.assertEqual(len(rows), 15)
        self.assertEqual({r["status"] for r in rows.values()}, {"MATCH"})
        self.assertEqual({k for k, r in rows.items() if r["mode"] == "direct"}, set(CHECKS))
        self.assertEqual(len(CHECKS), 10)
        self.assertEqual(rows["channel"]["measurements"]["p95_ms"], 60)
        self.assertEqual(rows["freshness"]["measurements"]["packets"], 3)
        self.assertEqual(rows["network"]["measurements"]["flows"], 1)
        self.assertEqual(rows["keys"]["measurements"]["signature_verified"], 1)
        self.assertTrue(all(len(r["detail"]) <= 256 for r in rows.values()))

    def test_ten_isolated_deviations(self):
        f = self.files
        cases = {
            "firmware": ("firmware.bin", f["firmware.bin"][:-1] + b"!"),
            "apid": ("routes.json", f["routes.json"].replace(b"lab-status", b"renamed")),
            "source": ("source.py", b"import requests\nrequests.get(url, verify=False)\n"),
            "dictionary": ("routes.json", f["routes.json"].replace(b"48", b"49")),
            "keys": ("telemetry.sig", bytes(64)),
            "freshness": ("clock.csv", f["clock.csv"].replace(b"200,250", b"200,800")),
            "channel": ("timing.csv", f["timing.csv"].replace(b"200,250", b"200,")),
            "client": ("settings.json", f["settings.json"].replace(b"true", b"false")),
            "api": ("openapi.json", f["openapi.json"].replace(b'[{"station": []}]', b'[]')),
            "network": ("network.pcap", f["network.pcap"].replace(b"\x01\xbb", b"\x01\xbc")),
        }
        self.assertEqual(set(cases), set(CHECKS))
        for name, (path, data) in cases.items():
            with self.subTest(name=name):
                rows = self.rows(**{path: data})
                self.assertEqual([k for k, v in rows.items() if v["status"] != "MATCH"], [name])
                self.assertEqual(rows[name]["status"], "GAP")

    def test_no_report_fallback_or_partial_parses(self):
        for file, names in [
            ("firmware.bin", {"firmware"}), ("routes.json", {"dictionary", "apid"}),
            ("source.py", {"source"}), ("telemetry.ccsds", {"keys", "apid", "freshness"}),
            ("timing.csv", {"channel"}), ("settings.json", {"client"}),
            ("openapi.json", {"api"}), ("network.pcap", {"network"})]:
            with self.subTest(file=file):
                rows = self.rows(**{file: None})
                self.assertEqual({k for k, v in rows.items() if v["status"] == "UNASSESSED"}, names)
        rows = self.rows(**{"firmware.bin": self.files["firmware.bin"][:53],
                            "source.py": b"def bad(", "network.pcap": self.files["network.pcap"][:-1],
                            "channel.cu8": b"short", "telemetry.ccsds": self.files["telemetry.ccsds"] + b"x"})
        for name in ("firmware", "source", "network", "channel", "apid", "freshness"):
            self.assertEqual(rows[name]["status"], "UNASSESSED")
        self.assertEqual(rows["keys"]["status"], "GAP")

    def test_repeated_counter_and_signature_are_independent(self):
        stream = self.files["telemetry.ccsds"]
        rows = self.rows(**{"telemetry.ccsds": stream[:18] + stream[9:18]})
        self.assertEqual(rows["freshness"]["status"], "GAP")
        self.assertEqual(rows["keys"]["status"], "GAP")
        self.assertEqual(rows["apid"]["status"], "MATCH")

    def test_untrusted_source_is_not_executed(self):
        policy = json.loads(self.files["policy.json"])
        policy["segments"]["space"]["source_file"] = "source.c"
        rows = self.rows(**{"policy.json": json.dumps(policy), "source.py": None,
                            "source.c": b"int status(void) { return 1; }"})
        self.assertEqual(rows["source"]["status"], "MATCH")
        rows = self.rows(**{"source.py": b"raise RuntimeError('PRIVATE')"})
        self.assertEqual(rows["source"]["status"], "MATCH")
        self.assertNotIn("PRIVATE", json.dumps(rows))

    def test_gui_and_cli(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["mission-example", "--direct", str(self.path)]), 0)
            self.assertEqual(main(["scan", str(self.path), "--fail-on", "MEDIUM"]), 0)
        result = AppState(self.path.parent.resolve()).scan({"target": self.path.name, "modules": ["protocol"]})
        self.assertEqual(sum(r["mode"] == "direct" for r in result["metadata"]["mission_checks"]), 5)
