"""Raw-input regression tests. No receiver, network or hardware is used."""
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
from satvuln.mission_example import measured_files
from satvuln.scanners.mission_measurements import INPUTS, _fcs, hardware, inventory

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


class RawInputs(unittest.TestCase):
    def test_standard_fcs_vector(self):
        self.assertEqual(_fcs(b"123456789"), 0x906e)

    def test_recovery_time_and_independent_debug_sample(self):
        cfg = dict(recovery_limit_ms=2, sample_period_us=1000)
        gaps, data = hardware(cfg, {"signals.bin": bytes([0, 1, 1, 3, 0, 5, 3])})
        self.assertEqual((gaps, data["debug_samples"], data["peak_us"]), (1, 1, 2000))
        self.assertEqual(hardware(cfg, {"signals.bin": bytes([0, 1, 0, 1, 3])})[0], 1)
        for trace in [[1, 3, 3], [0, 1, 1], [0, 2, 3], [0, 9, 3]]:
            with self.assertRaises(ValueError):
                hardware(cfg, {"signals.bin": bytes(trace)})

    def test_package_digest_against_known_bytes(self):
        # Independent SHA-256 test vector for the three bytes "abc".
        policy = {"approved": [dict(file="example.bin", name="example", version="1",
                                    sha256="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]}
        def check(name):
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w") as z:
                z.writestr(name, b"abc")
            return inventory(policy, {"packages.zip": output.getvalue()})
        self.assertEqual(check("example.bin")[0], 0)
        self.assertEqual(check("other.bin")[0], 2)
        with self.assertRaises(ValueError):
            check("../example.bin")


@unittest.skipUnless(Ed25519PrivateKey, "Optional signing dependency")
class DirectMission(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.mission.zip"
        self.files = measured_files()

    def scan(self, **changes):
        with zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, value in {**self.files, **changes}.items():
                if value is not None:
                    archive.writestr(name, value)
        return run_scan(str(self.path)).metadata

    def test_no_precomputed_outcomes(self):
        self.assertTrue(self.files.keys().isdisjoint(
            {"hardware.csv", "frames.csv", "commands.csv", "provenance.json", "bom.json"}))
        result = self.scan()
        self.assertTrue(result.synthetic)
        self.assertEqual(len(result.mission_checks), 15)
        for row in result.mission_checks:
            self.assertEqual((row["status"], row["mode"]), ("MATCH", "direct"))
            self.assertTrue(row["measurements"])
            self.assertLessEqual(len(row["detail"]), 256)
            self.assertIn("policy.json", row["artifacts"])

    def test_missing_inputs_do_not_fall_back_to_records(self):
        for control, inputs in INPUTS.items():
            with self.subTest(control=control):
                result = self.scan(**{inputs[0]: None})
                incomplete = {r["control"] for r in result.mission_checks if r["status"] == "UNASSESSED"}
                self.assertEqual(incomplete, {control})
                self.assertEqual(result.files_partial, 1)
        result = self.scan(**{"hardware.csv": b"untrusted"})
        self.assertEqual(result.files_unassessed, 1)

    def test_corrupt_inputs_block_the_coverage_gate(self):
        values = {"signals.bin": b"\0\1", "frame.ax": b"short", "access.json": b"{}",
                  "orbit.sig": b"short", "packages.zip": b"bad"}
        result = self.scan(**values)
        self.assertEqual({r["control"] for r in result.mission_checks if r["status"] == "UNASSESSED"},
                         set(INPUTS))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(self.path), "--fail-on", "MEDIUM"]), 1)

    def test_policy_matrix_and_frame_limits(self):
        policy = json.loads(self.files["policy.json"])
        policy["segments"]["link"]["max_packet_bytes"] = 8
        config = json.loads(self.files["access.json"])
        config["roles"]["reviewer"] = ["read"]
        rows = self.scan(**{"access.json": json.dumps(config), "policy.json": json.dumps(policy)})
        metrics = {r["control"]: r["measurements"] for r in rows.mission_checks}
        self.assertEqual(metrics["commands"]["missing"], 1)
        self.assertEqual(metrics["frames"]["oversize"], 3)
        config["default"] = "allow"
        rows = self.scan(**{"access.json": json.dumps(config)})
        decision = next(r for r in rows.mission_checks if r["control"] == "commands")
        self.assertEqual(decision["status"], "GAP")
        self.assertEqual(decision["measurements"]["excess"], 3)

    def test_signature_is_bound_to_exact_tle(self):
        changed = self.files["orbit.tle"].replace(b"\n", b"\r\n")
        row = next(r for r in self.scan(**{"orbit.tle": changed}).mission_checks if r["control"] == "orbit")
        self.assertEqual(row["status"], "GAP")
        self.assertEqual(row["measurements"]["signature_verified"], 0)
        self.assertEqual(row["measurements"]["checksum_count"], 2)

    def test_selftest_runs_local_checks_and_requires_actual_outcomes(self):
        out = io.StringIO()
        with patch("socket.create_connection", side_effect=AssertionError("unexpected network")), \
                patch("subprocess.run", side_effect=AssertionError("unexpected process")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(main(["mission-selftest"]), 0)
        result = json.loads(out.getvalue())
        self.assertTrue(result["passed"] and result["synthetic"])
        self.assertEqual(set(result["deviations"]), set(INPUTS))
        for name, value in result["deviations"].items():
            self.assertEqual(value["observed"], {name: "GAP"})
        with patch("satvuln.scanners.mission_measurements.CHECKS", {"hardware": lambda *_: (0, {})}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["mission-selftest"]), 1)
