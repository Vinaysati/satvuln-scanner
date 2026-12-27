"""Regression checks use isolated text, inert library fixtures and generated noise."""
from __future__ import annotations

import contextlib
import io
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.knowledge_base import match_advisories
from satvuln.lab import generate
from satvuln.models import Severity
from satvuln.reporting.console import render_console_report
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.rf_capture import capture_and_analyze, compute_psd_spectrum


class FileChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def check_file(self, name, data):
        path = self.root / name
        if isinstance(data, str):
            data = data.encode()
        path.write_bytes(data)
        return run_scan(str(path))

    def ids(self, name, data):
        return [row.id for row in self.check_file(name, data).findings]

    def test_same_switches_in_yaml_and_json(self):
        expected = ["SAT-GND-AUTH-DISABLED", "SAT-GND-TLS-DISABLED"]
        self.assertEqual(self.ids("a.json", '{"tls_enabled":false,"auth_required":false}'), expected)
        for name in ("a.yaml", "a.yml"):
            self.assertEqual(self.ids(name, 'tls_enabled: false\nauth_required: false\n'), expected)
            self.assertEqual(self.ids(name, 'api:\n  "tls_enabled": OFF # demo\n  auth_required: "false"'), expected)
            self.assertEqual(self.ids(name, 'tls_enabled: true\nauth_required: true'), [])

    def test_yaml_block_text_comments_and_sequence_items(self):
        text = "# tls_enabled: false\nhelp: |\n  auth_required: false\nitems:\n  - mfa_enabled: false"
        self.assertEqual(self.ids("a.yaml", text), ["SAT-GND-MFA-DISABLED"])

    def test_verification_is_distinct_from_transport(self):
        for name, text in [
            ("a.json", '{"tls_enabled":true,"verify_tls":false,"tls_debug":false}'),
            ("a.yaml", 'tls:\n  enabled: true\n  verify: false\n  debug: false'),
            ("a.yml", "verify-ssl: 'off'")]:
            self.assertEqual(self.ids(name, text), ["SAT-GND-CERT-VERIFY-OFF"])
        self.assertEqual(self.ids("a.json", '{"tls":{"enabled":false,"debug":false}}'), ["SAT-GND-TLS-DISABLED"])

    def test_exact_pins_only(self):
        self.assertEqual(self.ids("requirements.txt", "Requests[security]==2.31.0 # pinned"), ["SAT-CVE-2024-35195"])
        for spec in (">=2.28.1", "!=2.31.0", "==2.*", "==2.31.0; python_version<'3.8'", "==2.31.0rc1"):
            self.assertEqual(self.ids("requirements.txt", "requests"+spec), [])
        self.assertEqual(self.ids("requirements.txt", "urllib3==2.0.5"), [])
        self.assertEqual(self.ids("package.json", '{"dependencies":{"requests":"2.31.0"}}'), [])
        self.assertEqual(self.ids("deps.json", '{"dependencies":{"requests":"^2.31.0"}}'), [])

    def test_ecosystem_and_version_evidence(self):
        component = dict(name="requests", version="2.31.0", purl="pkg:npm/requests@2.31.0")
        self.assertEqual(self.ids("sbom.json", json.dumps({"components":[component]})), [])
        component["purl"] = "pkg:pypi/requests@2.31.0"
        row, = self.check_file("sbom.json", json.dumps({"components":[component]})).findings
        self.assertEqual(row.id, "SAT-CVE-2024-35195")
        self.assertIn("2.32.0", row.evidence)
        self.assertTrue(row.metadata["reference"].endswith("CVE-2024-35195"))

    def test_header_flag_never_establishes_link_security(self):
        generate(self.root)
        report = run_scan(str(self.root))
        rows = [f for f in report.findings if f.id == "SAT-PROTO-CCSDS-TC-NO-SECHDR"]
        self.assertEqual({f.module for f in rows}, {"protocol_audit", "pcap_audit"})
        for f in rows:
            self.assertEqual(f.metadata["link_protection"], "unknown")
            self.assertEqual(f.severity, Severity.INFO)
            self.assertEqual(f.cvss_score, 0)
            self.assertEqual(f.sparta_id, "N/A")
        filtered = run_scan(str(self.root), min_severity=Severity.HIGH)
        self.assertFalse(any("CCSDS" in f.id for f in filtered.findings))

    def test_invalid_capture_is_unassessed_in_all_outputs(self):
        for name in ("bad.pcap", "bad.pcapng", "bad.cap", "bad.kiss", "bad.kss"):
            r = self.check_file(name, "This is ordinary text, not a capture.")
            self.assertEqual(r.risk_rating, "UNASSESSED")
            self.assertEqual((r.metadata.files_inspected, r.metadata.captures_unassessed), (0, 1))
            self.assertIn("UNASSESSED", render_console_report(r, use_color=False))
            self.assertIn("UNASSESSED", render_markdown_report(r))
            self.assertIn("UNASSESSED", render_html_report(r))
            self.assertFalse(json.loads(render_sarif_report(r))["runs"][0]["invocations"][0]["executionSuccessful"])

    def test_mixed_scope_keeps_valid_findings_and_fails_coverage_gate(self):
        self.check_file("bad.pcap", b"x")
        self.check_file("good.json", '{"verify_tls":false}')
        r = run_scan(str(self.root))
        self.assertEqual(len(r.findings), 1)
        self.assertEqual((r.metadata.files_skipped, r.metadata.files_inspected), (1, 1))
        self.assertEqual(r.metadata.captures_unassessed, 1)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(self.root), "--fail-on", "CRITICAL"]), 1)

    def test_truncation_unknown_linktype_and_empty_container(self):
        generate(self.root)
        original = (self.root / "sample_ground_link.pcap").read_bytes()
        for broken in (original[:-1], original[:24], original+b"short", original[:20]+b"xxxx"+original[24:]):
            self.assertEqual(self.check_file("x.cap", broken).risk_rating, "UNASSESSED")

    def test_pcapng_requires_valid_trailers_and_interface(self):
        generate(self.root)
        frame = (self.root / "sample_ground_link.pcap").read_bytes()[40:]

        def block(kind, body):
            length = 12 + len(body)
            return struct.pack("<II", kind, length) + body + struct.pack("<I", length)

        header = block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
        interface = block(1, struct.pack("<HHI", 1, 0, 65535))
        packet = block(6, struct.pack("<5I", 0, 0, 0, len(frame), len(frame)) + frame + bytes(-len(frame) % 4))
        data = header + interface + packet
        self.assertIn("SAT-PCAP-SENSITIVE-SERVICE-TRAFFIC", self.ids("x.pcapng", data))
        for broken in (header+packet, data[:-4]+bytes(4), data[:-3]):
            self.assertEqual(self.check_file("x.pcapng", broken).risk_rating, "UNASSESSED")

    def test_reject_too_short_iq(self):
        path = self.root / "tiny.cu8"
        path.write_bytes(bytes(30))
        with self.assertRaises(ValueError):
            capture_and_analyze(source="file", iq_file=str(path))


class VersionChecks(unittest.TestCase):
    def test_branch_boundaries(self):
        for name, issue, before, fixed in (
            ("requests", "2024-35195", "2.31.0", "2.32.0"),
            ("requests", "2023-32681", "2.30.0", "2.31.0"),
            ("OpenSSL", "2023-0286", "1.1.1s", "1.1.1t"),
            ("libssl", "2023-0286", "1.0.2zf", "1.0.2zg"),
            ("OpenSSL", "2023-0286", "3.0.7", "3.0.8"),
            ("OpenSSL", "2022-3786", "3.0.6", "3.0.7"),
            ("python", "2023-24329", "3.10.11", "3.10.12"),
            ("cpython", "2023-24329", "3.9.16", "3.9.17"),
            ("python", "2023-24329", "3.11.3", "3.11.4"),
        ):
            with self.subTest(name=name, issue=issue, fixed=fixed):
                key = "SAT-CVE-"+issue
                self.assertIn(key, [x.id for x in match_advisories(name,before)])
                self.assertNotIn(key, [x.id for x in match_advisories(name,fixed)])

    def test_ambiguous_versions(self):
        for v in ("1.1.1rc1", "1.1.1t-ubuntu", "3.0.2+build", ">=3.0.4", "3.0.6.1", "1"*5000+".1"):
            self.assertFalse(match_advisories("OpenSSL",v))
        self.assertFalse(match_advisories("urllib3","2.0.5"))


class FloorChecks(unittest.TestCase):
    @staticmethod
    def measure(scales):
        rng = random.Random(9)
        samples = [complex(rng.gauss(0,s), rng.gauss(0,s)) for s in scales for _ in range(512)]
        return compute_psd_spectrum(samples, 1.0, 1e6)

    def test_persistent_changes_in_both_directions(self):
        for direction, levels in (("rise",[0.01]*4+[0.10]*4),("drop",[0.10]*4+[0.01]*4)):
            r = self.measure(levels)
            self.assertEqual(r["floor_change"]["status"],direction)
            self.assertAlmostEqual(abs(r["floor_change"]["delta_db"]),20,delta=2)
            self.assertEqual(len(r["anomalies"]),1)

    def test_single_spike_and_steady_noise(self):
        for levels in ([0.02]*8, [0.02]*7+[0.2]):
            r = self.measure(levels)
            self.assertEqual(r["floor_change"]["status"],"no-shift")
            self.assertEqual(r["anomalies"],[])

    def test_insufficient_and_flat_inputs(self):
        self.assertEqual(self.measure([0.02]*4)["floor_change"]["status"], "insufficient")
        self.assertEqual(self.measure([0.0]*8)["floor_change"]["status"], "floor-limited")

    def test_reference_rejects_malformed_data(self):
        for baseline in ([0.0]*8, [float("nan")]*512, [False]*512):
            with self.assertRaises(ValueError):
                compute_psd_spectrum([0j]*4096, 1, 1e6, baseline_psd_dbfs=baseline)

    def test_seeded_noise_controls(self):
        for seed in range(20):
            for expected, factors in (
                ("no-shift", [1]*8),
                ("no-shift", [1]*6 + [4, 1]),
                ("rise", [1]*4 + [4]*4),
                ("drop", [4]*4 + [1]*4),
            ):
                rng = random.Random(seed)
                samples = [complex(rng.gauss(0, 0.01), rng.gauss(0, 0.01)) * factor
                           for factor in factors for _ in range(256)]
                with self.subTest(seed=seed, expected=expected):
                    report = compute_psd_spectrum(samples, 1.0, 1e6, fft_size=256)
                    self.assertEqual(report["floor_change"]["status"], expected)
                    self.assertFalse(any(a["severity"] in ("HIGH", "CRITICAL") for a in report["anomalies"]))
