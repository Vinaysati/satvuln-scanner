"""Comprehensive unit and integration tests for SatVulnScan v2.0."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.generate_fixtures import generate as generate_fixtures
from satvuln.cli import main as cli_main
from satvuln.engine import compute_risk_score, finalize_result, run_scan
from satvuln.integrations import TOOL_REGISTRY, get_tool_status
from satvuln.knowledge_base import match_advisories
from satvuln.models import Confidence, Finding, ScanMetadata, Severity, parse_semver, redact_sensitive
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.json_report import render_json_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.scanners.ground_segment import _is_single_host_target
from satvuln.scanners.rf_config_audit import _tle_checksum_valid


class TestSatVulnScan(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fixture_dir = Path(self._tmp.name) / "lab_mission"
        generate_fixtures(self.fixture_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_semver_and_advisory_matching(self) -> None:
        self.assertEqual(parse_semver("v3.0.4"), (3, 0, 4))
        self.assertEqual(parse_semver("6.9"), (6, 9, 0))
        self.assertTrue(any(a.id == "SAT-CVE-2019-12256" for a in match_advisories("vxworks", "6.9.4")))
        self.assertEqual(match_advisories("vxworks", "7.1.0"), [])
        self.assertTrue(any(a.id == "SAT-CVE-2022-3786" for a in match_advisories("OpenSSL", "3.0.2")))
        self.assertEqual(match_advisories("OpenSSL", "3.0.15"), [])

    def test_redaction_hides_middle(self) -> None:
        red = redact_sensitive("SUPER_SECRET_TOKEN_98765")
        self.assertNotIn("SECRET_TOKEN", red)
        self.assertIn("len=", red)

    def test_tle_checksum_validator(self) -> None:
        valid_line2 = "2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537"
        bad_line2 = valid_line2[:-1] + "9"
        self.assertTrue(_tle_checksum_valid(valid_line2))
        self.assertFalse(_tle_checksum_valid(bad_line2))

    def test_live_scope_guard_rejects_cidrs(self) -> None:
        self.assertTrue(_is_single_host_target("127.0.0.1"))
        self.assertTrue(_is_single_host_target("lab-gs.local"))
        self.assertFalse(_is_single_host_target("10.0.0.0/24"))
        self.assertFalse(_is_single_host_target("*.example.com"))
        with self.assertRaises(PermissionError):
            run_scan(str(self.fixture_dir), live_host="127.0.0.1", authorized=False)

    def test_full_scan_detects_all_domains_including_pcap_and_sparta(self) -> None:
        result = run_scan(str(self.fixture_dir))
        ids = {f.id for f in result.findings}

        # Protocol checks
        self.assertIn("SAT-PROTO-CCSDS-TC-NO-SECHDR", ids)
        self.assertIn("SAT-PROTO-CCSDS-TC-CLEARTEXT", ids)
        self.assertIn("SAT-PROTO-CCSDS-SEQ-REUSE", ids)

        # Real PCAP & KISS/AX.25 checks
        self.assertIn("SAT-PCAP-SENSITIVE-SERVICE-TRAFFIC", ids)
        self.assertIn("SAT-PROTO-AX25-CLEARTEXT", ids)

        # Firmware checks
        self.assertIn("SAT-FW-LOW-ENTROPY", ids)
        self.assertIn("SAT-FW-HARDCODED-CRED", ids)
        self.assertIn("SAT-FW-DEBUG-EXPOSED", ids)
        self.assertIn("SAT-FW-WEAK-CRYPTO", ids)
        self.assertIn("SAT-FW-UNSAFE-C-API", ids)

        # Ground segment checks
        self.assertIn("SAT-GND-DEFAULT-CRED", ids)
        self.assertIn("SAT-GND-TLS-DISABLED", ids)
        self.assertIn("SAT-GND-AUTH-DISABLED", ids)
        self.assertIn("SAT-GND-WILDCARD-BIND", ids)
        self.assertIn("SAT-GND-CLEARTEXT-HTTP", ids)
        self.assertIn("SAT-GND-CORS-WILDCARD", ids)

        # RF & TLE checks
        self.assertIn("SAT-RF-TRANSEC-DISABLED", ids)
        self.assertIn("SAT-RF-NO-ANTIREPLAY", ids)
        self.assertIn("SAT-RF-STATIC-SYNCWORD", ids)
        self.assertIn("SAT-RF-TLE-CHECKSUM", ids)

        # Supply chain checks
        self.assertIn("SAT-CVE-2019-12256", ids)
        self.assertIn("SAT-ADV-CFS-LEGACY", ids)
        self.assertIn("SAT-ADV-YAMCS-LEGACY", ids)
        self.assertIn("SAT-SC-SBOM-NO-HASHES", ids)

        # Every non-INFO finding should carry SPARTA mapping and CVSS triage score
        for f in result.findings:
            self.assertTrue(bool(f.sparta_id))
            self.assertTrue(bool(f.sparta_tactic))
            if f.severity != Severity.INFO:
                self.assertGreater(f.cvss_score, 0.0)
            self.assertNotIn("FAKE_DEMO_TEST_KEY_0000", f.evidence)

        self.assertGreaterEqual(result.risk_score, 80)
        self.assertEqual(result.risk_rating, "CRITICAL")

    def test_dedup_and_scoring(self) -> None:
        sample = Finding(
            id="TEST-1",
            title="Duplicate check",
            category="Test",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            module="test",
            target="a.bin",
            location="line 1",
            description="desc",
            evidence="ev",
            remediation="fix",
        )
        res = finalize_result(ScanMetadata(target_path="a.bin"), [sample, sample])
        self.assertEqual(len(res.findings), 1)
        self.assertTrue(bool(res.findings[0].sparta_id))
        score, rating = compute_risk_score([sample])
        self.assertGreaterEqual(score, 52)
        self.assertIn(rating, {"MODERATE", "HIGH", "CRITICAL"})

    def test_reports_including_sarif_render_cleanly(self) -> None:
        result = run_scan(str(self.fixture_dir))
        js = render_json_report(result)
        parsed = json.loads(js)
        self.assertEqual(parsed["summary"]["total_findings"], len(result.findings))

        sarif = json.loads(render_sarif_report(result))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(result.findings))

        md = render_markdown_report(result)
        self.assertIn("# SatVulnScan Security Assessment Report", md)
        self.assertIn("SPARTA", md)

        ht = render_html_report(result)
        self.assertIn("<!DOCTYPE html>", ht)
        self.assertIn("SPARTA:", ht)

    def test_tool_registry_and_doctor_cli(self) -> None:
        self.assertGreaterEqual(len(TOOL_REGISTRY), 10)
        statuses = get_tool_status()
        self.assertEqual(len(statuses), len(TOOL_REGISTRY))
        self.assertEqual(cli_main(["doctor"]), 0)

    def test_cli_end_to_end_and_fail_on_gate(self) -> None:
        out_dir = Path(self._tmp.name) / "reports"
        rc = cli_main(
            [
                "scan",
                str(self.fixture_dir),
                "--no-color",
                "--json",
                str(out_dir / "r.json"),
                "--md",
                str(out_dir / "r.md"),
                "--html",
                str(out_dir / "r.html"),
                "--sarif",
                str(out_dir / "r.sarif"),
                "--fail-on",
                "HIGH",
            ]
        )
        self.assertEqual(rc, 2)
        self.assertTrue((out_dir / "r.json").exists())
        self.assertTrue((out_dir / "r.md").exists())
        self.assertTrue((out_dir / "r.html").exists())
        self.assertTrue((out_dir / "r.sarif").exists())


if __name__ == "__main__":
    unittest.main()
