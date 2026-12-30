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
from satvuln import __version__
from satvuln.cli import main as cli_main
from satvuln.engine import compute_risk_score, finalize_result, run_scan
from satvuln.gui_server import create_server
from satvuln.integrations import TOOL_REGISTRY, get_tool_status
from satvuln.knowledge_base import match_advisories
from satvuln.models import Confidence, Finding, ScanMetadata, Severity, parse_semver, redact_sensitive
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.json_report import render_json_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.rf_capture import (
    capture_and_analyze,
    compute_if_frequency_mhz,
    compute_psd_spectrum,
    decode_iq_bytes,
)
from satvuln.scanners.fsw_sast import scan_fsw_source
from satvuln.scanners.ground_segment import _is_single_host_target
from satvuln.scanners.network_segmentation import scan_network_segmentation
from satvuln.scanners.rf_config_audit import _tle_checksum_valid, scan_rf_config
from satvuln.scanners.space_command_audit import scan_space_command_file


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

    def test_lnb_if_and_fft_peak_accuracy(self) -> None:
        import cmath
        import math

        # Universal Ku-Band LNB: 11200 MHz RF - 9750 MHz LO = 1450 MHz IF
        self.assertEqual(compute_if_frequency_mhz(11200.0, 9750.0), 1450.0)
        self.assertEqual(compute_if_frequency_mhz(3950.0, 5150.0), 1200.0)
        self.assertEqual(compute_if_frequency_mhz(436.5, 0.0), 436.5)

        sr = 1_024_000.0
        tone_hz = 128_000.0  # Exact FFT bin for 512-pt FFT (128k / 2k = +64 bins)
        samples = [0.6 * cmath.exp(2j * math.pi * tone_hz * (n / sr)) for n in range(1024)]
        psd = compute_psd_spectrum(samples, center_rf_mhz=436.5, sample_rate_hz=sr, fft_size=512)
        self.assertAlmostEqual(psd["peak_freq_mhz"], 436.628, delta=0.005)
        self.assertGreater(psd["peak_snr_db"], 25.0)

    def test_iq_decode_and_demo_capture_save(self) -> None:
        import struct

        # Test cf32 decoding
        raw_cf32 = struct.pack("<ffff", 0.5, -0.5, 0.25, 0.75)
        dec = decode_iq_bytes(raw_cf32, fmt="cf32")
        self.assertEqual(len(dec), 2)
        self.assertAlmostEqual(dec[0].real, 0.5)
        self.assertAlmostEqual(dec[1].imag, 0.75)

        cap_dir = Path(self._tmp.name) / "caps"
        demo = capture_and_analyze(source="demo", rf_freq_mhz=11200.0, lnb_lo_mhz=9750.0, save_dir=cap_dir)
        self.assertTrue(demo["rx_only"])
        self.assertEqual(demo["if_freq_mhz"], 1450.0)
        self.assertGreaterEqual(len(demo["peaks"]), 3)
        self.assertTrue(Path(demo["saved_iq_path"]).is_file())

    def test_gui_server_api_end_to_end(self) -> None:
        import threading
        import urllib.request

        import errno

        try:
            server, state = create_server("127.0.0.1", 0, self.fixture_dir)
        except PermissionError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
            self.skipTest(f"Loopback socket permission denied: {exc}")
        headers = {"Content-Type": "application/json", "X-SatVuln-Session": state.token}
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            html_body = urllib.request.urlopen(f"{base}/", timeout=5).read().decode("utf-8")
            self.assertIn("SatVulnScan", html_body)
            self.assertIn("RF Catcher", html_body)

            status = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base}/api/status", headers=headers), timeout=5).read().decode("utf-8"))
            self.assertEqual(status["version"], __version__)
            self.assertTrue(status["sdr"]["rx_only_enforced"])

            rf_req = urllib.request.Request(
                f"{base}/api/rf/capture",
                data=json.dumps({"source": "demo", "rf_freq_mhz": 11200.0, "lnb_lo_mhz": 9750.0}).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            rf_resp = json.loads(urllib.request.urlopen(rf_req, timeout=5).read().decode("utf-8"))
            self.assertEqual(rf_resp["if_freq_mhz"], 1450.0)
            self.assertEqual(len(rf_resp["psd_dbfs"]), 512)

            scan_req = urllib.request.Request(
                f"{base}/api/scan",
                data=json.dumps({"target": str(self.fixture_dir)}).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            scan_resp = json.loads(urllib.request.urlopen(scan_req, timeout=5).read().decode("utf-8"))
            self.assertGreaterEqual(scan_resp["summary"]["total_findings"], 35)

            url = f"{base}/api/export?format=sarif&id={scan_resp['report_id']}"
            sarif_req = urllib.request.Request(url, headers=headers)
            sarif_body = urllib.request.urlopen(sarif_req, timeout=5).read().decode("utf-8")
            sarif_json = json.loads(sarif_body)
            self.assertEqual(sarif_json["version"], "2.1.0")
        finally:
            server.shutdown()
            server.server_close()

    def test_fsw_sast_discovers_c_and_python_bugs(self) -> None:
        c_file = Path(self._tmp.name) / "ccsds_parser.c"
        c_file.write_text(
            '#include <string.h>\n'
            'void handle_tc(char *pkt, int pkt_len) {\n'
            '  char buf[64];\n'
            '  memcpy(buf, pkt, pkt_len);\n'
            '  strcpy(buf, pkt);\n'
            '}\n',
            encoding="utf-8",
        )
        c_findings, _ = scan_fsw_source(c_file)
        c_ids = {f.id for f in c_findings}
        self.assertIn("SAT-SAST-C-UNCHECKED-MEMCPY", c_ids)
        self.assertIn("SAT-SAST-C-UNBOUNDED-COPY", c_ids)

        py_file = Path(self._tmp.name) / "gs_client.py"
        py_file.write_text(
            "import pickle, yaml, requests, subprocess\n"
            "def ingest(blob, cmd):\n"
            "  obj = pickle.loads(blob)\n"
            "  cfg = yaml.load(blob)\n"
            "  requests.get('https://gs.local/api', verify=False)\n"
            "  subprocess.run(cmd, shell=True)\n"
            "  return obj, cfg\n",
            encoding="utf-8",
        )
        py_findings, _ = scan_fsw_source(py_file)
        py_ids = {f.id for f in py_findings}
        self.assertIn("SAT-SAST-PY-UNSAFE-DESER", py_ids)
        self.assertIn("SAT-SAST-PY-YAML-UNSAFE", py_ids)
        self.assertIn("SAT-SAST-PY-TLS-VERIFY-OFF", py_ids)
        self.assertIn("SAT-SAST-PY-SHELL-EXEC", py_ids)

    def test_rf_dsp_cfar_flatness_and_baseline_diff(self) -> None:
        import cmath
        import math

        sr = 1_024_000.0
        base_samples = [0.02 * cmath.exp(2j * math.pi * 10_000.0 * (n / sr)) for n in range(1024)]
        base_psd = compute_psd_spectrum(base_samples, center_rf_mhz=436.5, sample_rate_hz=sr, fft_size=512)
        self.assertIn("spectral_flatness", base_psd)
        self.assertIn("spectral_kurtosis", base_psd)
        self.assertIn("noise_sigma_db", base_psd)

        active_samples = [
            base_samples[n] + 0.7 * cmath.exp(2j * math.pi * 200_000.0 * (n / sr))
            for n in range(1024)
        ]
        diff_psd = compute_psd_spectrum(
            active_samples,
            center_rf_mhz=436.5,
            sample_rate_hz=sr,
            fft_size=512,
            baseline_psd_dbfs=base_psd["psd_dbfs"],
        )
        self.assertIsNotNone(diff_psd["baseline_diff"])
        self.assertGreaterEqual(len(diff_psd["baseline_diff"]["new_carriers"]), 1)
        self.assertTrue(any("Unscheduled / New Carrier" in a["title"] for a in diff_psd["anomalies"]))

    def test_three_segment_15_pillars_and_new_scanners(self) -> None:
        # Space command dictionary + APID audit
        cmd_json = Path(self._tmp.name) / "cmd_dict.json"
        cmd_json.write_text(
            json.dumps(
                {
                    "commands": [
                        {"name": "REBOOT_OBC", "apid": 2047, "auth_required": False, "parameters": [{"name": "delay"}]}
                    ]
                }
            ),
            encoding="utf-8",
        )
        cmd_findings, _ = scan_space_command_file(cmd_json)
        cmd_ids = {f.id for f in cmd_findings}
        self.assertIn("SAT-SPACE-RESERVED-APID", cmd_ids)
        self.assertIn("SAT-SPACE-UNAUTH-CRITICAL-CMD", cmd_ids)
        self.assertIn("SAT-SPACE-PARAM-NO-BOUNDS", cmd_ids)

        # Network segmentation audit
        compose = Path(self._tmp.name) / "docker-compose.yml"
        compose.write_text(
            "services:\n  gs:\n    image: yamcs\n    network_mode: host\n    privileged: true\n    ports:\n      - '0.0.0.0:5432:5432'\n",
            encoding="utf-8",
        )
        net_findings, _ = scan_network_segmentation(compose)
        net_ids = {f.id for f in net_findings}
        self.assertIn("SAT-NET-HOST-NETWORK", net_ids)
        self.assertIn("SAT-NET-PRIVILEGED-CONTAINER", net_ids)
        self.assertIn("SAT-NET-EXPOSED-BUS-5432", net_ids)

        # TLE orbital tampering anomaly
        bad_tle = Path(self._tmp.name) / "tampered.tle"
        bad_tle.write_text(
            "TAMPERED\n"
            "1 25544U 98067A   26001.50000000  .00016717  00000-0  29812-3 0  9990\n"
            "2 25544 251.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537\n",
            encoding="utf-8",
        )
        tle_findings, _ = scan_rf_config(bad_tle)
        self.assertIn("SAT-RF-TLE-ORBIT-ANOMALY", {f.id for f in tle_findings})

        # Verify 15-pillar matrix in full scan
        res = run_scan(str(self.fixture_dir))
        self.assertEqual(len(res.segment_matrix), 15)
        segments = {p["segment"] for p in res.segment_matrix}
        self.assertEqual(segments, {"Space Segment", "Link Segment", "Ground Segment"})


if __name__ == "__main__":
    unittest.main()
