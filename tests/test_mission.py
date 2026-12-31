"""Mission Control regression checks. Only synthetic inputs and in-memory HTTP."""
from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from http.client import HTTPResponse
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from satvuln import __version__
from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.gui_server import AppState, create_server, make_handler
from satvuln.lab import generate
from satvuln.mission import ASSETS, WEB, write_portable
from satvuln.reporting.console import render_console_report
from satvuln.rf_capture import capture_and_analyze


class MemorySocket:
    def __init__(self, data):
        self.data = data
        self.sent = bytearray()

    def settimeout(self, seconds):
        pass

    def makefile(self, *args):
        return io.BytesIO(self.data)

    def sendall(self, data):
        self.sent.extend(data)


class MissionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = (Path(folder.name) / "workspace").resolve()
        self.lab = self.root / "lab"
        generate(self.lab)
        self.state = AppState(self.root)

    def request(self, url, payload=None, session=True, **extras):
        headers = {"Host": "127.0.0.1:8765"}
        if session:
            headers["X-SatVuln-Session"] = self.state.token
        body = b""
        verb = "GET"
        if payload is not None:
            verb = "POST"
            body = json.dumps(payload).encode()
            headers.update({"Content-Length": len(body), "Content-Type": "application/json"})
        headers.update(extras)
        rows = [f"{verb} {url} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers.items()]
        sock = MemorySocket(("\r\n".join(rows) + "\r\n\r\n").encode() + body)
        server = SimpleNamespace(server_address=("127.0.0.1", 8765))
        make_handler(self.state)(sock, ("127.0.0.1", 0), server)
        response = HTTPResponse(MemorySocket(sock.sent))
        response.begin()
        data = response.read().decode()
        if response.getheader("Content-Type").startswith("application/json"):
            data = json.loads(data)
        return response.status, data, response.headers

    def test_shell_bootstrap_assets_and_headers(self):
        status, shell, headers = self.request("/", session=False)
        self.assertEqual(status, 200)
        self.assertIn(self.state.token, shell)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        for name in ASSETS:
            status, text, _ = self.request("/" + name, session=False)
            self.assertEqual(status, 200)
            self.assertEqual(text, (WEB / name).read_text(encoding="utf8"))
        status, boot, _ = self.request("/api/bootstrap")
        self.assertEqual((status, boot["version"]), (200, __version__))
        self.assertTrue(boot["demo"]["metadata"]["synthetic"])
        self.assertNotIn(str(self.root), json.dumps(boot["demo"]))
        self.assertEqual(len(boot["demo"]["findings"]), 45)
        self.assertEqual(len(boot["revised"]["findings"]), 34)
        self.assertEqual(self.request("/unknown")[0], 404)

    def test_host_origin_and_session_required(self):
        with self.assertRaises(ValueError):
            create_server("0.0.0.0", 0, self.root)
        for extra in ({"Host": "other.invalid"}, {"Origin": "https://other.invalid"},
                      {"Sec-Fetch-Site": "cross-site"}, {"X-SatVuln-Session": "incorrect"}):
            self.assertEqual(self.request("/api/status", **extra)[0], 403)
        self.assertEqual(self.request("/api/scan", {"target": "lab"}, session=False)[0], 403)
        self.assertEqual(self.request("/api/export?id=lab", session=False)[0], 403)
        self.assertFalse(self.state.reports)

    def test_mission_selftest_is_local_and_session_bound(self):
        self.assertEqual(self.request("/api/mission-selftest", {}, session=False)[0], 403)
        self.assertEqual(self.request("/api/mission-selftest", {"target": "other"})[0], 400)
        with patch("satvuln.mission_example.mission_selftest", side_effect=ImportError):
            self.assertEqual(self.request("/api/mission-selftest", {})[0], 422)
        try:
            import cryptography
        except ImportError:
            return
        status, data, _ = self.request("/api/mission-selftest", {})
        self.assertEqual(status, 200)
        self.assertTrue(data["synthetic"] and data["passed"])
        self.assertEqual(len(data["baseline"]), 15)
        self.assertFalse(self.state.reports)

    def test_status_does_not_launch_optional_tools(self):
        with patch("subprocess.run", side_effect=AssertionError("unexpected tool launch")):
            status, data, _ = self.request("/api/status")
        self.assertEqual(status, 200)
        self.assertTrue(data["sdr"]["rx_only_enforced"])

    def test_bad_input_never_falls_back_to_scanning_everything(self):
        with patch("satvuln.gui_server.run_scan", side_effect=AssertionError("ran")):
            for payload in ({}, [], {"modules": []}, {"live_cve": "false"},
                            {"min_severity": "OTHER"}, {"modules": ["nope"]},
                            {"integrate_auto": 1}, {"live_host": "unused"}):
                if payload:
                    payload["target"] = "lab"
                self.assertEqual(self.request("/api/scan", payload)[0], 400)
            self.assertEqual(self.request("/api/scan", {}, **{"Content-Type": "text/plain"})[0], 400)
            self.assertEqual(self.request("/api/scan", {"target": "a" * 33000})[0], 400)

    def test_workspace_boundary_budget_and_links(self):
        outside = self.root.parent / "private.txt"
        outside.write_text("example", encoding="utf-8")
        self.assertEqual(self.request("/api/scan", {"target": str(outside)})[0], 403)
        self.assertEqual(self.request("/api/scan", {"target": "not-here"})[0], 404)
        self.assertEqual(self.request("/api/rf/capture", {"source": "file", "iq_file": str(outside)})[0], 403)
        with patch("satvuln.gui_server.MAX_SCAN_BYTES", 50):
            self.assertEqual(self.request("/api/scan", {"target": "lab"})[0], 400)
        (self.lab / "link").symlink_to(outside)
        self.assertEqual(self.request("/api/scan", {"target": "lab"})[0], 400)

    def test_two_reports_are_exported_by_id(self):
        first = self.request("/api/scan", {"target": "lab"})[1]
        second = self.request("/api/scan", {"target": "lab", "min_severity": "CRITICAL"})[1]
        self.assertNotEqual(first["report_id"], second["report_id"])
        self.assertNotEqual(len(first["findings"]), len(second["findings"]))
        for report in (first, second):
            url = "/api/export?id=" + report["report_id"]
            self.assertEqual(self.request(url)[1]["findings"], report["findings"])
            for fmt in ("html", "md", "sarif"):
                status, data, headers = self.request(url + "&format=" + fmt)
                self.assertEqual(status, 200)
                self.assertIn("attachment", headers["Content-Disposition"])
                if fmt == "sarif":
                    self.assertEqual(len(json.loads(data)["runs"][0]["results"]), len(report["findings"]))
        self.assertEqual(self.request("/api/export")[0], 404)
        self.assertEqual(self.request("/api/export?id=lab&format=bad")[0], 400)

    def test_busy_and_eviction_never_export_another_run(self):
        with self.state.busy:
            self.assertEqual(self.request("/api/scan", {"target": "lab"})[0], 409)
        with patch("satvuln.gui_server.MAX_HISTORY", 1):
            first = self.state.scan({"target": "lab"})
            self.state.scan({"target": "lab"})
            self.assertEqual(self.request("/api/export?id=" + first["report_id"])[0], 404)

    def test_empty_scope_does_not_pass_gate(self):
        ignored = self.root / "unused.xyz"
        ignored.write_text("data", encoding="utf-8")
        report = run_scan(str(ignored))
        self.assertEqual(report.risk_rating, "UNASSESSED")
        self.assertNotIn("[OK]", render_console_report(report, use_color=False))
        self.assertEqual(report.metadata.files_seen, 1)
        self.assertEqual(report.metadata.files_inspected, 0)
        self.assertEqual(report.metadata.files_skipped, 1)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(ignored), "--fail-on", "HIGH"]), 1)
            self.assertEqual(main(["scan", str(self.lab), "--min-severity", "CRITICAL", "--fail-on", "HIGH"]), 1)

    def test_config_evidence_does_not_copy_neighbouring_values(self):
        station = self.root / "station.json"
        station.write_text(json.dumps({"bind": "0.0.0.0", "endpoint": "http://lab.invalid/",
                                       "comment": "private-example-marker"}), encoding="utf-8")
        result = run_scan(str(station))
        self.assertTrue(result.findings)
        self.assertNotIn("private-example-marker", json.dumps(result.to_dict()))

    def test_rf_bounds_and_synthetic_spectrum(self):
        for payload in ({"fft_size": 2**25}, {"sample_rate_hz": 0}, {"rf_freq_mhz": "nan"},
                        {"fft_size": 15}, {"source": "unknown"}, {"save_iq": "yes"}):
            self.assertEqual(self.request("/api/rf/capture", payload)[0], 400)
        status, data, _ = self.request("/api/rf/capture", {"source": "demo"})
        self.assertEqual((200, 512, True), (status, len(data["psd_dbfs"]), data["rx_only"]))
        iq = self.root / "recording.cu8"
        iq.write_bytes(b"\x80\x80" * 20000)
        with patch.object(Path, "read_bytes", side_effect=AssertionError("unbounded read")):
            result = capture_and_analyze(source="file", iq_file=str(iq))
        self.assertEqual(result["samples_analyzed"], 20000)
        self.assertTrue(result["coverage"]["complete"])
        params = {"source": "file", "iq_file": str(iq), "sample_offset": 8192}
        status, result, _ = self.request("/api/rf/capture", params)
        self.assertEqual(status, 200)
        self.assertEqual(result["samples_analyzed"], 11808)
        for reference in ("bad", [0], [True] * 512):
            params["baseline_psd_dbfs"] = reference
            self.assertEqual(self.request("/api/rf/capture", params)[0], 400)
        params["baseline_psd_dbfs"] = result["psd_dbfs"]
        status, diff, _ = self.request("/api/rf/capture", params)
        self.assertEqual(status, 200)
        self.assertEqual(diff["baseline_diff"]["delta_noise_floor_db"], 0)

    def test_portable_has_no_session_secret_or_external_assets(self):
        result = write_portable(self.root / "offline.html").read_text(encoding="utf-8")
        for item in ('<script src=', '<link rel="stylesheet"', '__TOKEN__', self.state.token, str(self.root)):
            self.assertNotIn(item, result)
        content = re.search(r'<script id="boot-data" type="application/json">(.*?)</script>', result)[1]
        info = json.loads(content)
        self.assertNotIn("workspace", info)
        self.assertEqual(info["rf"]["source"], "demo")
        for asset in ASSETS:
            self.assertIn((WEB / asset).read_text(encoding="utf-8"), result)


if __name__ == "__main__":
    unittest.main()
