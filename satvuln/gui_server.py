"""Local Mission Control GUI web server for SatVulnScan Pro (zero external dependencies).

Binds safely to 127.0.0.1 by default. Exposes a clean JSON REST API powering the
commercial-grade desktop/browser interface for:
  - Full security scanning (protocol, PCAP, firmware, ground, RF, SBOM, live CVE, OSS integrations)
  - Passive receive-only (RX) RF/SDR spectrum analyzer & dish/LNB frequency capture
  - Report export (SARIF 2.1.0, HTML, JSON, Markdown)
  - Local aerospace advisories & live NIST NVD v2.0 CVE lookup
  - SDR hardware & open-source tool ecosystem diagnostics
"""

from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from satvuln import __version__
from satvuln.engine import ALL_MODULES, run_scan
from satvuln.integrations import get_tool_status
from satvuln.intel import query_nvd_keyword
from satvuln.knowledge_base import ADVISORIES
from satvuln.models import ScanResult, Severity
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.json_report import render_json_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.rf_capture import BAND_PRESETS, capture_and_analyze, detect_sdr_hardware

WEB_INDEX_PATH = Path(__file__).resolve().parent / "web" / "index.html"
DEFAULT_DEMO_TARGET = str(Path(__file__).resolve().parents[1] / "examples" / "lab_mission")
DEFAULT_CAPTURE_DIR = Path(__file__).resolve().parents[1] / "captures"


class AppState:
    """Thread-safe in-memory state holding latest scan & RF capture results."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.last_scan: Optional[ScanResult] = None
        self.last_rf: Optional[Dict[str, Any]] = None


def make_handler(state: AppState):
    class SatVulnGUIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep terminal output clean

        def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(
            self,
            content: str,
            content_type: str,
            filename: Optional[str] = None,
            status: int = HTTPStatus.OK,
        ) -> None:
            raw = content.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 2_000_000:
                raise ValueError("Request payload too large.")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path
            qs = parse_qs(parsed.query)

            if route in ("/", "/index.html"):
                if not WEB_INDEX_PATH.is_file():
                    self._send_text("GUI asset missing.", "text/plain; charset=utf-8", status=HTTPStatus.NOT_FOUND)
                    return
                html_text = WEB_INDEX_PATH.read_text(encoding="utf-8")
                self._send_text(html_text, "text/html; charset=utf-8")
                return

            if route == "/api/status":
                sdr = detect_sdr_hardware()
                tools = get_tool_status()
                with state.lock:
                    has_scan = state.last_scan is not None
                    last_risk = state.last_scan.risk_score if state.last_scan else 0
                    last_total = len(state.last_scan.findings) if state.last_scan else 0
                self._send_json(
                    {
                        "app": "SatVulnScan Pro",
                        "version": __version__,
                        "default_target": DEFAULT_DEMO_TARGET,
                        "capture_dir": str(DEFAULT_CAPTURE_DIR),
                        "modules": list(ALL_MODULES),
                        "advisory_count": len(ADVISORIES),
                        "sdr": sdr,
                        "tools": tools,
                        "tools_installed": sum(1 for t in tools if t["installed"] == "YES"),
                        "has_last_scan": has_scan,
                        "last_risk_score": last_risk,
                        "last_total_findings": last_total,
                    }
                )
                return

            if route == "/api/rf/presets":
                self._send_json({"presets": BAND_PRESETS, "sdr": detect_sdr_hardware()})
                return

            if route == "/api/advisories":
                q = (qs.get("q", [""])[0] or "").strip().lower()
                items = []
                for adv in ADVISORIES:
                    if (
                        not q
                        or q in adv.id.lower()
                        or q in adv.title.lower()
                        or q in adv.category.lower()
                        or any(q in a for a in adv.component_aliases)
                    ):
                        items.append(
                            {
                                "id": adv.id,
                                "title": adv.title,
                                "severity": adv.severity.value,
                                "category": adv.category,
                                "components": list(adv.component_aliases),
                                "affected_below": adv.affected_below,
                                "standard_ref": adv.standard_ref,
                                "description": adv.description,
                                "remediation": adv.remediation,
                            }
                        )
                self._send_json({"count": len(items), "advisories": items})
                return

            if route == "/api/nvd":
                q = (qs.get("q", [""])[0] or "").strip()
                if not q:
                    self._send_json({"error": "Provide ?q=<keyword>"}, status=HTTPStatus.BAD_REQUEST)
                    return
                try:
                    limit = max(1, min(15, int(qs.get("limit", ["6"])[0])))
                except ValueError:
                    limit = 6
                entries, note = query_nvd_keyword(q, max_results=limit)
                self._send_json({"note": note, "entries": entries})
                return

            if route == "/api/export":
                fmt = (qs.get("format", ["json"])[0] or "json").lower()
                with state.lock:
                    res = state.last_scan
                if res is None:
                    self._send_json({"error": "No scan completed yet. Run a scan first."}, status=HTTPStatus.BAD_REQUEST)
                    return
                if fmt == "json":
                    self._send_text(render_json_report(res), "application/json; charset=utf-8", "satvuln-report.json")
                elif fmt == "html":
                    self._send_text(render_html_report(res), "text/html; charset=utf-8", "satvuln-dashboard.html")
                elif fmt in ("md", "markdown"):
                    self._send_text(render_markdown_report(res), "text/markdown; charset=utf-8", "satvuln-report.md")
                elif fmt == "sarif":
                    self._send_text(render_sarif_report(res), "application/sarif+json; charset=utf-8", "satvuln-report.sarif")
                else:
                    self._send_json({"error": f"Unknown export format: {fmt}"}, status=HTTPStatus.BAD_REQUEST)
                return

            self._send_json({"error": f"Unknown endpoint: {route}"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path

            try:
                body = self._read_json_body()
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            if route == "/api/scan":
                target = str(body.get("target") or DEFAULT_DEMO_TARGET).strip()
                modules = body.get("modules")
                if not isinstance(modules, list) or not modules:
                    modules = list(ALL_MODULES)
                min_sev_str = str(body.get("min_severity") or "INFO").upper()
                try:
                    min_sev = Severity(min_sev_str)
                except ValueError:
                    min_sev = Severity.INFO

                live_cve = bool(body.get("live_cve", False))
                integrate_auto = bool(body.get("integrate_auto", False))
                integrations = ["auto"] if integrate_auto else None

                live_host = str(body.get("live_host") or "").strip() or None
                authorized = bool(body.get("authorized", False))

                try:
                    result = run_scan(
                        target_path=target,
                        modules=[str(m) for m in modules],
                        min_severity=min_sev,
                        live_host=live_host,
                        authorized=authorized,
                        integrations=integrations,
                        live_cve=live_cve,
                    )
                except (FileNotFoundError, PermissionError, ValueError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                with state.lock:
                    state.last_scan = result
                self._send_json(result.to_dict())
                return

            if route == "/api/rf/capture":
                source = str(body.get("source") or "demo")
                try:
                    rf_freq_mhz = float(body.get("rf_freq_mhz", 436.50))
                    lnb_lo_mhz = float(body.get("lnb_lo_mhz", 0.0))
                    sample_rate_hz = int(body.get("sample_rate_hz", 2_048_000))
                    gain_db = float(body.get("gain_db", 32.0))
                    fft_size = int(body.get("fft_size", 512))
                    rtl_tcp_port = int(body.get("rtl_tcp_port", 1234))
                except (TypeError, ValueError):
                    self._send_json({"error": "Invalid numeric RF parameters."}, status=HTTPStatus.BAD_REQUEST)
                    return

                iq_file = str(body.get("iq_file") or "").strip() or None
                iq_format = str(body.get("iq_format") or "cu8").strip()
                rtl_tcp_host = str(body.get("rtl_tcp_host") or "127.0.0.1").strip()
                save_iq = bool(body.get("save_iq", False))

                try:
                    rf_result = capture_and_analyze(
                        source=source,
                        rf_freq_mhz=rf_freq_mhz,
                        lnb_lo_mhz=lnb_lo_mhz,
                        sample_rate_hz=sample_rate_hz,
                        gain_db=gain_db,
                        iq_file=iq_file,
                        iq_format=iq_format,
                        rtl_tcp_host=rtl_tcp_host,
                        rtl_tcp_port=rtl_tcp_port,
                        fft_size=fft_size,
                        save_dir=DEFAULT_CAPTURE_DIR if save_iq else None,
                    )
                except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return

                with state.lock:
                    state.last_rf = rf_result
                self._send_json(rf_result)
                return

            self._send_json({"error": f"Unknown endpoint: {route}"}, status=HTTPStatus.NOT_FOUND)

    return SatVulnGUIHandler


def create_server(host: str = "127.0.0.1", port: int = 8765) -> tuple[ThreadingHTTPServer, AppState]:
    state = AppState()
    server = ThreadingHTTPServer((host, port), make_handler(state))
    return server, state


def run_gui_server(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> int:
    server, _ = create_server(host=host, port=port)
    actual_port = server.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print("=" * 72)
    print(f"  SatVulnScan Pro v{__version__} — Mission Control GUI Running")
    print(f"  URL    : {url}")
    print("  Mode   : Defensive Audit + Passive RX-Only RF/SDR Analyzer")
    print("  Stop   : Press Ctrl+C")
    print("=" * 72)
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Shutting down SatVulnScan Pro GUI...")
    finally:
        server.server_close()
    return 0
