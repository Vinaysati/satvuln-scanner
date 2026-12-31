"""Single-user, loopback-only Mission Control. No request bodies or paths in HTTP logs."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import threading
import webbrowser
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from satvuln import __version__
from satvuln.engine import ALL_MODULES, IGNORED_DIRS, run_scan
from satvuln.integrations import get_tool_status
from satvuln.intel import query_nvd_keyword
from satvuln.mission import ASSETS, WEB, bootstrap, exercise
from satvuln.models import Severity
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.json_report import render_json_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.rf_capture import capture_and_analyze, detect_sdr_hardware

REPORTS = {
    "json": (render_json_report, "application/json"),
    "md": (render_markdown_report, "text/markdown"),
    "html": (render_html_report, "text/html"),
    "sarif": (render_sarif_report, "application/sarif+json"),
}
MAX_BODY = 32768
MAX_FILES = 5000
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SCAN_BYTES = 256 * 1024 * 1024
MAX_HISTORY = 10


def flag(body, key):
    value = body.get(key, False)
    if type(value) is not bool:
        raise ValueError(f"Expected a boolean for {key}.")
    return value


def scoped_path(root, value):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("Choose a file or folder inside the workspace.")
    path = (root / value).resolve(strict=True)
    if not path.is_relative_to(root):
        raise PermissionError("The selected path is outside the workspace.")
    if not path.is_file() and not path.is_dir():
        raise ValueError("Only regular files and directories are supported.")
    return path


def check_budget(target):
    """Preflight trusted local trees. Refuse links and incomplete directory listings."""
    def fail(exc):
        raise exc

    def members():
        if target.is_file():
            yield target
            return
        for current, dirs, files in os.walk(target, onerror=fail):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for name in dirs + files:
                yield Path(current) / name

    total = 0
    for count, item in enumerate(members(), 1):
        if count > MAX_FILES:
            raise ValueError("Select a smaller scope of at most 5,000 entries.")
        if item.is_symlink():
            raise ValueError("Select a folder without symbolic links.")
        if item.is_dir():
            continue
        if not item.is_file():
            raise ValueError("Select regular files only.")
        size = item.stat().st_size
        total += size
        if size > MAX_FILE_BYTES or total > MAX_SCAN_BYTES:
            raise ValueError("GUI limits are 64 MiB per file and 256 MiB per assessment.")


class AppState:
    def __init__(self, workspace=None):
        self.root = Path(workspace or Path.cwd()).resolve(strict=True)
        if not self.root.is_dir() or self.root == self.root.parent:
            raise ValueError("Choose a workspace directory below the filesystem root.")
        self.token = secrets.token_hex(32)
        self.lock = threading.Lock()
        self.busy = threading.Lock()
        self.reports = OrderedDict()
        demo, revised = exercise()
        self.samples = {"lab": demo, "revision": revised}
        self.boot = dict(bootstrap(demo, revised), workspace=str(self.root))

    def scan(self, body):
        allowed = {"target", "modules", "min_severity", "live_cve", "integrate_auto"}
        if set(body) - allowed:
            raise ValueError("Only local file assessments are supported here.")
        modules = body.get("modules", list(ALL_MODULES))
        if (not isinstance(modules, list) or not modules
                or any(m not in ALL_MODULES for m in modules)):
            raise ValueError("Select at least one valid module.")
        minimum = Severity(body.get("min_severity", "INFO"))
        live, integrate = flag(body, "live_cve"), flag(body, "integrate_auto")
        path = scoped_path(self.root, body.get("target"))
        check_budget(path)
        result = run_scan(str(path), modules=modules, min_severity=minimum,
                          live_cve=live, integrations=["auto"] if integrate else None)
        if len(result.findings) > 10000:
            raise ValueError("More than 10,000 findings. Select a smaller scope.")
        snapshot = result.to_dict()
        if len(json.dumps(snapshot, ensure_ascii=False).encode("utf-8")) > 12 * 1024 * 1024:
            raise ValueError("Report exceeds 12 MiB. Choose a smaller scope.")
        key = secrets.token_hex(16)
        with self.lock:
            self.reports[key] = result
            if len(self.reports) > MAX_HISTORY:
                self.reports.popitem(last=False)
        return dict(snapshot, report_id=key)

    def capture(self, body):
        source = body.get("source", "demo")
        if source not in ("demo", "file", "rtl_sdr", "rtl_tcp"):
            raise ValueError("Unknown RF input.")
        if body.get("rtl_tcp_host", "127.0.0.1") not in ("127.0.0.1", "localhost"):
            raise PermissionError("The GUI supports a local receiver only.")
        port = int(body.get("rtl_tcp_port", 1234))
        if not 1 <= port <= 65535:
            raise ValueError("Invalid receiver port.")
        iq = None
        if source == "file":
            iq = scoped_path(self.root, body.get("iq_file"))
            if not iq.is_file():
                raise ValueError("Choose an IQ file.")
        fmt = body.get("iq_format", "cu8")
        if fmt not in ("cu8", "cs8", "cs16", "cf32"):
            raise ValueError("Unknown IQ format.")
        dest = None
        if flag(body, "save_iq") or source == "rtl_sdr":
            dest = self.root / "captures"
            if dest.is_symlink():
                raise PermissionError("Choose a workspace without a linked captures directory.")
        reference = body.get("baseline_psd_dbfs")
        if reference is not None and (source != "file" or not isinstance(reference, list)):
            raise ValueError("A spectrum reference requires an IQ file.")
        return capture_and_analyze(
            source=source, rf_freq_mhz=float(body.get("rf_freq_mhz", 436.5)),
            lnb_lo_mhz=float(body.get("lnb_lo_mhz", 0)),
            sample_rate_hz=int(body.get("sample_rate_hz", 2048000)),
            gain_db=float(body.get("gain_db", 32)), fft_size=int(body.get("fft_size", 512)),
            rtl_tcp_host="127.0.0.1", rtl_tcp_port=port, iq_file=str(iq) if iq else None,
            iq_format=fmt, save_dir=dest, baseline_psd_dbfs=reference,
            sample_offset=body.get("sample_offset", 0),
        )


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        timeout = 15
        server_version = "SatVulnScan"
        sys_version = ""

        def log_message(self, *args):
            pass

        def send_data(self, data, mime="application/json", status=200, filename=None):
            if not isinstance(data, str):
                data = json.dumps(data, allow_nan=False)
            raw = data.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; "
                             "object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data:")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("X-Frame-Options", "DENY")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(raw)

        def error(self, code, message):
            self.send_data({"error": message}, status=code)

        def allowed(self, route):
            port = self.server.server_address[1]
            host = self.headers.get("Host", "")
            hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if port == 80:
                hosts.update(["localhost", "127.0.0.1"])
            origin = self.headers.get("Origin", "http://" + host)
            if host not in hosts or origin != "http://" + host:
                return False
            if self.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
                return False
            if route.startswith("/api/") or self.command == "POST":
                supplied = self.headers.get("X-SatVuln-Session", "")
                return secrets.compare_digest(supplied.encode(), state.token.encode())
            return True

        def body(self):
            if self.headers.get_content_type() != "application/json":
                raise ValueError("Expected application/json.")
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError("Expected a single content length.")
            size = int(self.headers["Content-Length"])
            if not 0 < size <= MAX_BODY:
                raise ValueError("Request must fit within 32 KiB.")
            data = json.loads(self.rfile.read(size).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            return data

        def do_GET(self):
            self.dispatch()

        def do_POST(self):
            self.dispatch()

        def dispatch(self):
            try:
                parsed = urlsplit(self.path)
                if parsed.netloc or parsed.scheme or not self.allowed(parsed.path):
                    return self.error(403, "Session unavailable. Reopen Mission Control locally.")
                qs = parse_qs(parsed.query, max_num_fields=8)
                if self.command == "GET":
                    return self.read_route(parsed.path, qs)
                return self.action(parsed.path, self.body())
            except (BrokenPipeError, ConnectionResetError):
                return
            except PermissionError:
                self.error(403, "Access denied. Check your workspace and local permissions.")
            except FileNotFoundError:
                self.error(404, "File or directory not found in this workspace.")
            except (TypeError, OverflowError, RecursionError, UnicodeError):
                self.error(400, "Invalid request values.")
            except ValueError as exc:
                self.error(400, str(exc)[:200])
            except (RuntimeError, OSError, subprocess.SubprocessError):
                self.error(422, "Operation failed. Check the input, device and local permissions.")
            except Exception:
                self.error(500, "Could not complete this operation. No new result was loaded.")

        def read_route(self, route, qs):
            if route == "/favicon.ico":
                return self.send_data("", "image/x-icon", status=204)
            if route in ("/", "/index.html"):
                page = (WEB / "index.html").read_text(encoding="utf-8")
                return self.send_data(page.replace("__TOKEN__", state.token), "text/html")
            if route in {"/" + a for a in ASSETS}:
                mime = "text/css" if route.endswith(".css") else "text/javascript"
                return self.send_data((WEB / route[1:]).read_text(encoding="utf-8"), mime)
            if route == "/api/bootstrap":
                return self.send_data(state.boot)
            if route == "/api/status":
                return self.send_data(dict(version=__version__, modules=ALL_MODULES,
                                           tools=get_tool_status(probe_versions=False),
                                           sdr=detect_sdr_hardware(probe=False)))
            if route == "/api/export":
                key = qs.get("id", [""])[0]
                with state.lock:
                    result = state.samples.get(key) or state.reports.get(key)
                if result is None:
                    return self.error(404, "Report expired. Use the tab’s JSON or summary export.")
                fmt = qs.get("format", ["json"])[0]
                if fmt not in REPORTS:
                    return self.error(400, "Unknown report format.")
                renderer, mime = REPORTS[fmt]
                return self.send_data(renderer(result), mime, filename=f"satvuln-{key[:8]}.{fmt}")
            self.error(404, "Unknown resource.")

        def action(self, route, body):
            if not state.busy.acquire(blocking=False):
                return self.error(409, "Another task is running. Try again when it finishes.")
            try:
                if route == "/api/mission-selftest":
                    if body:
                        raise ValueError("The self-test accepts no target or options.")
                    from .mission_example import mission_selftest
                    try:
                        return self.send_data(mission_selftest())
                    except ImportError:
                        return self.error(422, "Install the direct Python extra for signed test fixtures.")
                if route == "/api/scan":
                    return self.send_data(state.scan(body))
                if route == "/api/rf/capture":
                    return self.send_data(state.capture(body))
                if route == "/api/probe":
                    return self.send_data(detect_sdr_hardware())
                if route == "/api/nvd":
                    term = body.get("q")
                    if not isinstance(term, str) or not 1 <= len(term.strip()) <= 100:
                        raise ValueError("Enter a keyword of up to 100 characters.")
                    entries, note = query_nvd_keyword(term.strip(), max_results=6)
                    return self.send_data(dict(entries=entries, note=note))
                self.error(404, "Unknown action.")
            finally:
                state.busy.release()

    return Handler


def create_server(host="127.0.0.1", port=8765, workspace=None):
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("Mission Control is available on loopback only.")
    state = AppState(workspace)
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(state)), state


def run_gui_server(host="127.0.0.1", port=8765, open_browser=True, workspace=None):
    server, state = create_server(host, port, workspace)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"SatVulnScan Pro {__version__}  {url}\nWorkspace  {state.root}\nPress Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
