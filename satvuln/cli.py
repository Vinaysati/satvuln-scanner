"""Command-line interface for SatVulnScan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from satvuln import __version__
from satvuln.engine import ALL_MODULES, run_scan
from satvuln.gui_server import run_gui_server
from satvuln.integrations import ADAPTER_RUNNERS, get_tool_status
from satvuln.intel import query_nvd_keyword
from satvuln.knowledge_base import ADVISORIES
from satvuln.models import Severity
from satvuln.reporting.console import render_console_report
from satvuln.reporting.html_report import write_html_report
from satvuln.reporting.json_report import write_json_report
from satvuln.reporting.markdown_report import write_markdown_report
from satvuln.reporting.sarif_report import write_sarif_report
from satvuln.rf_capture import capture_and_analyze, detect_sdr_hardware


def _add_report_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default=Severity.INFO.value,
        help="Minimum severity level to include (default: INFO).",
    )
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path.")
    parser.add_argument("--md", dest="md_out", help="Write Markdown report to path.")
    parser.add_argument("--html", dest="html_out", help="Write interactive HTML dashboard to path.")
    parser.add_argument("--sarif", dest="sarif_out", help="Write OASIS SARIF 2.1.0 report to path (GitHub/DoD/DefectDojo).")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")
    parser.add_argument(
        "--integrate",
        default=None,
        help=f"Run installed open-source tool adapters ('auto' or comma-separated: {','.join(ADAPTER_RUNNERS.keys())}).",
    )
    parser.add_argument(
        "--live-cve",
        action="store_true",
        help="Query live OSV.dev API for real-time CVEs on discovered SBOM/manifest packages (opt-in HTTPS).",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity (CI gate).",
    )


def _parse_ports(port_str: Optional[str]) -> Optional[List[int]]:
    if not port_str:
        return None
    ports: List[int] = []
    for part in port_str.split(","):
        p = int(part.strip())
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid TCP port: {p}")
        ports.append(p)
    return ports


def _handle_scan(args: argparse.Namespace, forced_modules: Optional[List[str]] = None) -> int:
    modules = forced_modules
    if modules is None and getattr(args, "modules", None):
        modules = [m.strip() for m in args.modules.split(",") if m.strip()]

    target_path = getattr(args, "target", "") or ""
    live_host = getattr(args, "live_host", None)
    authorized = bool(getattr(args, "authorized", False))
    integrations = (
        [t.strip() for t in args.integrate.split(",") if t.strip()]
        if getattr(args, "integrate", None)
        else None
    )
    live_cve = bool(getattr(args, "live_cve", False))

    if not target_path and not live_host:
        print("Error: Provide a target path or --live-host with --authorized.", file=sys.stderr)
        return 1

    if args.fail_on and Severity(args.min_severity).rank > Severity(args.fail_on).rank:
        print("Minimum severity would hide findings required by the CI gate.", file=sys.stderr)
        return 1
    try:
        ports = _parse_ports(getattr(args, "ports", None))
        result = run_scan(
            target_path=target_path,
            modules=modules,
            min_severity=Severity(args.min_severity),
            live_host=live_host,
            live_ports=ports,
            authorized=authorized,
            integrations=integrations,
            live_cve=live_cve,
            policy_sha256=getattr(args, "policy_sha256", None),
        )
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    use_color = False if args.no_color else None
    print(render_console_report(result, use_color=use_color))

    if args.json_out:
        print(f"[+] JSON report saved to  : {write_json_report(result, Path(args.json_out))}")
    if args.md_out:
        print(f"[+] Markdown report saved : {write_markdown_report(result, Path(args.md_out))}")
    if args.html_out:
        print(f"[+] HTML dashboard saved  : {write_html_report(result, Path(args.html_out))}")
    if args.sarif_out:
        print(f"[+] SARIF 2.1.0 saved to  : {write_sarif_report(result, Path(args.sarif_out))}")

    if args.fail_on and result.metadata.integrations_unassessed:
        print("Incomplete integration coverage. CI gate cannot pass.", file=sys.stderr)
        return 1
    if args.fail_on and result.metadata.captures_unassessed:
        print("Incomplete capture coverage. CI gate cannot pass.", file=sys.stderr)
        return 1
    if args.fail_on and (result.metadata.files_partial or result.metadata.files_unassessed):
        print("Incomplete file coverage. CI gate cannot pass.", file=sys.stderr)
        return 1
    if args.fail_on and result.risk_rating == "UNASSESSED":
        print("No content inspected. CI gate cannot pass.", file=sys.stderr)
        return 1
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in result.findings):
            return 2

    return 0


def _handle_advisories(args: argparse.Namespace) -> int:
    query = (args.query or "").strip().lower()
    matches = [
        adv
        for adv in ADVISORIES
        if not query
        or query in adv.id.lower()
        or query in adv.title.lower()
        or query in adv.category.lower()
        or any(query in alias for alias in adv.component_aliases)
    ]
    print(f"SatVulnScan Local Aerospace Advisory DB — {len(matches)} entry/entries")
    print("-" * 76)
    for adv in matches:
        aliases = ", ".join(adv.component_aliases)
        print(f"[{adv.severity.value:<8}] {adv.id} | {adv.title}")
        print(f"           Components: {aliases} · Candidate ranges {adv.bounds} | Ref: {adv.standard_ref}")
    return 0


def _handle_doctor(_: argparse.Namespace) -> int:
    rows = get_tool_status()
    installed_count = sum(1 for r in rows if r["installed"] == "YES")
    print(f"SatVulnScan v{__version__} — Open-Source Aerospace & Security Tool Ecosystem")
    print("=" * 88)
    print(f"Detected {installed_count}/{len(rows)} integrated/companion open-source tools on this system.\n")
    for r in rows:
        badge = "[INSTALLED]" if r["installed"] == "YES" else "[OPTIONAL ]"
        mode = "AUTO-SCAN" if r["supports_scan"] == "YES" else "COMPANION"
        print(f"{badge} {r['key']:<14} ({r['license']:<12}) [{mode}] — {r['name']}")
        print(f"            Repo    : {r['github_url']}")
        print(f"            Purpose : {r['purpose']}")
        if r["installed"] == "YES":
            print(f"            Binary  : {r['path']} ({r['version']})")
        else:
            print(f"            Install : {r['install_hint']}")
        print()
    print("=" * 88)
    print("Tip: Run `satvuln scan <target> --integrate auto --live-cve --sarif out.sarif`")
    return 0


def _handle_nvd(args: argparse.Namespace) -> int:
    entries, note = query_nvd_keyword(args.keyword, max_results=args.limit)
    print(note)
    print("-" * 76)
    for e in entries:
        print(f"[{e['cvss']:>4}] {e['id']} ({e['published']})")
        print(f"       {e['description']}")
    return 0


def _handle_gui(args: argparse.Namespace) -> int:
    try:
        if args.portable:
            from satvuln.mission import write_portable
            output = write_portable(Path(args.portable))
            print(f"Portable review workspace saved to {output}")
            return 0
        return run_gui_server(host=args.host, port=args.port, open_browser=not args.no_open,
                              workspace=args.workspace)
    except (OSError, ValueError, OverflowError) as exc:
        print(f"GUI could not start. {exc}", file=sys.stderr)
        print("For offline review use python3 -m satvuln gui --portable MissionControl.html", file=sys.stderr)
        return 1


def _handle_rf_capture(args: argparse.Namespace) -> int:
    if args.detect:
        info = detect_sdr_hardware()
        print("SatVulnScan Pro — SDR / Dish Receiver Hardware Detection (RX-Only)")
        print("-" * 72)
        for t in info["tools"]:
            state = "INSTALLED" if t["installed"] else "OPTIONAL "
            print(f"[{state}] {t['binary']:<15} — {t['label']} ({t['install_hint']})")
        if info["detected_devices"]:
            print("\nConnected Devices:")
            for d in info["detected_devices"]:
                print(f"  - {d}")
        return 0

    try:
        res = capture_and_analyze(
            source=args.source,
            rf_freq_mhz=args.freq_mhz,
            lnb_lo_mhz=args.lnb_lo_mhz,
            sample_rate_hz=args.sample_rate,
            gain_db=args.gain,
            iq_file=args.iq_file,
            iq_format=args.iq_format,
            rtl_tcp_host=args.tcp_host,
            rtl_tcp_port=args.tcp_port,
            save_dir=Path(args.save_dir) if args.save_dir else None,
        )
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Mode           : {res['mode_label']}")
    print(f"RF Center      : {res['center_rf_mhz']:.4f} MHz | LNB LO: {res['lnb_lo_mhz']:.1f} MHz | SDR IF: {res['if_freq_mhz']:.4f} MHz")
    print(f"Noise Floor    : {res['noise_floor_dbfs']} dBFS | Peak: {res['peak_power_dbfs']} dBFS @ {res['peak_freq_mhz']} MHz (SNR: {res['peak_snr_db']} dB)")
    print(f"Detected Peaks : {len(res['peaks'])}")
    for p in res["peaks"][:8]:
        print(f"  - {p['freq_mhz']:10.4f} MHz | {p['power_dbfs']:6.2f} dBFS | SNR {p['snr_db']:5.2f} dB | BW~ {p['est_bw_khz']} kHz")
    change = res["floor_change"]
    print(f"Floor change   : {change['status']} across {change['windows']} windows")
    if change["delta_db"] is not None:
        print(f"  Delta {change['delta_db']:+.2f} dB | Threshold {change['threshold_db']:.2f} dB")
    for item in res["anomalies"]:
        print(f"  {item['title']} · {item['detail']}")
    if res["saved_iq_path"]:
        print(f"[+] Saved IQ   : {res['saved_iq_path']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satvuln",
        description="SatVulnScan — Local satellite security assessment and review",
    )
    parser.add_argument("--version", action="version", version=f"SatVulnScan {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    compare = sub.add_parser("compare-controls", help="Compare reports against independent mission labels.")
    compare.add_argument("labels", help="Reviewed JSON mapping of segment.control to GAP or MATCH.")
    compare.add_argument("reports", nargs="+", help="SatVuln JSON reports or mappings with the same scope.")
    sub.add_parser("mission-selftest", help="Run 15 local synthetic measurements and five negative cases.")
    example = sub.add_parser("mission-example", help="Create a synthetic Space, Link and Ground archive.")
    example.add_argument("--direct", action="store_true", help="Include raw synthetic inputs for all 15 offline checks.")
    example.add_argument("output", help="New file ending in .mission.zip")
    p_scan = sub.add_parser("scan", help="Run full or selective audit on a directory/file (and optional authorized host).")
    p_scan.add_argument("target", nargs="?", default="", help="Path to satellite project, firmware, PCAP, captures, or configs.")
    p_scan.add_argument(
        "--modules",
        default=None,
        help=f"Comma-separated modules ({','.join(ALL_MODULES)}). Default: all.",
    )
    p_scan.add_argument(
        "--live-host",
        default=None,
        help="Optional single authorized ground-station hostname/IP for read-only TLS/header/port audit.",
    )
    p_scan.add_argument("--policy-sha256", help="Require a separately approved policy.json digest for one .mission.zip.")
    p_scan.add_argument("--ports", default=None, help="Comma-separated TCP ports for --live-host.")
    p_scan.add_argument(
        "--authorized",
        action="store_true",
        help="Explicitly confirm written authorization before running --live-host checks.",
    )
    _add_report_flags(p_scan)

    shortcut_specs = (
        ("protocol", "Audit CCSDS Space Packet / SDLS / MAVLink capture files.", ["protocol"]),
        ("pcap", "Audit real .pcap / .pcapng / .kiss network & RF captures.", ["pcap"]),
        ("firmware", "Audit firmware / flight-software binary images.", ["firmware"]),
        ("ground", "Audit ground-station configuration files.", ["ground"]),
        ("rf", "Audit RF / SDR / GNU Radio / TLE configuration files.", ["rf"]),
        ("sbom", "Audit SBOMs, requirements, and flight-software manifests.", ["supply_chain"]),
        ("sast", "Audit C/C++/Python flight & ground source code for unknown bugs.", ["fsw_sast"]),
        ("space-cmd", "Audit CCSDS/XTCE/COSMOS command dictionaries and APID tables.", ["space_command"]),
        ("netseg", "Audit ground-segment Docker/K8s/VLAN network segmentation.", ["network_seg"]),
    )
    for name, help_text, mods in shortcut_specs:
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("target", help="File or directory to inspect.")
        _add_report_flags(sp)
        sp.set_defaults(_forced_modules=mods)

    p_adv = sub.add_parser("advisories", help="Search the built-in offline aerospace/RTOS advisory database.")
    p_adv.add_argument("--query", "-q", default="", help="Keyword filter (e.g. vxworks, openssl, cfs, yamcs).")

    p_nvd = sub.add_parser("nvd", help="Live read-only CVE lookup via official NIST NVD REST API v2.0.")
    p_nvd.add_argument("keyword", help="Search term (e.g. vxworks, freertos, openssl, u-boot, satcom).")
    p_nvd.add_argument("--limit", type=int, default=5, help="Max results (default: 5).")

    sub.add_parser("doctor", help="Check installed open-source satellite & security tool integrations.")

    p_gui = sub.add_parser("gui", help="Launch the SatVulnScan Pro Mission Control web GUI.")
    p_gui.add_argument("--host", default="127.0.0.1", help="Loopback only (127.0.0.1 or localhost).")
    p_gui.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    p_gui.add_argument("--workspace", type=Path, default=Path.cwd(), help="Directory accessible to local GUI scans.")
    p_gui.add_argument("--portable", metavar="FILE", help="Write a self-contained offline HTML review workspace and exit.")
    p_gui.add_argument("--no-open", action="store_true", help="Do not auto-open the web browser.")

    p_rf = sub.add_parser("rf-capture", help="Passive receive-only (RX) RF/SDR & Dish LNB spectrum capture.")
    p_rf.add_argument("--detect", action="store_true", help="Probe installed SDR tools and connected RX hardware.")
    p_rf.add_argument("--source", choices=["demo", "file", "rtl_sdr", "rtl_tcp"], default="demo", help="RX capture source.")
    p_rf.add_argument("--freq-mhz", type=float, default=436.50, help="Satellite RF center frequency in MHz.")
    p_rf.add_argument("--lnb-lo-mhz", type=float, default=0.0, help="Dish LNB LO frequency in MHz (0 for direct RX).")
    p_rf.add_argument("--sample-rate", type=int, default=2_048_000, help="SDR sample rate in Hz.")
    p_rf.add_argument("--gain", type=float, default=32.0, help="Receiver gain in dB.")
    p_rf.add_argument("--iq-file", default=None, help="Path to offline IQ file when --source file.")
    p_rf.add_argument("--iq-format", choices=["cu8", "cs8", "cs16", "cf32"], default="cu8", help="IQ sample format.")
    p_rf.add_argument("--tcp-host", default="127.0.0.1", help="Passive rtl_tcp host.")
    p_rf.add_argument("--tcp-port", type=int, default=1234, help="Passive rtl_tcp port.")
    p_rf.add_argument("--save-dir", default=None, help="Optional folder to save captured .cu8 IQ snapshot.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "compare-controls":
        import json
        from satvuln.control_metrics import compare
        try:
            print(json.dumps(compare(args.labels, args.reports), indent=2))
        except (OSError, ValueError, RecursionError) as exc:
            print(f"Unable to compare reports. {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command == "mission-selftest":
        import json
        from satvuln.mission_example import mission_selftest
        try:
            summary = mission_selftest()
        except ImportError:
            print("Install the direct extra for signed test fixtures.", file=sys.stderr)
            return 1
        except (OSError, ValueError) as exc:
            print(f"Unable to run mission self-test. {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary, indent=2))
        return 0 if summary["passed"] else 1
    if args.command == "mission-example":
        from satvuln.mission_example import write_example
        try:
            print(f"Synthetic mission evidence written to {write_example(args.output, direct=args.direct)}")
        except (OSError, ValueError, ImportError) as exc:
            print(f"Unable to write example. {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command == "advisories":
        return _handle_advisories(args)
    if args.command == "doctor":
        return _handle_doctor(args)
    if args.command == "nvd":
        return _handle_nvd(args)
    if args.command == "gui":
        return _handle_gui(args)
    if args.command == "rf-capture":
        return _handle_rf_capture(args)
    return _handle_scan(args, forced_modules=getattr(args, "_forced_modules", None))


if __name__ == "__main__":
    raise SystemExit(main())
