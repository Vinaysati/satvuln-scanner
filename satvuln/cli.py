"""Command-line interface for SatVulnScan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from satvuln import __version__
from satvuln.engine import ALL_MODULES, run_scan
from satvuln.knowledge_base import ADVISORIES
from satvuln.models import Severity
from satvuln.reporting.console import render_console_report
from satvuln.reporting.html_report import write_html_report
from satvuln.reporting.json_report import write_json_report
from satvuln.reporting.markdown_report import write_markdown_report


def _add_report_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default=Severity.INFO.value,
        help="Minimum severity level to include (default: INFO).",
    )
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path.")
    parser.add_argument("--md", dest="md_out", help="Write Markdown report to path.")
    parser.add_argument("--html", dest="html_out", help="Write interactive HTML report to path.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")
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
    ports = _parse_ports(getattr(args, "ports", None))

    if not target_path and not live_host:
        print("Error: Provide a target path or --live-host with --authorized.", file=sys.stderr)
        return 1

    try:
        result = run_scan(
            target_path=target_path,
            modules=modules,
            min_severity=Severity(args.min_severity),
            live_host=live_host,
            live_ports=ports,
            authorized=authorized,
        )
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    use_color = False if args.no_color else None
    print(render_console_report(result, use_color=use_color))

    if args.json_out:
        out = write_json_report(result, Path(args.json_out))
        print(f"[+] JSON report saved to: {out}")
    if args.md_out:
        out = write_markdown_report(result, Path(args.md_out))
        print(f"[+] Markdown report saved to: {out}")
    if args.html_out:
        out = write_html_report(result, Path(args.html_out))
        print(f"[+] HTML dashboard saved to: {out}")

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
    print(f"SatVulnScan Advisory Database — {len(matches)} entry/entries")
    print("-" * 72)
    for adv in matches:
        aliases = ", ".join(adv.component_aliases)
        print(f"[{adv.severity.value:<8}] {adv.id} | {adv.title}")
        print(f"           Components: {aliases} (affected < {adv.affected_below}) | Ref: {adv.standard_ref}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satvuln",
        description="SatVulnScan — Defensive Satellite, Protocol, Firmware, RF & Ground-Segment Vulnerability Scanner",
    )
    parser.add_argument("--version", action="version", version=f"SatVulnScan {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # Full scan
    p_scan = sub.add_parser("scan", help="Run full or selective audit on a directory/file (and optional authorized host).")
    p_scan.add_argument("target", nargs="?", default="", help="Path to satellite project, firmware, captures, or configs.")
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
    p_scan.add_argument("--ports", default=None, help="Comma-separated TCP ports for --live-host.")
    p_scan.add_argument(
        "--authorized",
        action="store_true",
        help="Explicitly confirm written authorization before running --live-host checks.",
    )
    _add_report_flags(p_scan)

    # Dedicated shortcuts
    shortcut_specs = (
        ("protocol", "Audit CCSDS Space Packet / SDLS / MAVLink capture files.", ["protocol"]),
        ("firmware", "Audit firmware / flight-software binary images.", ["firmware"]),
        ("ground", "Audit ground-station configuration files.", ["ground"]),
        ("rf", "Audit RF / SDR / GNU Radio / TLE configuration files.", ["rf"]),
        ("sbom", "Audit SBOMs, requirements, and flight-software manifests.", ["supply_chain"]),
    )
    for name, help_text, mods in shortcut_specs:
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("target", help="File or directory to inspect.")
        _add_report_flags(sp)
        sp.set_defaults(_forced_modules=mods)

    # Advisory DB lookup
    p_adv = sub.add_parser("advisories", help="Search the built-in aerospace/RTOS/SATCOM advisory database.")
    p_adv.add_argument("--query", "-q", default="", help="Keyword filter (e.g. vxworks, openssl, cfs, yamcs).")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "advisories":
        return _handle_advisories(args)
    return _handle_scan(args, forced_modules=getattr(args, "_forced_modules", None))


if __name__ == "__main__":
    raise SystemExit(main())
