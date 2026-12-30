"""Rich ANSI console dashboard reporter for SatVulnScan."""

from __future__ import annotations

import sys
from typing import TextIO

from satvuln import __version__
from satvuln.models import ScanResult, Severity

COLORS = {
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "CYAN": "\033[36m",
    "WHITE": "\033[97m",
    "CRITICAL": "\033[91;1m",
    "HIGH": "\033[38;5;208;1m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[94m",
    "INFO": "\033[90m",
    "OK": "\033[92;1m",
}


def _c(text: str, key: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{COLORS.get(key, '')}{text}{COLORS['RESET']}"


def _risk_bar(score: int, width: int = 28) -> str:
    filled = int(round((score / 100.0) * width))
    return "#" * filled + "-" * (width - filled)


def render_console_report(
    result: ScanResult,
    stream: TextIO | None = None,
    use_color: bool | None = None,
    max_findings: int = 50,
) -> str:
    out = stream or sys.stdout
    color = out.isatty() if use_color is None else use_color

    lines = []
    banner = "=" * 76
    lines.append(_c(banner, "CYAN", color))
    lines.append(_c(f"  SATVULNSCAN PRO v{__version__}  |  Aerospace Security & Passive RF Suite", "BOLD", color))
    lines.append(_c(banner, "CYAN", color))

    meta = result.metadata
    lines.append(f"  Target          : {meta.target_path}")
    lines.append(f"  Timestamp (UTC) : {meta.scan_time_utc}")
    lines.append(f"  Modules         : {', '.join(meta.modules_executed)}")
    if meta.integrations_executed:
        lines.append(f"  Integrations    : {', '.join(meta.integrations_executed)}")
    lines.append(
        f"  Inspected       : {meta.files_inspected} file(s), {meta.bytes_inspected:,} bytes ({meta.duration_ms:.1f} ms)"
    )

    if meta.mission_checks:
        lines.append("  Mission records · supplied evidence only")
        for check in meta.mission_checks:
            lines.append(f"  File {check['file']} · {check['segment']}.{check['control']} · {check['status']}")
            if check.get("detail"):
                lines.append(f"    {check['detail']}")
    rating_color = result.risk_rating if result.risk_rating in COLORS else "OK"
    if result.risk_rating in ("PARTIAL", "MODERATE"):
        rating_color = "MEDIUM"
    lines.append("")
    if result.risk_rating == "UNASSESSED":
        lines.append("  Risk Score      : UNASSESSED")
    else:
        lines.append(
            f"  Risk Score      : {_c(f'{result.risk_score}/100 [{result.risk_rating}]', rating_color, color)}  "
            f"[{_risk_bar(result.risk_score)}]"
        )
    sc = result.severity_counts
    crit_n = sc.get("CRITICAL", 0)
    high_n = sc.get("HIGH", 0)
    med_n = sc.get("MEDIUM", 0)
    low_n = sc.get("LOW", 0)
    info_n = sc.get("INFO", 0)
    lines.append(
        "  Findings        : "
        f"{_c(f'CRIT:{crit_n}', 'CRITICAL', color)}  "
        f"{_c(f'HIGH:{high_n}', 'HIGH', color)}  "
        f"{_c(f'MED:{med_n}', 'MEDIUM', color)}  "
        f"{_c(f'LOW:{low_n}', 'LOW', color)}  "
        f"{_c(f'INFO:{info_n}', 'INFO', color)}  "
        f"(Total: {len(result.findings)})"
    )
    lines.append(_c("-" * 76, "DIM", color))

    if not result.findings:
        if result.risk_rating == "UNASSESSED":
            lines.append("  [!] No content inspected. Check scope and file types.")
        else:
            lines.append("  No findings at the selected threshold.")
        lines.extend(f"  [i] {note}" for note in meta.notes)
        lines.append(_c(banner, "CYAN", color))
        return "\n".join(lines)

    for idx, f in enumerate(result.findings[:max_findings], start=1):
        sev_label = _c(f"[{f.severity.value:<8}]", f.severity.value, color)
        lines.append(f"  {idx:02d}. {sev_label} {f.id} — {_c(f.title, 'BOLD', color)}")
        lines.append(f"      Module   : {f.module} | Source: {f.source_tool} | Priority estimate: {f.cvss_score:.1f} | Confidence: {f.confidence.value}")
        if f.sparta_id:
            lines.append(f"      SPARTA   : {f.sparta_id} ({f.sparta_tactic})")
        loc = f" ({f.location})" if f.location else ""
        lines.append(f"      Target   : {f.target}{loc}")
        lines.append(f"      Evidence : {_c(f.evidence, 'DIM', color)}")
        if f.standard_ref:
            lines.append(f"      Ref      : {f.standard_ref}")
        lines.append(f"      Fix      : {f.remediation}")
        lines.append("")

    if len(result.findings) > max_findings:
        lines.append(f"  ... ({len(result.findings) - max_findings} more findings omitted; see JSON/HTML/SARIF report)")
    for note in meta.notes:
        lines.append(_c(f"  [i] {note}", "DIM", color))

    lines.append(_c(banner, "CYAN", color))
    return "\n".join(lines)
