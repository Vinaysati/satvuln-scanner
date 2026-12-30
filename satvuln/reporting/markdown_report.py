"""Markdown executive and technical report generator."""

from __future__ import annotations

from pathlib import Path

from satvuln.models import ScanResult


def render_markdown_report(result: ScanResult) -> str:
    meta = result.metadata
    sc = result.severity_counts

    lines = [
        "# SatVulnScan Security Assessment Report",
        "",
        "## Executive Summary",
        "",
        f"- **Target:** `{meta.target_path}`",
        f"- **Scan Time (UTC):** `{meta.scan_time_utc}`",
        f"- **Scanner Version:** `{meta.scanner_version}`",
        f"- **Modules Executed:** `{', '.join(meta.modules_executed)}`",
        f"- **Files Inspected:** `{meta.files_inspected}` ({meta.bytes_inspected:,} bytes, {meta.duration_ms:.1f} ms)",
        ("- **Risk Score:** UNASSESSED" if result.risk_rating == "UNASSESSED" else
         f"- **Risk Score:** **{result.risk_score}/100 ({result.risk_rating})**"),
        f"- **Minimum severity:** {meta.min_severity}",
        f"- **Skipped / partial files:** {meta.files_skipped} / {meta.files_partial}",
        f"- **Unassessed inputs:** {meta.files_unassessed}",
        f"- **Hidden findings included in risk:** {meta.findings_hidden}",
        f"- **Synthetic exercise:** {'Yes' if meta.synthetic else 'No'}",
        f"- **Total Findings:** **{len(result.findings)}**",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {sc.get('CRITICAL', 0)} |",
        f"| HIGH | {sc.get('HIGH', 0)} |",
        f"| MEDIUM | {sc.get('MEDIUM', 0)} |",
        f"| LOW | {sc.get('LOW', 0)} |",
        f"| INFO | {sc.get('INFO', 0)} |",
        "",
    ]

    if meta.mission_checks:
        lines.extend(["## Mission records", "", "Compared with the supplied baseline only.", "",
                      "| File | Segment | Control | Status | Differences | Evidence |", "| --- | --- | --- | --- | --- | --- |"])
        for check in meta.mission_checks:
            diff = check["differences"] if check["differences"] is not None else "—"
            lines.append(f"| {check['file']} | {check['segment']} | {check['control']} | {check['status']} | {diff} | {check.get('detail', 'Embedded')} |")
        lines.append("")
    if result.category_counts:
        lines.extend(["## Findings by Category", "", "| Category | Count |", "| :--- | ---: |"])
        for cat, count in result.category_counts.items():
            lines.append(f"| {cat} | {count} |")
        lines.append("")

    if meta.files_partial or meta.files_unassessed:
        lines.extend(["**PARTIAL coverage**. Risk reflects available evidence only.", ""])
    if meta.captures_unassessed:
        lines.extend([f"**Coverage warning** — {meta.captures_unassessed} captures could not be assessed.", ""])
    lines.append("## Detailed Findings")
    lines.append("")

    if not result.findings:
        if result.risk_rating == "UNASSESSED":
            lines.append("No content was inspected. Check scope and file types.")
        else:
            lines.append("No findings at the selected threshold.")
        return "\n".join(lines)

    for idx, f in enumerate(result.findings, start=1):
        loc = f" (`{f.location}`)" if f.location else ""
        lines.extend(
            [
                f"### {idx}. [{f.severity.value}] {f.id} — {f.title}",
                "",
                f"- **Module:** `{f.module}` | **Source:** `{f.source_tool}` | **Priority estimate:** `{f.cvss_score:.1f}` | **Confidence:** `{f.confidence.value}`",
                f"- **SPARTA:** `{f.sparta_id or 'N/A'}` — {f.sparta_tactic or 'N/A'}",
                f"- **Target:** `{f.target}`{loc}",
                f"- **Reference:** {f.standard_ref or 'N/A'}",
                f"- **Evidence:** `{f.evidence}`",
                "",
                f"**Description:** {f.description}",
                "",
                f"**Remediation:** {f.remediation}",
                "",
            ]
        )

    return "\n".join(lines)


def write_markdown_report(result: ScanResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown_report(result), encoding="utf-8")
    return output_path
