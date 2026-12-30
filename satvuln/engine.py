"""Core orchestration, deduplication, SPARTA enrichment, and calibrated risk scoring engine."""

from __future__ import annotations

import os
import time
from collections import Counter
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

from satvuln.integrations import ADAPTER_RUNNERS, run_integrations
from satvuln.intel import query_osv_batch
from satvuln.models import Finding, ScanMetadata, ScanResult, Severity
from satvuln.scanners.assurance import assess
from satvuln.scanners.mission_archive import assess_archive
from satvuln.scanners.firmware_audit import FIRMWARE_EXTENSIONS, scan_firmware_file
from satvuln.scanners.fsw_sast import SAST_EXTENSIONS, scan_fsw_source
from satvuln.scanners.ground_segment import (
    CONFIG_EXTENSIONS,
    audit_authorized_endpoint,
    scan_ground_config,
)
from satvuln.scanners.network_segmentation import SEG_EXTENSIONS, scan_network_segmentation
from satvuln.scanners.pcap_audit import PCAP_EXTENSIONS, scan_pcap_file
from satvuln.scanners.protocol_audit import PROTOCOL_EXTENSIONS, scan_protocol_file
from satvuln.scanners.rf_config_audit import RF_EXTENSIONS, scan_rf_config
from satvuln.scanners.space_command_audit import CMD_DICT_EXTENSIONS, scan_space_command_file
from satvuln.scanners.supply_chain import extract_components_from_file, read_manifest, scan_supply_chain_file
from satvuln.segments import build_three_segment_summary
from satvuln.sparta import enrich_finding
from satvuln.spectrogram import scan_measurement

ALL_MODULES = (
    "protocol",
    "pcap",
    "firmware",
    "ground",
    "rf",
    "supply_chain",
    "fsw_sast",
    "space_command",
    "network_seg",
)

IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"}


def _iter_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    if not target.is_dir():
        return
    # Prune excluded directories before descent, including large build environments.
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for name in sorted(files):
            item = Path(root) / name
            if not item.is_symlink() and item.is_file():
                yield item


def compute_risk_score(findings: List[Finding]) -> tuple[int, str]:
    """Compute a calibrated 0-100 risk score with diminishing returns per severity."""
    if not findings:
        return 0, "MINIMAL"

    raw = 0.0
    for group_sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        sev_items = [f for f in findings if f.severity == group_sev]
        for idx, f in enumerate(sev_items):
            decay = 1.0 / (1.0 + 0.35 * idx)
            raw += f.severity.weight * f.confidence.factor * decay

    score = min(100, int(round(100 * (1 - pow(2.718281828, -raw / 42.0)))))

    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    has_high = any(f.severity == Severity.HIGH for f in findings)
    if has_critical:
        score = max(score, 75)
    elif has_high:
        score = max(score, 52)

    if score >= 80:
        rating = "CRITICAL"
    elif score >= 60:
        rating = "HIGH"
    elif score >= 35:
        rating = "MODERATE"
    elif score >= 12:
        rating = "LOW"
    else:
        rating = "MINIMAL"

    return score, rating


def finalize_result(metadata: ScanMetadata, raw_findings: List[Finding]) -> ScanResult:
    """Enrich with SPARTA/CVSS, deduplicate, sort, score, and aggregate scan findings."""
    seen: Set[str] = set()
    deduped: List[Finding] = []
    for f in raw_findings:
        enrich_finding(f)
        key = f.dedup_key()
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    deduped.sort(key=lambda f: (-f.severity.rank, -f.cvss_score, -f.confidence.factor, f.id, f.target))

    sev_counts = {s.value: 0 for s in Severity}
    for f in deduped:
        sev_counts[f.severity.value] += 1

    cat_counts = dict(Counter(f.category for f in deduped).most_common())
    mod_counts = dict(Counter(f.module for f in deduped).most_common())
    risk_score, risk_rating = compute_risk_score(deduped)

    return ScanResult(
        metadata=metadata,
        findings=deduped,
        risk_score=risk_score,
        risk_rating=risk_rating,
        severity_counts=sev_counts,
        category_counts=cat_counts,
        module_counts=mod_counts,
        segment_matrix=build_three_segment_summary(deduped),
    )


def run_scan(
    target_path: str,
    modules: Optional[List[str]] = None,
    min_severity: Severity = Severity.INFO,
    live_host: Optional[str] = None,
    live_ports: Optional[List[int]] = None,
    authorized: bool = False,
    integrations: Optional[List[str]] = None,
    live_cve: bool = False,
    policy_sha256: Optional[str] = None,
) -> ScanResult:
    """Execute selected SatVulnScan modules, optional live CVE lookup, and external tool adapters."""
    start = time.perf_counter()
    enabled = set(modules) if modules else set(ALL_MODULES)
    invalid = enabled - set(ALL_MODULES)
    if invalid:
        raise ValueError(f"Unknown module(s): {sorted(invalid)}. Valid: {list(ALL_MODULES)}")

    if live_host and not authorized:
        raise PermissionError("Live endpoint auditing requires explicit authorization.")
    path = Path(target_path)
    if policy_sha256 is not None and not (path.is_file() and path.name.lower().endswith(".mission.zip")):
        raise ValueError("Choose one .mission.zip for a pinned policy.")
    metadata = ScanMetadata(
        target_path=str(path),
        modules_executed=sorted(enabled),
        live_cve_enabled=live_cve,
        min_severity=min_severity.value,
    )

    all_findings: List[Finding] = []
    discovered_packages: List[Tuple[str, str, str]] = []

    if target_path and path.exists():
        for file_path in _iter_files(path):
            metadata.files_seen += 1
            suffix = file_path.suffix.lower()
            name_low = file_path.name.lower()
            file_bytes = 0
            partial = False
            if name_low.endswith((".mission.json", ".mission.zip")):
                archive = name_low.endswith(".mission.zip")
                if archive and (live_host or live_cve or integrations):
                    raise ValueError("Mission archives require offline mode with integrations disabled.")
                # The record bundle can contain policy and measurements with
                # opposite values. Do not scan it again as generic configuration.
                try:
                    if archive:
                        checks, gaps, size, synthetic = assess_archive(file_path, enabled, policy_sha256)
                        metadata.notes.append("Policy fingerprint matched the supplied SHA-256." if policy_sha256
                                              else "Policy is embedded. Verify its SHA-256 independently.")
                    else:
                        checks, gaps, size, synthetic = assess(file_path, enabled)
                    metadata.synthetic |= synthetic
                except (ValueError, OSError, RecursionError) as exc:
                    if policy_sha256 is not None:
                        raise ValueError("Unable to verify archive with the supplied policy SHA-256.") from exc
                    checks, gaps, size = [], [], 0
                for row in checks:
                    row["file"] = metadata.files_seen
                metadata.mission_checks.extend(checks)
                all_findings.extend(gaps)
                assessed = sum(row["status"] != "UNASSESSED" for row in checks)
                if assessed:
                    metadata.files_inspected += 1
                    metadata.bytes_inspected += size
                else:
                    metadata.files_skipped += 1
                if not assessed or assessed < len(checks):
                    if assessed:
                        metadata.files_partial += 1
                    else:
                        metadata.files_unassessed += 1
                    if metadata.files_partial + metadata.files_unassessed <= 10:
                        metadata.notes.append(f"Incomplete mission records in file {metadata.files_seen}. "
                                              "Check the schema and module selection.")
                continue
            manifest = None
            if suffix == ".json" and "supply_chain" in enabled:
                try:
                    manifest = read_manifest(file_path)
                except (OSError, ValueError, RecursionError):
                    # Generic text readers must not mask a failed structured parse.
                    metadata.files_unassessed += 1
                    metadata.files_skipped += 1
                    if metadata.files_unassessed <= 10:
                        metadata.notes.append(f"Unassessed JSON or inventory · {file_path.name!r}.")
                    continue

            if "protocol" in enabled and (suffix in PROTOCOL_EXTENSIONS):
                f_list, b = scan_protocol_file(file_path)
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["protocol"] = metadata.module_files.get("protocol", 0) + 1
                file_bytes = max(file_bytes, b)

            if "pcap" in enabled and (suffix in PCAP_EXTENSIONS):
                f_list, b = scan_pcap_file(file_path)
                if not b:
                    metadata.captures_unassessed += 1
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["pcap"] = metadata.module_files.get("pcap", 0) + 1
                file_bytes = max(file_bytes, b)

            if "firmware" in enabled and (suffix in FIRMWARE_EXTENSIONS):
                f_list, b = scan_firmware_file(file_path)
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["firmware"] = metadata.module_files.get("firmware", 0) + 1
                    partial = b < file_path.stat().st_size
                file_bytes = max(file_bytes, b)

            if "ground" in enabled and (suffix in CONFIG_EXTENSIONS):
                f_list, b = scan_ground_config(file_path)
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["ground"] = metadata.module_files.get("ground", 0) + 1
                file_bytes = max(file_bytes, b)

            if "rf" in enabled and (suffix in RF_EXTENSIONS or name_low.endswith(".highway2.npy")):
                if name_low.endswith(".highway2.npy"):
                    try:
                        f_list, b = scan_measurement(file_path)
                    except (OSError, ValueError):
                        metadata.files_unassessed += 1
                        if metadata.files_unassessed <= 10:
                            metadata.notes.append(f"Unassessed Highway 2 spectrogram · {file_path.name!r}.")
                        f_list, b = [], 0
                else:
                    f_list, b = scan_rf_config(file_path)
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["rf"] = metadata.module_files.get("rf", 0) + 1
                file_bytes = max(file_bytes, b)

            if "fsw_sast" in enabled and (suffix in SAST_EXTENSIONS):
                f_list, b = scan_fsw_source(file_path)
                if not b:
                    metadata.files_unassessed += 1
                    if metadata.files_unassessed <= 10:
                        metadata.notes.append(f"Source unreadable, empty or unparseable · {file_path.name!r}.")
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["fsw_sast"] = metadata.module_files.get("fsw_sast", 0) + 1
                    partial = b < file_path.stat().st_size
                file_bytes = max(file_bytes, b)

            if "space_command" in enabled and (suffix in CMD_DICT_EXTENSIONS):
                f_list, b = scan_space_command_file(file_path)
                all_findings.extend(f_list)
                file_bytes = max(file_bytes, b)

            if "network_seg" in enabled and (suffix in SEG_EXTENSIONS):
                f_list, b = scan_network_segmentation(file_path)
                all_findings.extend(f_list)
                file_bytes = max(file_bytes, b)

            if "supply_chain" in enabled and (
                suffix in {".json", ".yaml", ".yml", ".cmake"}
                or name_low.startswith("requirements")
                or name_low == "cmakelists.txt"
            ):
                f_list, b = scan_supply_chain_file(file_path, manifest=manifest)
                all_findings.extend(f_list)
                if b:
                    metadata.module_files["supply_chain"] = metadata.module_files.get("supply_chain", 0) + 1
                file_bytes = max(file_bytes, b)
                if live_cve:
                    for comp_name, ver, _ in extract_components_from_file(file_path):
                        discovered_packages.append((comp_name, ver, str(file_path)))

            if file_bytes > 0:
                metadata.files_inspected += 1
                metadata.bytes_inspected += file_bytes
                if partial:
                    metadata.files_partial += 1
            else:
                metadata.files_skipped += 1

        metadata.files_unassessed += metadata.captures_unassessed
        if metadata.files_skipped:
            metadata.notes.append(f"Skipped or unassessed files · {metadata.files_skipped}.")
        if metadata.captures_unassessed:
            metadata.notes.append(
                f"Unassessed captures · {metadata.captures_unassessed}. Invalid, truncated, empty, "
                "unsupported or over-limit capture. No usable payload was assessed for those files."
            )
        if metadata.files_partial:
            metadata.notes.append(f"{metadata.files_partial} files had incomplete coverage. Check input records and file limits.")
        if not metadata.files_inspected:
            metadata.notes.append("No local file content was inspected. Check your scope and selected modules.")

        # Optional real-time OSV.dev CVE batch query (strictly opt-in via --live-cve)
        if live_cve and discovered_packages:
            osv_findings, note = query_osv_batch(discovered_packages)
            all_findings.extend(osv_findings)
            metadata.notes.append(note)

        # Optional open-source tool integration adapters (--integrate auto|tool1,tool2)
        if integrations:
            ext_findings, executed, notes = run_integrations(str(path), integrations)
            all_findings.extend(ext_findings)
            metadata.integrations_executed.extend(executed)
            requested = set(ADAPTER_RUNNERS) if "auto" in integrations else {i.strip().lower() for i in integrations}
            metadata.integrations_unassessed = sorted(requested.difference(executed))
            metadata.notes.extend(notes)
    elif not live_host:
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    if live_host:
        metadata.notes.append(f"Authorized read-only live audit executed for host: {live_host}")
        if "ground_live" not in metadata.modules_executed:
            metadata.modules_executed.append("ground_live")
        all_findings.extend(audit_authorized_endpoint(live_host, ports=live_ports))

    result = finalize_result(metadata, all_findings)
    if min_severity != Severity.INFO:
        visible = [f for f in result.findings if f.severity.rank >= min_severity.rank]
        metadata.findings_hidden = len(result.findings) - len(visible)
        if metadata.findings_hidden:
            metadata.notes.append(f"Risk includes {metadata.findings_hidden} findings below the display threshold.")
            result.findings = visible
            result.severity_counts = {s.value: sum(f.severity == s for f in visible) for s in Severity}
            result.category_counts = dict(Counter(f.category for f in visible).most_common())
            result.module_counts = dict(Counter(f.module for f in visible).most_common())
    if not metadata.files_inspected and not all_findings and not live_host:
        result.risk_rating = "UNASSESSED"
    elif metadata.files_partial or metadata.files_unassessed or metadata.integrations_unassessed:
        metadata.notes.append("PARTIAL coverage. Risk reflects available evidence only.")
        if result.risk_rating == "MINIMAL":
            result.risk_rating = "PARTIAL"
    metadata.duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
    return result
