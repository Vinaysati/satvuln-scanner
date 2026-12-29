"""OASIS SARIF 2.1.0 report generator for government, DoD, DefectDojo & GitHub Code Scanning."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

from satvuln.models import ScanResult, Severity


def _sarif_level(sev: Severity) -> str:
    if sev in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def render_sarif_report(result: ScanResult) -> str:
    rules_map: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for f in result.findings:
        if f.id not in rules_map:
            rules_map[f.id] = {
                "id": f.id,
                "name": f.id.replace("-", "_"),
                "shortDescription": {"text": f.title[:160]},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "category": f.category,
                    "security-severity": f"{f.cvss_score:.1f}",
                    "sparta": f.sparta_id,
                    "sparta_tactic": f.sparta_tactic,
                    "tags": ["aerospace", "satellite", f.module, f.sparta_id] if f.sparta_id else ["aerospace", "satellite", f.module],
                },
            }

        fingerprint = hashlib.sha256(f.dedup_key().encode("utf-8")).hexdigest()[:32]
        sarif_results.append(
            {
                "ruleId": f.id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title}\nEvidence: {f.evidence}\nRemediation: {f.remediation}"},
                "partialFingerprints": {"primaryLocationLineHash": fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "cvss_v3_estimate": f.cvss_score,
                    "sparta_id": f.sparta_id,
                    "sparta_tactic": f.sparta_tactic,
                    "standard_ref": f.standard_ref,
                    "source_tool": f.source_tool,
                    "location_detail": f.location,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SatVulnScan",
                        "version": result.metadata.scanner_version,
                        "informationUri": "https://github.com/Vinaysati/satvuln-scanner",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": result.risk_rating not in ("UNASSESSED", "PARTIAL")
                                               and not (result.metadata.files_unassessed or result.metadata.files_partial
                                                        or result.metadata.captures_unassessed),
                        "endTimeUtc": result.metadata.scan_time_utc,
                    }
                ],
                "properties": {
                    "min_severity": result.metadata.min_severity,
                    "files_skipped": result.metadata.files_skipped,
                    "captures_unassessed": result.metadata.captures_unassessed,
                    "mission_checks": result.metadata.mission_checks,
                    "files_unassessed": result.metadata.files_unassessed,
                    "findings_hidden": result.metadata.findings_hidden,
                    "files_partial": result.metadata.files_partial,
                    "synthetic": result.metadata.synthetic,
                    "risk_score": result.risk_score,
                    "risk_rating": result.risk_rating,
                    "modules_executed": result.metadata.modules_executed,
                    "integrations_executed": result.metadata.integrations_executed,
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def write_sarif_report(result: ScanResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_sarif_report(result), encoding="utf-8")
    return output_path
