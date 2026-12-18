"""Live real-world CVE intelligence via official OSV.dev & NVD v2.0 REST APIs.

Strictly read-only HTTPS lookups against official public vulnerability databases.
Gracefully degrades when offline so SatVulnScan always functions in air-gapped
government/SCIF environments.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

from satvuln.models import Confidence, Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss_to_severity(score: Optional[float]) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _extract_osv_cvss(vuln: dict) -> Optional[float]:
    for sev in vuln.get("severity", []) if isinstance(vuln.get("severity"), list) else []:
        score_val = sev.get("score")
        if isinstance(score_val, (int, float)):
            return float(score_val)
    db_spec = vuln.get("database_specific", {})
    if isinstance(db_spec, dict):
        s = db_spec.get("severity")
        if isinstance(s, str):
            mapping = {"CRITICAL": 9.3, "HIGH": 7.8, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
            return mapping.get(s.upper())
    return None


def _guess_ecosystem(name: str, source_file: str) -> str:
    low_src = source_file.lower()
    if "requirements" in low_src or low_src.endswith(".py"):
        return "PyPI"
    if "package.json" in low_src or "package-lock" in low_src:
        return "npm"
    if "cargo" in low_src:
        return "crates.io"
    if "go.mod" in low_src:
        return "Go"
    # Common Python libraries frequently appearing in mission SBOMs
    if name.lower() in {"requests", "urllib3", "pyyaml", "cryptography", "setuptools", "numpy", "scipy", "flask", "django", "paramiko"}:
        return "PyPI"
    return ""


def query_osv_batch(
    packages: List[Tuple[str, str, str]],
    timeout: float = 10.0,
) -> Tuple[List[Finding], str]:
    """Query OSV.dev batch API for real CVEs affecting (name, version, source_file) tuples.

    Returns (findings, status_note).
    """
    if not packages:
        return [], "OSV live lookup skipped: no packages discovered."

    # Deduplicate queries while preserving source references.
    query_map: List[Tuple[str, str, str, str]] = []
    seen = set()
    for name, version, source_file in packages:
        eco = _guess_ecosystem(name, source_file)
        if not eco or not version:
            continue
        key = (eco, name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        query_map.append((eco, name, version, source_file))

    if not query_map:
        return [], "OSV live lookup skipped: no ecosystem-mapped packages found."

    # Cap per request chunk to 200 queries for polite API usage.
    chunk = query_map[:200]
    body = {
        "queries": [
            {"package": {"name": name, "ecosystem": eco}, "version": version}
            for eco, name, version, _ in chunk
        ]
    }
    req = urllib.request.Request(
        OSV_BATCH_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "SatVulnScan/2.0 (Defensive-Aerospace-Audit)",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return [], f"OSV live lookup unavailable (offline/error): {exc}"

    results = data.get("results", [])
    findings: List[Finding] = []
    for (eco, name, version, source_file), entry in zip(chunk, results):
        vulns = entry.get("vulns", []) if isinstance(entry, dict) else []
        for vuln in vulns[:5]:  # Top 5 per package to prevent alert fatigue
            vid = str(vuln.get("id", "OSV-UNKNOWN"))
            summary = str(vuln.get("summary") or f"Known vulnerability in {name} {version}")
            cvss = _extract_osv_cvss(vuln)
            sev = _cvss_to_severity(cvss)
            findings.append(
                Finding(
                    id=f"SAT-EXT-OSV-{vid}",
                    title=f"{vid}: {summary[:100]} [{name} {version}]",
                    category="Ground-Segment Supply Chain",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    module="supply_chain",
                    target=source_file,
                    location=f"{eco}:{name}=={version}",
                    description=summary,
                    evidence=f"OSV live match: id={vid}, ecosystem={eco}, package={name}, version={version}",
                    remediation=f"Upgrade `{name}` beyond `{version}` to a patched release listed in https://osv.dev/vulnerability/{vid}",
                    standard_ref=f"OSV:{vid} / NIST SP 800-53 SI-2",
                    cvss_score=cvss or 0.0,
                    source_tool="osv.dev-api",
                )
            )

    return findings, f"OSV live lookup completed: queried {len(chunk)} package(s), matched {len(findings)} advisory/advisories."


def query_nvd_keyword(keyword: str, max_results: int = 5, timeout: float = 10.0) -> Tuple[List[Dict[str, str]], str]:
    """Query official NVD REST API v2.0 by keyword (supports optional NVD_API_KEY env var)."""
    from urllib.parse import quote

    url = f"{NVD_API_URL}?keywordSearch={quote(keyword)}&resultsPerPage={min(max_results, 20)}"
    headers = {"User-Agent": "SatVulnScan/2.0 (Defensive-Aerospace-Audit)"}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return [], f"NVD lookup unavailable (offline/error): {exc}"

    entries: List[Dict[str, str]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "CVE-UNKNOWN")
        descs = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        score = "N/A"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                score = str(metrics[key][0].get("cvssData", {}).get("baseScore", "N/A"))
                break
        entries.append(
            {
                "id": cve_id,
                "cvss": score,
                "description": en_desc[:240],
                "published": cve.get("published", "")[:10],
            }
        )
    return entries, f"NVD live lookup returned {len(entries)} CVE(s) for '{keyword}'."
