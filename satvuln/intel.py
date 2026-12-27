"""Live real-world CVE intelligence via official OSV.dev, NIST NVD v2.0, CISA KEV & EPSS.

Strictly read-only HTTPS lookups against official public vulnerability databases
with local JSON caching and graceful air-gapped offline fallback.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from satvuln.models import Confidence, Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"

CACHE_DIR = Path.home() / ".cache" / "satvuln"
KEV_CACHE_FILE = CACHE_DIR / "cisa_kev.json"
KEV_TTL_SEC = 86400  # 24 hours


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


def _extract_osv_cvss(vuln: dict) -> Tuple[Optional[float], str]:
    for sev in vuln.get("severity", []) if isinstance(vuln.get("severity"), list) else []:
        score_val = sev.get("score")
        if isinstance(score_val, (int, float)):
            return float(score_val), ""
        if isinstance(score_val, str) and score_val.startswith("CVSS:3"):
            return None, score_val
    db_spec = vuln.get("database_specific", {})
    if isinstance(db_spec, dict):
        s = db_spec.get("severity")
        if isinstance(s, str):
            mapping = {"CRITICAL": 9.3, "HIGH": 7.8, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
            return mapping.get(s.upper()), ""
    return None, ""


def _guess_ecosystem(name: str, source_file: str) -> str:
    low_src = source_file.lower()
    low_name = name.lower()
    if "requirements" in low_src or low_src.endswith(".py"):
        return "PyPI"
    if "package.json" in low_src or "package-lock" in low_src:
        return "npm"
    if "cargo" in low_src:
        return "crates.io"
    if "go.mod" in low_src:
        return "Go"
    if "pom.xml" in low_src:
        return "Maven"
    if low_name in {
        "requests", "urllib3", "pyyaml", "cryptography", "setuptools",
        "numpy", "scipy", "flask", "django", "paramiko", "jinja2", "pillow",
    }:
        return "PyPI"
    return ""


def fetch_cisa_kev_set(timeout: float = 8.0) -> Tuple[Set[str], str]:
    """Fetch (and 24h-cache) the official CISA Known Exploited Vulnerabilities CVE set."""
    try:
        if KEV_CACHE_FILE.is_file():
            age = time.time() - KEV_CACHE_FILE.stat().st_mtime
            if age < KEV_TTL_SEC:
                cached = json.loads(KEV_CACHE_FILE.read_text(encoding="utf-8"))
                cves = set(cached.get("cves", []))
                return cves, f"CISA KEV loaded from cache ({len(cves)} CVEs)."
    except (OSError, json.JSONDecodeError):
        pass

    req = urllib.request.Request(
        CISA_KEV_URL,
        headers={"User-Agent": "SatVulnScan/3.1 (Defensive-Aerospace-Audit)"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        cves = {
            str(v.get("cveID"))
            for v in payload.get("vulnerabilities", [])
            if v.get("cveID")
        }
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            KEV_CACHE_FILE.write_text(json.dumps({"cves": sorted(cves)}), encoding="utf-8")
        except OSError:
            pass
        return cves, f"CISA KEV synced ({len(cves)} actively exploited CVEs)."
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return set(), f"CISA KEV unavailable (offline/error): {exc}"


def fetch_epss_scores(cve_ids: List[str], timeout: float = 6.0) -> Dict[str, float]:
    """Query FIRST.org EPSS API for real-world exploitation probability [0..1]."""
    clean = [c for c in cve_ids if c.startswith("CVE-")][:30]
    if not clean:
        return {}
    url = f"{EPSS_API_URL}?cve={','.join(clean)}"
    req = urllib.request.Request(url, headers={"User-Agent": "SatVulnScan/3.1"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        out: Dict[str, float] = {}
        for row in payload.get("data", []) or []:
            if row.get("cve") and row.get("epss") is not None:
                out[str(row["cve"])] = round(float(row["epss"]), 4)
        return out
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError):
        return {}


def query_osv_batch(
    packages: List[Tuple[str, str, str]],
    timeout: float = 10.0,
) -> Tuple[List[Finding], str]:
    """Query OSV.dev batch API + CISA KEV + EPSS for real CVEs affecting (name, version, source_file)."""
    if not packages:
        return [], "OSV live lookup skipped: no packages discovered."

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
            "User-Agent": "SatVulnScan/3.1 (Defensive-Aerospace-Audit)",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return [], f"OSV live lookup unavailable (offline/error): {exc}"

    kev_set, _ = fetch_cisa_kev_set()
    results = data.get("results", [])
    findings: List[Finding] = []
    cve_aliases_for_epss: List[str] = []

    for (eco, name, version, source_file), entry in zip(chunk, results):
        vulns = entry.get("vulns", []) if isinstance(entry, dict) else []
        for vuln in vulns[:5]:
            vid = str(vuln.get("id", "OSV-UNKNOWN"))
            aliases = [str(a) for a in (vuln.get("aliases") or []) if str(a).startswith("CVE-")]
            cve_aliases_for_epss.extend(aliases)
            in_kev = any(a in kev_set for a in aliases) or (vid in kev_set)
            summary = str(vuln.get("summary") or f"Known vulnerability in {name} {version}")
            cvss, cvss_vec = _extract_osv_cvss(vuln)
            sev = Severity.CRITICAL if in_kev else _cvss_to_severity(cvss)
            kev_tag = " [CISA-KEV]" if in_kev else ""
            findings.append(
                Finding(
                    id=f"SAT-EXT-OSV-{vid}",
                    title=f"{vid}{kev_tag}: {summary[:95]} [{name} {version}]",
                    category="Ground-Segment Supply Chain",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    module="supply_chain",
                    target=source_file,
                    location=f"{eco}:{name}=={version}",
                    description=summary,
                    evidence=(
                        f"OSV live match: id={vid}, aliases={aliases[:3]}, "
                        f"cisa_kev={in_kev}, ecosystem={eco}, package={name}, version={version}"
                    ),
                    remediation=f"Upgrade `{name}` beyond `{version}` to a patched release listed in https://osv.dev/vulnerability/{vid}",
                    standard_ref=f"OSV:{vid} / NIST SP 800-53 SI-2",
                    cvss_score=cvss or 0.0,
                    source_tool="osv.dev-api",
                    metadata={"aliases": aliases, "cisa_kev": in_kev, "cvss_vector": cvss_vec},
                )
            )

    if cve_aliases_for_epss:
        epss_map = fetch_epss_scores(cve_aliases_for_epss)
        for f in findings:
            for alias in f.metadata.get("aliases", []):
                if alias in epss_map:
                    f.metadata["epss"] = epss_map[alias]
                    break

    return findings, f"OSV live lookup completed: queried {len(chunk)} package(s), matched {len(findings)} advisory/advisories."


def query_nvd_keyword(keyword: str, max_results: int = 5, timeout: float = 10.0) -> Tuple[List[Dict[str, Any]], str]:
    """Query official NVD REST API v2.0 by keyword with CVSS v3.1 vector + CISA KEV flag."""
    from urllib.parse import quote

    url = f"{NVD_API_URL}?keywordSearch={quote(keyword)}&resultsPerPage={min(max_results, 20)}"
    headers = {"User-Agent": "SatVulnScan/3.1 (Defensive-Aerospace-Audit)"}
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return [], f"NVD lookup unavailable (offline/error): {exc}"

    kev_set, _ = fetch_cisa_kev_set()
    entries: List[Dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "CVE-UNKNOWN")
        descs = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        score = "N/A"
        vector = ""
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                cvss_data = metrics[key][0].get("cvssData", {})
                score = str(cvss_data.get("baseScore", "N/A"))
                vector = str(cvss_data.get("vectorString", ""))
                break
        entries.append(
            {
                "id": cve_id,
                "cvss": score,
                "vector": vector,
                "cisa_kev": cve_id in kev_set,
                "description": en_desc[:240],
                "published": cve.get("published", "")[:10],
            }
        )
    return entries, f"NVD live lookup returned {len(entries)} CVE(s) for '{keyword}'."
