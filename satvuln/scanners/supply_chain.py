"""SBOM, dependency manifest, and flight-software component vulnerability scanner."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Tuple

from satvuln.knowledge_base import match_advisories
from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "supply_chain"

REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|<=|~=|!=|>|<)\s*([0-9][A-Za-z0-9._+-]*)")
CMAKE_VER_RE = re.compile(r"(?i)(?:set|find_package)\s*\(\s*([A-Za-z0-9_+-]+)(?:_VERSION)?\s+[\"']?v?(\d+\.\d+(?:\.\d+)?)")


def _extract_components_from_json(path: Path, text: str) -> List[Tuple[str, str, str]]:
    """Return list of (component_name, version, location) from CycloneDX/SPDX/package/mission JSON."""
    components: List[Tuple[str, str, str]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return components

    if not isinstance(data, dict):
        return components

    # CycloneDX format: {"components": [{"name": "...", "version": "..."}]}
    for idx, comp in enumerate(data.get("components", []) if isinstance(data.get("components"), list) else []):
        if isinstance(comp, dict) and comp.get("name") and comp.get("version"):
            components.append((str(comp["name"]), str(comp["version"]), f"components[{idx}]"))

    # SPDX format: {"packages": [{"name": "...", "versionInfo": "..."}]}
    for idx, pkg in enumerate(data.get("packages", []) if isinstance(data.get("packages"), list) else []):
        if isinstance(pkg, dict) and pkg.get("name") and pkg.get("versionInfo"):
            components.append((str(pkg["name"]), str(pkg["versionInfo"]), f"packages[{idx}]"))

    # Mission software manifest: {"software": {"vxworks": "6.9", ...}} or {"dependencies": {...}}
    for section in ("software", "dependencies", "devDependencies", "flight_software", "rtos"):
        sec_obj = data.get(section)
        if isinstance(sec_obj, dict):
            for name, ver in sec_obj.items():
                if isinstance(ver, str):
                    components.append((str(name), ver.lstrip("^~>=<v "), f"{section}.{name}"))

    return components


def _extract_components_from_requirements(text: str) -> List[Tuple[str, str, str]]:
    components: List[Tuple[str, str, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        match = REQ_LINE_RE.match(stripped)
        if match:
            components.append((match.group(1), match.group(2), f"line {line_no}"))
    return components


def _extract_components_from_cmake(text: str) -> List[Tuple[str, str, str]]:
    components: List[Tuple[str, str, str]] = []
    for match in CMAKE_VER_RE.finditer(text):
        components.append((match.group(1), match.group(2), "CMakeLists.txt"))
    return components


def extract_components_from_file(file_path: Path) -> List[Tuple[str, str, str]]:
    """Public helper returning (component_name, version, location) tuples for live CVE lookups."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    name_low = file_path.name.lower()
    suffix = file_path.suffix.lower()
    if suffix == ".json":
        return _extract_components_from_json(file_path, text)
    if name_low.startswith("requirements") and suffix == ".txt":
        return _extract_components_from_requirements(text)
    if name_low == "cmakelists.txt" or suffix == ".cmake":
        return _extract_components_from_cmake(text)
    if suffix in (".yaml", ".yml"):
        comps: List[Tuple[str, str, str]] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            m = re.match(r"^\s*([A-Za-z0-9_+-]+)\s*:\s*['\"]?v?(\d+\.\d+(?:\.\d+)?[a-z]?)['\"]?\s*$", line)
            if m:
                comps.append((m.group(1), m.group(2), f"line {line_no}"))
        return comps
    return []


def scan_supply_chain_file(file_path: Path) -> Tuple[List[Finding], int]:
    """Scan SBOMs, requirements files, or manifests against aerospace/RTOS CVE advisories."""
    findings: List[Finding] = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings, 0

    target = str(file_path)
    name_low = file_path.name.lower()
    suffix = file_path.suffix.lower()
    size_bytes = len(text.encode("utf-8", errors="ignore"))

    components: List[Tuple[str, str, str]] = []
    if suffix == ".json":
        components = _extract_components_from_json(file_path, text)
    elif name_low.startswith("requirements") and suffix == ".txt":
        components = _extract_components_from_requirements(text)
    elif name_low == "cmakelists.txt" or suffix == ".cmake":
        components = _extract_components_from_cmake(text)
    elif suffix in (".yaml", ".yml"):
        # Lightweight key: version parser for YAML manifests without external deps.
        for line_no, line in enumerate(text.splitlines(), start=1):
            m = re.match(r"^\s*([A-Za-z0-9_+-]+)\s*:\s*['\"]?v?(\d+\.\d+(?:\.\d+)?[a-z]?)['\"]?\s*$", line)
            if m:
                components.append((m.group(1), m.group(2), f"line {line_no}"))

    for comp_name, ver, loc in components:
        for adv in match_advisories(comp_name, ver):
            findings.append(
                Finding(
                    id=adv.id,
                    title=f"{adv.title} [{comp_name} {ver}]",
                    category=adv.category,
                    severity=adv.severity,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=loc,
                    description=adv.description,
                    evidence=f"component={comp_name}, detected_version={ver}, affected_below={adv.affected_below}",
                    remediation=adv.remediation,
                    standard_ref=adv.standard_ref,
                    metadata={"component": comp_name, "version": ver},
                )
            )

    # Check if SBOM lacks cryptographic hashes/signatures (supply-chain integrity best practice).
    if suffix == ".json" and ("bomFormat" in text or "spdxVersion" in text):
        if '"hashes"' not in text and '"checksums"' not in text:
            findings.append(
                Finding(
                    id="SAT-SC-SBOM-NO-HASHES",
                    title="SBOM Missing Component Cryptographic Hashes",
                    category="Supply Chain Integrity",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location="SBOM root",
                    description="SBOM artifact does not include component digests (hashes/checksums) to verify build provenance.",
                    evidence="no 'hashes'/'checksums' fields detected",
                    remediation="Generate signed CycloneDX/SPDX SBOMs containing SHA-256 hashes for every flight/ground artifact.",
                    standard_ref="NIST SP 800-53 SR-4 / EO 14028 SBOM",
                )
            )

    return findings, size_bytes
