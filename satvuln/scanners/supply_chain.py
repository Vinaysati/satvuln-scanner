"""SBOM, dependency manifest, and flight-software component vulnerability scanner."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Tuple

from satvuln.knowledge_base import match_advisories
from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "supply_chain"

# Reject exclusions, open ranges, environment markers and wildcard pins.
REQ_LINE_RE = re.compile(
    r"\s*([A-Za-z0-9_.-]+)(?:\[[\w., -]+\])?\s*==\s*(v?[0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.I
)
CMAKE_VER_RE = re.compile(
    r"""(?i)\bset\s*\(\s*([A-Za-z0-9_+-]+?)_VERSION\s+["']?v?(\d+\.\d+(?:\.\d+)?)["']?\s*\)"""
)


def _same_ecosystem(item: dict) -> bool:
    # Explicit foreign package types take precedence over a bare Python name.
    purl = item.get("purl")
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return True
    if str(item.get("name", "")).lower() in {"requests", "setuptools", "pyyaml", "cryptography"}:
        return purl.startswith("pkg:pypi/")
    return not purl.startswith(("pkg:npm/", "pkg:maven/", "pkg:nuget/", "pkg:cargo/"))


def _extract_components_from_json(path: Path, text: str) -> List[Tuple[str, str, str]]:
    """Return list of (component_name, version, location) from CycloneDX/SPDX/package/mission JSON."""
    components: List[Tuple[str, str, str]] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return components

    if not isinstance(data, dict):
        return components

    # CycloneDX format: {"components": [{"name": "...", "version": "..."}]}
    for idx, comp in enumerate(data.get("components", []) if isinstance(data.get("components"), list) else []):
        if isinstance(comp, dict) and _same_ecosystem(comp) and comp.get("name") and comp.get("version"):
            components.append((str(comp["name"]), str(comp["version"]), f"components[{idx}]"))

    # SPDX format: {"packages": [{"name": "...", "versionInfo": "..."}]}
    for idx, pkg in enumerate(data.get("packages", []) if isinstance(data.get("packages"), list) else []):
        if isinstance(pkg, dict) and _same_ecosystem(pkg) and pkg.get("name") and pkg.get("versionInfo"):
            components.append((str(pkg["name"]), str(pkg["versionInfo"]), f"packages[{idx}]"))

    # Mission software manifest: {"software": {"vxworks": "6.9", ...}} or {"dependencies": {...}}
    for section in ("software", "dependencies", "devDependencies", "flight_software", "rtos"):
        sec_obj = data.get(section)
        if isinstance(sec_obj, dict):
            for name, ver in sec_obj.items():
                if isinstance(ver, str):
                    components.append((str(name), ver.strip(), f"{section}.{name}"))

    return components


def _extract_components_from_requirements(text: str) -> List[Tuple[str, str, str]]:
    components: List[Tuple[str, str, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        match = REQ_LINE_RE.fullmatch(stripped)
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
    # Online lookups must not treat a range, URL or local path as a package version.
    return [(name, version, loc) for name, version, loc in _components(file_path, text)
            if re.fullmatch(r"v?[0-9]{1,9}\.[0-9]{1,9}(?:\.[0-9]{1,9})?", version, re.I)]


def _components(file_path: Path, text: str) -> List[Tuple[str, str, str]]:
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


def _unique_object(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("Duplicate JSON property")
    return obj


def _invalid_constant(value):
    raise ValueError("Non-finite JSON number")


def read_manifest(path: Path):
    """Validate JSON and declared inventory structure before crediting coverage."""
    text = path.read_text(encoding="utf-8-sig")
    data = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    named_inventory = "sbom" in path.name.lower() or path.name.lower().endswith((".cdx.json", ".spdx.json"))
    if not isinstance(data, dict):
        if named_inventory:
            raise ValueError("Expected an inventory object")
        return text, None
    section = ("components" if "bomFormat" in data else "packages" if "spdxVersion" in data else None)
    declared = section is not None
    if not declared:
        if not named_inventory:
            return text, None
        # Older mission manifests may omit the format marker.
        section = "components" if "components" in data else "packages"
    if "bomFormat" in data and (data["bomFormat"] != "CycloneDX" or "spdxVersion" in data):
        raise ValueError("Unknown or ambiguous SBOM format")
    if declared and section == "packages" and not str(data["spdxVersion"]).startswith("SPDX-"):
        raise ValueError("Invalid SPDX version")
    inventory = []
    pending = [(section, data.get(section))]
    while pending:
        prefix, rows = pending.pop()
        if not isinstance(rows, list):
            raise ValueError("Invalid inventory")
        for i, row in enumerate(rows):
            if not isinstance(row, dict) or not isinstance(row.get("name"), str) or not row["name"].strip():
                raise ValueError("Invalid inventory entry")
            location = f"{prefix}[{i}]"
            inventory.append((location, row))
            if section == "components" and section in row:
                pending.append((location + ".components", row[section]))
    if not inventory:
        raise ValueError("Empty inventory")
    return text, (section, inventory) if declared else None


def _has_digest(row, section):
    field, algorithm, value = (("hashes", "alg", "content") if section == "components"
                               else ("checksums", "algorithm", "checksumValue"))
    entries = row.get(field)
    if not isinstance(entries, list):
        return False
    sizes = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128} if section == "components" else {
        "SHA256": 64, "SHA384": 96, "SHA512": 128}
    for item in entries:
        if not isinstance(item, dict):
            continue
        size = sizes.get(str(item.get(algorithm)))
        digest = item.get(value)
        if size and isinstance(digest, str) and len(digest) == size and re.fullmatch("[0-9a-fA-F]+", digest):
            return True
    return False


def scan_supply_chain_file(file_path: Path, *, manifest=None) -> Tuple[List[Finding], int]:
    """Scan SBOMs, requirements files, or manifests against aerospace/RTOS CVE advisories."""
    findings: List[Finding] = []
    inventory = None
    try:
        if file_path.suffix.lower() == ".json":
            text, inventory = manifest if manifest is not None else read_manifest(file_path)
        else:
            text = file_path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError, RecursionError):
        return findings, 0

    target = str(file_path)
    name_low = file_path.name.lower()
    suffix = file_path.suffix.lower()
    size_bytes = len(text.encode("utf-8", errors="ignore"))

    for comp_name, ver, loc in _components(file_path, text):
        if name_low in {"package.json", "package-lock.json"} and loc.startswith(("dependencies.", "devDependencies.")):
            continue
        for adv in match_advisories(comp_name, ver):
            findings.append(
                Finding(
                    id=adv.id,
                    title=f"{adv.title} [{comp_name} {ver}]",
                    category=adv.category,
                    severity=adv.severity,
                    confidence=Confidence.MEDIUM,
                    module=MODULE_NAME,
                    target=target,
                    location=loc,
                    description=adv.description,
                    evidence=f"component={comp_name}, declared_version={ver}, candidate range={adv.bounds}",
                    remediation=adv.remediation,
                    standard_ref=adv.standard_ref,
                    metadata={"component": comp_name, "version": ver, "match": "declared-version",
                              "ranges": adv.ranges, "reference": adv.reference},
                )
            )

    if inventory:
        section, entries = inventory
        missing = [loc for loc, row in entries if not _has_digest(row, section)]
        if missing:
            findings.append(
                Finding(
                    id="SAT-SC-SBOM-NO-HASHES",
                    title="SBOM components missing supported SHA-2 digests",
                    category="Supply Chain Integrity",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location="SBOM root",
                    description="Expected a SHA-256, SHA-384 or SHA-512 digest per entry. Only digest syntax was checked.",
                    metadata={"missing_count": len(missing), "component_count": len(entries),
                              "examples": missing[:20]},
                    evidence=f"{len(missing)} of {len(entries)} missing or invalid · " + ", ".join(missing[:5]),
                    remediation="Generate signed CycloneDX/SPDX SBOMs containing SHA-256 hashes for every flight/ground artifact.",
                    standard_ref="NIST SP 800-53 SR-4 / EO 14028 SBOM",
                )
            )

    return findings, size_bytes
