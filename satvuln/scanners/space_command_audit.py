"""Space-Segment Command Handler, APID Space & CCSDS/XTCE Command Dictionary Auditor.

Covers Space Segment pillars:
  - Command handler & APID space assessment (duplicate/reserved/wildcard APIDs)
  - CCSDS command dictionary evaluation (XTCE XML, COSMOS cmd.txt, JSON/YAML cmd tables)
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import List, Tuple

from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "space_command_audit"

CMD_DICT_EXTENSIONS = {".xtce", ".xml", ".json", ".yaml", ".yml", ".txt"}

CRITICAL_OPCODES = (
    "REBOOT",
    "RESET",
    "SAFE_MODE",
    "ERASE",
    "FLASH",
    "ZEROIZE",
    "FORMAT",
    "DEPLOY",
    "THRUST",
    "BURN",
    "DEORBIT",
    "KILL",
    "UNLOCK",
    "FIRMWARE",
)

# COSMOS command definition pattern: COMMAND <TARGET> <CMD_NAME> <ENDIAN> "<DESC>"
COSMOS_CMD_RE = re.compile(r"^\s*COMMAND\s+\S+\s+(\S+)\s+\S+(?:\s+\"([^\"]*)\")?", re.IGNORECASE)
COSMOS_PARAM_RE = re.compile(r"^\s*(?:APPEND_)?PARAMETER\s+(\S+)\s+\d+\s+\S+\s+(\S+)\s+(\S+)", re.IGNORECASE)


def _is_critical_cmd(name: str) -> bool:
    up = name.upper()
    return any(tok in up for tok in CRITICAL_OPCODES)


def _audit_xtce_xml(text: str, target: str) -> List[Finding]:
    """Inspect CCSDS XTCE XML command dictionaries for unguarded critical MetaCommands."""
    findings: List[Finding] = []
    if "SpaceSystem" not in text and "MetaCommand" not in text and "CommandMetaData" not in text:
        return findings
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return findings

    unguarded_critical: List[str] = []
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag != "MetaCommand":
            continue
        cmd_name = elem.attrib.get("name", "unnamed")
        has_verifiers = any(child.tag.split("}")[-1] in ("VerifierSet", "CommandVerifier", "TransmissionConstraintList") for child in elem.iter())
        has_significance = any(child.tag.split("}")[-1] == "DefaultSignificance" for child in elem.iter())
        if _is_critical_cmd(cmd_name) and not (has_verifiers or has_significance):
            unguarded_critical.append(cmd_name)

    if unguarded_critical:
        findings.append(
            Finding(
                id="SAT-SPACE-XTCE-UNGUARDED-CMD",
                title=f"Critical XTCE Telecommands Lack Significance/Verifier Constraints ({len(unguarded_critical)})",
                category="Flight Software Hardening",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="XTCE MetaCommandSet",
                description=(
                    "Critical spacecraft telecommands in the XTCE dictionary omit DefaultSignificance "
                    "(e.g., critical/forbidden) or TransmissionConstraint/Verifier definitions, weakening operator interlocks."
                ),
                evidence=f"unguarded_commands={unguarded_critical[:8]}",
                remediation="Add DefaultSignificance consequence levels, transmission interlocks, and execution verifiers to all critical XTCE commands.",
                standard_ref="CCSDS 660.0-B-2 (XTCE) / NASA-STD-8739.8",
            )
        )
    return findings


def _audit_cosmos_txt(text: str, target: str) -> List[Finding]:
    """Inspect OpenC3 COSMOS command definition files for hazardous/unconstrained commands."""
    findings: List[Finding] = []
    if "COMMAND " not in text:
        return findings

    lines = text.splitlines()
    current_cmd = ""
    current_has_hazard = False
    unconstrained_critical: List[str] = []

    for line in lines:
        m_cmd = COSMOS_CMD_RE.match(line)
        if m_cmd:
            if current_cmd and _is_critical_cmd(current_cmd) and not current_has_hazard:
                unconstrained_critical.append(current_cmd)
            current_cmd = m_cmd.group(1)
            current_has_hazard = False
        elif "HAZARDOUS" in line.upper() or "RESTRICTED" in line.upper():
            current_has_hazard = True

    if current_cmd and _is_critical_cmd(current_cmd) and not current_has_hazard:
        unconstrained_critical.append(current_cmd)

    if unconstrained_critical:
        findings.append(
            Finding(
                id="SAT-SPACE-CMD-NO-HAZARD-FLAG",
                title=f"Critical Ground/Flight Commands Missing HAZARDOUS Interlock ({len(unconstrained_critical)})",
                category="Flight Software Hardening",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="COSMOS command dictionary",
                description=(
                    "Safety- or mission-critical commands lack `HAZARDOUS` confirmation flags in the "
                    "command dictionary, increasing risk of accidental or unverified execution."
                ),
                evidence=f"commands={unconstrained_critical[:8]}",
                remediation="Annotate critical telecommands with `HAZARDOUS` confirmation prompts and RBAC restrictions.",
                standard_ref="NASA-STD-8739.8 / NIST SP 800-53 AC-6",
            )
        )
    return findings


def _audit_json_cmd_dict(text: str, target: str) -> List[Finding]:
    """Inspect JSON command tables / APID registries for duplicate APIDs and unauthenticated critical commands."""
    findings: List[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings

    cmds = None
    if isinstance(data, dict):
        for key in ("commands", "telecommands", "command_dictionary", "apid_table"):
            if isinstance(data.get(key), list):
                cmds = data[key]
                break
    if not cmds:
        return findings

    apid_counts: Counter[int] = Counter()
    unauth_critical: List[str] = []
    no_bounds: List[str] = []

    for entry in cmds:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("mnemonic") or "cmd")
        apid = entry.get("apid")
        if isinstance(apid, int):
            apid_counts[apid] += 1
        auth_req = entry.get("auth_required", entry.get("authenticated", entry.get("sdls")))
        if _is_critical_cmd(name) and auth_req is False:
            unauth_critical.append(name)
        params = entry.get("parameters")
        if isinstance(params, list):
            for p in params:
                if isinstance(p, dict) and p.get("min") is None and p.get("max") is None and p.get("allowed") is None:
                    no_bounds.append(f"{name}.{p.get('name', 'param')}")

    # Check reserved CCSDS idle APID 2047 (0x7FF) or wildcard/duplicate APIDs
    if 2047 in apid_counts:
        findings.append(
            Finding(
                id="SAT-SPACE-RESERVED-APID",
                title="Reserved CCSDS Idle APID (2047 / 0x7FF) Assigned to Active Command",
                category="Insecure Protocol Design",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="apid=2047",
                description="CCSDS 133.0-B-2 reserves APID 0x7FF (2047) strictly for idle packets; assigning commands to it causes routing/parser ambiguity.",
                evidence="apid=2047 present in command dictionary",
                remediation="Reassign operational commands to mission-allocated APIDs (< 2047).",
                standard_ref="CCSDS 133.0-B-2",
            )
        )

    dups = {a: c for a, c in apid_counts.items() if c > 1 and not any(isinstance(e, dict) and e.get("opcode") is not None for e in cmds)}
    if dups:
        findings.append(
            Finding(
                id="SAT-SPACE-APID-COLLISION",
                title="APID Collision Without Opcode Sub-Addressing in Command Table",
                category="Insecure Protocol Design",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location="apid_table",
                description="Multiple commands share identical APID values without explicit opcode differentiation.",
                evidence=f"duplicate_apids={dict(list(dups.items())[:5])}",
                remediation="Assign unique (APID, FunctionCode/Opcode) pairs and enforce strict dispatch table validation.",
                standard_ref="CCSDS 133.0-B-2",
            )
        )

    if unauth_critical:
        findings.append(
            Finding(
                id="SAT-SPACE-UNAUTH-CRITICAL-CMD",
                title=f"Critical Spacecraft Commands Marked Unauthenticated ({len(unauth_critical)})",
                category="Authentication & Access Control",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="command_dictionary",
                description="High-impact spacecraft commands explicitly permit unauthenticated execution.",
                evidence=f"unauthenticated_commands={unauth_critical[:8]}",
                remediation="Require SDLS/HMAC command authentication and operator authorization for all critical telecommands.",
                standard_ref="CCSDS 355.0-B-2 / NIST SP 800-53 AC-3",
            )
        )

    if no_bounds:
        findings.append(
            Finding(
                id="SAT-SPACE-PARAM-NO-BOUNDS",
                title=f"Telecommand Parameters Missing Min/Max Range Validation ({len(no_bounds)})",
                category="Input Validation & Deserialization",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="parameters",
                description="Command dictionary parameters lack explicit min/max or enum constraints, risking out-of-range flight arguments.",
                evidence=f"unbounded_params={no_bounds[:8]}",
                remediation="Define strict min/max/enum bounds in both the command dictionary and onboard FSW command validation.",
                standard_ref="NASA-STD-8739.8 / CWE-20",
            )
        )

    return findings


def scan_space_command_file(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit CCSDS/XTCE/COSMOS/JSON command dictionaries and APID tables."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return [], 0

    size_bytes = len(text.encode("utf-8", errors="ignore"))
    suffix = file_path.suffix.lower()
    target = str(file_path)

    if suffix in {".xtce", ".xml"}:
        return _audit_xtce_xml(text, target), size_bytes
    if suffix == ".txt":
        return _audit_cosmos_txt(text, target), size_bytes
    if suffix == ".json":
        return _audit_json_cmd_dict(text, target), size_bytes
    return [], size_bytes
