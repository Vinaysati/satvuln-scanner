"""Spacecraft threat-taxonomy mapping aligned with Aerospace Corp SPARTA & CVSS v3.1 baselines.

Reference: https://sparta.aerospace.org/ (public spacecraft threat taxonomy).
Mappings below assign the closest SPARTA tactic category and defensive CVSS v3.1
triage baseline for prioritization and government compliance reporting.
"""

from __future__ import annotations

from typing import Dict, Tuple

from satvuln.models import Finding, Severity

# Maps finding ID prefixes / categories -> (SPARTA-style technique/area ref, Tactic name)
SPARTA_BY_PREFIX: Tuple[Tuple[str, str, str], ...] = (
    ("SAT-PROTO-CCSDS-TC-NO-SECHDR", "ST-0001 / IA-0001", "Initial Access / Unauthenticated Command Link"),
    ("SAT-PROTO-CCSDS-TC-CLEARTEXT", "EXF-0001 / REC-0005", "Reconnaissance / Unencrypted Command & Telemetry"),
    ("SAT-PROTO-CCSDS-TM-CLEARTEXT", "REC-0005", "Reconnaissance / Eavesdrop RF Downlink"),
    ("SAT-PROTO-CCSDS-SEQ-REUSE", "IA-0002 / EX-0003", "Execution / Command Replay Risk"),
    ("SAT-PROTO-MAV", "IA-0001 / EX-0003", "Initial Access / Unsigned Telemetry-Command Link"),
    ("SAT-PROTO-CSP", "IA-0001 / DEF-0002", "Initial Access / Unauthenticated CubeSat Space Protocol"),
    ("SAT-PROTO-AX25", "REC-0005 / IA-0001", "Reconnaissance / Cleartext AX.25 RF Framing"),
    ("SAT-FW-PRIVATE-KEY", "CRED-0001 / PER-0002", "Credential Access / Embedded Private Key"),
    ("SAT-FW-HARDCODED-CRED", "CRED-0001 / IA-0004", "Credential Access / Hardcoded Flight Credentials"),
    ("SAT-FW-CLOUD-TOKEN", "CRED-0002 / LM-0001", "Credential Access / Ground-Cloud Pivot Token"),
    ("SAT-FW-DEBUG-EXPOSED", "PER-0001 / DEF-0001", "Persistence / Exposed Debug or Bypass Interface"),
    ("SAT-FW-LOW-ENTROPY", "REC-0004 / DIS-0002", "Reconnaissance / Unencrypted Firmware Exposure"),
    ("SAT-FW-WEAK-CRYPTO", "DE-0001 / EXF-0001", "Defense Evasion / Deprecated Cryptographic Primitive"),
    ("SAT-FW-UNSAFE-C-API", "EX-0004", "Execution / Memory-Unsafe Flight Software API"),
    ("SAT-FW-CHECKSEC", "DEF-0003 / EX-0004", "Execution / Missing Binary Exploit Mitigations"),
    ("SAT-GND-DEFAULT-CRED", "CRED-0001 / IA-0004", "Initial Access / Default Ground-Station Credentials"),
    ("SAT-GND-AUTH-DISABLED", "IA-0005 / PRV-0001", "Initial Access / Unauthenticated Ground Control"),
    ("SAT-GND-MFA-DISABLED", "IA-0004", "Initial Access / Missing Multi-Factor Auth"),
    ("SAT-GND-TLS-DISABLED", "LM-0002 / REC-0005", "Lateral Movement / Cleartext Ground Transport"),
    ("SAT-GND-CLEARTEXT-HTTP", "REC-0005 / LM-0002", "Lateral Movement / Unencrypted API Transport"),
    ("SAT-GND-CERT-VERIFY-OFF", "LM-0002", "Defense Evasion / Disabled TLS Validation"),
    ("SAT-GND-AUDIT-LOG-OFF", "DE-0003", "Defense Evasion / Impaired Mission Audit Logging"),
    ("SAT-GND-SVC-", "IA-0003 / LM-0001", "Initial Access / Exposed Ground-Segment RF Service"),
    ("SAT-RF-TRANSEC-DISABLED", "IA-0001 / REC-0005", "Initial Access / Missing RF Link Encryption (TRANSEC)"),
    ("SAT-RF-NO-ANTIREPLAY", "EX-0003", "Execution / Missing Link Anti-Replay Control"),
    ("SAT-RF-NO-INTERFERENCE-DETECT", "IMP-0003", "Impact / Unmonitored RF Interference or Spoofing"),
    ("SAT-RF-TLE-CHECKSUM", "IMP-0002", "Impact / Orbital Ephemeris Integrity Failure"),
    ("SAT-SC-", "SC-0001", "Resource Development / Supply Chain Integrity"),
    ("SAT-CVE-", "SC-0002 / EX-0004", "Execution / Known Vulnerable Component"),
    ("SAT-ADV-", "SC-0002", "Resource Development / Legacy Aerospace Component"),
    ("SAT-EXT-TRIVY", "SC-0002", "Resource Development / Third-Party Vulnerability"),
    ("SAT-EXT-OSV", "SC-0002", "Resource Development / Dependency Vulnerability"),
    ("SAT-EXT-CVEBIN", "SC-0002 / EX-0004", "Execution / Compiled Binary CVE"),
    ("SAT-EXT-GITLEAKS", "CRED-0001", "Credential Access / Leaked Repository Secret"),
    ("SAT-EXT-SEMGREP", "EX-0004 / DEF-0002", "Execution / Static Code Security Issue"),
    ("SAT-EXT-BINWALK", "REC-0004", "Reconnaissance / Unpacked Firmware Artifact"),
    ("SAT-LIVE-", "IA-0003 / LM-0002", "Initial Access / Ground-Segment Network Exposure"),
)

SPARTA_BY_CATEGORY: Dict[str, Tuple[str, str]] = {
    "Cryptographic Failures": ("DE-0001", "Cryptographic Protection Gap"),
    "Authentication & Access Control": ("IA-0001", "Access Control / Auth Gap"),
    "Insecure Protocol Design": ("IA-0001", "Space Link Protocol Gap"),
    "Network Exposure": ("LM-0001", "Ground-Segment Exposure"),
    "Memory & Network Stack Security": ("EX-0004", "Memory / Stack Vulnerability"),
    "Boot & Firmware Integrity": ("PER-0002", "Firmware & Boot Integrity"),
    "Firmware Hardening": ("DEF-0001", "Hardening Deficiency"),
    "Supply Chain Integrity": ("SC-0001", "Supply Chain Risk"),
    "Ground-Segment Supply Chain": ("SC-0002", "Third-Party Dependency Risk"),
    "Logging & Monitoring": ("DE-0003", "Detection & Audit Gap"),
    "Resilience & Availability": ("IMP-0003", "Availability / Interference Risk"),
    "Data Integrity & Tracking": ("IMP-0002", "Navigation & Ephemeris Integrity"),
    "Data Exposure": ("EXF-0001", "Confidentiality Exposure"),
}

CVSS_BASELINE: Dict[Severity, float] = {
    Severity.CRITICAL: 9.1,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.3,
    Severity.LOW: 3.1,
    Severity.INFO: 0.0,
}


def enrich_finding(finding: Finding) -> Finding:
    """Populate SPARTA mapping and conservative CVSS v3.1 triage score if unset."""
    if not finding.sparta_id:
        matched = False
        for prefix, sp_id, tactic in SPARTA_BY_PREFIX:
            if finding.id.startswith(prefix):
                finding.sparta_id = sp_id
                finding.sparta_tactic = tactic
                matched = True
                break
        if not matched:
            sp_id, tactic = SPARTA_BY_CATEGORY.get(finding.category, ("GEN-0001", "General Aerospace Security Hygiene"))
            finding.sparta_id = sp_id
            finding.sparta_tactic = tactic

    if finding.cvss_score <= 0.0 and finding.severity != Severity.INFO:
        base = CVSS_BASELINE[finding.severity]
        # Slight refinement based on confidence
        if finding.confidence.value == "HIGH":
            finding.cvss_score = base
        elif finding.confidence.value == "MEDIUM":
            finding.cvss_score = round(max(1.0, base - 0.4), 1)
        else:
            finding.cvss_score = round(max(1.0, base - 0.9), 1)

    return finding
