"""RF, SDR, link-security, and TLE ephemeris configuration auditor."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Tuple

from satvuln.knowledge_base import RISKY_SDR_SERVICES
from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "rf_config_audit"

RF_EXTENSIONS = {".yaml", ".yml", ".json", ".ini", ".cfg", ".conf", ".tle", ".grc", ".txt"}

STATIC_SYNC_RE = re.compile(r"(?i)(?:sync[_-]?word|preamble|spread[_-]?code|scrambler[_-]?seed)\s*[:=]\s*['\"]?(0x[0-9a-fA-F]+|[0-9a-fA-F]{4,})['\"]?")
FREQ_MHZ_RE = re.compile(r"(?i)(?:freq(?:uency)?[_-]?mhz|uplink[_-]?mhz|downlink[_-]?mhz|center[_-]?freq[_-]?mhz)\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)['\"]?")

TRIVIAL_SYNC_WORDS = {"0x0000", "0xffff", "0xaaaa", "0x5555", "0x1234", "0xdeadbeef", "0x1acffc1d"}


def _tle_checksum_valid(line: str) -> bool:
    """Validate standard NORAD Two-Line Element (TLE) Modulo-10 checksum."""
    if len(line) < 69:
        return False
    total = 0
    for ch in line[:68]:
        if ch.isdigit():
            total += int(ch)
        elif ch == "-":
            total += 1
    expected = str(total % 10)
    return line[68] == expected


def _audit_tle_content(lines: List[str], target: str) -> List[Finding]:
    """Validate TLE ephemeris lines for checksum corruption or invalid orbital data."""
    findings: List[Finding] = []
    tle_lines = [(i + 1, ln.rstrip("\r\n")) for i, ln in enumerate(lines) if ln.startswith(("1 ", "2 ")) and len(ln.strip()) >= 60]
    if not tle_lines:
        return findings

    bad_lines: List[int] = []
    anomalous_orbits: List[str] = []
    seen_sat_orbits: dict[str, tuple[float, float]] = {}

    for line_no, ln in tle_lines:
        if not _tle_checksum_valid(ln):
            bad_lines.append(line_no)
        # Line 2 orbital element sanity check (inclination, eccentricity, mean motion)
        if ln.startswith("2 ") and len(ln) >= 63:
            sat_num = ln[2:7].strip()
            try:
                incl = float(ln[8:16].strip())
                ecc = float("0." + ln[26:33].strip())
                mean_motion = float(ln[52:63].strip())
                if not (0.0 <= incl <= 180.0) or not (0.0 <= ecc < 1.0) or not (0.05 <= mean_motion <= 20.0):
                    anomalous_orbits.append(f"line {line_no} (NORAD {sat_num}: incl={incl}, ecc={ecc}, n={mean_motion})")
                elif sat_num in seen_sat_orbits:
                    prev_incl, prev_mm = seen_sat_orbits[sat_num]
                    if abs(prev_incl - incl) > 2.0 or abs(prev_mm - mean_motion) > 0.5:
                        anomalous_orbits.append(f"line {line_no} (conflicting orbit for NORAD {sat_num})")
                else:
                    seen_sat_orbits[sat_num] = (incl, mean_motion)
            except ValueError:
                anomalous_orbits.append(f"line {line_no} (unparseable orbital elements)")

    if anomalous_orbits:
        findings.append(
            Finding(
                id="SAT-RF-TLE-ORBIT-ANOMALY",
                title="Implausible or Conflicting TLE Orbital Elements (Potential Ephemeris Tampering)",
                category="Data Integrity & Tracking",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="TLE Line 2",
                description=(
                    "TLE orbital parameters violate physical bounds (inclination/eccentricity/mean motion) "
                    "or show conflicting orbits for the same NORAD catalog ID."
                ),
                evidence="; ".join(anomalous_orbits[:4]),
                remediation="Cross-verify ephemeris against signed CelesTrak/Space-Track OMM feeds before pass scheduling.",
                standard_ref="CCSDS 502.0-B-3 / NIST SP 800-53 SI-7",
            )
        )

    if bad_lines:
        findings.append(
            Finding(
                id="SAT-RF-TLE-CHECKSUM",
                title="Invalid TLE Ephemeris Checksum Detected",
                category="Data Integrity & Tracking",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location=f"lines={bad_lines[:6]}",
                description=(
                    f"Found {len(bad_lines)} TLE ephemeris line(s) failing standard NORAD Modulo-10 checksum "
                    "verification. Corrupted or tampered ephemeris data can cause antenna-pointing loss."
                ),
                evidence=f"invalid_tle_lines={bad_lines[:8]}, total_tle_lines={len(tle_lines)}",
                remediation="Fetch TLE/OMM data exclusively over authenticated HTTPS/signed feeds and verify checksums before pass scheduling.",
                standard_ref="CCSDS 502.0-B-3 / NIST SP 800-53 SI-7",
            )
        )
    return findings


def _check_frequency_band(freq_mhz: float) -> str:
    if 137 <= freq_mhz <= 174:
        return "VHF Satellite Band"
    if 400 <= freq_mhz <= 450:
        return "UHF Amateur/CubeSat Band"
    if 2025 <= freq_mhz <= 2290:
        return "S-Band TT&C"
    if 7900 <= freq_mhz <= 8500:
        return "X-Band Downlink"
    if 10700 <= freq_mhz <= 14500:
        return "Ku-Band SATCOM"
    if 17700 <= freq_mhz <= 31000:
        return "Ka-Band SATCOM"
    return "Non-standard / Verify Licensing"


def scan_rf_config(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit RF, SDR, modem, GNU Radio, or TLE configuration files."""
    findings: List[Finding] = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings, 0

    target = str(file_path)
    lines = text.splitlines()
    size_bytes = len(text.encode("utf-8", errors="ignore"))

    # TLE integrity validation
    findings.extend(_audit_tle_content(lines, target))

    # Avoid scanning arbitrary JSON that has no RF/SDR/satellite keywords.
    low_text = text.lower()
    rf_keywords = ("rf", "sdr", "uplink", "downlink", "transec", "modulation", "freq", "sdls", "ccsds", "antenna", "rotctld", "rtl_tcp", "soapy", "gnuradio", "gnss", "tc_", "tm_", "sync_word", "tle")
    if file_path.suffix.lower() not in {".tle", ".grc"} and not any(k in low_text for k in rf_keywords):
        return findings, size_bytes

    # Check link encryption / TRANSEC / authentication toggles in text or JSON.
    if re.search(r"(?i)(?:transec|link[_-]?encryption|uplink[_-]?encryption|sdls|rf[_-]?auth|command[_-]?auth)\s*[:=]\s*['\"]?(?:false|0|no|off|disabled|none)['\"]?", text):
        findings.append(
            Finding(
                id="SAT-RF-TRANSEC-DISABLED",
                title="RF Link Encryption / TRANSEC or Command Authentication Disabled",
                category="Cryptographic Failures",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="RF/link config",
                description=(
                    "Mission RF configuration explicitly disables TRANSEC, link encryption, SDLS, or "
                    "command authentication. Unprotected RF uplinks are vulnerable to interception, "
                    "traffic analysis, and unauthorized signal injection."
                ),
                evidence="explicit disabled encryption/TRANSEC/auth directive matched",
                remediation=(
                    "Enable authenticated link-layer encryption (CCSDS 355.0-B-2 SDLS / TRANSEC) and "
                    "verify strict key rotation procedures for uplink and sensitive downlink channels."
                ),
                standard_ref="CCSDS 355.0-B-2 / NIST SP 800-53 SC-8",
            )
        )

    if re.search(r"(?i)(?:anti[_-]?replay|replay[_-]?protection|frame[_-]?counter[_-]?check)\s*[:=]\s*['\"]?(?:false|0|no|off|disabled)['\"]?", text):
        findings.append(
            Finding(
                id="SAT-RF-NO-ANTIREPLAY",
                title="RF / Link Anti-Replay Protection Disabled",
                category="Authentication & Access Control",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="RF/link config",
                description="Anti-replay checking is disabled on the RF link, increasing susceptibility to replayed commands.",
                evidence="anti_replay/frame_counter_check disabled",
                remediation="Enable monotonic frame-counter verification paired with authenticated encryption.",
                standard_ref="CCSDS 355.0-B-2 / CWE-294",
            )
        )

    if re.search(r"(?i)(?:gnss[_-]?spoof[_-]?detection|jamming[_-]?detection|agc[_-]?anomaly)\s*[:=]\s*['\"]?(?:false|0|no|off|disabled)['\"]?", text):
        findings.append(
            Finding(
                id="SAT-RF-NO-INTERFERENCE-DETECT",
                title="RF Interference / GNSS Spoofing Detection Disabled",
                category="Resilience & Availability",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="RF/link config",
                description="Receiver interference or GNSS spoofing monitoring is disabled in the mission profile.",
                evidence="spoof/jamming detection disabled",
                remediation="Enable C/N0, clock-drift, ephemeris consistency, and multi-constellation GNSS cross-checking.",
                standard_ref="NIST SP 800-53 SI-4 / DHS PNT Profile",
            )
        )

    # Check static / predictable sync words or spreading codes.
    for match in STATIC_SYNC_RE.finditer(text):
        val = match.group(1).lower()
        if val in TRIVIAL_SYNC_WORDS:
            findings.append(
                Finding(
                    id="SAT-RF-STATIC-SYNCWORD",
                    title="Default / Well-Known Static RF Sync Word or Preamble Configured",
                    category="Insecure Protocol Design",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    module=MODULE_NAME,
                    target=target,
                    location="link framing",
                    description=(
                        f"Configured sync/preamble word `{val}` is a widely known public default (e.g., CCSDS ASM "
                        "or trivial bit pattern). While sync words are not secrets, relying solely on defaults "
                        "without cryptographic framing provides zero access control."
                    ),
                    evidence=match.group(0)[:80],
                    remediation="Do not rely on sync words for security; enforce cryptographic authentication (SDLS/AEAD) on payloads.",
                    standard_ref="CCSDS 350.0-G-3",
                )
            )

    # Validate listed operating frequencies for awareness/licensing verification.
    seen_bands = set()
    for match in FREQ_MHZ_RE.finditer(text):
        try:
            mhz = float(match.group(1))
        except ValueError:
            continue
        band = _check_frequency_band(mhz)
        if band == "Non-standard / Verify Licensing" and mhz not in seen_bands:
            seen_bands.add(mhz)
            findings.append(
                Finding(
                    id="SAT-RF-FREQ-CHECK",
                    title=f"Unusual Satellite Operating Frequency ({mhz} MHz)",
                    category="RF Compliance & Hygiene",
                    severity=Severity.INFO,
                    confidence=Confidence.LOW,
                    module=MODULE_NAME,
                    target=target,
                    location="frequency config",
                    description=(
                        f"Configured frequency {mhz} MHz falls outside common VHF/UHF/S/X/Ku/Ka satellite allocations. "
                        "Verify ITU/national licensing and lab shielding requirements."
                    ),
                    evidence=f"freq_mhz={mhz}",
                    remediation="Confirm spectrum authorization and ensure lab tests use RF shielding or attenuators.",
                    standard_ref="ITU Radio Regulations",
                )
            )

    # GNU Radio flowgraph (.grc) unauthenticated XML-RPC / TCP sink/source checks.
    if file_path.suffix.lower() == ".grc":
        if "xmlrpc_server" in low_text or "blocks_tcp_server" in low_text:
            findings.append(
                Finding(
                    id="SAT-RF-GRC-OPEN-CTRL",
                    title="GNU Radio Flowgraph Exposes Unauthenticated Network Control Block",
                    category="Network Exposure",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location="flowgraph blocks",
                    description="GNU Radio flowgraph contains an XML-RPC or TCP server block without native auth/TLS.",
                    evidence="xmlrpc_server/tcp_server detected in .grc",
                    remediation="Bind control blocks to localhost only and protect remote control via authenticated VPN/SSH tunnels.",
                    standard_ref="NIST SP 800-53 SC-7 / AC-3",
                )
            )

    # Structured check for risky SDR services inside JSON RF configs.
    if file_path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                raw_dump = json.dumps(data).lower()
                for svc_name, (_, sev, msg) in RISKY_SDR_SERVICES.items():
                    if svc_name in raw_dump and "0.0.0.0" in raw_dump:
                        findings.append(
                            Finding(
                                id=f"SAT-RF-EXPOSED-{svc_name.upper()}",
                                title=f"SDR/RF Service Exposed on All Interfaces: {svc_name}",
                                category="Network Exposure",
                                severity=sev,
                                confidence=Confidence.MEDIUM,
                                module=MODULE_NAME,
                                target=target,
                                location="JSON config",
                                description=msg,
                                evidence=f"{svc_name} paired with 0.0.0.0 bind",
                                remediation="Bind SDR/rotator daemons strictly to 127.0.0.1 and tunnel remote access over mTLS/VPN.",
                                standard_ref="NIST SP 800-53 SC-7",
                            )
                        )
        except json.JSONDecodeError:
            pass

    return findings, size_bytes
