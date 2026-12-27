"""CCSDS Space Packet (133.0-B-2), SDLS (355.0-B-2), and MAVLink protocol auditor."""

from __future__ import annotations

import struct
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "protocol_audit"

# Extensions commonly containing raw or captured satellite telemetry/telecommand frames.
PROTOCOL_EXTENSIONS = {".bin", ".ccsds", ".tm", ".tc", ".pkt", ".raw", ".mav", ".tlog"}

CLEARTEXT_INDICATORS = (
    b"PASS=",
    b"PASSWORD",
    b"SECRET",
    b"API_KEY",
    b"TOKEN=",
    b"AUTH=",
    b"KEY=",
    b"CMD_UNLOCK",
    b"REBOOT",
    b"SAFE_MODE",
    b"CLEAR_NVM",
    b"RESET_OBC",
)

def secondary_header_observation(target: str, module: str, location: str, total: int, absent: int) -> Finding:
    """A Space Packet header describes packet structure, not transfer-frame security."""
    return Finding(
        id="SAT-PROTO-CCSDS-TC-NO-SECHDR",
        title="Optional secondary header absent in command packets",
        category="Packet format",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        module=module,
        target=target,
        location=location,
        description=(
            "The secondary header is optional when user data is present. Space Data Link Security "
            "(SDLS) applies to transfer frames. Link protection cannot be determined from this flag."
        ),
        evidence=f"tc_total={total}, tc_missing_sechdr={absent}, link_protection=unknown",
        remediation="Check the mission packet definition. Review link protection separately with the mission owner.",
        standard_ref="CCSDS 133.0-B-2 §4.1.4.2.1.2 / CCSDS 355.0-B-2 §2.1",
        metadata={"link_protection": "unknown"},
    )


def _parse_ccsds_packets(data: bytes, max_packets: int = 2000) -> List[Dict[str, int]]:
    """Parse sequential CCSDS Space Packets (6-byte primary header) safely."""
    packets: List[Dict[str, int]] = []
    offset = 0
    total = len(data)

    while offset + 6 <= total and len(packets) < max_packets:
        word0, word1, length_field = struct.unpack_from(">HHH", data, offset)
        version = (word0 >> 13) & 0x07
        pkt_type = (word0 >> 12) & 0x01  # 0 = Telemetry (TM), 1 = Telecommand (TC)
        sec_hdr_flag = (word0 >> 11) & 0x01
        apid = word0 & 0x07FF
        seq_flags = (word1 >> 14) & 0x03
        seq_count = word1 & 0x3FFF
        payload_len = length_field + 1
        frame_len = 6 + payload_len

        # CCSDS Space Packet version must be 0, and frame must fit in remaining bytes.
        if version != 0 or payload_len <= 0 or offset + frame_len > total:
            break

        packets.append(
            {
                "offset": offset,
                "version": version,
                "type": pkt_type,
                "sec_hdr": sec_hdr_flag,
                "apid": apid,
                "seq_flags": seq_flags,
                "seq_count": seq_count,
                "payload_len": payload_len,
                "frame_len": frame_len,
            }
        )
        offset += frame_len

    return packets


def _analyze_mavlink(data: bytes, target: str) -> List[Finding]:
    """Detect MAVLink v1 (0xFE) / v2 (0xFD) framing and unsigned command risks."""
    findings: List[Finding] = []
    v1_count = 0
    v2_unsigned = 0
    v2_signed = 0
    idx = 0
    total = len(data)

    while idx < total - 8:
        magic = data[idx]
        if magic == 0xFE:  # MAVLink v1 has no cryptographic signing support.
            length = data[idx + 1]
            frame_len = 8 + length
            if idx + frame_len <= total:
                v1_count += 1
                idx += frame_len
                continue
        elif magic == 0xFD and idx + 12 <= total:  # MAVLink v2
            length = data[idx + 1]
            incompat_flags = data[idx + 2]
            signed = bool(incompat_flags & 0x01)
            frame_len = 12 + length + (13 if signed else 0)
            if idx + frame_len <= total:
                if signed:
                    v2_signed += 1
                else:
                    v2_unsigned += 1
                idx += frame_len
                continue
        idx += 1

    if v1_count >= 2:
        findings.append(
            Finding(
                id="SAT-PROTO-MAV1-NOAUTH",
                title="MAVLink v1 Frames Detected (No Native Message Signing)",
                category="Insecure Protocol Design",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location="binary stream",
                description=(
                    f"Detected {v1_count} candidate MAVLink v1 frames (0xFE). MAVLink v1 lacks "
                    "message authentication/signing, leaving telemetry and command links exposed "
                    "to injection or replay."
                ),
                evidence=f"mavlink_v1_frames={v1_count}",
                remediation=(
                    "Migrate to MAVLink v2 with mandatory cryptographic packet signing (incompat flag 0x01) "
                    "and link-layer encryption (AES-GCM / VPN / TRANSEC)."
                ),
                standard_ref="CCSDS 355.0-B-2 (Comparable) / CWE-306",
            )
        )

    if v2_unsigned >= 2 and v2_signed == 0:
        findings.append(
            Finding(
                id="SAT-PROTO-MAV2-UNSIGNED",
                title="Unsigned MAVLink v2 Frames Detected",
                category="Authentication & Access Control",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="binary stream",
                description=(
                    f"Detected {v2_unsigned} MAVLink v2 frames without the signing incompatibility flag "
                    "(0x01). Unsigned command links cannot verify command origin or freshness."
                ),
                evidence=f"mavlink_v2_unsigned={v2_unsigned}, mavlink_v2_signed=0",
                remediation="Enable MAVLink v2 HMAC-SHA256 signing on both ground and vehicle endpoints with rotated keys.",
                standard_ref="NIST SP 800-53 SC-8 / CWE-345",
            )
        )

    return findings


def _bytes_ascii_ratio(blob: bytes) -> float:
    if not blob:
        return 0.0
    printable = sum(1 for b in blob if 32 <= b <= 126 or b in (9, 10, 13))
    return printable / len(blob)


def scan_protocol_file(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit a single binary capture/packet file for satellite protocol risks."""
    findings: List[Finding] = []
    try:
        data = file_path.read_bytes()
    except OSError:
        return findings, 0

    target = str(file_path)
    if len(data) < 6:
        return findings, len(data)

    packets = _parse_ccsds_packets(data)

    # Require at least 2 valid sequential CCSDS frames or strong extension match to limit false positives.
    if len(packets) >= 2 or (file_path.suffix.lower() in {".ccsds", ".tm", ".tc", ".pkt"} and len(packets) == 1):
        tc_packets = [p for p in packets if p["type"] == 1]
        tm_packets = [p for p in packets if p["type"] == 0]
        tc_no_sechdr = [p for p in tc_packets if p["sec_hdr"] == 0]

        # Check sequence counter reuse (replay/static counter anomaly) per APID + type.
        seq_tracker: Dict[Tuple[int, int], Counter[int]] = {}
        for pkt in packets:
            key = (pkt["type"], pkt["apid"])
            seq_tracker.setdefault(key, Counter())[pkt["seq_count"]] += 1

        reused_apids = []
        for (ptype, apid), counts in seq_tracker.items():
            dups = {seq: c for seq, c in counts.items() if c > 1}
            if dups:
                reused_apids.append((ptype, apid, dups))

        # Check ASCII ratio inside payloads to spot cleartext payloads vs encrypted/compressed bytes.
        cleartext_tc = 0
        cleartext_tm = 0
        matched_keywords: List[str] = []

        for pkt in packets:
            payload = data[pkt["offset"] + 6 : pkt["offset"] + pkt["frame_len"]]
            ratio = _bytes_ascii_ratio(payload)
            upper_payload = payload.upper()
            hits = [kw.decode("ascii") for kw in CLEARTEXT_INDICATORS if kw in upper_payload]
            if hits:
                matched_keywords.extend(hits)
            if ratio >= 0.75 and len(payload) >= 8:
                if pkt["type"] == 1:
                    cleartext_tc += 1
                else:
                    cleartext_tm += 1

        if tc_no_sechdr:
            findings.append(secondary_header_observation(
                target, MODULE_NAME, f"offset=0x{tc_no_sechdr[0]['offset']:x}", len(tc_packets), len(tc_no_sechdr)
            ))

        for label, count, name in (("TC", cleartext_tc, "command"), ("TM", cleartext_tm, "telemetry")):
            if count:
                findings.append(Finding(
                    id=f"SAT-PROTO-CCSDS-{label}-CLEARTEXT",
                    title=f"Readable bytes in captured {name} packets",
                    category="Packet format",
                    severity=Severity.INFO,
                    confidence=Confidence.MEDIUM,
                    module=MODULE_NAME,
                    target=target,
                    location=f"packets={len(packets)}",
                    description=(
                        "Printable data may be expected at the capture point, including before link "
                        "protection or after authorized decoding. Over-the-air confidentiality is unknown."
                    ),
                    evidence=f"printable_{label.lower()}={count}, link_protection=unknown",
                    remediation="Confirm capture location, data classification and expected packet format.",
                    standard_ref="CCSDS 133.0-B-2 / CCSDS 355.0-B-2 §2.1",
                    metadata={"link_protection": "unknown"},
                ))

        if reused_apids:
            sample_type, sample_apid, dups = reused_apids[0]
            label = "TC" if sample_type == 1 else "TM"
            findings.append(
                Finding(
                    id="SAT-PROTO-CCSDS-SEQ-REUSE",
                    title="Repeated sequence count in the capture",
                    category="Authentication & Access Control",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"apid={sample_apid} ({label})",
                    description=(
                        "Detected duplicate 14-bit CCSDS sequence counts within the same APID and packet type. "
                        "Duplicates or resets are possible. This observation does not establish a replay."
                    ),
                    evidence=f"repeated_apid_groups={len(reused_apids)}, sample={label}:APID={sample_apid}, dup_seqs={dict(list(dups.items())[:5])}",
                    remediation=(
                        "Review capture duplication, packet definitions and reset history."
                    ),
                    standard_ref="CCSDS 133.0-B-2",
                )
            )

        if matched_keywords and cleartext_tc == 0:
            unique_kw = sorted(set(matched_keywords))[:6]
            findings.append(
                Finding(
                    id="SAT-PROTO-SENSITIVE-KEYWORDS",
                    title="Sensitive Command/Auth Strings Observed in Plaintext Frames",
                    category="Data Exposure",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    module=MODULE_NAME,
                    target=target,
                    location="packet payload",
                    description=(
                        "Plaintext strings associated with authentication or privileged spacecraft commands "
                        "were detected inside protocol capture bytes."
                    ),
                    evidence=f"tokens={unique_kw}",
                    remediation=(
                        "Remove static credentials from protocol frames and wrap privileged commands in "
                        "authenticated, encrypted SDLS sessions."
                    ),
                    standard_ref="CWE-319 / NIST SP 800-53 SC-8",
                )
            )

    # Also check for MAVLink frames in raw binary streams.
    findings.extend(_analyze_mavlink(data, target))

    # Detect unencrypted text-based protocol configs or logs mentioning disabled SDLS/auth.
    upper_all = data.upper()
    if b"CCSDS" in upper_all and (b"ENCRYPTION=FALSE" in upper_all or b"SDLS=FALSE" in upper_all):
        findings.append(
            Finding(
                id="SAT-PROTO-SDLS-DISABLED",
                title="CCSDS SDLS / Encryption Explicitly Disabled",
                category="Cryptographic Failures",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location="stream metadata",
                description="Found explicit configuration indicator disabling CCSDS/SDLS link encryption.",
                evidence="SDLS/ENCRYPTION disabled flag detected in capture metadata",
                remediation="Enable CCSDS 355.0-B-2 SDLS confidentiality and integrity protection for operational links.",
                standard_ref="CCSDS 355.0-B-2",
            )
        )

    return findings, len(data)
