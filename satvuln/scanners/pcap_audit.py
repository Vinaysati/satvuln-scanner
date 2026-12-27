"""Real binary PCAP/PCAPNG, KISS/AX.25, and CubeSat Space Protocol (CSP) security auditor.

Zero external dependencies: parses classic libpcap (.pcap, BE/LE, us/ns) and
PCAP Next Generation (.pcapng) Section/Enhanced Packet Blocks natively in Python.
Dissects Ethernet -> IPv4 -> TCP/UDP payloads and forwards them to CCSDS/SDLS,
MAVLink, and CSP framing security checks.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, List, Tuple

from satvuln.models import Confidence, Finding, Severity
from satvuln.scanners.protocol_audit import (
    _analyze_mavlink, _bytes_ascii_ratio, _parse_ccsds_packets, secondary_header_observation,
)

MODULE_NAME = "pcap_audit"

PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap", ".kiss", ".kss"}

# Known satellite / ground-segment UDP/TCP ports
SAT_SERVICE_PORTS: Dict[int, str] = {
    1234: "rtl_tcp",
    2010: "CCSDS/Ground-Bridge",
    2011: "CCSDS/Ground-Bridge",
    4532: "rigctld",
    4533: "rotctld",
    8090: "YAMCS-HTTP",
    14550: "MAVLink-GCS",
    14551: "MAVLink-GCS",
    55132: "SoapyRemote",
}


def _parse_classic_pcap(data: bytes) -> Tuple[int, List[bytes]]:
    """Return (linktype, list_of_raw_frames) from a classic libpcap buffer."""
    if len(data) < 24:
        return -1, []
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1" or magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4" or magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        return -1, []

    _, major, minor, _, _, snaplen, linktype = struct.unpack_from(f"{endian}IHHiIII", data, 0)
    if (major, minor) != (2, 4) or not snaplen:
        return -1, []
    frames: List[bytes] = []
    offset = 24
    total = len(data)

    while offset + 16 <= total and len(frames) < 5000:
        _, _, incl_len, original = struct.unpack_from(f"{endian}IIII", data, offset)
        offset += 16
        if not 0 < incl_len <= min(262144, snaplen, original) or offset + incl_len > total:
            return -1, []
        frames.append(data[offset : offset + incl_len])
        offset += incl_len

    return (linktype, frames) if offset == total else (-1, [])


def _parse_pcapng(data: bytes) -> Tuple[int, List[bytes]]:
    """Return (linktype, list_of_raw_frames) from a PCAPNG buffer."""
    if len(data) < 28 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return -1, []

    # Determine endianness from Byte-Order Magic at offset 8 in SHB.
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        return -1, []

    offset = 0
    total = len(data)
    linktype = -1
    interfaces = []
    frames: List[bytes] = []

    while offset + 12 <= total and len(frames) < 5000:
        block_type, block_len = struct.unpack_from(f"{endian}II", data, offset)
        if (block_len < 12 or block_len % 4 or offset + block_len > total
                or struct.unpack_from(f"{endian}I", data, offset + block_len - 4)[0] != block_len):
            return -1, []
        if block_type == 0x0A0D0D0A:
            if offset != 0 or block_len < 28 or struct.unpack_from(f"{endian}H", data, 12)[0] != 1:
                return -1, []
        elif block_type == 1:
            if block_len < 20:
                return -1, []
            interfaces.append(struct.unpack_from(f"{endian}H2xI", data, offset + 8))
        elif block_type == 6:
            if block_len < 32:
                return -1, []
            interface, _, _, cap_len, original = struct.unpack_from(f"{endian}IIIII", data, offset + 8)
            if interface >= len(interfaces):
                return -1, []
            kind, snaplen = interfaces[interface]
            if linktype not in (-1, kind) or not 0 < cap_len <= min(original, block_len - 32, 262144):
                return -1, []
            if snaplen and cap_len > snaplen:
                return -1, []
            linktype = kind
            frames.append(data[offset + 28 : offset + 28 + cap_len])
        elif block_type in (2, 3):
            return -1, []  # This reader supports enhanced packet blocks only.
        offset += block_len

    return (linktype, frames) if offset == total else (-1, [])


def _extract_ip_transport_payload(frame: bytes, linktype: int) -> List[Tuple[str, int, int, bytes]]:
    """Extract (proto, src_port, dst_port, payload) tuples from Ethernet/Raw-IP frames."""
    ip_offset = -1
    if linktype == 1 and len(frame) >= 14:  # Ethernet
        eth_type = struct.unpack_from(">H", frame, 12)[0]
        if eth_type == 0x0800:
            ip_offset = 14
        elif eth_type == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN
            if struct.unpack_from(">H", frame, 16)[0] == 0x0800:
                ip_offset = 18
    elif linktype == 101:  # Raw IPv4
        ip_offset = 0
    elif linktype == 113 and len(frame) >= 16:  # Linux SLL cooked capture
        if struct.unpack_from(">H", frame, 14)[0] == 0x0800:
            ip_offset = 16

    if ip_offset < 0 or ip_offset + 20 > len(frame):
        return []

    ver_ihl = frame[ip_offset]
    if (ver_ihl >> 4) != 4:
        return []
    ihl = (ver_ihl & 0x0F) * 4
    ip_len = struct.unpack_from(">H", frame, ip_offset + 2)[0]
    if ihl < 20 or ip_len < ihl or ip_offset + ip_len > len(frame):
        return []
    frame = frame[:ip_offset + ip_len]
    proto_num = frame[ip_offset + 9]
    l4_offset = ip_offset + ihl

    if proto_num == 17 and l4_offset + 8 <= len(frame):  # UDP
        src_p, dst_p, udp_len, _ = struct.unpack_from(">HHHH", frame, l4_offset)
        if udp_len < 8 or l4_offset + udp_len > len(frame):
            return []
        payload = frame[l4_offset + 8 : l4_offset + udp_len]
        return [("UDP", src_p, dst_p, payload)] if payload else []

    if proto_num == 6 and l4_offset + 20 <= len(frame):  # TCP
        src_p, dst_p = struct.unpack_from(">HH", frame, l4_offset)
        data_offset = ((frame[l4_offset + 12] >> 4) & 0x0F) * 4
        if data_offset < 20 or l4_offset + data_offset > len(frame):
            return []
        payload = frame[l4_offset + data_offset :]
        return [("TCP", src_p, dst_p, payload)] if payload else []

    return []


def _decode_kiss_frames(data: bytes) -> List[bytes]:
    """Decode KISS TNC framing (FEND=0xC0, FESC=0xDB) used in CubeSat/amateur ground stations."""
    frames: List[bytes] = []
    cur = bytearray()
    escaped = False
    for b in data:
        if b == 0xC0:
            if cur:
                # First byte is KISS port/command nibble (0x00 = data frame)
                if (cur[0] & 0x0F) == 0 and len(cur) > 1:
                    frames.append(bytes(cur[1:]))
                cur.clear()
            escaped = False
        elif b == 0xDB:
            escaped = True
        elif escaped:
            if b == 0xDC:
                cur.append(0xC0)
            elif b == 0xDD:
                cur.append(0xDB)
            escaped = False
        else:
            cur.append(b)
    return frames


def _check_ax25_frames(ax25_frames: List[bytes], target: str) -> List[Finding]:
    """Audit AX.25 UI/data frames common in VHF/UHF CubeSat links."""
    findings: List[Finding] = []
    valid = 0
    cleartext = 0
    for frm in ax25_frames:
        # Minimum AX.25 header: dst(7) + src(7) + control(1) + pid(1)
        if len(frm) < 16:
            continue
        # Confirm LSB extension bit pattern (dst/src callsigns end with bit0=1 on byte 13)
        if (frm[13] & 0x01) != 1:
            continue
        valid += 1
        info = frm[16:]
        if len(info) >= 8 and _bytes_ascii_ratio(info) >= 0.72:
            cleartext += 1

    if valid >= 1 and cleartext >= 1:
        findings.append(
            Finding(
                id="SAT-PROTO-AX25-CLEARTEXT",
                title="Cleartext AX.25 CubeSat / Ground Frames Detected in Capture",
                category="Data Exposure",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location=f"ax25_frames={valid}",
                description=(
                    f"Decoded {valid} AX.25 frame(s) ({cleartext} with readable cleartext payload). "
                    "AX.25 itself provides no confidentiality or cryptographic authentication."
                ),
                evidence=f"ax25_valid={valid}, ax25_cleartext={cleartext}",
                remediation=(
                    "For non-public/operational payloads, wrap data in authenticated encryption "
                    "(e.g., CCSDS SDLS / CSP with HMAC+XTEA/AES-GCM) above AX.25."
                ),
                standard_ref="CCSDS 355.0-B-2 / Amateur-CubeSat Hardening",
            )
        )
    return findings


def _check_csp_headers(payloads: List[bytes], target: str) -> List[Finding]:
    """Inspect CubeSat Space Protocol (CSP v1) 32-bit headers for disabled HMAC/XTEA/RDP flags."""
    # CSP v1 32-bit header flags in low byte: bit3=HMAC, bit2=XTEA, bit1=RDP, bit0=CRC
    csp_unprotected = 0
    csp_seen = 0
    for p in payloads:
        if len(p) < 8:
            continue
        hdr = struct.unpack_from(">I", p, 0)[0]
        priority = (hdr >> 30) & 0x03
        src = (hdr >> 25) & 0x1F
        dst = (hdr >> 20) & 0x1F
        dport = (hdr >> 14) & 0x3F
        flags = hdr & 0x0F
        has_hmac = bool(flags & 0x08)
        has_xtea = bool(flags & 0x04)
        # Heuristic: reasonable CSP node IDs (0..31) & ports (0..63), plus non-trivial payload
        if priority in (0, 1, 2, 3) and src != dst and dport in (0, 1, 2, 3, 4, 5, 6, 7, 10, 15):
            csp_seen += 1
            if not has_hmac and not has_xtea:
                csp_unprotected += 1

    # Require multiple corroborating frames to avoid false hits on random UDP bytes
    if csp_seen >= 3 and csp_unprotected == csp_seen:
        return [
            Finding(
                id="SAT-PROTO-CSP-NO-CRYPTO",
                title="Candidate CubeSat Space Protocol (CSP) Frames Lack HMAC & Encryption Flags",
                category="Insecure Protocol Design",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location=f"csp_candidates={csp_seen}",
                description=(
                    f"Inspected {csp_seen} candidate CSP v1 header(s) with both HMAC (0x08) and encryption (0x04) "
                    "bits cleared. Verify whether operational CubeSat links enforce authentication and encryption."
                ),
                evidence=f"csp_candidates={csp_seen}, hmac_enabled=0, xtea_enabled=0",
                remediation="Enable CSP HMAC-SHA1/AES-GCM authentication and link encryption (or SDLS wrapper) for commanding ports.",
                standard_ref="CCSDS 355.0-B-2 / CWE-306",
            )
        ]
    return []


def scan_pcap_file(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit a real .pcap, .pcapng, or .kiss capture for satellite protocol vulnerabilities."""
    findings: List[Finding] = []
    try:
        data = file_path.read_bytes()
    except OSError:
        return findings, 0

    target = str(file_path)
    if len(data) < 4:
        return findings, 0

    # KISS/AX.25 file path
    if file_path.suffix.lower() in {".kiss", ".kss"}:
        ax_frames = _decode_kiss_frames(data)
        if data[0] != 0xC0 or data[-1] != 0xC0 or not any(len(f) >= 16 and f[13] & 1 for f in ax_frames):
            return [], 0
        findings.extend(_check_ax25_frames(ax_frames, target))
        return findings, len(data)

    # PCAPNG or classic PCAP
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        linktype, frames = _parse_pcapng(data)
    else:
        linktype, frames = _parse_classic_pcap(data)

    if linktype not in (1, 3, 101, 113) or not frames:
        return [], 0
    if linktype == 3:
        if not any(len(f) >= 16 and f[13] & 1 for f in frames):
            return [], 0
        return _check_ax25_frames(frames, target), len(data)

    all_payloads: List[bytes] = []
    exposed_ports_seen: Dict[int, str] = {}
    ccsds_tc_no_sechdr = 0
    ccsds_tc_total = 0

    for frm in frames:
        for proto, src_p, dst_p, payload in _extract_ip_transport_payload(frm, linktype):
            all_payloads.append(payload)
            for port in (src_p, dst_p):
                if port in SAT_SERVICE_PORTS and port not in exposed_ports_seen:
                    exposed_ports_seen[port] = f"{proto}/{port} ({SAT_SERVICE_PORTS[port]})"
            # Check individual datagrams for CCSDS Space Packets
            pkts = _parse_ccsds_packets(payload, max_packets=50)
            for pkt in pkts:
                if pkt["type"] == 1:
                    ccsds_tc_total += 1
                    if pkt["sec_hdr"] == 0:
                        ccsds_tc_no_sechdr += 1

    if not all_payloads:
        return [], 0
    if ccsds_tc_no_sechdr:
        findings.append(secondary_header_observation(
            target, MODULE_NAME, f"frames={len(frames)}", ccsds_tc_total, ccsds_tc_no_sechdr
        ))

    if exposed_ports_seen:
        # Highlight unencrypted/unauthenticated ground-segment service traffic seen on the wire
        findings.append(
            Finding(
                id="SAT-PCAP-SENSITIVE-SERVICE-TRAFFIC",
                title="Ground-Segment / SDR Control Service Traffic Observed in PCAP",
                category="Network Exposure",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location=f"ports={sorted(exposed_ports_seen.keys())}",
                description=(
                    "Network capture contains traffic on well-known satellite, SDR, rotator, or mission-control ports. "
                    "Verify that all control sessions are encrypted (TLS/VPN/SSH) and authenticated."
                ),
                evidence=f"services={list(exposed_ports_seen.values())}",
                remediation="Tunnel rotator/SDR/telemetry control traffic through mTLS or WireGuard/IPsec and restrict via VLAN ACLs.",
                standard_ref="NIST SP 800-53 SC-7 / SC-8",
            )
        )

    combined = b"".join(all_payloads[:500])
    if combined:
        findings.extend(_analyze_mavlink(combined, target))
    findings.extend(_check_csp_headers(all_payloads[:200], target))

    return findings, len(data)
