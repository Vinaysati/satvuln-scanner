"""Three-Segment (Space, Link, Ground) 15-Pillar Assessment Matrix."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from satvuln.models import Finding


@dataclass(frozen=True)
class SegmentPillar:
    segment: str
    pillar_id: str
    title: str
    modules: tuple[str, ...]
    prefixes: tuple[str, ...]
    description: str


THREE_SEGMENT_PILLARS: tuple[SegmentPillar, ...] = (
    # 01. SPACE SEGMENT — Onboard Systems VAPT
    SegmentPillar(
        segment="Space Segment",
        pillar_id="SPACE-01",
        title="Static Firmware Disassembly & Binary Inspection",
        modules=("firmware_audit", "integration_binwalk", "integration_checksec", "integration_cve_bin_tool"),
        prefixes=("SAT-FW-LOW-ENTROPY", "SAT-EXT-BINWALK", "SAT-FW-CHECKSEC", "SAT-CVE-", "SAT-ADV-"),
        description="ELF/uImage/FIT inspection, Ghidra/r2/objdump disassembly hooks, entropy & RTOS/FSW CVE matching.",
    ),
    SegmentPillar(
        segment="Space Segment",
        pillar_id="SPACE-02",
        title="Hardware Debug (JTAG/SWD) & Fault-Injection Readiness",
        modules=("firmware_audit", "fsw_sast"),
        prefixes=("SAT-FW-DEBUG-EXPOSED", "SAT-FW-PRIVATE-KEY", "SAT-FW-HARDCODED-CRED"),
        description="Detects unlocked JTAG/SWD/gdbserver/telnetd interfaces, debug bypass flags, and embedded keys.",
    ),
    SegmentPillar(
        segment="Space Segment",
        pillar_id="SPACE-03",
        title="Command Handler & APID Space Assessment",
        modules=("space_command_audit", "protocol_audit"),
        prefixes=("SAT-SPACE-RESERVED-APID", "SAT-SPACE-APID-COLLISION", "SAT-SPACE-UNAUTH-CRITICAL-CMD"),
        description="Audits CCSDS APID allocations (including reserved 0x7FF), opcode collisions, and auth requirements.",
    ),
    SegmentPillar(
        segment="Space Segment",
        pillar_id="SPACE-04",
        title="Buffer Overflow & Injection Analysis",
        modules=("fsw_sast", "firmware_audit", "integration_semgrep"),
        prefixes=("SAT-SAST-", "SAT-FW-UNSAFE-C-API", "SAT-EXT-SEMGREP"),
        description="White-box C/C++ packet-length memcpy checks, unsafe C APIs, and Python AST sink analysis.",
    ),
    SegmentPillar(
        segment="Space Segment",
        pillar_id="SPACE-05",
        title="CCSDS Command Dictionary Evaluation",
        modules=("space_command_audit",),
        prefixes=("SAT-SPACE-XTCE-", "SAT-SPACE-CMD-", "SAT-SPACE-PARAM-"),
        description="Evaluates XTCE XML, COSMOS cmd.txt, and JSON command dictionaries for missing interlocks & parameter bounds.",
    ),
    # 02. LINK SEGMENT — RF & Communications Security
    SegmentPillar(
        segment="Link Segment",
        pillar_id="LINK-01",
        title="AX.25 / CCSDS TM-TC Protocol & Malformed-Frame Audit",
        modules=("protocol_audit", "pcap_audit"),
        prefixes=("SAT-PROTO-AX25", "SAT-PROTO-CCSDS-TM", "SAT-PCAP-"),
        description="Binary CCSDS 133.0-B-2, PCAP/PCAPNG, KISS/AX.25, CSP v1, and MAVLink framing & robustness checks.",
    ),
    SegmentPillar(
        segment="Link Segment",
        pillar_id="LINK-02",
        title="Unauthenticated Command Link Assessment",
        modules=("protocol_audit", "pcap_audit"),
        prefixes=("SAT-PROTO-CCSDS-TC-NO-SECHDR", "SAT-PROTO-MAV", "SAT-PROTO-CSP"),
        description="Detects Telecommand frames missing SDLS secondary security headers or packet signing.",
    ),
    SegmentPillar(
        segment="Link Segment",
        pillar_id="LINK-03",
        title="Command Authentication, SDLS & Key Checks",
        modules=("protocol_audit", "firmware_audit", "rf_config_audit"),
        prefixes=("SAT-PROTO-CCSDS-TC-CLEARTEXT", "SAT-PROTO-SDLS-DISABLED", "SAT-FW-WEAK-CRYPTO", "SAT-RF-TRANSEC"),
        description="Verifies SDLS/TRANSEC encryption, deprecates MD5/DES/RC4/ECB, and catches cleartext command links.",
    ),
    SegmentPillar(
        segment="Link Segment",
        pillar_id="LINK-04",
        title="Replay & Freshness (Anti-Replay) Verification",
        modules=("protocol_audit", "rf_config_audit"),
        prefixes=("SAT-PROTO-CCSDS-SEQ-REUSE", "SAT-RF-NO-ANTIREPLAY"),
        description="Detects repeated 14-bit CCSDS sequence counters and disabled anti-replay frame-counter checks.",
    ),
    SegmentPillar(
        segment="Link Segment",
        pillar_id="LINK-05",
        title="Controlled RF, Channel & SDR Spectrum Analysis",
        modules=("rf_config_audit", "rf_capture"),
        prefixes=("SAT-RF-",),
        description="Passive RX-only SDR/Dish LNB capture, CA-CFAR, Wiener flatness, baseline diff, and GNU Radio checks.",
    ),
    # 03. GROUND SEGMENT — Mission Control & GS Assurance
    SegmentPillar(
        segment="Ground Segment",
        pillar_id="GND-01",
        title="Ground Station Client Software VAPT",
        modules=("fsw_sast", "ground_segment", "integration_gitleaks"),
        prefixes=("SAT-SAST-PY-", "SAT-EXT-GITLEAKS", "SAT-GND-PLAINTEXT-SECRET"),
        description="Audits ground-control client code, secrets, unsafe deserialization, and weak client configurations.",
    ),
    SegmentPillar(
        segment="Ground Segment",
        pillar_id="GND-02",
        title="API Endpoint & Authentication Testing",
        modules=("ground_segment",),
        prefixes=("SAT-GND-AUTH-", "SAT-GND-DEFAULT-CRED", "SAT-GND-MFA-", "SAT-GND-TLS-", "SAT-GND-CORS-", "SAT-LIVE-"),
        description="Checks RBAC/MFA/TLS/CORS posture and opt-in authorized read-only TLS/header/service probes.",
    ),
    SegmentPillar(
        segment="Ground Segment",
        pillar_id="GND-03",
        title="TLE Data Integrity & Ephemeris Injection Checks",
        modules=("rf_config_audit",),
        prefixes=("SAT-RF-TLE-",),
        description="NORAD Modulo-10 checksum verification plus orbital parameter bounds & conflicting ephemeris detection.",
    ),
    SegmentPillar(
        segment="Ground Segment",
        pillar_id="GND-04",
        title="Network Segmentation Assessment",
        modules=("network_segmentation", "ground_segment"),
        prefixes=("SAT-NET-", "SAT-GND-WILDCARD-BIND", "SAT-GND-SVC-"),
        description="Audits Docker/K8s/VLAN topology for flat networks, host networking, and exposed internal DB/RF ports.",
    ),
    SegmentPillar(
        segment="Ground Segment",
        pillar_id="GND-05",
        title="Supply Chain & Dependency Review",
        modules=("supply_chain", "integration_trivy", "integration_osv_scanner"),
        prefixes=("SAT-SC-", "SAT-EXT-OSV-", "SAT-EXT-TRIVY-"),
        description="CycloneDX/SPDX SBOMs, OSV.dev + NIST NVD v2.0 + CISA KEV + EPSS real-time CVE correlation.",
    ),
)


def build_three_segment_summary(findings: List[Finding]) -> List[Dict[str, object]]:
    """Aggregate findings into the 3-Segment x 5-Pillar coverage matrix."""
    matrix: List[Dict[str, object]] = []
    for p in THREE_SEGMENT_PILLARS:
        matched = [
            f
            for f in findings
            if f.id.startswith(p.prefixes) or f.module in p.modules
        ]
        # Prefer prefix match count when both match, deduplicated by dedup_key
        seen = set()
        unique_hits = []
        for f in matched:
            k = f.dedup_key()
            if k not in seen:
                seen.add(k)
                unique_hits.append(f)

        matrix.append(
            {
                "segment": p.segment,
                "pillar_id": p.pillar_id,
                "title": p.title,
                "description": p.description,
                "finding_count": len(unique_hits),
                "critical": sum(1 for f in unique_hits if f.severity.value == "CRITICAL"),
                "high": sum(1 for f in unique_hits if f.severity.value == "HIGH"),
                "status": "FINDINGS" if unique_hits else "READY",
            }
        )
    return matrix
