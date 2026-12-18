"""Generate safe, synthetic lab test fixtures for SatVulnScan."""

from __future__ import annotations

import json
import struct
from pathlib import Path


def _build_ccsds_packet(pkt_type: int, sec_hdr: int, apid: int, seq_count: int, payload: bytes) -> bytes:
    """Build a standard 6-byte CCSDS Space Packet primary header + payload."""
    word0 = ((0 & 0x07) << 13) | ((pkt_type & 0x01) << 12) | ((sec_hdr & 0x01) << 11) | (apid & 0x07FF)
    word1 = (0b11 << 14) | (seq_count & 0x3FFF)
    length_field = len(payload) - 1
    return struct.pack(">HHH", word0, word1, length_field) + payload


def generate(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. Synthetic CCSDS Space Packet dump (contains unencrypted TC, missing SDLS, repeated seq count, cleartext TM)
    ccsds_bytes = b"".join(
        [
            _build_ccsds_packet(pkt_type=1, sec_hdr=0, apid=0x101, seq_count=42, payload=b"CMD_UNLOCK AUTH=DEMO_KEY REBOOT"),
            _build_ccsds_packet(pkt_type=1, sec_hdr=0, apid=0x101, seq_count=42, payload=b"SAFE_MODE CLEAR_NVM"),
            _build_ccsds_packet(pkt_type=0, sec_hdr=1, apid=0x200, seq_count=1, payload=b"TM:BAT=98%;TEMP=22.1C;ORBIT=LEO"),
        ]
    )
    (output_dir / "sample_ccsds_dump.ccsds").write_bytes(ccsds_bytes)

    # 2. Synthetic safe firmware image fixture (ELF header + mock version strings + dummy placeholder patterns)
    fw_blob = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16
        + b"VxWorks 6.9.4 flight-image build\n"
        + b"OpenSSL 3.0.2 embedded\n"
        + b"U-Boot 2020.10 bootloader\n"
        + b"DEBUG_BYPASS_AUTH gdbserver telnetd\n"
        + b"DES_ecb_encrypt MD5_Init strcpy sprintf system\n"
        + b"tc_hmac_key=FAKE_DEMO_TEST_KEY_0000\n"
        + b"PAD_" * 60
    )
    (output_dir / "sample_fsw_image.bin").write_bytes(fw_blob)

    # 3. Sample ground-station configuration JSON
    ground_cfg = {
        "station_id": "DEMO-GS-01",
        "api": {
            "bind": "0.0.0.0",
            "port": 8080,
            "endpoint": "http://gs-telemetry.lab.local/api/v1",
            "tls_enabled": False,
            "verify_tls": False,
            "cors": "*",
        },
        "auth": {
            "auth_required": False,
            "mfa_enabled": False,
            "audit_logging_enabled": False,
            "admin_password": "password",
        },
        "services": {
            "rotctld_enabled": True,
            "rtl_tcp_port": 1234,
        },
    }
    (output_dir / "sample_ground_station.json").write_text(json.dumps(ground_cfg, indent=2), encoding="utf-8")

    # 4. Sample RF / Mission profile YAML + invalid TLE checksum fixture
    rf_yaml = (
        "mission: DEMO-CUBESAT-1\n"
        "uplink_mhz: 437.25\n"
        "downlink_mhz: 915.0\n"
        "transec: false\n"
        "anti_replay: false\n"
        "gnss_spoof_detection: false\n"
        "sync_word: 0x1ACFFC1D\n"
    )
    (output_dir / "sample_mission_rf.yaml").write_text(rf_yaml, encoding="utf-8")

    # Deliberately altered checksum on line 1 (last digit changed)
    tle_text = (
        "DEMO-SAT\n"
        "1 25544U 98067A   26001.50000000  .00016717  00000-0  29812-3 0  9990\n"
        "2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537\n"
    )
    (output_dir / "sample_orbit.tle").write_text(tle_text, encoding="utf-8")

    # 5. Sample CycloneDX SBOM JSON
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"name": "vxworks", "version": "6.9.4"},
            {"name": "openssl", "version": "3.0.4"},
            {"name": "nasa-cfs", "version": "6.7.0"},
            {"name": "yamcs", "version": "5.6.2"},
            {"name": "requests", "version": "2.28.1"},
            {"name": "busybox", "version": "1.34.1"},
            {"name": "pyyaml", "version": "5.4.1"},
        ],
    }
    (output_dir / "sample_sbom.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    # 6. Synthetic classic libpcap (.pcap) containing Ethernet + IPv4 + UDP (port 2010) CCSDS TC packet
    udp_payload = _build_ccsds_packet(pkt_type=1, sec_hdr=0, apid=0x105, seq_count=7, payload=b"TC_DEMO_PING_NO_SDLS")
    udp_hdr = struct.pack(">HHHH", 50000, 2010, 8 + len(udp_payload), 0)
    ip_total_len = 20 + len(udp_hdr) + len(udp_payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total_len, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x02", b"\x0a\x00\x00\x03")
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    frame = eth_hdr + ip_hdr + udp_hdr + udp_payload
    pcap_global = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap_pkt_hdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    (output_dir / "sample_ground_link.pcap").write_bytes(pcap_global + pcap_pkt_hdr + frame)

    # 7. Synthetic KISS-framed AX.25 CubeSat beacon capture
    dst_call = bytes([(ord(c) << 1) for c in "CQ    "] + [0x60])
    src_call = bytes([(ord(c) << 1) for c in "SAT01 "] + [0x61])  # LSB=1 terminates address field
    ax25_frame = dst_call + src_call + b"\x03\xf0" + b"BEACON:BAT=8.1V;MODE=NOMINAL;TEMP=19C"
    kiss_stream = b"\xc0\x00" + ax25_frame + b"\xc0"
    (output_dir / "sample_cubesat.kiss").write_bytes(kiss_stream)


if __name__ == "__main__":
    generate(Path(__file__).resolve().parent / "lab_mission")
    print("Generated safe synthetic lab fixtures in examples/lab_mission/")
