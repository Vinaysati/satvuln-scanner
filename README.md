# SatVulnScan

**Defensive Satellite, Protocol, Firmware, RF & Ground-Segment Vulnerability Scanner** (Pure Python, zero mandatory dependencies).

> **Authorized Defensive Use Only:** SatVulnScan performs static auditing of owned/authorized spacecraft software, protocol captures, firmware images, RF/TLE configs, and SBOMs. Optional live endpoint checks are strictly read-only, scoped to a single host, and require `--authorized`.

## Capabilities

| Module | What It Audits |
| :--- | :--- |
| `protocol` | Binary **CCSDS Space Packet (133.0-B-2)** parser, **SDLS (355.0-B-2)** header checks, TC/TM cleartext exposure, sequence-count reuse (replay risk), **MAVLink v1/v2** unsigned frame detection |
| `firmware` | ELF/uImage/FIT/SquashFS fingerprinting, Shannon entropy check (unencrypted firmware), redacted secret/key detection, debug interfaces (`gdbserver`, `telnetd`, `JTAG_UNLOCK`), weak crypto primitives, unsafe C APIs, embedded RTOS/FSW version matching |
| `ground` | Ground-station config audit (JSON/YAML/TOML/INI/ENV/XML): default/plaintext creds, disabled TLS/mTLS/auth/MFA/audit logs, `0.0.0.0` exposure, cleartext HTTP, wildcard CORS, exposed SDR/antenna daemons (`rotctld`, `rigctld`, `rtl_tcp`, `SoapyRemote`). Optional safe read-only `--live-host --authorized` TLS/header/port audit |
| `rf` | Link encryption/TRANSEC toggles, anti-replay & GNSS spoof-detection flags, default sync words, unusual frequency allocation checks, GNU Radio `.grc` network control blocks, and **NORAD Modulo-10 TLE checksum validation** |
| `supply_chain` | CycloneDX/SPDX SBOMs, `requirements.txt`, `CMakeLists.txt`, and YAML manifests matched against the built-in aerospace/RTOS/ground-segment advisory database (`VxWorks`, `FreeRTOS`, `U-Boot`, `OpenSSL`, `NASA cFS`, `YAMCS`, `OpenC3`, `RTEMS`, `BusyBox`, etc.) |

## Quick Start

```bash
cd satvuln-scanner

# Generate safe synthetic lab fixtures
python3 examples/generate_fixtures.py

# Run full scan with Console + HTML + JSON + Markdown reports
python3 -m satvuln scan examples/lab_mission \
  --html reports/dashboard.html \
  --json reports/report.json \
  --md reports/report.md

# Run individual modules
python3 -m satvuln protocol examples/lab_mission/sample_ccsds_dump.ccsds
python3 -m satvuln firmware examples/lab_mission/sample_fsw_image.bin
python3 -m satvuln ground examples/lab_mission/sample_ground_station.json
python3 -m satvuln rf examples/lab_mission
python3 -m satvuln sbom examples/lab_mission/sample_sbom.json

# Search built-in aerospace/RTOS advisory database
python3 -m satvuln advisories --query vxworks

# CI/CD severity gate (exits 2 if HIGH or CRITICAL findings exist)
python3 -m satvuln scan examples/lab_mission --fail-on HIGH
```

### Optional Authorized Live Ground-Station Audit

```bash
python3 -m satvuln scan --live-host 127.0.0.1 --ports 443,8080,1234,4533 --authorized
```

## Optional Package Install

```bash
pip install -e .
satvuln scan examples/lab_mission --html reports/dashboard.html
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```
