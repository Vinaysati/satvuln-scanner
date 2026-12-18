# SatVulnScan Pro v3.0

**Commercial-Grade Aerospace Security & Passive RF Operations Suite**  
Zero mandatory dependencies (pure Python standard library) + full **Mission Control Web/Desktop GUI** + **Passive Receive-Only (RX) Dish/LNB & SDR Spectrum Catcher** + clean, license-preserving adapters for 11 industry-standard open-source GitHub tools.

> **Authorized Defensive & RX-Only Use:** Designed for space agencies, satellite operators, CubeSat teams, defense contractors, universities, and authorized auditors. RF capture is **strictly receive-only (RX)** — zero transmit (TX), jamming, spoofing, or decryption bypass capabilities.

## Launch Mission Control GUI (v3.0)

```bash
python3 -m satvuln gui
# Opens http://127.0.0.1:8765/ automatically with:
#  - Command Overview (Risk Score, Categories, Readiness)
#  - Security Scanner (All 6 modules + Live OSV.dev + OSS adapters + 1-click SARIF/HTML/JSON/MD export)
#  - RF Catcher & Dish Station (FFT Spectrum + Turbo Waterfall + LNB IF Calculator + RX capture)
#  - Findings Explorer (SPARTA tactics, CVSS v3.1, Evidence, Remediation)
#  - Threat Intel Hub (Offline Aerospace DB + Live NIST NVD v2.0 CVE Search)
#  - Ecosystem & Hardware Doctor (SDR USB probe + 11 OSS tool adapters)
```

### CLI Passive RF / Dish LNB Capture (RX-Only)

```bash
# Detect attached SDR hardware & drivers (RTL-SDR, HackRF, Airspy, SoapySDR, gr-satellites)
python3 -m satvuln rf-capture --detect

# Ku-Band Dish (11.2 GHz RF, Universal 9750 MHz LO -> 1450 MHz SDR IF)
python3 -m satvuln rf-capture --source rtl_sdr --freq-mhz 11200 --lnb-lo-mhz 9750 --save-dir captures

# Passive rtl_tcp network receiver stream
python3 -m satvuln rf-capture --source rtl_tcp --tcp-host 127.0.0.1 --tcp-port 1234 --freq-mhz 436.5

# Offline IQ file analysis (.cu8, .cs8, .cs16, .cf32)
python3 -m satvuln rf-capture --source file --iq-file captures/sample.cu8 --iq-format cu8

# Clearly labeled offline demo signal
python3 -m satvuln rf-capture --source demo --freq-mhz 436.5 --save-dir captures
```

## Real-World Capabilities

| Module / Capability | What It Does in Real Assessments |
| :--- | :--- |
| **`protocol`** | Real binary **CCSDS Space Packet (133.0-B-2)** parser, missing **SDLS (355.0-B-2)** checks, cleartext TC/TM detection, replay/sequence-count reuse, **MAVLink v1/v2** unsigned frames |
| **`pcap`** | Pure-Python **`.pcap` & `.pcapng`** (Ethernet/IPv4/UDP/TCP), **KISS (`0xC0`) → AX.25** CubeSat frame decoder, **CSP v1** header security flags check, exposed ground-station port detection |
| **`firmware`** | ELF/uImage/FIT/SquashFS detection, Shannon entropy check, auto-redacted key/secret hunting, debug flags (`gdbserver`, `telnetd`, `JTAG_UNLOCK`), weak crypto, unsafe C APIs, RTOS/FSW version fingerprinting |
| **`ground`** | JSON/YAML/TOML/INI/ENV/XML misconfig audit (default creds, TLS/mTLS/auth/MFA/audit-log off, `0.0.0.0`, cleartext HTTP, wildcard CORS, `rotctld`/`rigctld`/`rtl_tcp`/`SoapyRemote`) + opt-in `--live-host --authorized` read-only check |
| **`rf`** | TRANSEC/link-encryption & anti-replay checks, GNSS spoof-detection flags, GNU Radio `.grc` exposed XML-RPC/TCP blocks, default sync words, **NORAD Modulo-10 TLE checksum validation** |
| **`supply_chain` + `--live-cve`** | CycloneDX/SPDX SBOM, `requirements.txt`, `CMakeLists.txt`, YAML manifests matched against offline aerospace advisories **plus optional real-time official `OSV.dev` batch CVE API & `nvd` NIST NVD v2.0 lookup** |
| **SPARTA & CVSS v3.1** | Every finding enriched with **Aerospace Corp SPARTA** tactic/technique alignment, CVSS v3.1 triage score, CWE, and **NIST SP 800-53 / CCSDS** control references |
| **SARIF 2.1.0 + Dashboards** | Outputs **OASIS SARIF 2.1.0** (GitHub Code Scanning / DoD / DefectDojo), interactive dark-theme **HTML Dashboard**, **JSON**, **Markdown**, and ANSI **Console** |

## Integrated Open-Source Ecosystem (`satvuln doctor`)

Instead of copy-pasting third-party code (which breaks licenses and increases supply-chain risk for government buyers), SatVulnScan cleanly **orchestrates** industry-standard open-source tools via safe subprocess adapters (`shell=False`, timeouts, unified JSON parsing):

| Tool | GitHub Repository | License | Role |
| :--- | :--- | :--- | :--- |
| **Aqua Trivy** | https://github.com/aquasecurity/trivy | Apache-2.0 | Container/FS/SBOM CVEs & secrets (auto-scan) |
| **Google OSV-Scanner** | https://github.com/google/osv-scanner | Apache-2.0 | Lockfile & SBOM CVE scanning (auto-scan) |
| **Intel CVE Binary Tool** | https://github.com/intel/cve-bin-tool | GPL-3.0 | Compiled binary/firmware CVEs (auto-scan) |
| **Gitleaks** | https://github.com/gitleaks/gitleaks | MIT | Flight/ground repo secret leaks (auto-scan) |
| **Semgrep OSS** | https://github.com/semgrep/semgrep | LGPL-2.1 | SAST for C/C++/Python codebases (auto-scan) |
| **Binwalk** | https://github.com/ReFirmLabs/binwalk | MIT | Read-only firmware signature scan (auto-scan) |
| **Checksec** | https://github.com/slimm609/checksec | BSD-3-Clause | ELF exploit mitigations check (auto-scan) |
| **ONEKEY Unblob** | https://github.com/onekey-sec/unblob | MIT | Safe firmware unpacking (companion) |
| **Anchore Syft** | https://github.com/anchore/syft | Apache-2.0 | CycloneDX/SPDX SBOM generation (companion) |
| **Wireshark TShark** | https://github.com/wireshark/wireshark | GPL-2.0 | Deep packet dissection (companion) |
| **gr-satellites** | https://github.com/daniestevez/gr-satellites | GPL-3.0 | GNU Radio satellite telemetry decoder (companion) |

## Quick Start

```bash
git clone https://github.com/Vinaysati/satvuln-scanner.git
cd satvuln-scanner

# 1. Check installed open-source ecosystem tools
python3 -m satvuln doctor

# 2. Full assessment + HTML, JSON, Markdown & Government SARIF 2.1.0 outputs
python3 -m satvuln scan examples/lab_mission \
  --html reports/dashboard.html \
  --json reports/report.json \
  --md reports/report.md \
  --sarif reports/report.sarif

# 3. Real-world scan with installed OSS tools + live OSV.dev CVE intel
python3 -m satvuln scan /path/to/your/satellite-mission \
  --integrate auto \
  --live-cve \
  --sarif reports/mission.sarif

# 4. Scan real Wireshark PCAP / PCAPNG or KISS AX.25 CubeSat captures
python3 -m satvuln pcap examples/lab_mission/sample_ground_link.pcap
python3 -m satvuln pcap examples/lab_mission/sample_cubesat.kiss

# 5. Live NIST NVD v2.0 CVE lookup (optional: export NVD_API_KEY=...)
python3 -m satvuln nvd vxworks --limit 5

# 6. CI/CD Gate (exits 2 if HIGH or CRITICAL findings exist)
python3 -m satvuln scan examples/lab_mission --fail-on HIGH
```

### Optional Authorized Live Ground-Station Audit

```bash
python3 -m satvuln scan --live-host 127.0.0.1 --ports 443,8080,1234,4533 --authorized
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```
