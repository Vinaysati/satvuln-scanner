<h1 align="center">
  <img src="docs/mark.svg" alt="" width="40" height="40" align="center">
  SatVulnScan Pro
</h1>

<p align="center">
  <strong>Satellite security assessment and offline review</strong>
</p>
<p align="center">
  <a href="https://github.com/Vinaysati/satvuln-scanner/actions/workflows/satvuln-ci.yml"><img alt="SatVulnScan CI" src="https://github.com/Vinaysati/satvuln-scanner/actions/workflows/satvuln-ci.yml/badge.svg?branch=main"></a>
  <a href="pyproject.toml"><img alt="Python 3.9 or newer" src="https://img.shields.io/badge/Python-3.9%2B-3979ad?logo=python&amp;logoColor=white"></a>
  <a href="PRODUCT_AUDIT.md"><img alt="Version 3.1 beta 10" src="https://img.shields.io/badge/Version-3.1_beta_10-42c9b1"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-64748b"></a>
</p>
<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#local-and-portable-modes">Offline review</a> ·
  <a href="PRODUCT_AUDIT.md">Product audit</a>
</p>

SatVulnScan brings firmware, ground station settings, telemetry, packet captures, RF configuration and software inventories into one local dashboard. Open a finding to inspect its evidence, assign an owner and compare the result with the next assessment.

[![Mission Control dashboard with 45 observations in the synthetic lab](docs/screenshots/overview.png)](docs/screenshots/overview.png)

## Quick start

Use Python 3.9 or newer. The core app uses only the Python standard library.

```sh
git clone https://github.com/Vinaysati/satvuln-scanner.git
cd satvuln-scanner
python3 -m satvuln gui
```

The browser opens at [127.0.0.1:8765](http://127.0.0.1:8765) with two synthetic assessments. Open **History** to see which 11 observations disappeared when the lab's ground station settings changed. The demo works without a radio receiver or a connection to a satellite.

## Screenshots

These screenshots show the 3.1 beta 4 synthetic lab in Chrome. Select any image to open it at full size.

[![Mission segments with 15 evidence controls for Space, Link and Ground](docs/screenshots/segments.png)](docs/screenshots/segments.png)

| Filter findings | Review evidence |
| --- | --- |
| [![Six critical observations in the synthetic exercise](docs/screenshots/findings.png)](docs/screenshots/findings.png) | [![Finding details with evidence, remediation, owner and review notes](docs/screenshots/review.png)](docs/screenshots/review.png) |
| **Compare assessments** | **Explore the RF lab** |
| [![Comparison showing 34 recurring observations and 11 absent after a configuration change](docs/screenshots/history.png)](docs/screenshots/history.png) | [![Synthetic receiver spectrum, noise floor trend and reference comparison](docs/screenshots/rf-lab.png)](docs/screenshots/rf-lab.png) |

## Mission evidence in 3.1 beta 10

Open **Segments → Run synthetic self-test** in the Python GUI, or run `mission-selftest` below. It generates inputs for 15 checks and measures whether five separate changes produce exactly the expected gaps. It runs offline without a lab report, receiver or network connection. The output is synthetic and can be saved separately.

The [direct input mode](docs/MISSION_RECORDS.md) covers 15 offline checks from supplied files, including sampled reset signals, frame integrity, local access rules, signed orbital data and package fingerprints. Use **New scan** to open the resulting archive and **Segments** to inspect measurements, gaps and file fingerprints.

Run this synthetic example in a Python virtual environment from the repository root.

```sh
python3 -m pip install '.[direct]'
python3 -m satvuln mission-selftest
python3 -m satvuln mission-example --direct direct.mission.zip
python3 -m satvuln scan direct.mission.zip --json result.json --fail-on MEDIUM
```

Use `mission-example lab.mission.zip` without the flag for the original records workflow. Verify the approved policy hash separately. A match is limited to the supplied inputs. Hardware tests, live enforcement and attack simulation remain outside this workflow.

### Optional macOS tools

Use `bash tools/mac_tools.sh --check` for a local availability check. Run `bash tools/mac_tools.sh --install` in a regular macOS terminal with writable Homebrew to install missing tools and check their versions. The script checks Trivy, OSV-Scanner, CVE Binary Tool, Gitleaks, Binwalk and Checksec. The [macOS workflow](.github/workflows/mac-tools.yml) runs on a separate GitHub machine. A version check establishes CLI availability only. Direct mode runs independently of these tools.

### Original JSON format

Run **New scan** on [examples/assurance/lab.mission.json](examples/assurance/lab.mission.json). The synthetic bundle covers all 15 comparisons. Open **Segments** for automatic results. A separate optional review can be saved without changing the measured result.

```sh
python3 -m satvuln scan examples/assurance/lab.mission.json --json mission-results.json --fail-on MEDIUM
```

Use the [input guide](docs/MISSION_RECORDS.md) to supply your own records. Each comparison reports MATCH, GAP or UNASSESSED. The checks process offline records including SARIF results, OpenAPI 3 declarations, command acceptance logs, channel measurements, TLE records and zone flows. They do not perform live tests or independently verify records supplied by a lab.

### Three mission segments

Each card can preselect local modules for a new scan. Use **New scan** with all seven modules for one combined report.

| Segment | Local file modules | Evidence to review |
| --- | --- | --- |
| Space | Firmware and source | Firmware review, hardware assurance, handler and APID register, source safety, command dictionary |
| Link | Protocol, capture and RF configuration | Frame conformance, command authorization, key policy, freshness, RF and hardware-in-the-loop reports |
| Ground | Station settings, supply chain and source | Client builds, API policy, TLE provenance, segmentation, component inventory |

The cards link related observations in the current report. A file read by a module does not establish control coverage. Record a report reference and answer the two criteria for each control. **Reviewed** is a manual decision and can coexist with a measured gap. Related findings still require reconciliation. Hardware, protocol testing and disassembly reports come from external labs. The workspace does not perform those procedures. Use **RF lab** separately for recorded IQ.

Export **Review file** to preserve evidence in JSON. The executive summary includes counts only. Keep references and notes free of secrets.

## Offline RF review in 3.1 beta 7

In the Python app, choose **RF lab → IQ file**. Enter the file name and format. For centered GPS L1 recordings choose **GPS L1 · Offline IQ review** and set the actual sample rate. The default 512-point FFT matches the [before and after benchmark](docs/RF_BENCHMARK.md).

- File review covers up to 1,048,576 complex samples per request. A short tail overlaps the preceding block to complete the FFT. For larger files the dashboard shows the range reviewed and the next sample offset. Enter that offset to continue. The spectrum shows one representative block. Notices cover the selected range.
- At 1575.42 MHz, the offline checks look for repeated signal structure and persistent raised bands. A separate GPS C/A check examines the first 10 ms of the selected range. It needs 2.048–50 MHz sampling in whole kHz. This CPU-intensive check can take several seconds. Multipath can also produce multiple peaks. Short inputs are marked insufficient.
- Choose **Set as reference** on a known clean spectrum. The app compares compatible files against this spectrum on the local server, including changes in adjacent bands after correcting for gain. A reference does not guarantee better detection.

For the Highway 2 receiver profile, name a compatible numeric recording `*.highway2.npy` and run the RF module. Beta 6 adds a persistent center-power check. It recovered all eight previously missed class 8 recordings on the development set. On 160 separate recordings from the same campaign, accuracy changed from 91.25% to 92.50% with one false alarm in each version. Three of nine class 8 recordings in this draw were missed.

**FIOT indoor review.** With `--supervised`, the optional Python replay recovered 56 of 72 previous misses on the same 243 recordings. Accuracy rose from 70.37% to 93.42% and recall from 55.56% to 90.12%. Both versions raised zero false alarms on 81 clean test recordings. This result applies to this recorded RGB dataset only. See the [per-class results, limits and setup](docs/RF_BENCHMARK.md).

## What changed in 3.1 beta 2

The synthetic lab reports **45 observations**, including **6 critical** and **6 informational**. After the ground station settings change, **34 observations** remain. A rule may appear in several files. These counts describe the included exercise.

| Area | How to interpret the result |
| --- | --- |
| Ground settings | JSON and simple block YAML share checks for TLS, certificate verification, authentication, MFA and audit logging. Disabling certificate checks alone produces one verification alert. |
| Dependencies | Bundled version matches include candidate ranges. Verify the package, build and vendor backports. Open-ended requirements and exclusions do not establish an installed version. |
| Space packets | The optional secondary header and readable bytes describe the packet at the capture point. Link protection stays unknown. |
| Packet captures | Invalid or unsupported captures with no assessed payload show **UNASSESSED** in isolation. In mixed scans, check the coverage warning. A threshold gate returns 1 on incomplete capture coverage. |
| RF lab | A sustained change compares early and late windows in a snapshot. The detector reports insufficient data and measurements at the noise floor separately. |

In the Python app, open **RF lab**, choose **Synthetic demo** or **IQ file**, and select **Capture**. Choose **Set as reference**, then capture another snapshot with matching settings. The reference stays in this tab. Check sample format, source, gain, sample rate, center frequency, oscillator and FFT size before comparing. A change in power cannot establish a security incident.

See the [validation record](PRODUCT_AUDIT.md#beta-2-validation) for coverage, reference sources and limits.

## First review

1. Open **History** to compare the bundled lab with its revised ground station configuration. Selecting a group shows the underlying observations.
2. Select **Overview** and click a severity or module. Use **/** to search by finding, file or owner.
3. Open a finding. Check its evidence, set the status and owner, and save the decision. A review does not alter the original risk estimate.
4. Use **Export report → Review file** to keep the report and notes together. Import the JSON later to resume. Each tab holds its own review state.
5. Use **Executive summary** or **Export handover summary** for aggregate counts. Other exports may include file paths, identifiers, evidence and review notes. Inspect them before sharing.

The app opens on synthetic data. Select **New scan** to choose a trusted local file or directory. The lab never uses the path or external options from a scan form. Select only material you are authorized to review.

## Local and portable modes

| Capability | Python app | Portable HTML |
| --- | --- | --- |
| Lab, JSON import, filtering, comparison and review notes | Yes | Yes |
| Review JSON, original JSON and count-only summaries | Yes | Yes |
| Local assessment of files, reports in HTML, Markdown and SARIF | Yes, for server runs | Import JSON for review |
| Radio workspace | Synthetic, IQ file, local receive-only inputs | Synthetic snapshot |
| Reference library | Bundled and optional NVD keyword lookup | Bundled only |
| Tool and receiver checks | Explicit system actions | Unavailable |

Create a self-contained review workspace, or generate a report for it from the bundled examples.

```sh
python3 -m satvuln gui --portable MissionControl.html
python3 -m satvuln scan examples/lab_mission --json reports/lab.json
```

Open the HTML file in a modern browser with JavaScript enabled. The file contains the synthetic exercise. Loading your JSON keeps the data in the tab. Export a review file before refreshing. Browser download behavior depends on the browser and local policy.

## Boundaries and interpretation

Use `--port 0` to choose an available local port or `--no-open` to print the URL without opening a browser. Stop the server with Ctrl+C. The current directory is the default workspace. Set a different directory with `--workspace "/path/to/project"`.

- The GUI is for one operator on a trusted machine. Use regular files in a stable local directory. Do not expose the server through a network tunnel or use it as a multi-tenant service.
- The GUI accepts up to 5,000 entries, 64 MiB per file and 256 MiB per assessment. Results are limited to 10,000 findings and 12 MiB for a new scan. Imports are limited to 32 MiB. The server retains ten scan results in memory. The tab holds the two lab runs plus ten other reports.
- Local modules cover protocol samples, packet captures, firmware, ground settings, RF configuration, supply-chain manifests and source review. Files inspected counts content read by a module. It does not prove successful parsing or complete coverage. Firmware reads are limited to a prefix.
- Use the risk score to prioritize review. Estimated severity values and taxonomy mappings require independent validation. Review the scope before interpreting missing findings. CI gates return 2 on a finding at the configured threshold and 1 for invalid thresholds, unreadable source, invalid inventory, partial files or an unassessed local scope. The minimum severity controls displayed rows. The score includes hidden findings. Check coverage even when the score is low.
- Third-party adapters and online lookups are optional. Installed tools run with local permissions and may access the network. When enabled, online lookups can send package information to OSV and CVE IDs to FIRST, and download the CISA KEV catalog. A manual NVD lookup sends the entered term. Hardware discovery is explicit.
- The GUI accepts only a local rtl_tcp receiver. USB capture writes samples under the workspace captures directory. Sweeps stop on navigation or when the tab is hidden, with a maximum of 60 snapshots. No signal is transmitted.
- The 3.1 browser API requires a session header. Report exports require an ID. The GUI no longer accepts live-host fields. Use the documented CLI for automation and `python3 -m satvuln --help` for available subcommands.

## Tests and distribution

```sh
python3 -m unittest discover -s tests -v
node --test tests/review.test.js
python3 tools/build_beta.py dist
```

Node is used for development tests only. The ZIP includes a Python zipapp, launchers, an offline review workspace, an audit, a license and a short guide. Extract the archive before launching. There is no automatic publication step.

### Reproduce the screenshots

The [screenshots workflow](.github/workflows/screenshots.yml) runs the local app in an empty temporary workspace and captures the synthetic lab. It runs when the browser checks change on main and can also be started manually from GitHub Actions. Playwright and Chrome are only needed for this browser test.

## License

MIT. See [LICENSE](LICENSE). Third-party tools are separate installations under their own terms.
