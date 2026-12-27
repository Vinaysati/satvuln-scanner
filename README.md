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
  <a href="PRODUCT_AUDIT.md"><img alt="Version 3.1 beta" src="https://img.shields.io/badge/Version-3.1_beta-42c9b1"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-64748b"></a>
</p>
<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#local-and-portable-modes">Offline review</a> ·
  <a href="PRODUCT_AUDIT.md">Product audit</a>
</p>

SatVulnScan brings firmware, ground station settings, telemetry, packet captures, RF configuration and software inventories into one local dashboard. Open a finding to inspect its evidence, assign an owner and compare the result with the next assessment.

[![Mission Control dashboard showing 43 synthetic findings across six modules](docs/screenshots/overview.png)](docs/screenshots/overview.png)

## Quick start

Use Python 3.9 or newer. The core app uses only the Python standard library.

```sh
git clone https://github.com/Vinaysati/satvuln-scanner.git
cd satvuln-scanner
python3 -m satvuln gui
```

The browser opens at [127.0.0.1:8765](http://127.0.0.1:8765) with two synthetic assessments. Open **History** to see which 12 findings disappeared when the lab's ground station settings changed. The demo works without a radio receiver or a connection to a satellite.

## Screenshots

These screenshots show the bundled synthetic lab in Chrome. Select any image to open it at full size.

| Filter findings | Review evidence |
| --- | --- |
| [![Nine critical lab findings filtered by severity](docs/screenshots/findings.png)](docs/screenshots/findings.png) | [![Finding details with evidence, remediation, owner and review notes](docs/screenshots/review.png)](docs/screenshots/review.png) |
| **Compare assessments** | **Explore the RF lab** |
| [![Comparison showing 31 recurring findings and 12 absent from the second run](docs/screenshots/history.png)](docs/screenshots/history.png) | [![Synthetic receiver spectrum, waterfall and carrier peaks](docs/screenshots/rf-lab.png)](docs/screenshots/rf-lab.png) |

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
- Local modules cover protocol samples, packet captures, firmware, ground settings, RF configuration and supply-chain manifests. Files inspected counts content read by a module. It does not prove successful parsing or complete coverage. Firmware reads are limited to a prefix.
- Use the risk score to prioritize review. Estimated severity values and taxonomy mappings require independent validation. Review the scope before interpreting missing findings. CI gates return 2 on a finding at the configured threshold and 1 for invalid thresholds or an unassessed local scope.
- Third-party adapters and online lookups are optional. Installed tools run with local permissions and may access the network. OSV receives package information when enabled. A manual NVD lookup sends the entered term. Hardware discovery is explicit.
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

The [screenshots workflow](.github/workflows/screenshots.yml) runs the local app in an empty temporary workspace and captures the synthetic lab. Run it manually from GitHub Actions to download fresh PNGs. Playwright and Chrome are only needed for this browser test.

## License

MIT. See [LICENSE](LICENSE). Third-party tools are separate installations under their own terms.
