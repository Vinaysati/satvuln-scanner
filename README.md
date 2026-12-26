# SatVulnScan Pro · 3.1 beta

Review local aerospace security assessments, compare two runs and hand off a remediation queue. The Python app uses the standard library and starts on loopback. A separate HTML build handles offline review without Python. See [the product audit](PRODUCT_AUDIT.md) for test evidence, limitations and release conditions.

## Start from source

Use Python 3.9 or newer from the checkout.

```sh
python3 -m satvuln gui
```

The browser opens at [127.0.0.1:8765](http://127.0.0.1:8765). Use `--port 0` to choose an available local port or `--no-open` to leave the URL in the terminal. Stop the server with Ctrl+C. The current directory is the default workspace. Set a different directory with `--workspace "/path/to/project"`.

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

## License

MIT. See [LICENSE](LICENSE). Third-party tools are separate installations under their own terms.
