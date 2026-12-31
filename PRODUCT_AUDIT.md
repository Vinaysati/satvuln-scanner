# SatVulnScan Pro 3.1 beta 10 · Product audit

**Decision | Local pilot with synthetic or approved test data. Hold general availability.**

Initial review on 27 December 2026 against Vinaysati/satvuln-scanner at `c1ebc437a5fa8db464177fecf4c4b8d98dd137bc`. The review covers product behavior, source code, report handling, the local web service and distribution. This is a code and workflow review. It does not establish detection accuracy, standards compliance or resistance to hostile workloads.

## Beta 10 verification · 31 December 2026

The [self-test](docs/MISSION_RECORDS.md) generated all 15 local inputs and correctly isolated the five expected deviations. In the synthetic baseline, two sampled recovery intervals peaked at 120 ms, one AX.25 frame passed its FCS check, three telemetry packets parsed, six policy decisions matched, the TLE signature and both checksums verified, and one package matched its approved digest. These values describe the test fixtures. The exercise did not interact with hardware, enforce permissions on a receiver, transmit frames or determine live satellite security.

## Beta 9 verification · 30 December 2026

[Direct mode](docs/MISSION_RECORDS.md) measures ten controls from local files. The other five still use supplied records. The synthetic controls matched the fixture policy and ten separate changes each produced a gap in the expected control. The desktop ZIP was exercised with a generated signed example. The [RF replay](docs/RF_BENCHMARK.md) reproduced the previous counts.

When a requested integration is missing, times out or returns an unsupported report, check `integrations_unassessed` and the report notes. Unassessed integrations block `--fail-on`. The integration tests simulate tool responses. Version checks alone do not validate external scanning behavior.

## Beta 8 verification · 30 December 2026

The [mission evidence archive](docs/MISSION_RECORDS.md) supports 15 record comparisons. Synthetic regression tests isolate one policy deviation per control and check each missing input separately. The CLI supports a separately supplied policy fingerprint. The GUI displays the embedded fingerprint for independent review. No live equipment or third-party products were evaluated. The earlier RF accuracy numbers apply only to their recorded datasets.

## Beta 7 verification · 29 December 2026

The [FIOT supervised comparison](docs/RF_BENCHMARK.md) left 16 of 162 affected recordings undetected. The 81 clean files produced zero false alarms. This is a repeated benchmark on one image format and campaign. Assess other hardware separately. The model depends on same-palette training examples and does not identify the source or intent of interference.

## Beta 6 verification · 29 December 2026

[Recorded RF comparison](docs/RF_BENCHMARK.md) covers 384 development recordings, 160 additional recordings from the same highway campaign and 243 independent indoor test IDs. The last group uses a separate RGB screen calibrated with clean training records. It missed 72 affected examples, mainly noise, pulsed and frequency-hopping signals. Keep the results separate by mode. An absence of review notices provides no clearance for a mission or a receiver.

## Beta 5 verification · 29 December 2026

The [15 local comparisons](docs/MISSION_RECORDS.md) have synthetic match, gap and missing-input tests. Records may be incomplete, incorrect or supplied by the same party as the policy. No procedure in a lab is certified by matching these records. The control comparisons do not alter or exercise live equipment.

The [offline RF development replay](docs/RF_BENCHMARK.md) uses the same recordings that informed calibration. It checks for operator notices, including spectral imbalance on short IQ recordings. It does not measure system security or independently identify spoofing. Validate new receivers and operating conditions separately.

## Beta 4 verification · 29 December 2026

- Invalid Python syntax and invalid JSON inventory data receive no inspection credit. A mixed scan keeps usable findings and warns about incomplete coverage. A source file larger than 2 MiB is read with a bounded prefix. A syntactically incomplete prefix can also be unassessed. The CI threshold gate and SARIF invocation fail on these coverage gaps.
- Declared CycloneDX components, including nested entries, and SPDX packages are checked individually for a correctly shaped SHA-256, SHA-384 or SHA-512 digest. One finding summarizes affected entries. This checks syntax only. It cannot verify a supplier, signature or actual build.
- Risk is calculated before severity filtering. Counts describe the rows returned. The report includes the number hidden.
- The three segment cards separate scanner observations from reviewer-supplied evidence. The latter does not modify risk scores. Counts of completed records measure documentation only.
- The [RF comparison](docs/RF_BENCHMARK.md) measures notices on recordings. More validation is needed on other campaigns, especially for the two missed outdoor classes and short IQ windows.

## Beta 3 RF review

The [offline RF comparison](docs/RF_BENCHMARK.md) records both gains and remaining misses. File review now covers bounded ranges instead of a single prefix. The browser sends a compatible reference spectrum back to the loopback server with the IQ request. The reference stays in tab memory between requests. No live devices or targets were used in the comparison.

## What changed

| Priority | Observation in 3.0 | Beta change and verification |
| --- | --- | --- |
| High | The server exported whichever scan had finished most recently, so two tabs could produce the wrong customer report. | A random ID links the selected report to its own exports. A missing or evicted ID fails explicitly. The two-report test compares the exported rows against each request. |
| High | The GUI accepted paths outside the intended project, allowed non-loopback binding and lacked browser-origin and session checks. | Localhost only, explicit workspace, host, origin, fetch metadata and session header checks. The HTTP tests exercise rejection paths without opening a socket. This is a single-user boundary. Other processes on the same machine are still trusted. |
| High | Unsupported and empty files contributed to the inspected count. A CI threshold could also hide rows required by the gate. | Count files with content separately, expose skipped and partial counts, use UNASSESSED when nothing was inspected and no findings were produced, reject conflicting thresholds. No-coverage gates return exit code 1. |
| High | A config line copied into evidence could include adjacent private values. | Four ground-configuration checks now describe the matched directive without copying the line. A marker test checks the report. The two aggregate summaries exclude free text by construction. Full exports are still sensitive. |
| High | An unrestricted FFT size and whole-recording reads could exhaust memory. | Bounded FFT size, finite input checks and prefix reads. GUI file and directory budgets, one heavy operation at a time and bounded history. Limits apply to the GUI and do not isolate processes. |
| Medium | The demo reused the analyst’s current path and options. Startup could run third-party version and hardware probes. | The lab uses isolated synthetic files. The system page checks availability without executing version commands. Receiver probes require a click. |
| Medium | Web assets and example inputs were tied to the source checkout. | Wheel package data, a packaged fixture generator and a ZIP application make the dashboard available outside the repository. |
| Medium | Location-only comparisons can count shifted rows twice. | Match by source, module, rule, relative path and location. For unmatched numbered lines, pair only unique candidates with identical title and evidence in the same file and rule. Ambiguous rows stay separate. |

## Beta 2 validation

The beta 2 changes build on [25b2611](https://github.com/Vinaysati/satvuln-scanner/commit/25b2611ba70b2de667e015df0c2985019c734254). The test data consists of generated samples, package names and version strings. No spacecraft, operational ground station, radio hardware or online intelligence service was used for these checks.

| Previous observation | Regression check | Expected result |
| --- | --- | --- |
| YAML missed two JSON alerts | Same disabled TLS and authentication switches in both formats | Both switches reported |
| Certificate verification conflated with transport | TLS enabled and verification disabled | One certificate verification alert |
| Wrong package for CVE-2024-35195 | Separate pins for Requests 2.31.0, Requests 2.32.0 and urllib3 2.0.5 | Only Requests 2.31.0 matches this advisory |
| Missing secondary header treated as proof of a security gap | Read the same type of observation in packet and network fixtures | Informational in both modules, link protection unknown |
| Invalid capture assigned minimal risk | Text, truncated blocks, unsupported link type, missing interface and mixed valid/invalid scope | Unassessed input, visible warning and a non-passing coverage gate |

The [regression tests](tests/test_accuracy.py) also check branch-specific OpenSSL and Python release boundaries, multiple input formats and RF data quality. The [review tests](tests/review.test.js) cover the dashboard, reference compatibility, advisories and summaries.

### Interpretation limits

- The dependency-free YAML reader supports scalar switches in indented block mappings and sequence items. It does not resolve anchors, tags, aliases or general flow syntax. Review complex configuration with its native parser.
- The offline catalog is a curated subset. It accepts explicit versions and supports legacy OpenSSL letter patches. Pre-releases, vendor suffixes, unpinned dependencies and conditional requirements need separate review. Advisory matches are version candidates. Confirm patch status and applicability with the vendor.
- The packet reader considers supported network payloads or AX.25 records. Classic PCAP and single-section PCAPNG have a 5,000-frame limit. PCAPNG support requires enhanced packet blocks and one link type. Unsupported captures count toward skipped files. A successful parse does not mean every frame or protocol was analyzed.
- The RF trend compares the 35th percentile of bin power in each complete FFT window. It compares the median of the later windows with the earlier median. A change must reach the larger of 6 dB and four scaled median absolute deviations of the earlier group. At least 75% of the later windows must cross the threshold in the same direction. Six complete windows are required. The reference comparison separately reports the difference in median spectrum levels. Receiver calibration, gain and recording conditions can change both measures.
- A repeatable RF test uses 20 random seeds with four cases each. These are steady noise, a single burst, a sustained increase and a sustained decrease. Each contains eight 256-sample windows. The sustained cases change amplitude by a factor of four. These controls are not a field performance estimate. Neither RF measurements nor the packet observations identify an attacker or establish the security of an orbiting spacecraft.

### Evidence from the lab

The application generates the first eight-file exercise in a temporary directory. For the second run it changes the synthetic ground station settings, including TLS, authentication, audit logging, CORS and the default password field. Both runs use the same seven-module selection. The eight files produce observations from six modules. The application reads no customer directory to build this exercise.

| Measure | Original | Revised |
| --- | ---: | ---: |
| Observations | 45 | 34 |
| Critical | 6 | 4 |
| High | 20 | 14 |
| Medium | 11 | 8 |
| Low | 2 | 2 |
| Informational | 6 | 6 |
| Risk estimate | 99 | 98 |

The review identifies 34 recurring observations, two of which moved by one line, and 11 observations absent from the second run. No new observations appear. A missing observation requires manual verification. These counts describe a deliberately constructed exercise. They cannot establish precision or recall.

### Verified results

[Linux CI at 74e3156](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52115616967) passed all 43 Python tests on 3.10, 3.11, 3.12 and 3.14, including loopback HTTP. All 16 JavaScript tests passed. The Python suite included 80 synthetic RF cases. [Chrome](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52115616959) checked the review workflow, report comparison, RF reference and mobile width at 390 px.

Local runs on Python 3.11, 3.14 and 3.15 each passed 42 tests. The environment denied socket binding, so the loopback test skipped locally. Local packaging checks covered the installed wheel, ZIP and portable exports.

### Reproduce the checks

Use the commands in the [README](README.md#tests-and-distribution). The Python suite includes a loopback integration test. A restricted environment may skip this test. Inspect the [Linux CI logs](https://github.com/Vinaysati/satvuln-scanner/actions/workflows/satvuln-ci.yml) for the exact revision. The [Chrome check](https://github.com/Vinaysati/satvuln-scanner/actions/workflows/screenshots.yml) covers the served dashboard, comparison, saved review, RF reference and mobile width.

## Previous beta verification record

- Python 3.11, 3.14 and 3.15 each ran 23 tests. 22 passed and the loopback integration test skipped because the execution environment denied socket binding. The same HTTP handler was tested in memory, including sessions, scope, concurrent work, two independent exports, eviction and RF demo input.
- Twelve Node tests passed for comparison, malformed imports, review round trips, private summaries and UI templates using inert stubs. The local environment blocked direct browser verification of the portable file.
- [GitHub Actions](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52074750994) passed on Linux with Python 3.10, 3.11, 3.12 and 3.14. The [initial CI run](https://github.com/Vinaysati/satvuln-scanner/actions/runs/51998249328) also confirmed the loopback test passed on Python 3.11.
- [Chrome screenshots and smoke tests](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52074750997) exercised the served app using synthetic data. Checks covered the initial count, critical filter, saved review status, comparison totals, RF demo and horizontal overflow at 390 px. The [README gallery](README.md#screenshots) shows these workflows.
- Built a wheel, installed it into an isolated directory and generated the portable application outside the repository. Extracted the distribution and generated a second copy with the packaged Python application. The macOS launcher passed shell syntax validation.
- No external customer targets, live intelligence lookups, installed scanner adapters or connected radio hardware were used to validate the beta.

## Release conditions

| Before | Required evidence | Suggested owner |
| --- | --- | --- |
| Customer pilot | Verify Safari and the portable file in real browsers. Check touch and keyboard navigation, dialogs, downloads, recovery from a saved review and two-tab export isolation. | QA |
| Processing untrusted archives or shared workspaces | Isolate processing in a restricted worker, cap memory and wall time, handle parser failures explicitly, validate path changes between preflight and read, test cancellation and workspace cleanup. Keep optional tools disabled in sensitive pilots. | Engineering |
| Marketing accuracy or compliance | Have a domain reviewer validate advisory version ranges, vendor references and SPARTA mappings. Replace severity-derived scores with documented vectors wherever CVSS is published. Track a dated, labeled test set and measure false positives, false negatives and incomplete parsing by module. | Research |
| Shared team deployment | Specify authentication, role boundaries, tenant isolation, retention, deletion, audit records and backup recovery. The beta keeps notes in one tab and full reports in process memory. | Product and security |
| Hardware or cross-platform claims | Test the declared receivers, failure handling, interrupted saves and permissions on actual devices. Test Windows launch and signing, macOS signing and notarization, dependency inventories, update delivery and rollback. | Release engineering |

## Positioning

Lead a pilot with one measurable workflow. Give two reviewers the same two mission reports. Time how long it takes them to identify changed findings, verify the remaining high-priority queue and produce a handover that contains no private evidence. Compare their decisions against a manually checked answer key. Use the result to decide whether the offline mission workflow saves time.

Existing products already support reimport and location-aware matching. Do not claim market exclusivity from those features. The proposed pilot focuses on offline mission evidence, comparison and handover in a single workspace.

## Reference material

- [CCSDS Space Packet Protocol, section 4.1.4.2.1.2](https://ccsds.org/Pubs/133x0b2e2.pdf#page=36) and [Space Data Link Security, section 2.1](https://ccsds.org/Pubs/355x0b2.pdf#page=14)
- [Requests session verification advisory](https://github.com/advisories/GHSA-9wx4-h78v-vm56) and [Requests proxy header advisory](https://github.com/advisories/GHSA-j8r2-6x86-q33q)
- [OpenSSL advisory catalog](https://openssl-library.org/news/vulnerabilities/index.html) and [Python branch fixes](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2023-106/)
- [OWASP cross-site request forgery prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [FIRST CVSS v3.1 specification and vector requirements](https://www.first.org/cvss/v3.1/specification-document)
- [DefectDojo reimport and location matching](https://docs.defectdojo.com/import_data/import_intro/reimport/)
