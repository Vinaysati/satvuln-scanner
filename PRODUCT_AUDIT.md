# SatVulnScan Pro 3.1 beta · Product audit

**Decision | Local pilot with synthetic or approved test data. Hold general availability.**

Reviewed 27 December 2026 against Vinaysati/satvuln-scanner at `c1ebc437a5fa8db464177fecf4c4b8d98dd137bc`. The review covers product behavior, source code, report handling, the local web service and distribution. This is a code and workflow review. It does not establish detection accuracy, standards compliance or resistance to hostile workloads.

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

## Evidence from the lab

The application generates the first eight-file exercise in a temporary directory. For the second run it changes the synthetic ground station settings, including TLS, authentication, audit logging, CORS and the default password field. Both runs use the same six local modules. The application reads no customer directory to build this exercise.

| Measure | Original | Revised |
| --- | ---: | ---: |
| Findings | 43 | 31 |
| Critical | 9 | 7 |
| High | 20 | 13 |
| Medium | 11 | 8 |
| Low | 2 | 2 |
| Informational | 1 | 1 |
| Risk estimate | 100 | 99 |

The review identifies 31 recurring observations, two of which moved by one line, and 12 observations absent from the second run. No new observations appear. A missing observation requires manual verification. These counts describe a deliberately constructed exercise. They cannot establish precision or recall.

## Verification record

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

- [OWASP cross-site request forgery prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [FIRST CVSS v3.1 specification and vector requirements](https://www.first.org/cvss/v3.1/specification-document)
- [DefectDojo reimport and location matching](https://docs.defectdojo.com/import_data/import_intro/reimport/)
