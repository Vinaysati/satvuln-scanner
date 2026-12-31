# Mission evidence · Space, Link and Ground

## Beta 10 direct inputs

In a virtual environment, install the optional signing dependency and generate a synthetic archive.

```sh
python3 -m pip install 'cryptography>=43'
python3 -m satvuln mission-selftest
python3 -m satvuln mission-example --direct direct.mission.zip
python3 -m satvuln scan direct.mission.zip --json direct.json --fail-on MEDIUM
```

Open the ZIP in **New scan** and choose **Segments**. The JSON report contains `metadata.mission_checks`. Each archive row has a `mode`, `status`, `differences`, input fingerprints, and a `measurements` object. The example includes three test packets with counter wrap and a new disposable signing key on each run. Never supply private keys. Missing cryptography leaves the signature check UNASSESSED during a scan.

### Running the tests

`mission-selftest` generates a complete example and makes six local scans. The first checks all 15 results. Each subsequent scan changes one input. A late recovery, a failed frame checksum, an unexpected permission, an invalid TLE signature and a changed package must each produce one isolated GAP. A missing result or unexpected status fails the test. The command prints JSON and exits with zero only on success. **Segments → Run synthetic self-test** in the Python GUI runs the same tests without replacing the open report. Offline HTML can display imported results but cannot run Python.

For measurements from your own inputs, use `satvuln-inputs-2` in `policy.json`. Keep the hardware trace, captures and packages from the assessed build separate from the approved baseline. Replace the example signing keys with trusted public keys. Verify the policy through an independent channel using `--policy-sha256`. Without that check, someone who can change the archive can also change its policy. Never put signing secrets in an archive.

### Five new measurements

| Control | Input and test | Scope |
| --- | --- | --- |
| Hardware recovery | `signals.bin` contains uniformly sampled bytes, one per `sample_period_us`. Bits 0, 1 and 2 indicate reset released, ready and debug active. Higher bits must be zero. Start in reset and finish ready. The scanner times each release to the first ready sample, counts interruptions and debug samples, and compares with `recovery_limit_ms`. | A partial final recovery is UNASSESSED. Physical debug access and fault response require independent instrumentation. |
| Frame integrity | `frame.ax` is a single unstuffed AX.25 UI frame without flags, with two addresses, control 03, PID F0 and two little-endian FCS bytes. Verify the FCS. Parse the complete `telemetry.ccsds` stream and count packets exceeding `max_packet_bytes`. | Limited to these passive profiles. A checksum is not authentication. |
| Command authorization | `access.json` defines an allowlist under `roles`, a `default` of deny or allow, and a Boolean `audit` flag. Evaluate every role and operation against `role_matrix` and `operations`. Require default deny and audit enabled. | Measures the local rule model. Receiver decisions and log delivery require separate verification. |
| Orbital integrity | Verify the 64-byte detached Ed25519 `orbit.sig` over exact `orbit.tle` bytes with the pinned `orbit_public_hex`. Check both checksums, digest, object IDs, epoch, angles and mean motion against the supported profile. | The sample uses a disposable signer. A signature alone cannot certify orbital accuracy. |
| Package integrity | `packages.zip` contains up to 256 nonempty flat files, with 32 MiB total expanded size. Each approved entry specifies `file`, `name`, `version` and `sha256`. Compare actual filename and byte digest with the release manifest. Count missing, unexpected and changed files separately. | Name and version are manifest labels. No package installation, dependency resolution or advisory lookup occurs. |

Missing or unsupported inputs remain UNASSESSED. The scanner never falls back to a recorded verdict. The previous `satvuln-inputs-1` format still measures ten controls and reads the five legacy records. The original `satvuln-evidence-1` format is unchanged.

### Ten shared measurements

| Segment | Direct inputs | Measurement and limits |
| --- | --- | --- |
| Space | `firmware.bin` | Compare the hash, ELF class and machine with policy. Count file-backed load segments and validate file ranges. No disassembly or execution. |
| Space | `routes.json`, `telemetry.ccsds` | Compare handler registrations and observed telemetry APIDs against their respective approved sets. Supply up to 2,000 complete, unsegmented CCSDS v0 telemetry packets. A registration does not establish runtime behavior. |
| Space | `source_file` names one of `source.py`, `source.c`, `source.cpp` | Count notices from the built-in Python AST or C/C++ pattern checks. C/C++ syntax and memory safety are outside this check. |
| Space | `dictionary.json`, `routes.json` | Check dictionary digest and revision, unique command definitions, lengths and APID coverage against an independently exported registry. |
| Link | `telemetry.ccsds`, `telemetry.sig` | Verify the detached 64-byte Ed25519 signature over the exact recording using the approved public key. Check signer dates and status as declared in policy. This measures recording integrity only. |
| Link | `telemetry.ccsds`, `clock.csv` | Use one row per packet in capture order. Check packet age and 14-bit sequence progression per APID, including wrap. Supply at least two packets per APID in one session. Reordering and counter resets can trigger gaps. |
| Link | `channel.cu8`, `timing.csv` | Supply 8,192 unsigned interleaved IQ pairs and one row per unique packet ID. Blank receipt means loss. Report loss, nearest-rank p95 delay for received packets, clipping and peak power. Timing and IQ are separate inputs. No HIL hardware is driven. |
| Ground | `client.bin`, `settings.json` | Check release digest, reported version, TLS, certificate verification, authentication and audit flags. The settings file must describe the intended installation. |
| Ground | `openapi.json` | Check OpenAPI 3 operation IDs and effective declared authentication alternatives against `operation_auth`. No requests are sent. Use records mode for access logs. |
| Ground | `network.pcap` | Map captured IPv4 source and destination addresses to nonoverlapping policy zones and compare directed transport and destination port tuples. Use classic raw-IP PCAP (link type 101), up to 5,000 unfragmented TCP/UDP packets with payload. Unobserved paths remain unknown. |

A direct MATCH covers only these measurements. It cannot establish flight readiness or live security behavior. The example does not measure real-world accuracy.

## Records mode quick start

Run the following from the source checkout. The desktop package includes `lab.mission.zip` already. In that package use `python3 SatVulnScan.pyz` in place of `python3 -m satvuln`.

```sh
python3 -m satvuln mission-example lab.mission.zip
python3 -m satvuln scan lab.mission.zip --json result.json --md report.md --fail-on MEDIUM
python3 -m satvuln gui
```

Choose **New scan**, enter `lab.mission.zip`, leave integrations and network lookups off and open **Segments**. Select a control to inspect the input names, SHA-256 fingerprints and analyst decision. An archive counts as one file. The example contains inert training data. Its 15 matches demonstrate the input format only.

Use the example as a template. For real records set `synthetic` to false in `policy.json`. Replace all sample data with approved records. Do not generate the approval values from the same files under review. Obtain the exact SHA-256 of the approved policy file through an independent channel and pass it to the CLI to reject a substituted baseline.

```sh
python3 -m satvuln scan review.mission.zip --policy-sha256 "$APPROVED_POLICY_SHA256" --fail-on MEDIUM
```

Without that option, including in the GUI, the embedded policy is unverified. A hash identifies bytes. It cannot prove the origin of a report or that the lab performed a test.

## Records mode inputs

| Segment | Control and inputs | Automated comparison |
| --- | --- | --- |
| Space | Firmware · `firmware.bin`, `analysis.json` | Hash the whole image and compare it with the release digest and a completed Ghidra or IDA Pro review summary. The summary is a normalized record with tool, completed and image_sha256 fields. |
| Space | Hardware · `hardware.csv` | Compare recorded production debug state, recovery outcome and elapsed time for each reported lab trial. |
| Space | Command registry · `handlers.csv` | Check unique APIDs and match the approved APID/handler pairs. |
| Space | Source · `source.sarif` | Read SARIF 2.1.0 results including reported memory-safety and input-handling issues. Require successful invocations. Warnings and errors count as gaps. |
| Space | CCSDS dictionary · `dictionary.json` | Verify exact release digest, revision, registered APIDs, unique APID/command pairs and ordered length bounds. |
| Link | Frame results · `frames.csv` | Compare recorded AX.25 and CCSDS lengths, integrity and lab verdicts. |
| Link | Command decisions · `commands.csv` | Count unauthorized acceptances and missing audit entries in supplied records. |
| Link | Authentication · `keys.json` | Verify authentication policy, revocation and validity at the approved date. Only lifecycle metadata is accepted. Never include key material. |
| Link | Freshness · `accepted.csv` | Check ages and monotonic unwrapped counters in supplied order. At least two observations are needed in every session. |
| Link | RF and HIL · `channel.csv` | Compute packet loss and compare recorded latency and loss with policy limits. |
| Ground | Station client · `client.bin`, `client.json` | Hash the whole client image and compare the digest and reported version with the approved release. |
| Ground | API · `openapi.json`, `access.csv` | Check declared authentication on OpenAPI 3 operations and recorded authorization, logging and TLS outcomes. Access events are assessed in aggregate. |
| Ground | Orbit · `orbit.tle`, `provenance.json` | Verify the two-line file digest, line checksums, object identity, epoch age and declared source. Line ending changes affect the digest. |
| Ground | Segmentation · `flows.csv` | Compare observed directed zone, transport and port tuples with allowed tuples. |
| Ground | Supply chain · `bom.json` | Compare CycloneDX component names, versions and SHA-256 values against the approved set, including nested components. Requires unique name/version pairs and one SHA-256 per component. |

This mode reads local records. The lab supplies disassembly, hardware, protocol testing, software testing and channel measurements. The application does not exercise hardware, send commands, transmit RF, simulate attacks, or run external analyzers on archive contents. Use the separate offline RF mode for recorded IQ. A match applies only to the evidence supplied and cannot establish complete coverage or operational readiness.

## Archive contract

- Put the named files at the ZIP root with `policy.json`. Use UTF-8 text, JSON with unique keys and CSV with the exact sample columns. CSV booleans are lowercase. Write plain nonnegative numbers, percentages from 0 to 100 and times in milliseconds. The two TLE lines are ASCII.
- Remove unused segments and their files together. Each included and selected segment expects all five controls. Missing, empty or malformed evidence produces UNASSESSED for the affected controls. A corrupt or structurally invalid archive is unassessed as a whole.
- Only stored and deflated regular files are accepted. The reader rejects extra or duplicate members, encryption, directories and symlinks. It never extracts the ZIP. Limits are 64 MiB each for archive and combined expanded size, 32 MiB per binary or packages.zip and 2 MiB per other member. Do not include secrets or classified material.
- JSON and SARIF output retain fingerprints. HTML, Markdown and console summaries show source names. Reports can contain local paths and fingerprints. Review them before sharing.

## Comparing reports

Prepare a JSON object of independently reviewed labels for one case. For example, a Link-only evaluation might use the following labels.

```json
{
  "link.frames": "MATCH",
  "link.commands": "GAP",
  "link.keys": "MATCH",
  "link.freshness": "GAP",
  "link.channel": "MATCH"
}
```

Run the same case and scope in each product. Supply a single-archive SatVuln JSON report or map another report to the same keys and outcomes. Use UNASSESSED for unsupported checks. The command rejects unexpected keys or duplicate controls. Missing predictions stay in the coverage denominator. The operator must verify that all reports refer to the same input and use comparable policy definitions.

```sh
python3 -m satvuln compare-controls labels.json link-result.json other-normalized.json
```

GAP is positive. Recall includes unassessed real gaps in its denominator. Assessed accuracy and false-positive rate exclude abstentions, so read them alongside coverage and the correct share over all labelled controls. A zero denominator gives null. These are policy agreement metrics, independent of the separate RF recording benchmark.

## Original JSON record comparisons

Use **New scan** in the local app or run the command below. The bundled example is synthetic and contains intentionally matching measurements. Open **Segments** to inspect results or select the related finding for a gap.

```sh
python3 -m satvuln scan examples/assurance/lab.mission.json --json results.json --md results.md --fail-on MEDIUM
```

Copy the example to a new name ending in `.mission.json`. Keep the format value `satvuln-assurance-1`. Replace the examples with authorized measurements, set `synthetic` to false for real measurements, and remove entire segments outside the agreed scope. Each included segment expects all five records. The limit is 2 MiB per bundle. Records are embedded JSON. The app does not follow paths, execute tools or contact any host for these comparisons. Leave optional third-party integrations disabled for offline work.

The Space, Link and Ground cards select the firmware, protocol and ground modules respectively along with their usual companion modules. Each of these three primary modules enables its record comparisons. The full scan selects all three. Other files in a directory keep their usual handling.

| Segment | Record | What the comparison measures |
| --- | --- | --- |
| Space | firmware | Exact SHA-256 equality between approved build, measured image and exported analysis image digest. Compute the digests independently. |
| Space | hardware | Production debug state and recovery time in every supplied lab trial. |
| Space | apid | Duplicate assignments and differences between approved and observed APID and handler pairs. One handler per APID, integer IDs 0 through 2046. |
| Space | source | Warning and error rows in embedded SARIF 2.1.0 with successful invocations. Include the original run results. |
| Space | dictionary | Approved revision, unique APID and command ID pairs and ordered byte limits. |
| Link | frames | Recorded AX.25 or CCSDS lengths versus expectations and recorded integrity results. |
| Link | commands | Accepted events lacking authorization and missing audit records. |
| Link | keys | Authentication requirement, revoked status and validity at the declared date. Expiry is exclusive. Include metadata only, never secrets. |
| Link | freshness | Non-increasing counters and over-age accepted events. Supply events in order, unwrap counters before export and identify each session. |
| Link | channel | Packet loss from sent and received totals and measured latency against declared limits. Use milliseconds and percentages. |
| Ground | client | Approved and installed version and SHA-256 equality. |
| Ground | api | Embedded OpenAPI 3 operation security declarations including inheritance, overrides, anonymous alternatives and missing scheme definitions. Supply resolved objects. Assumes every operation requires authentication. This checks declarations only. |
| Ground | orbit | Matching five-character object identifiers, 69-character TLE line checksums, source label and epoch age in UTC calendar days. Source labels do not prove authenticity. |
| Ground | network | Observed directed zone, transport and port tuples absent from the allowlist. Exact matches only. |
| Ground | inventory | Differences in the sets of approved and installed name, version and SHA-256 triples. Scan actual SBOM files separately for advisory matching. |

## Reading results

- **MATCH** means the supplied records met the listed comparisons. A complete run of the synthetic example returns 15 matches.
- **GAP** generates a MEDIUM finding. To verify using the example, change the received packet count from 99 to 98. Loss rises to 2% and exceeds the 1% limit.
- **UNASSESSED** means a required record was missing or unusable. Omit the channel measurements to verify the coverage warning. Malformed bundles, unknown segment names and unknown control names reject the bundle.
- A CI threshold returns 1 for incomplete coverage and 2 for a finding meeting the threshold on a complete scan. Severity filtering affects finding rows. The record table remains visible.
- The file number is the scan input ordinal. Automatic outcomes are saved separately from manual decisions. The scanner does not copy raw event values into policy findings. Full reports can include paths and other modules' evidence.

These are comparisons against supplied data. They cannot establish that a baseline was approved, that a trace or inventory was complete, or that hardware tests actually ran. Treat operational testing, disassembly, lab measurements and external assurance as separate work. The tests validate program behavior on synthetic examples. They do not estimate service accuracy on flight systems.
