# Mission evidence · Space, Link and Ground

## Beta 8 quick start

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

## What each control processes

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
- Only stored and deflated regular files are accepted. The reader rejects extra or duplicate members, encryption, directories and symlinks. It never extracts the ZIP. Limits are 64 MiB each for archive and combined expanded size, 32 MiB per binary and 2 MiB per other member. Do not include secrets or classified material.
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
