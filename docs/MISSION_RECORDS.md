# Mission record comparisons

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
