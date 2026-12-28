# RF comparison · 28 December 2026

SatVulnScan Pro 3.1 beta 3 compared with [beta 2 at 0794857](https://github.com/Vinaysati/satvuln-scanner/commit/0794857093e28785872c939c7f846b9c1a09e19f). This offline test measures whether the operator sees an RF notice. It cannot establish a spacecraft vulnerability, a malicious cause or a field-wide accuracy rate.

## Results on the original examples

| Input and decision unit | Detected | Misses | False alarms | Accuracy | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LINKS · 96 IQ windows | 0 → 72 | 72 → 0 | 0 → 0 of 24 | 25% → 100% | 0% → 100% |
| Tampere SS-33 · 24 IQ windows | 0 → 0 | 12 → 12 | 0 → 0 of 12 | 50% → 50% | 0% → 0% |
| Highway 2 · 256 spectrograms | 2 → 76 | 126 → 52 | 2 → 2 of 128 | 50% → 78.91% | 1.56% → 59.38% |

A positive prediction means at least one notice, including INFO. The beta 3 LINKS detections were all MEDIUM. The reference and default modes both flagged 72 of 72 affected windows, with no additional gain from the reference on this set. A further 121 clean control windows from another portion of the same recording generated zero notices in either mode. They are excluded from the accuracy calculation.

The 96 LINKS windows come from four short clips. The original examples informed development. Consecutive windows share the same recording conditions. The observed 100% is a replay result. Do not advertise it as general detection accuracy.

## Why the GPS numbers differ by duration

The original 8,192-sample windows last 0.8192 ms. Beta 3 reports insufficient context for the GPS multi-peak check. For continuity with beta 2, these still count as no alerts in the window table. Keeping these misses visible avoids inflating recall by dropping unassessed input.

In a separate whole-clip run the 10 ms pre-event clip produced no alert and the 10 ms affected clip raised a review notice. The GPS check saw multiple peaks on 0 of 9 acquired codes before the event and 8 of 11 during it. Beta 2 read only the first 8,192 samples of each clip and flagged neither. One before/during pair cannot establish spoofing accuracy. Multipath may produce multiple peaks. Aligned or partial replicas may be missed.

Beta 3 covered all seven IQ excerpts, including the million-sample control. All three full LINKS interference clips were flagged. Neither the clean clip nor the control was flagged. Only the first 10 ms of each selected range are screened for GPS multi-peak evidence. The other RF checks operate on blocks throughout that range.

## Outdoor component check

Highway 2 contains measured spectrograms. It does not exercise file decoding, phase, repetition or GPS acquisition. Beta 2 used the floor-change rule on 15 disjoint 16-column groups per file. Beta 3 preserves that rule and adds a persistent band check using the same groups. The floor rule alone still found two affected files and flagged two clean files. The new band check found 75 affected files and flagged no clean files. One detection overlapped. The combined false-positive rate was 1.56% in both versions.

A separate draw of **128 additional files** excluded all original file IDs and used the same frozen rules. The old rule detected 0 of 64 affected files. Beta 3 detected **39 of 64**, missed 25 and flagged 0 of 64 clean files. Accuracy was 80.47%, recall 60.94%. This is a file-disjoint check from the same campaign. It gives limited evidence about other sites, receiver families or operating conditions.

## Reproduction notes

- The [public excerpt package](https://github.com/Parth15-git/gnss-interference-detector/tree/5c9ede6ed22113939c45e085652edf01270b1840/samples) contains the short IQ recordings used here. LINKS Foundation supplied [clean](https://doi.org/10.5281/zenodo.14851184), [triangular](https://doi.org/10.5281/zenodo.14859381), [tick](https://doi.org/10.5281/zenodo.14858974) and [linear narrow](https://doi.org/10.5281/zenodo.14850872) L1 data. S. M. Ur Rahman, Tampere University supplied [Tuni2025 GPS](https://doi.org/10.5281/zenodo.17249727). The package includes resampled and rescaled SS-33 excerpts. Both sources specify CC BY 4.0.
- All window tests used offline file mode, 1575.42 MHz, 10 MHz sampling, 512-point FFTs, signed 8-bit LINKS or little-endian signed 16-bit Tampere. The first 8,192 samples of the control supplied the reference. Discard incomplete windows for the matched window test only.
- [Heublein et al., Spectrum Highway Dataset 2](https://github.com/FelixOtt94/fiot_highway2/tree/2399b6bcf83a733eb7fd991f010b0fbf35577d8a) specifies CC BY-NC-SA 4.0. Check terms before commercial reuse. No raw data or trained weights are distributed here. See the [class guide](https://github.com/FelixOtt94/fiot_highway2/blob/2399b6bcf83a733eb7fd991f010b0fbf35577d8a/plots/classes.JPG) and [paper](https://arxiv.org/abs/2503.23775).
- From 3,296 test files, use labels 0–3 as clean and 4–8 as affected. Sort each label by SHA-256 of `satvuln-b2:` followed by its path. Take 44, 24, 59, 1, 21, 34, 39, 19 and 15 files respectively. From the remainder select 64 per binary class by the same method with prefix `rf-b3-unseen:`.
- For each 512 × 243 column-major spectrum, take sorted bin index 179 per column in relative dB. Average each bin over each group in linear power and convert back to dB. Exclude the final three columns. Count a file once for a sustained floor change or a raised band in the same region in at least two thirds of groups. Do not combine outdoor and IQ results.

## Implementation references

The passive GPS screen uses the public civilian code assignments in [IS-GPS-200N, Table 3-Ia](https://www.gps.gov/sites/default/files/2025-07/IS-GPS-200N.pdf). See also the multiple-peak monitor discussion in the [DHS Resilient PNT Reference Architecture](https://www.dhs.gov/sites/default/files/2022-06/22_0609_st_resilient_pnt_ra.pdf). The screening thresholds are project heuristics. Independent, longer sessions with time-aligned labels are needed to measure event recall and false alarms per hour.

## Rerun

Use the pinned excerpts above and a local Highway 2 directory containing test.txt and the selected data files. No network client is required by the benchmark script. Its output includes both matched-window counts and whole-clip notices. Omit either input for a separate run.

```sh
git worktree add --detach ../satvuln-beta2 0794857093e28785872c939c7f846b9c1a09e19f
python3 tools/rf_benchmark.py --scanner ../satvuln-beta2 --iq samples.npz --highway ./fiot_highway2
python3 tools/rf_benchmark.py --iq samples.npz --highway ./fiot_highway2
```

The [RF dataset replay workflow](https://github.com/Vinaysati/satvuln-scanner/actions/workflows/rf-replay.yml) downloads pinned public measurements to a temporary runner and retains only JSON scores. It runs on manual dispatch or on pushes to main that update the replay script or workflow with `[rf-replay]` in the commit message.
