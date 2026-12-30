# RF comparison · 30 December 2026

## Beta 8 to beta 9 regression check

The [FIOT replay](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52789096086) used supervised mode on both releases. The [Highway 2 replay](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52789096056) used identical selections for each version. The IQ comparison ran locally on the same excerpts. All counts were unchanged.

| Input | Accuracy in each version | Recall | Missed | False alarms |
| --- | ---: | ---: | ---: | ---: |
| FIOT indoor, 243 recordings | 93.42% | 90.12% | 16/162 | 0/81 |
| Highway 2 development, 384 files | 94.79% | 90.63% | 18/192 | 2/192 |
| Highway 2 reserved, 160 files | 92.50% | 86.25% | 11/80 | 1/80 |
| LINKS, 96 windows | 100% | 100% | 0/72 | 0/24 |
| Tampere SS-33, 24 windows | 100% | 100% | 0/12 | 0/12 |

Both versions left 121 additional clean windows clear. The windows reuse a small set of recordings. These results show repeatability on previously evaluated inputs. They do not estimate accuracy on other receivers or measure satellite vulnerability detection.

## Beta 7 · FIOT indoor replay

The optional supervised RGB mode recovered **56 of 72 previously missed recordings**. On the [same 243 test IDs](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52583086844), both versions left all 81 clean examples clear. Each recording counts once.

| Measure | Beta 6 | Beta 7 supervised |
| --- | ---: | ---: |
| Accuracy | 70.37% | 93.42% |
| Recall | 55.56% | 90.12% |
| Affected recordings flagged | 90/162 | 146/162 |
| Misses | 72 | 16 |
| False alarms | 0/81 | 0/81 |

| FIOT label | Previously detected | Now detected | Remaining misses |
| --- | ---: | ---: | ---: |
| Noise | 9/38 | 32/38 | 6 |
| Chirp | 16/16 | 16/16 | 0 |
| Frequency hopper | 4/17 | 11/17 | 6 |
| Modulated | 13/15 | 13/15 | 2 |
| Multitone | 14/15 | 15/15 | 0 |
| Pulsed | 12/39 | 37/39 | 2 |
| Continuous wave | 20/20 | 20/20 | 0 |
| Tone | 2/2 | 2/2 | 0 |

### How the comparison works

Each version starts with the original RGB distance check. In supervised mode, a recording with no initial notice gets a second assessment. The model measures changes over time at three frequency resolutions, modulation energy and short-range spectral and temporal differences. A strong vote adds a review notice. A lower vote above 80% also needs a lag score above 1.25 times the clean calibration maximum. Neither path can cancel a previous notice. The tree vote does not estimate attack probability.

The 256-tree Extra Trees classifier uses 195 clean and 555 affected **training** IDs. The remaining 128 clean training IDs set the reference ceiling and check the vote limit. A strong vote must exceed both 90% and the maximum clean calibration vote plus 10 percentage points. [Training comparisons](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52582509331) included five-fold validation. The official test IDs were excluded from fitting and calibration. Only crop 0 is used throughout. Test labels and filenames never enter the classifier.

This is a repeat evaluation on the known FIOT split. Beta 6 error categories guided development. Results may change with the palette, hardware, environment or mix of interference classes. The zero observed false alarm count covers 81 clean test recordings. It does not guarantee zero future false alarms. The FIOT dataset has [non-commercial licensing terms](https://github.com/FelixOtt94/FIOT_LC_laboratory#license). This repository distributes neither recordings nor fitted parameters.

### Other regression checks

| Input | Accuracy, both versions | Misses, both | False alarms, both |
| --- | ---: | ---: | ---: |
| Highway 2 development, 384 files | 94.79% | 18 | 2/192 |
| Highway 2 additional draw, 160 files | 92.50% | 11 | 1/80 |
| LINKS, 96 short IQ windows | 100% | 0 | 0/24 |
| Tampere SS-33, 24 short IQ windows | 100% | 0 | 0/12 |

The [paired Highway 2 replay](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52582628936) uses the native numeric profile. Both local IQ runs also left all 121 extra clean windows clear. Adjacent windows from a handful of source recordings are correlated. The IQ and numeric profiles do not use the FIOT classifier.

### Reproduce the FIOT comparison

Use Python 3.12, the [pinned FIOT archive and split files](https://github.com/FelixOtt94/FIOT_LC_laboratory/tree/2ae2c4d092db5a86de3ecdc058d8c3f2cbf97c26/GNSS_dataset) under `GNSS_dataset` and the following commands from the repository root. The optional supervised mode trains locally on every run. Omit `--supervised` for the original reference-only method. Both modes are offline Python tools.

```sh
python3 -m pip install numpy==2.2.6 scikit-learn==1.6.1
git worktree add --detach ../satvuln-beta6 ff7418f8e4dee9a2e1a9e99fd9c09a12357fbaab
7z x -o./fiot GNSS_dataset/data_FIOT/data.7z '-ir!*_0.npy'
python3 tools/fiot_replay.py GNSS_dataset ./fiot --scanner ../satvuln-beta6 --save-decisions before.json
python3 tools/fiot_replay.py GNSS_dataset ./fiot --supervised --compare-decisions before.json
```

The comparison fails if any previously correct decision regresses, including a newly flagged clean recording. [Machine-readable results](rf-beta7.json) include the confusion matrices and per-class counts.

## Beta 6 · Offline interference screening

A positive prediction means that a recording raised at least one review notice. The measurements below concern RF interference labels. They do not confirm an attack or a satellite vulnerability.

### Outdoor replay with the same detector on two sets

[Paired run](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52580538247) comparing [beta 5](https://github.com/Vinaysati/satvuln-scanner/commit/6793d16c8031c9fb3fa61cf1fe7e6d2c5390083a) with [beta 6](https://github.com/Vinaysati/satvuln-scanner/commit/a52596858a148fbef0f210e6a580eaab8803e23a). Every selected file contributes once per version. The spectrum profile takes only numeric blocks as input.

| Highway 2 set | TP | FN | FP | TN | Accuracy | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development · 384 files | 165 → 174 | 27 → 18 | 2 → 2 | 190 → 190 | 92.45% → 94.79% | 85.94% → 90.63% |
| New draw · 160 files | 67 → 69 | 13 → 11 | 1 → 1 | 79 → 79 | 91.25% → 92.50% | 83.75% → 86.25% |

- **Development.** The same 256 + 128 files informed tuning. Class 8 improved from 15/23 to 23/23. One more class 6 recording was flagged. Twelve class 4 and six class 6 files still had no notice. The false positive rate stayed at 2/192 (1.04%).
- **New draw.** We froze the rule before scoring all 80 remaining positive files and 80 clean files drawn by a fixed hash from the unused test IDs. Class 8 improved from 4/9 to 6/9. Four class 4, four class 6 and three class 8 files were missed. The false positive rate stayed at 1/80 (1.25%). These IDs are disjoint from development, but the campaign and recording setup are shared. Both draws are balanced by design.
- **Scope.** The additional low-confidence rule checks persistent center power relative to a low-side reference and an upper shoulder. It runs only in the existing native Highway 2 profile. Gain, filtering and normal in-band energy can imitate the pattern. The observed false positive counts cannot guarantee future performance. No IQ processing changed.

Use the same pinned Highway 2 source as below. The manual RF replay workflow runs both the IQ and outdoor checks. For just the outdoor comparison run these commands in the beta 6 checkout.

```sh
git worktree add --detach ../satvuln-beta5 6793d16c8031c9fb3fa61cf1fe7e6d2c5390083a
python3 tools/rf_benchmark.py --reserved --scanner ../satvuln-beta5 --highway ./fiot_highway2 > before.json
python3 tools/rf_benchmark.py --reserved --compare before.json --highway ./fiot_highway2 > after.json
```

### Separate campaign · FIOT indoor test

On the [FIOT laboratory recordings](https://github.com/FelixOtt94/FIOT_LC_laboratory/tree/2ae2c4d092db5a86de3ecdc058d8c3f2cbf97c26), the [independent test run](https://github.com/Vinaysati/satvuln-scanner/actions/runs/52580799848) produced **70.37% accuracy** (171/243) and **55.56% recall** (90/162). There were **72 misses** and **0 false alarms among 81 clean records**. The small clean sample leaves uncertainty about false alarms in future use.

| Interference label | Detected | Missed |
| --- | ---: | ---: |
| Noise | 9/38 | 29 |
| Chirp | 16/16 | 0 |
| Frequency hopper | 4/17 | 13 |
| Modulated | 13/15 | 2 |
| Multitone | 14/15 | 1 |
| Pulsed | 12/39 | 27 |
| Continuous wave | 20/20 | 0 |
| Tone | 2/2 | 0 |

**What was tested.** These are controlled measurements from a different campaign. The distributed FIOT arrays contain 512 × 243 RGB pixels, so the numeric Highway 2 dB rule cannot be evaluated directly. Beta 6 includes an optional offline RGB comparison in `satvuln.rf_rgb`. It compares frequency and time profiles and local patch extremes to a same-format reference. Beta 5 has no corresponding RGB score. The indoor run evaluates this new mode only. It gives no estimate of how the unmodified Highway 2 rule would transfer to a different receiver.

**Separation.** From the official training list, 195 clean IDs set the median and robust spread. The maximum score on 128 other clean training IDs sets the alert threshold. No affected training examples were used. The official 243 test IDs are separate. Each contributes only crop 0, with class 0 counted as clean and classes 1–8 counted as affected. The decisions use no label or file ID. No thresholds were changed after scoring. Labels in the two campaigns have different meanings. Do not pool the results.

**Reproduce.** Use the [independent replay workflow](../.github/workflows/rf-independent.yml) or extract the pinned archive's crop 0 files and run the commands below. The dashboard's numeric input route does not accept these RGB files.

```sh
python3 -m pip install numpy==2.2.6
7z x -o./fiot GNSS_dataset/data_FIOT/data.7z '-ir!*_0.npy'
python3 tools/fiot_replay.py GNSS_dataset ./fiot
```

The FIOT indoor dataset is credited to the authors of the [Indoor Spectrum & LC Laboratory Dataset](https://github.com/FelixOtt94/FIOT_LC_laboratory#references) and is published under [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). No recordings or calibrated reference vectors are distributed here. Check permissions before commercial use. The [machine-readable scores](rf-beta6.json) preserve the run outputs.

## Beta 5 against [beta 4](https://github.com/Vinaysati/satvuln-scanner/commit/11c050d1a47c16226c0b5a158836462d68132a29)

**Development replay only.** The receiver profile was adjusted after inspecting both outdoor splits, including false alarms from a rejected candidate. The short-window screen was developed using the same IQ excerpts. The table measures whether any operator notice appeared, including INFO. It cannot estimate independent field performance or spoofing identification accuracy.

| Input | True positives | Misses | False alarms | Accuracy | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LINKS · 96 windows | 72 → 72 | 0 → 0 | 0 → 0 of 24 | 100% → 100% | 100% → 100% |
| Tampere SS-33 · 24 windows | 0 → 12 | 12 → 0 | 0 → 0 of 12 | 50% → 100% | 0% → 100% |
| Highway 2 · 256 files | 79 → 110 | 49 → 18 | 2 → 2 of 128 | 80.08% → 92.19% | 61.72% → 85.94% |
| Highway 2 · 128 additional files | 41 → 55 | 23 → 9 | 0 → 0 of 64 | 82.03% → 92.97% | 64.06% → 85.94% |

The outdoor replay flagged 29/29 files in class 7 and 15/23 in class 8, previously 0/52. All eight outstanding class 8 misses remain in the denominator. Across the two sets, 27 misses remain including 12 in class 4 and 7 in class 6. The clean set retains the same two false alarms. An independent, receiver-disjoint campaign is still needed.

- **Short IQ.** An INFO notice measures imbalance across mirrored frequency regions in full 8,192-sample blocks on centered L1 recordings. Filter response and adjacent emissions can cause this pattern. All 121 extra control windows stayed clear. The 0.8192 ms windows still have insufficient GPS context. The separate GPS multi-peak test needs 10 ms and its results were unchanged. The Tampere windows came from just one before/during pair.
- **Outdoor spectra.** The opt-in Highway 2 profile uses median level, sideband tilt and covariance normalized to correlation. It depends on the campaign's native scale, ordering and gain. Keep other receivers on the standard IQ path. The benchmark combines this profile with the previous floor and band decisions. The input names, class labels and file IDs are never passed to the profile.
- **Usage.** Copy a compatible native numeric measurement to a name ending in `.highway2.npy` and run `python3 -m satvuln rf recording.highway2.npy` or select it in a local Link scan. Only the first 240 of 243 columns form full 16-column groups. Short IQ screening runs in RF lab file mode with the GPS L1 preset and default 512-point FFT. Inspect the recording settings before interpreting a notice.

### Repeat the paired replay

Use the pins and data preparation below. Only the scanner code differs between invocations.

```sh
git worktree add --detach ../satvuln-beta4 11c050d1a47c16226c0b5a158836462d68132a29
python3 tools/rf_benchmark.py --scanner ../satvuln-beta4 --iq samples.npz --highway ./fiot_highway2 > before.json
python3 tools/rf_benchmark.py --compare before.json --iq samples.npz --highway ./fiot_highway2 > after.json
```

## Beta 4 against [beta 3](https://github.com/Vinaysati/satvuln-scanner/commit/d45332898010884d23230bab2f6c95cfb11828a5)

The same labels and decision units were used for both versions. A notice of any severity counts as a positive prediction. Scores measure offline signal screening. They do not establish cause, spacecraft vulnerabilities or product-wide accuracy.

| Input | True positives | Misses | False alarms | Accuracy | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LINKS · 96 windows | 72 → 72 | 0 → 0 | 0 → 0 of 24 | 100% → 100% | 100% → 100% |
| Tampere SS-33 · 24 short windows | 0 → 0 | 12 → 12 | 0 → 0 of 12 | 50% → 50% | 0% → 0% |
| Highway 2 · 256 files | 76 → 79 | 52 → 49 | 2 → 2 of 128 | 78.91% → 80.08% | 59.38% → 61.72% |
| Highway 2 · 128 additional files | 39 → 41 | 25 → 23 | 0 → 0 of 64 | 80.47% → 82.03% | 60.94% → 64.06% |

Across both outdoor splits, 120 of 192 affected files raised a notice, up from 115. Both versions flagged 2 of 192 clean files. All 52 affected files in classes 7 and 8 were missed again. The original split informed development. The additional split has distinct files from the same campaign and has been evaluated before. Neither establishes performance at a new site.

The secondary band check looks for a plateau in the temporal median of gain-centered spectra using a finer frequency grid and two shoulders. It requires at least eight complete blocks. The existing block vote remains active. Local outdoor replay used the stored floor series and block powers for all 384 selected measurements, cross-checked against the pinned split and saved source IDs. The GitHub replay rebuilds those inputs from the public spectrograms. The benchmark exercises only the spectral components on Highway 2.

The IQ replay used the pinned archive. The 121 additional clean windows produced zero notices in both modes. GPS screening needs 10 ms, so the 0.8192 ms SS-33 windows remain insufficient and count as misses when affected. Both versions flagged the whole 10 ms affected excerpt and left the paired pre-event excerpt clear. These two excerpts are too few for an accuracy estimate.

### Replay beta 3 and beta 4

Run from the beta 4 checkout with the local datasets described below. Use separate processes so each imports the intended scanner. The comparison checks missed cases, false alarms, class counts and whole-clip coverage.

```sh
git worktree add --detach ../satvuln-beta3 d45332898010884d23230bab2f6c95cfb11828a5
python3 tools/rf_benchmark.py --scanner ../satvuln-beta3 --iq samples.npz --highway ./fiot_highway2 > before.json
python3 tools/rf_benchmark.py --compare before.json --iq samples.npz --highway ./fiot_highway2 > after.json
```

## Historical comparison · 28 December 2026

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

## Historical rerun (use the beta 3 checkout)

Use the pinned excerpts above and a local Highway 2 directory containing test.txt and the selected data files. No network client is required by the benchmark script. Its output includes both matched-window counts and whole-clip notices. Omit either input for a separate run.

```sh
git worktree add --detach ../satvuln-beta2 0794857093e28785872c939c7f846b9c1a09e19f
python3 tools/rf_benchmark.py --scanner ../satvuln-beta2 --iq samples.npz --highway ./fiot_highway2
python3 tools/rf_benchmark.py --iq samples.npz --highway ./fiot_highway2
```

The [RF dataset replay workflow](https://github.com/Vinaysati/satvuln-scanner/actions/workflows/rf-replay.yml) downloads pinned public measurements to a temporary runner and retains only JSON scores. It runs on manual dispatch or on pushes to main that update the replay script or workflow with `[rf-replay]` in the commit message.
