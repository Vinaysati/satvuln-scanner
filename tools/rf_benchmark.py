"""Replay archived GNSS measurements. See docs/RF_BENCHMARK.md for sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

IQ_HASH = "5fa6e3aa26878ff28581ecae0364fb572fab683cb6d352599a0f115eb7ae58a4"
TEST_BLOB = "3951f4d75d7ee94ef61b90bcfe40b2099f69736f"


def metrics(rows):
    c = Counter(rows)
    tp, fn = c[True, True], c[True, False]
    fp, tn = c[False, True], c[False, False]
    return dict(tp=tp, fn=fn, fp=fp, tn=tn, accuracy=round((tp + tn) / len(rows), 6),
                recall=round(tp / (tp + fn), 6) if tp + fn else None,
                fpr=round(fp / (fp + tn), 6) if fp + tn else None)


def iq_cases(archive, rf):
    if archive.stat().st_size != 3580361 or hashlib.sha256(archive.read_bytes()).hexdigest() != IQ_HASH:
        raise ValueError("Expected the exact public samples.npz excerpt archive.")
    # Pinned NPY v1 files have 128-byte headers and interleaved signed LE pairs.
    results, whole = {}, {}
    with zipfile.ZipFile(archive) as z, tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "recording.iq"

        def analyze(raw, fmt, baseline=None):
            path.write_bytes(raw)
            return rf.capture_and_analyze(source="file", iq_file=str(path), iq_format=fmt,
                                          rf_freq_mhz=1575.42, sample_rate_hz=10_000_000,
                                          baseline_psd_dbfs=baseline)

        reference = analyze(z.read("calibration.npy")[128:128 + 16384], "cs8")["psd_dbfs"]
        for name in ("clean", "jam_triangular", "jam_tick", "jam_narrow",
                     "spoof_before", "spoof_during", "calibration"):
            raw = z.read(name + ".npy")[128:]
            tuni = name.startswith("spoof_")
            group = "SS33" if tuni else "control" if name == "calibration" else "LINKS"
            positive = name.startswith("jam_") or name == "spoof_during"
            fmt, size = ("cs16", 32768) if tuni else ("cs8", 16384)
            report = analyze(raw, fmt)
            whole[name] = dict(analyzed=report["samples_analyzed"], gps=report.get("gps_l1"),
                               notices=[a["title"] for a in report["anomalies"]])
            for start in range(size if group == "control" else 0, len(raw) - size + 1, size):
                for mode in (["default"] if tuni else ["default", "reference"]):
                    base = reference if mode == "reference" else None
                    report = analyze(raw[start:start + size], fmt, base)
                    if report["samples_analyzed"] != 8192:
                        raise ValueError("Incomplete IQ benchmark window.")
                    results.setdefault(group + "_" + mode, []).append((positive, bool(report["anomalies"])))
    return {"windows": {k: metrics(v) for k, v in results.items()}, "whole_clips": whole}


def selections(index, *, include_reserved=False):
    if index.stat().st_size != 59328:
        raise ValueError("Unexpected split size.")
    data = index.read_bytes()
    if hashlib.sha1(b"blob 59328\0" + data).hexdigest() != TEST_BLOB:
        raise ValueError("Use the pinned Highway 2 test split with LF line endings.")
    rows = [(name, int(y)) for name, y in (r.split() for r in data.decode().splitlines())]

    def take(pool, prefix, count):
        return sorted(pool, key=lambda x: hashlib.sha256((prefix + x[0]).encode()).digest())[:count]

    original = []
    for label, count in enumerate([44, 24, 59, 1, 21, 34, 39, 19, 15]):
        original.extend(take((r for r in rows if r[1] == label), "satvuln-b2:", count))
    remaining = set(rows) - set(original)
    extra = []
    for positive in (True, False):
        extra.extend(take((r for r in remaining if (r[1] >= 4) == positive), "rf-b3-unseen:", 64))
    groups = {"original": original, "additional": extra}
    if include_reserved:
        # File-disjoint from the two development groups, same campaign.
        unused = remaining - set(extra)
        positives = sorted(r for r in unused if r[1] >= 4)
        negatives = take((r for r in unused if r[1] < 4), "rf-b6-reserved:", len(positives))
        groups["reserved"] = positives + negatives
    return groups


def power_series(path):
    if path.stat().st_size != 995456:
        raise ValueError("Unexpected spectrum size.")
    raw = path.read_bytes()
    if not raw.startswith(b"\x93NUMPY\x01\x00v\x00{'descr': '<f8', 'fortran_order': True, 'shape': (512, 243)"):
        raise ValueError("Expected a 512 by 243 column-major float64 spectrogram.")
    columns = list(struct.iter_unpack("<512d", raw[128:]))
    floors = [sorted(c)[int(.35 * 512)] for c in columns]
    spectra = []
    for start in range(0, 240, 16):
        # Average power in linear units before converting back to dB.
        spectra.append([10 * math.log10(sum(10 ** (v / 10) for v in band) / 16)
                        for band in zip(*columns[start:start + 16])])
    return floors, spectra


def highway_cases(root, rf, band_review, receiver_review=None, *, reserved=False):
    results = {}
    for group, rows in selections(root / "test.txt", include_reserved=reserved).items():
        scores = []
        classes = {}
        for name, label in rows:
            floors, spectra = power_series(root / name)
            shift = any(rf._floor_change(floors[j:j + 16])["status"] in ("rise", "drop")
                        for j in range(0, 240, 16))
            raised = band_review is not None and band_review(spectra)["status"] == "review"
            receiver = receiver_review is not None and receiver_review(spectra)["status"] == "review"
            prediction = shift or raised or receiver
            scores.append((label >= 4, prediction))
            tally = classes.setdefault(str(label), {"samples": 0, "notices": 0})
            tally["samples"] += 1
            tally["notices"] += int(prediction)
        results[group] = dict(metrics(scores), classes=classes)
    return results


def check_replay(before, after):
    """Reject coverage loss and extra misses or false alarms on a fixed split."""
    def groups(data):
        checks = {}
        if "iq" in data:
            checks.update(data["iq"]["windows"])
        checks.update(data.get("highway", {}))
        return checks

    base, updated = groups(before), groups(after)
    if not base or base.keys() != updated.keys():
        raise ValueError("Replay groups differ")
    for key, old in base.items():
        new = updated[key]
        for hit, error in (("tp", "fn"), ("tn", "fp")):
            if new[hit] + new[error] != old[hit] + old[error] or new[error] > old[error]:
                raise ValueError(f"{key} coverage or {error} regression")
        for label, row in old.get("classes", {}).items():
            current = new["classes"][label]
            delta = current["notices"] - row["notices"]
            if current["samples"] != row["samples"] or (delta < 0 if int(label) >= 4 else delta > 0):
                raise ValueError(f"{key} class {label} regression")
    if "iq" in before:
        for name, clip in before["iq"]["whole_clips"].items():
            current = after["iq"]["whole_clips"][name]
            expected = name.startswith("jam_") or name == "spoof_during"
            if current["analyzed"] < clip["analyzed"] or (
                    bool(clip["notices"]) == expected and bool(current["notices"]) != expected):
                raise ValueError(f"{name} clip coverage or notice regression")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scanner", type=Path, default=Path(__file__).resolve().parents[1],
                   help="Trusted SatVuln checkout to run")
    p.add_argument("--iq", type=Path, help="Local samples.npz")
    p.add_argument("--highway", type=Path, help="Local Highway 2 directory")
    p.add_argument("--reserved", action="store_true", help="Also score the separate Highway 2 beta 6 draw")
    p.add_argument("--compare", type=Path, help="Fail on regressions against a matching benchmark JSON")
    args = p.parse_args()
    if not (args.iq or args.highway):
        p.error("Choose --iq or --highway or both.")
    sys.path.insert(0, str(args.scanner.resolve(strict=True)))
    from satvuln import __version__, rf_capture
    if Path(rf_capture.__file__).resolve() != (args.scanner / "satvuln/rf_capture.py").resolve():
        p.error("RF module does not belong to the selected checkout.")
    output = {"version": __version__}
    if args.iq:
        output["iq"] = iq_cases(args.iq, rf_capture)
    if args.highway:
        band_review = None
        if (args.scanner / "satvuln/rf_review.py").is_file():
            from satvuln.rf_review import band_review
        receiver_review = None
        if (args.scanner / "satvuln/spectrogram.py").is_file():
            from satvuln.spectrogram import receiver_review
        output["highway"] = highway_cases(args.highway, rf_capture, band_review, receiver_review,
                                           reserved=args.reserved)
    print(json.dumps(output, indent=2))
    if args.compare:
        check_replay(json.loads(args.compare.read_text(encoding="utf-8")), output)


if __name__ == "__main__":
    main()
