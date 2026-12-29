"""Score one original crop per FIOT indoor test ID. Requires NumPy."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

if __package__:
    from .rf_benchmark import metrics
else:
    from rf_benchmark import metrics

PROJECT = Path(__file__).resolve().parents[1]

PINS = {"train": "36c737e33ffd1a50ebed5f16d02c2270c8620efd",
        "test": "4b8d0a600bc7549adaf09d16ce3d00b42d8ae5d4"}


def split(root, part):
    data = (root / (part + "_FIOT.txt")).read_bytes()
    if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != PINS[part]:
        raise ValueError("Use the pinned FIOT split with original line endings.")
    labels = {}
    for line in data.decode().splitlines():
        path, label, _, _ = line.split()
        match = re.fullmatch(r"data_FIOT/(\d{5})_([0-5])[.]npy", path)
        if not match or int(label) not in range(9):
            raise ValueError("Invalid FIOT record.")
        if match[2] == "0":
            if match[1] in labels:
                raise ValueError("Duplicate recording.")
            labels[match[1]] = int(label)
    return labels


def compare(test, previous, predictions):
    """Reject changed coverage, new false alarms and lost detections by ID."""
    if previous.keys() != test.keys() or predictions.keys() != test.keys():
        raise ValueError("Expected matching FIOT recording IDs.")
    recovered = 0
    for name, label in test.items():
        old, new = previous[name], predictions[name]
        if type(old) is not bool or type(new) is not bool:
            raise ValueError("Expected boolean FIOT predictions.")
        if old == new:
            continue
        if not label or not new:
            raise ValueError("New false alarm or lost detection.")
        recovered += 1
    return recovered


def replay(root, extracted, *, scanner=PROJECT, save=None, baseline=None, supervised=False):
    import numpy as np

    sys.path.insert(0, str(scanner.resolve(strict=True)))
    from satvuln import __version__, rf_rgb
    if Path(rf_rgb.__file__).resolve() != (scanner / "satvuln/rf_rgb.py").resolve():
        raise ValueError("Use a separate process for each scanner checkout.")

    train, test = split(root, "train"), split(root, "test")
    if len(train) != 878 or len(test) != 243 or train.keys() & test.keys():
        raise ValueError("Split coverage or disjointness check failed.")
    paths = {}
    for file in extracted.rglob("*_0.npy"):
        name = file.name.split("_")[0]
        if name in paths or file.is_symlink() or file.stat().st_size > 2_000_000:
            raise ValueError("Unexpected FIOT input.")
        paths[name] = file

    def read(name):
        return np.load(paths[name], allow_pickle=False, mmap_mode="r")

    clean = sorted((name for name, y in train.items() if y == 0),
                   key=lambda name: hashlib.sha256(("satvuln-fiot:" + name).encode()).digest())
    if len(clean) != 323:
        raise ValueError("Missing training controls.")
    reference = [read(i) for i in clean[:-128]]
    controls = [read(i) for i in clean[-128:]]
    if supervised:
        affected = sorted((i for i in train if train[i] != 0),
                          key=lambda i: hashlib.sha256(("satvuln-fiot:" + i).encode()).digest())
        model = rf_rgb.fit_supervised(reference, controls, (read(i) for i in affected))
    else:
        model = rf_rgb.calibrate(reference, controls)
    predictions = {name: model.review(read(name))["status"] == "review" for name in sorted(test)}
    rows = [(test[i] != 0, pred) for i, pred in predictions.items()]
    counts = {}
    for label in range(9):
        members = [predictions[i] for i in test if test[i] == label]
        counts[label] = dict(samples=len(members), notices=sum(members))
    report = dict(version=__version__, mode="FIOT indoor RGB", reference=195,
                  calibration=128, threshold=model.baseline.limit if supervised else model.limit,
                  crop=0, classes=counts, **metrics(rows))
    if supervised:
        report.update(affected_training=len(affected), vote_limit=model.vote_limit,
                      lag_limit=model.lag_reference.limit)
    if baseline is not None:
        previous = json.loads(baseline.read_text(encoding="utf-8"))
        report["recovered"] = compare(test, previous, predictions)
    if save is not None:
        save.write_text(json.dumps(predictions), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("extracted", type=Path)
    parser.add_argument("--scanner", type=Path, default=PROJECT, help="Trusted SatVuln checkout")
    parser.add_argument("--save-decisions", type=Path, help="Save local per-ID booleans")
    parser.add_argument("--compare-decisions", type=Path, help="Fail if a correct decision regresses")
    parser.add_argument("--supervised", action="store_true", help="Also use affected training IDs")
    args = parser.parse_args()
    result = replay(args.index, args.extracted, scanner=args.scanner, save=args.save_decisions,
                    baseline=args.compare_decisions, supervised=args.supervised)
    print(json.dumps(result, indent=2))
