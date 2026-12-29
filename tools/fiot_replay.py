"""Score one original crop per FIOT indoor test ID. Requires NumPy."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from rf_benchmark import metrics

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from satvuln import __version__, rf_rgb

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


def replay(root, extracted):
    import numpy as np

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
    model = rf_rgb.calibrate([read(i) for i in clean[:-128]], [read(i) for i in clean[-128:]])
    predictions = {name: model.review(read(name))["status"] == "review" for name in sorted(test)}
    rows = [(test[i] != 0, pred) for i, pred in predictions.items()]
    counts = {}
    for label in range(9):
        members = [predictions[i] for i in test if test[i] == label]
        counts[label] = dict(samples=len(members), notices=sum(members))
    return dict(version=__version__, mode="FIOT indoor RGB", reference=195,
                calibration=128, threshold=model.limit, crop=0, classes=counts, **metrics(rows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("extracted", type=Path)
    args = parser.parse_args()
    print(json.dumps(replay(args.index, args.extracted), indent=2))
