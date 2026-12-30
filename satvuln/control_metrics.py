"""Score local reports against a common, independently labelled control set."""
from pathlib import Path

from .scanners.assurance import CHECKS
from .scanners.mission_archive import parse

NAMES = {f"{segment}.{check.__name__}" for segment, (_, group) in CHECKS.items() for check in group}
LIMIT = 12 * 1024 * 1024


def read(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Comparison files must be at most 12 MiB.")
    data = parse(raw)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object.")
    return data


def decisions(data):
    if "metadata" not in data:
        return data
    meta = data["metadata"]
    if not isinstance(meta, dict) or meta.get("files_seen") != 1 or not isinstance(meta.get("mission_checks"), list):
        raise ValueError("Use one mission archive per report.")
    result = {}
    for row in meta["mission_checks"]:
        if not isinstance(row, dict) or row.get("file") != 1:
            raise ValueError("Invalid control record.")
        key = f"{row.get('segment')}.{row.get('control')}"
        if key in result:
            raise ValueError("Duplicate control in report.")
        result[key] = row.get("status")
    return result


def score(labels, predicted):
    if not labels or not labels.keys() <= NAMES or any(v not in ("GAP", "MATCH") for v in labels.values()):
        raise ValueError("Supply reviewed labels for the controls in scope.")
    if predicted.keys() - labels.keys() or any(
            v not in ("MATCH", "GAP", "UNASSESSED") for v in predicted.values()):
        raise ValueError("Unexpected control or outcome.")
    totals = dict(tp=0, tn=0, fp=0, fn=0, unassessed_gap=0, unassessed_match=0)
    for name, expected in labels.items():
        actual = predicted.get(name, "UNASSESSED")
        if actual == "UNASSESSED":
            totals["unassessed_" + expected.lower()] += 1
        elif actual == "GAP":
            totals["tp" if expected == "GAP" else "fp"] += 1
        else:
            totals["tn" if expected == "MATCH" else "fn"] += 1

    def ratio(hit, total):
        return round(hit / total, 6) if total else None

    tp, tn, fp, fn = (totals[k] for k in ("tp", "tn", "fp", "fn"))
    covered = tp + tn + fp + fn
    return dict(totals, controls=len(labels), coverage=ratio(covered, len(labels)),
                correct_share=ratio(tp + tn, len(labels)), precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn + totals["unassessed_gap"]),
                assessed_accuracy=ratio(tp + tn, covered), assessed_fpr=ratio(fp, fp + tn))


def compare(labels_path, reports):
    labels = read(labels_path)
    return [dict(report=Path(path).name, **score(labels, decisions(read(path)))) for path in reports]
