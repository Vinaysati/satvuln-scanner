"""Offline review of Spectrum Highway 2 measurements in their native scale."""

import math
import struct
from statistics import median

from .rf_capture import _floor_change
from .rf_review import band_review

_HEADER = b"\x93NUMPY\x01\x00v\x00{'descr': '<f8', 'fortran_order': True, 'shape': (512, 243), }"
_SIZE = 128 + 512 * 243 * 8


def power_series(path):
    """Read only fixed-size numeric columns. Never deserialize Python objects."""
    with path.open("rb") as stream:
        data = stream.read(_SIZE + 1)
    if len(data) != _SIZE or not data.startswith(_HEADER) or data[len(_HEADER):128].strip():
        raise ValueError("Expected a native 512 by 243 column-major float64 spectrum.")
    columns = list(struct.iter_unpack("<512d", data[128:]))
    if any(not -1000 < x < 1000 for column in columns for x in column):
        raise ValueError("Invalid spectral power.")
    floors = [sorted(column)[179] for column in columns]
    spectra = []
    for start in range(0, 240, 16):
        spectra.append([10 * math.log10(sum(10 ** (v / 10) for v in band) / 16)
                        for band in zip(*columns[start:start + 16])])
    return floors, spectra


def receiver_review(spectra):
    """Receiver-specific power and sideband checks. Never apply to generic IQ."""
    if len(spectra) != 15 or any(len(row) != 512 or any(not -1000 < x < 1000 for x in row)
                                 for row in spectra):
        raise ValueError("Expected 15 finite, native-scale blocks.")
    profile = list(map(median, zip(*spectra)))
    level = median(profile)
    tilt = median(profile[32:128]) - median(profile[-128:-32])

    def centered_power(start):
        series = [10 * math.log10(sum(10 ** (x / 10) for x in row[start:start+96]) / 96)
                  for row in spectra]
        mean = sum(series) / len(series)
        return [v - mean for v in series]

    left, right = centered_power(32), centered_power(384)
    norm = math.sqrt(sum(x*x for x in left) * sum(x*x for x in right))
    coherence = sum(x*y for x, y in zip(left, right)) / norm if norm > 1e-10 else 0
    # A weak persistent central peak can be hidden by unequal sidebands.
    # Require support relative to both the low-side reference and the
    # upper inner shoulder. Pooling in time rejects brief excursions.
    center = median(profile[252:260])
    low_margin = center - median(profile[32:128])
    upper_margin = center - median(profile[288:320])
    # Empirical limits for this receiver family and gain convention only.
    method = None
    if (level > -24 and tilt > 6.5) or (level > -20 and tilt > 5):
        method = "high-level-tilt"
    elif level > -20.5 and -4 < tilt < 0 and coherence > 0.2:
        method = "coupled-sidebands"
    elif level > -19 and -4 < tilt < 0 and low_margin >= 1.1 and upper_margin >= 0.25:
        method = "persistent-center"
    return dict(status="review" if method else "no-pattern", method=method,
                low_margin_db=round(low_margin, 3), upper_margin_db=round(upper_margin, 3),
                level_db=round(level, 3), tilt_db=round(tilt, 3), correlation=round(coherence, 3))


def review_measurement(path):
    floors, spectra = power_series(path)
    shift = any(_floor_change(floors[j:j+16])["status"] in ("rise", "drop") for j in range(0, 240, 16))
    band, receiver = band_review(spectra), receiver_review(spectra)
    methods = [m for m in ("floor-change" if shift else None, band["method"], receiver["method"]) if m]
    return dict(methods=methods, receiver=receiver, columns_used=240, columns_total=243)


def scan_measurement(path):
    """Return one low-confidence observation per recording, never a vulnerability."""
    from .models import Confidence, Finding, Severity

    result = review_measurement(path)
    if not result["methods"]:
        return [], _SIZE
    return [Finding(
        id="SAT-RF-SPECTRUM-REVIEW", title="Recorded spectrum needs review",
        category="RF observations", severity=Severity.INFO, confidence=Confidence.LOW,
        module="rf_config_audit", target=str(path), location="First 240 of 243 columns",
        description="A passive spectral check raised a notice. Receiver gain and filter response can affect this result.",
        evidence=", ".join(result["methods"]), metadata=result,
        remediation="Check the recording scale, calibration and independent receiver observations.",
        sparta_id="N/A", sparta_tactic="Measurement only")], _SIZE
