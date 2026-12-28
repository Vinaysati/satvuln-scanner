"""Passive, file-only GPS L1 C/A multi-peak check. No tracking or navigation output."""

from __future__ import annotations

import cmath
import math
from functools import lru_cache

from .rf_capture import _fft_radix2

# Public civilian ranging codes from IS-GPS-200N, section 3.2.1.3 and Table 3-Ia.
_TAPS = (
    (2, 6), (3, 7), (4, 8), (5, 9), (1, 9), (2, 10), (1, 8), (2, 9),
    (3, 10), (2, 3), (3, 4), (5, 6), (6, 7), (7, 8), (8, 9), (9, 10),
    (1, 4), (2, 5), (3, 6), (4, 7), (5, 8), (6, 9), (1, 3), (4, 6),
    (5, 7), (6, 8), (7, 9), (8, 10), (1, 6), (2, 7), (3, 8), (4, 9),
)
_BINS = 2048
_EPOCHS = 10
_PEAK_RATIO = 5.0


def _chips(pair):
    a = b = 1023
    chips = []
    for _ in range(1023):
        bit = ((a >> 9) ^ (b >> (pair[0] - 1)) ^ (b >> (pair[1] - 1))) & 1
        chips.append(1 - 2 * bit)
        a = ((a << 1) & 1023) | (((a >> 2) ^ (a >> 9)) & 1)
        b = ((b << 1) & 1023) | (
            ((b >> 1) ^ (b >> 2) ^ (b >> 5) ^ (b >> 7) ^ (b >> 8) ^ (b >> 9)) & 1
        )
    return chips


@lru_cache(maxsize=32)
def _template(pair):
    chips = _chips(pair)
    return _fft_radix2([chips[j * 1023 // _BINS] for j in range(_BINS)])


def _peak_count(power):
    """Count up to two peaks, excluding the main lobe even at phase wrap."""
    threshold = _PEAK_RATIO * sum(power) / len(power)
    top = max(power)
    if top <= 0 or top < threshold:
        return 0
    index = power.index(top)
    return 2 if any(p >= threshold and 5 < abs(i - index) < len(power) - 5
                    for i, p in enumerate(power)) else 1


def _epoch_spectra(samples, length):
    # Integrate into a fixed number of bins per ms, then remove the DC offset.
    half_bin = [cmath.exp(-1j * math.pi * j / _BINS) for j in range(_BINS)]
    spectra = [[], []]
    for start in range(0, _EPOCHS * length, length):
        epoch = []
        for j in range(_BINS):
            left, right = j * length // _BINS, (j + 1) * length // _BINS
            epoch.append(sum(samples[start + left:start + right]) / (right - left))
        mean = sum(epoch) / _BINS
        centered = [v - mean for v in epoch]
        for i, values in enumerate((centered, [v * w for v, w in zip(centered, half_bin)])):
            bins = [v.conjugate() for v in _fft_radix2(values)]
            spectra[i].append(bins + bins)
    return spectra


def screen(samples, rate):
    """Look for multiple separated peaks at a common Doppler on several codes."""
    result = dict(status="insufficient", samples=0, acquired=0, multiple=0)
    if rate % 1000 or rate < _BINS * 1000 or rate > 50_000_000:
        return dict(result, status="unsupported-rate")
    length = int(rate // 1000)
    if len(samples) < _EPOCHS * length:
        return result
    result["samples"] = _EPOCHS * length
    spectra = _epoch_spectra(samples, length)
    # Two mixing banks give half-bin steps. Accumulate power, not phase, over 10 ms.
    for pair in _TAPS:
        code = _template(pair)
        count = 0
        for step in range(-10, 11):
            offset = (step // 2) % _BINS
            power = [0.0] * _BINS
            for bins in spectra[step % 2]:
                corr = _fft_radix2([a * b for a, b in zip(code, bins[offset:offset + _BINS])])
                power = [p + abs(v) ** 2 for p, v in zip(power, corr)]
            count = max(count, _peak_count(power))
            if count == 2:
                break
        result["acquired"] += int(count > 0)
        result["multiple"] += int(count == 2)
    result["status"] = ("review" if result["multiple"] >= 3 else
                        "inconclusive" if result["acquired"] < 3 else "no-pattern")
    return result
