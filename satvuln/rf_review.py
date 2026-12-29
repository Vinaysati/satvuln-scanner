"""Bounded, offline IQ review. All thresholds are screening heuristics."""

from __future__ import annotations

from collections import Counter
from math import ceil, isfinite, log, log10, sqrt
from statistics import median

from . import gps_l1
from .rf_capture import _fft_radix2, compute_psd_spectrum, decode_iq_bytes

PAGE_SAMPLES = 1 << 20


def _sidebands(spectrum):
    """Compare mirrored broadband regions, excluding DC and filter edges."""
    n = len(spectrum)
    if n < 8192:
        return {"status": "insufficient"}
    width = 5 * n // 128
    starts = [n // 8 + k * width for k in range(8)]
    sides = [[sum(abs(spectrum[sign*j])**2 for j in range(i, i+width))
              for i in starts] for sign in (1, -1)]
    high, low = sorted(sides, key=sum, reverse=True)
    total = sum(high) + sum(low)
    if min(low + high) < 1e-12:
        return {"status": "floor-limited"}
    average = total / 16
    spread = sqrt(sum((v / average - 1)**2 for v in high + low) / 16)
    ratio = 10 * log10(sum(high) / sum(low))
    support = sum(a > b for a, b in zip(high, low))
    # Reject isolated carriers, strong filter ripple and inconsistent shifts.
    review = ratio >= 0.5 and support >= 7 and spread <= 0.15
    return dict(status="review" if review else "no-pattern",
                imbalance_db=round(ratio, 3), support=support, variation=round(spread, 4))


def repetition(samples):
    """Test for a coherent nonzero lag in noise-like complex samples."""
    if len(samples) < 2048:
        return {"status": "insufficient"}
    n = min(8192, 1 << (len(samples).bit_length() - 1))
    block = samples[:n]
    mean = sum(block) / n
    spectrum = _fft_radix2([v - mean for v in block])
    # Circular autocorrelation magnitude. Ignore the DC and receiver filter lags.
    corr = _fft_radix2([abs(v) ** 2 for v in spectrum])
    energy = abs(corr[0])
    if energy < 1e-12:
        return {"status": "floor-limited"}
    values = [abs(v) / energy for v in corr[32:n // 2]]
    # Median-based Rayleigh scale with a white-noise lower bound. Require
    # both an isolated outlier and substantial absolute coherence.
    scale = max(1 / sqrt(n), median(values) / sqrt(log(2)))
    peak = max(values)
    return {"status": "review" if peak >= max(0.10, 6 * scale) else "no-pattern",
            "peak": round(peak, 4), "ratio": round(peak / scale, 2), "samples": n,
            "sidebands": _sidebands(spectrum)}


def _bands(db):
    # Ignore the outer eighth of each side to reduce filter roll-off effects.
    width = len(db) // 16
    return [median(db[i * width:(i + 1) * width]) for i in range(2, 14)]


def _pooled_contrast(spectra):
    """Estimate a persistent plateau on a finer frequency grid.

    Center each block before temporal pooling so gain changes do not shift
    the estimate. Skip one sub-band on either side for transition regions.
    """
    centered = []
    for db in spectra:
        center = median(db)
        centered.append([x - center for x in db])
    profile = [median(column) for column in zip(*centered)]
    width = len(profile) // 32
    bands = [median(profile[i*width:(i+1)*width]) for i in range(4, 28)]
    best = 0.0
    for size in range(3, 11):
        for left in range(4, len(bands) - size - 3):
            right = left + size
            shoulder = max(median(bands[left-4:left-1]), median(bands[right+1:right+4]))
            core = sorted(bands[left:right])[size // 4]
            best = max(best, core - shoulder)
    return best


def band_review(spectra):
    """Check for a persistent raised interval with two lower shoulders."""
    if len(spectra) < 3:
        return {"status": "insufficient", "blocks": len(spectra)}
    votes = Counter()
    for db in spectra:
        if len(db) != len(spectra[0]) or len(db) < 64 or len(db) % 16 or not all(isfinite(x) for x in db):
            raise ValueError("Invalid power spectrum.")
        bands = _bands(db)
        # A single narrow line or a sloping passband should not qualify.
        for start in range(2, 9):
            for end in range(start + 2, 11):
                shoulder = max(median(bands[start - 2:start]), median(bands[end:end + 2]))
                core = sorted(bands[start:end])[(end - start) // 4]
                if core - shoulder >= 4.0:
                    votes[start, end] += 1
    count = max(votes.values(), default=0)
    pooled = _pooled_contrast(spectra) if len(spectra) >= 8 and len(spectra[0]) % 32 == 0 else None
    method = None
    if count >= ceil(len(spectra) * 2 / 3):
        method = "block-vote"
    elif pooled is not None and pooled >= 5.5:
        method = "pooled-contrast"
    return {"status": "review" if method else "no-pattern", "method": method,
            "blocks": len(spectra), "support": count,
            "pooled_db": round(pooled, 3) if pooled is not None else None}


def _shape_change(db, reference):
    delta = [x - y for x, y in zip(_bands(db), _bands(reference))]
    common = median(delta)
    # Adjacent elevated bands after removing changes in overall receiver gain.
    return max(min(a, b) for a, b in zip(delta, delta[1:])) - common


def _windows(count, fft_size):
    """Cover every sample. A final short tail overlaps the previous data."""
    step = 16 * fft_size
    for start in range(0, count, step):
        end = min(count, start + step)
        size = ceil((end - start) / fft_size) * fft_size
        if size > count:
            yield 0, count // fft_size * fft_size
            yield count - fft_size, count
        else:
            yield end - size, end


def review_file(path, fmt, center, rate, fft_size, reference, offset):
    width = {"cu8": 2, "cs8": 2, "cs16": 4, "cf32": 8}.get(fmt)
    if not width:
        raise ValueError("Unsupported IQ format.")
    if type(offset) is not int or offset < 0:
        raise ValueError("Sample offset must be a non-negative integer.")
    total, extra = divmod(path.stat().st_size, width)
    if extra or total - offset < fft_size:
        raise ValueError("Supply complete IQ pairs and at least one FFT window at this offset.")
    count = min(PAGE_SAMPLES, total - offset)
    if 0 < total - offset - count < fft_size:
        count -= fft_size
    l1 = abs(center - 1575.42) < 0.000001
    gps_count = int(rate // 1000) * 10 if l1 and rate <= 50_000_000 else 0
    gps_samples = []
    notices = {}
    representative = None
    rank = -1
    spectra = []
    repeats = []
    shifts = 0
    max_shape = None
    with path.open("rb") as stream:
        for number, (start, end) in enumerate(_windows(count, fft_size), 1):
            stream.seek((offset + start) * width)
            raw = stream.read((end - start) * width)
            if len(raw) != (end - start) * width:
                raise ValueError("The IQ recording changed during analysis.")
            block = decode_iq_bytes(raw, fmt, end - start)
            if not all(isfinite(v.real) and isfinite(v.imag) for v in block):
                raise ValueError("IQ data includes non-finite samples.")
            if len(gps_samples) < gps_count:
                gps_samples.extend(block[len(gps_samples) - start:gps_count - start])
            report = compute_psd_spectrum(block, center, rate, fft_size, reference)
            change = report["floor_change"]["status"]
            shifts += int(change in ("rise", "drop"))
            db = report["psd_dbfs"]
            if report["floor_change"]["windows"] == 16 and change != "floor-limited":
                spectra.append(db)
                if reference is not None:
                    contrast = _shape_change(db, reference)
                    max_shape = max(contrast, max_shape) if max_shape is not None else contrast
                    if contrast >= 4.0:
                        report["anomalies"].append(dict(
                            severity="MEDIUM", title="Passband shape changed vs reference",
                            detail=f"Adjacent bands rose {contrast:.1f} dB after gain normalization. "
                                   "Verify the receiver and filter settings."))
            if l1:
                # The repetition test uses a fixed time-series budget independent of FFT size.
                checks = [repetition(block[i:i+8192]) for i in range(0, len(block), 8192)]
                repeats.extend(checks)
                imbalances = [r["sidebands"] for r in checks if r.get("sidebands", {}).get("status") == "review"]
                if imbalances:
                    event = imbalances[0]
                    report["anomalies"].append(dict(
                        severity="INFO", title="Broadband sideband imbalance in L1 recording",
                        detail=f"Power difference {event['imbalance_db']} dB across "
                               f"{event['support']} of 8 mirrored regions. Check front-end response "
                               "and adjacent signals. This cannot identify spoofing."))
                flagged = [r for r in checks if r["status"] == "review"]
                if flagged:
                    report["anomalies"].append(dict(
                        severity="MEDIUM", title="Repeating structure in L1 recording",
                        detail=f"Normalized lag peak {flagged[0]['peak']}. Possible interference. "
                               "Check receiver artifacts and expected signals."))
            for item in report["anomalies"]:
                # One example per rule, even when the numeric details differ.
                key = item["title"].split(" (")[0]
                if key not in notices:
                    notices[key] = dict(item, first_sample=offset + start, blocks=0)
                notices[key]["blocks"] += 1
            priority = max((2 if a["severity"] == "MEDIUM" else 1 for a in report["anomalies"]), default=0)
            if priority > rank:
                representative = report
                rank = priority
                view_start = offset + start
    gps = gps_l1.screen(gps_samples, rate) if l1 else {"status": "not-applicable"}
    if gps["status"] == "review":
        notices["gps"] = dict(severity="MEDIUM", title="Possible GPS spoofing or multipath",
                              detail=f"Separated correlation peaks on {gps['multiple']} GPS codes. "
                                     "Verify with independent timing and receiver observations.")
    band = band_review(spectra) if l1 else {"status": "not-applicable"}
    if band["status"] == "review":
        reason = (f"Median spectrum contrast {band['pooled_db']} dB over {band['blocks']} blocks."
                  if band["method"] == "pooled-contrast"
                  else f"Elevated in {band['support']} of {band['blocks']} full blocks.")
        notices["band"] = dict(severity="MEDIUM", title="Persistent raised band in L1 recording",
                               detail=reason + " Check the receiver passband and expected emissions.")
    tested = [r for r in repeats if "peak" in r]
    sidebands = [r["sidebands"] for r in repeats if "imbalance_db" in r.get("sidebands", {})]
    coverage = dict(total=total, start=offset, end=offset + count, blocks=number,
                    complete=(offset == 0 and count == total), display_start=view_start,
                    next_offset=offset + count if offset + count < total else None)
    representative.update(
        samples_read=count, samples_analyzed=count, coverage=coverage, gps_l1=gps,
        band_review=band, floor_shifts=shifts, anomalies=list(notices.values()),
        sidebands=dict(tested=len(sidebands), flagged=sum(s["status"] == "review" for s in sidebands),
                       max_imbalance_db=max((s["imbalance_db"] for s in sidebands), default=None)),
        repetition=dict(tested=len(tested), flagged=sum(r["status"] == "review" for r in tested),
                        max_peak=max((r["peak"] for r in tested), default=None)),
        reference_contrast_db=round(max_shape, 2) if max_shape is not None else None,
    )
    return representative
