"""Deterministic checks for archived file review. No live receivers or network."""
import random
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from satvuln import gps_l1
from satvuln.rf_capture import capture_and_analyze
from satvuln.rf_review import _shape_change, _windows, band_review, repetition


def noise(count, seed=777):
    rng = random.Random(seed)
    return [complex(rng.gauss(0, .07), rng.gauss(0, .07)) for _ in range(count)]


class FileReview(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.cf32"

    def review(self, samples, **kwargs):
        self.path.write_bytes(b"".join(struct.pack("<ff", x.real, x.imag) for x in samples))
        return capture_and_analyze(source="file", iq_file=str(self.path), iq_format="cf32",
                                   sample_rate_hz=10_000_000, **kwargs)

    def test_late_pattern_and_short_gps_context(self):
        report = self.review(noise(8192) + noise(128, 1) * 64, rf_freq_mhz=1575.42)
        self.assertEqual(report["samples_analyzed"], 16384)
        self.assertEqual(report["gps_l1"]["status"], "insufficient")
        self.assertEqual(report["repetition"]["flagged"], 1)
        notice = next(a for a in report["anomalies"] if "Repeating" in a["title"])
        self.assertEqual(notice["first_sample"], 8192)
        self.assertEqual(report["coverage"]["display_start"], 8192)

    def test_non_gps_file_does_not_run_l1_checks(self):
        report = self.review(noise(128) * 64)
        self.assertEqual(report["gps_l1"]["status"], "not-applicable")
        self.assertEqual(report["repetition"]["tested"], 0)

    def test_coverage_including_short_tail(self):
        for size in (64, 512, 8192):
            for n in (size, size+1, size*4-1, size*16, size*16+1, size*32+17):
                end = 0
                for lo, hi in _windows(n, size):
                    self.assertTrue(0 <= lo <= end < hi <= n)
                    self.assertLessEqual(hi-lo, 16*size)
                    self.assertEqual((hi-lo) % size, 0)
                    end = hi
                self.assertEqual(end, n)

    def test_paging_preserves_small_tail(self):
        signal = noise(8293)
        with patch("satvuln.rf_review.PAGE_SAMPLES", 8192):
            first = self.review(signal)
            offset = first["coverage"]["next_offset"]
            self.assertEqual(offset, 8192-512)
            second = self.review(signal, sample_offset=offset)
        self.assertFalse(first["coverage"]["complete"])
        self.assertIsNone(second["coverage"]["next_offset"])
        self.assertEqual(first["samples_analyzed"] + second["samples_analyzed"], len(signal))
        for invalid in (-1, .5, True, len(signal)-1):
            with self.assertRaises(ValueError):
                self.review(signal, sample_offset=invalid)

    def test_invalid_data_outside_old_prefix(self):
        with self.assertRaisesRegex(ValueError, "non-finite"):
            self.review(noise(8192) + [complex(float("nan"), 0)])
        self.path.write_bytes(bytes(8192 * 8 + 1))
        with self.assertRaisesRegex(ValueError, "complete IQ"):
            capture_and_analyze(source="file", iq_file=str(self.path), iq_format="cf32")

    def test_reference_is_compared_after_first_block(self):
        first, second = noise(8192, 11), noise(8192, 12)
        base = self.review(first)["psd_dbfs"]
        report = self.review(first + [v * 3 for v in second], baseline_psd_dbfs=base)
        rise = next(a for a in report["anomalies"] if "rise vs supplied" in a["title"])
        self.assertEqual(rise["first_sample"], 8192)
        self.assertLess(report["reference_contrast_db"], 4)


class Features(unittest.TestCase):
    def test_nonperiodic_and_repeated_blocks(self):
        for seed in range(6):
            x = noise(4096, seed)
            self.assertEqual(repetition(x)["status"], "no-pattern")
            self.assertEqual(repetition(x[:256] * 16)["status"], "review")
        self.assertEqual(repetition([0j]*4096)["status"], "floor-limited")
        self.assertEqual(repetition([0j]*256)["status"], "insufficient")

    def test_raised_band_needs_duration_and_shoulders(self):
        flat = [-50.] * 512
        raised = flat[:192] + [-42.] * 128 + flat[320:]
        slope = [-70 + j/12 for j in range(512)]
        self.assertEqual(band_review([raised])["status"], "insufficient")
        self.assertEqual(band_review([raised, flat, flat])["status"], "no-pattern")
        self.assertEqual(band_review([slope] * 5)["status"], "no-pattern")
        self.assertEqual(band_review([raised, raised, flat])["status"], "review")
        self.assertEqual(_shape_change(raised, flat), 8)
        self.assertEqual(_shape_change([-35.] * 512, flat), 0)
        with self.assertRaises(ValueError):
            band_review([[float("nan")] * 512] * 4)

    def test_public_ca_template_and_phase_wrap(self):
        chips = gps_l1._chips(gps_l1._TAPS[0])
        self.assertEqual(len(chips), 1023)
        self.assertEqual(chips[:10], [-1, -1, 1, 1, -1, 1, 1, 1, 1, 1])
        power = [0.0] * 2048
        self.assertEqual(gps_l1._peak_count(power), 0)
        power[1] = power[-1] = 1.0
        self.assertEqual(gps_l1._peak_count(power), 1)
        power[95] = 0.8
        self.assertEqual(gps_l1._peak_count(power), 2)

    def test_gps_status_is_not_an_attack_claim(self):
        self.assertEqual(gps_l1.screen([], 10_000_000)["status"], "insufficient")
        self.assertEqual(gps_l1.screen([], 1_000_000)["status"], "unsupported-rate")
        with patch.object(gps_l1, "_TAPS", gps_l1._TAPS[:1]):
            r = gps_l1.screen(noise(20480), 2_048_000)
            self.assertEqual(r["status"], "inconclusive")
            self.assertEqual(r["samples"], 20480)
