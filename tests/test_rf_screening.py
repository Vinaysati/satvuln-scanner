"""Offline regression checks for receiver calibration and short IQ."""
import struct
import tempfile
import unittest
from pathlib import Path

from satvuln.engine import run_scan
from satvuln.rf_review import _sidebands
from satvuln.spectrogram import _HEADER, receiver_review


class Screening(unittest.TestCase):
    def test_imbalance_requires_broad_support(self):
        flat = [1j] * 8192
        self.assertEqual(_sidebands(flat)["status"], "no-pattern")
        self.assertEqual(_sidebands(flat[:4096])["status"], "insufficient")
        self.assertEqual(_sidebands([0j]*8192)["status"], "floor-limited")
        flat[1200] = 100j
        self.assertEqual(_sidebands(flat)["status"], "no-pattern")
        for sign in (1, -1):
            values = [1j] * 8192
            for i in range(1024, 3584):
                values[i*sign] *= 1.1
            self.assertEqual(_sidebands(values)["status"], "review")

    def test_receiver_profile_requires_native_grid(self):
        blocks = [[-18.0]*512 for _ in range(15)]
        self.assertEqual(receiver_review(blocks)["status"], "no-pattern")
        with self.assertRaises(ValueError):
            receiver_review(blocks[:-1])
        for i, row in enumerate(blocks):
            row[32:128] = [-19+i/100] * 96
            row[384:480] = [-17+i/100] * 96
        self.assertEqual(receiver_review(blocks)["method"], "coupled-sidebands")

    def test_persistent_center_needs_both_references_and_gain(self):
        blocks = [[-18.0] * 512 for _ in range(15)]
        for row in blocks:
            row[32:128] = [-19.0] * 96
            row[384:480] = [-16.0] * 96
        for row in blocks[:7]:
            row[252:260] = [-17.5] * 8
        self.assertIsNone(receiver_review(blocks)["method"])
        blocks[7][252:260] = [-17.5] * 8
        self.assertEqual(receiver_review(blocks)["method"], "persistent-center")
        quiet = [[x - 1 for x in row] for row in blocks]
        self.assertIsNone(receiver_review(quiet)["method"])
        for row in blocks:
            row[288:320] = [-17.6] * 32
        self.assertIsNone(receiver_review(blocks)["method"])
        for row in blocks:
            row[288:320] = [-18.0] * 32
            row[32:128] = [-18.5] * 96
        self.assertIsNone(receiver_review(blocks)["method"])

    def test_numeric_npy_requires_opt_in_and_valid_content(self):
        with tempfile.TemporaryDirectory() as d:
            native = Path(d)/"test.highway2.npy"
            native.write_bytes(b"broken")
            result = run_scan(str(native))
            self.assertEqual(result.risk_rating, "UNASSESSED")
            self.assertEqual(result.metadata.files_unassessed, 1)
            row = [-18.0]*512
            row[32:128] = [-11.0]*96
            native.write_bytes(_HEADER.ljust(127)+b"\n"+struct.pack("<512d", *row)*243)
            result = run_scan(str(native))
            self.assertEqual(result.findings[0].metadata["receiver"]["method"], "high-level-tilt")
            self.assertEqual(result.risk_score, 0)
            plain = native.rename(Path(d)/"unknown.npy")
            self.assertEqual(run_scan(str(plain)).metadata.files_inspected, 0)
