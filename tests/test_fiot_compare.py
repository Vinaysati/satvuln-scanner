import unittest

from tools.fiot_replay import compare


class PairedDecisions(unittest.TestCase):
    def test_recovers_only_previous_misses(self):
        truth = {"x": 0, "y": 1, "z": 6}
        old = {"x": False, "y": True, "z": False}
        self.assertEqual(compare(truth, old, dict(old, z=True)), 1)
        self.assertEqual(compare(truth, old, old), 0)
        for wrong in (dict(old, x=True), dict(old, y=False, z=True), dict(old, z=1), {}):
            with self.assertRaises(ValueError):
                compare(truth, old, wrong)
