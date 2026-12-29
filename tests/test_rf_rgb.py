import unittest

from satvuln import rf_rgb

try:
    import numpy as np
except ImportError:
    np = None


@unittest.skipUnless(np is not None, "Optional RGB benchmark requires numpy")
class ColorScreen(unittest.TestCase):
    def test_controls_and_shift(self):
        flat = np.full((512, 243, 3), 80, dtype=np.uint8)
        with self.assertRaises(ValueError):
            rf_rgb.calibrate([flat], [flat])
        model = rf_rgb.calibrate([flat] * 32, [flat] * 100)
        self.assertEqual(model.review(flat)["status"], "no-pattern")
        flat[95:105, :, 1] = 190
        self.assertEqual(model.review(flat)["status"], "review")

    def test_input_contract(self):
        a = np.zeros((512, 243, 3), dtype=np.int32)
        for wrong in [a[:, :, 0], a.astype(float), a - 1, a + 256]:
            with self.assertRaises(ValueError):
                rf_rgb.features(wrong)
