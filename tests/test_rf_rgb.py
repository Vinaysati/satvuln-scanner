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

    def test_second_opinion_can_only_add_notices(self):
        from unittest.mock import Mock

        image = np.full((512, 243, 3), 60, dtype=np.uint8)
        vector = rf_rgb.features(image)
        old = rf_rgb.Reference(vector, np.ones_like(vector), 1.0)
        classifier = Mock()
        lag = rf_rgb.Reference(np.zeros(18), np.ones(18), 2.0, tail=6)
        model = rf_rgb.SupervisedReference(old, classifier, 0.9, lag)
        self.assertEqual(model.review(image + 8)["method"], "colour-distance")
        classifier.predict_proba.assert_not_called()
        classifier.predict_proba.return_value = np.array([[0.1, 0.9]])
        self.assertEqual(model.review(image)["status"], "no-pattern")
        lag = rf_rgb.Reference(np.ones(18) * 2, np.ones(18), 2.0, tail=6)
        supported = rf_rgb.SupervisedReference(old, classifier, 0.9, lag)
        self.assertTrue(supported.review(image)["corroborated"])
        classifier.predict_proba.return_value = np.array([[0.2, 0.8]])
        self.assertEqual(supported.review(image)["status"], "no-pattern")
        classifier.predict_proba.return_value = np.array([[0.01, 0.99]])
        self.assertEqual(model.review(image)["method"], "temporal-structure")
        with self.assertRaises(ValueError):
            model.review(image[:, :-1])

    def test_temporal_order_contributes_to_features(self):
        from satvuln.rf_structure import structure

        alternating = np.zeros((512, 243, 3), dtype=np.uint8)
        alternating[:, ::2, :] = 100
        grouped = np.sort(alternating, axis=1)
        np.testing.assert_array_equal(alternating.mean(axis=1), grouped.mean(axis=1))
        self.assertFalse(np.allclose(structure(alternating), structure(grouped)))
