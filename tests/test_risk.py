import unittest

from src.risk_assessment import calculate_risk


class RiskTests(unittest.TestCase):

    def test_critical_maximum(self):
        self.assertEqual(
            calculate_risk(5, 5),
            (25, "CRITICAL", 7)
        )

    def test_critical_boundary(self):
        self.assertEqual(
            calculate_risk(4, 5),
            (20, "CRITICAL", 7)
        )

    def test_high_risk(self):
        self.assertEqual(
            calculate_risk(4, 4),
            (16, "HIGH", 30)
        )

    def test_high_boundary(self):
        self.assertEqual(
            calculate_risk(3, 4),
            (12, "HIGH", 30)
        )

    def test_moderate_risk(self):
        self.assertEqual(
            calculate_risk(3, 3),
            (9, "MODERATE", 60)
        )

    def test_moderate_boundary(self):
        self.assertEqual(
            calculate_risk(2, 3),
            (6, "MODERATE", 60)
        )

    def test_low_boundary(self):
        self.assertEqual(
            calculate_risk(1, 5),
            (5, "LOW", 90)
        )

    def test_minimum_risk(self):
        self.assertEqual(
            calculate_risk(1, 1),
            (1, "LOW", 90)
        )

    def test_zero_rejected(self):
        with self.assertRaises(ValueError):
            calculate_risk(0, 5)

    def test_excessive_value_rejected(self):
        with self.assertRaises(ValueError):
            calculate_risk(6, 5)

    def test_boolean_rejected(self):
        with self.assertRaises(ValueError):
            calculate_risk(True, 5)

    def test_negative_value_rejected(self):
        with self.assertRaises(ValueError):
            calculate_risk(3, -1)


if __name__ == "__main__":
    unittest.main()
