"""Tests for the scoring contract; requires the ML runtime dependencies."""

import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml" / "src"))

HAS_DEPS = all(importlib.util.find_spec(name) for name in ("numpy", "joblib"))


@unittest.skipUnless(HAS_DEPS, "install ml/requirements.txt to test scoring")
class ScoreTests(unittest.TestCase):
    def test_anomaly_score_is_negative_decision_function(self):
        import numpy as np
        import score

        class FakeModel:
            def decision_function(self, matrix):
                return np.array([0.2, -0.3])

            def predict(self, matrix):
                return np.array([1, -1])

        decisions, anomalies, predictions = score.calculate_scores(FakeModel(), [[0], [1]])
        np.testing.assert_allclose(decisions, [0.2, -0.3])
        np.testing.assert_allclose(anomalies, [-0.2, 0.3])
        np.testing.assert_array_equal(predictions, [1, -1])
