import os
import tempfile
import time
import unittest

from sessionlock.ml.features import FeatureExtractor, FEATURE_NAMES
from sessionlock.ml.detector import SessionAnomalyDetector
from sessionlock.ml.dataset import DataRequirements, TelemetryDataset
from sessionlock.storage import InMemorySessionStore


class MLPipelineTests(unittest.TestCase):
    def test_feature_extractor_returns_correct_shape_and_values(self):
        extractor = FeatureExtractor()
        baseline = {"ip": "127.0.0.1", "user_agent": "Mozilla/5.0", "country": "US", "asn": "AS1", "tls_channel": "HTTPS"}
        current = {"ip": "198.51.100.1", "user_agent": "Mozilla/5.0", "country": "US", "asn": "AS1", "tls_channel": "HTTPS"}

        vec = extractor.extract_vector(
            baseline, current, heuristic_score=0.6, last_activity_at=time.time() - 30.0, now=time.time()
        )
        self.assertEqual(len(vec), len(FEATURE_NAMES))
        self.assertEqual(vec[0], 1.0)  # ip_changed
        self.assertEqual(vec[1], 0.0)  # ua_changed
        self.assertEqual(vec[8], 0.6)  # heuristic_score
        self.assertTrue(0.0 <= vec[5] <= 1.0)  # time_delta_norm
        self.assertTrue(0.0 <= vec[6] <= 1.0)  # hour_sin
        self.assertTrue(0.0 <= vec[7] <= 1.0)  # hour_cos

    def test_detector_handles_insufficient_data_cleanly(self):
        detector = SessionAnomalyDetector(min_training_samples=15)
        self.assertEqual(detector.status, SessionAnomalyDetector.STATUS_UNINITIALIZED)

        # Passing 5 samples (< 15) must not crash or make bogus claims
        samples = [[0.0] * len(FEATURE_NAMES) for _ in range(5)]
        success = detector.fit(samples)
        self.assertFalse(success)
        self.assertEqual(detector.status, SessionAnomalyDetector.STATUS_INSUFFICIENT_DATA)
        self.assertEqual(detector.score(samples[0]), 0.0)

    def test_detector_trains_scores_and_serializes(self):
        detector = SessionAnomalyDetector(min_training_samples=15)
        # Generate 20 baseline samples (mostly zeros with slight noise)
        samples = []
        for i in range(20):
            vec = [0.0] * len(FEATURE_NAMES)
            vec[5] = (i % 5) * 0.02  # slight delta variation
            vec[6] = 0.5
            vec[7] = 0.5
            samples.append(vec)

        success = detector.fit(samples, trained_at=time.time())
        self.assertTrue(success)
        self.assertEqual(detector.status, SessionAnomalyDetector.STATUS_EXPERIMENTAL_READY)

        # Baseline sample should have low anomaly score
        normal_score = detector.score(samples[0])
        self.assertTrue(0.0 <= normal_score < 0.3)

        # Shifted sample (multiple changes) should have higher anomaly score
        drifted = [1.0, 1.0, 1.0, 1.0, 1.0, 0.9, 0.1, 0.9, 1.0]
        drift_score = detector.score(drifted)
        self.assertTrue(drift_score > normal_score)

        # Explainability
        explanation = detector.explain(drifted)
        self.assertEqual(explanation["status"], SessionAnomalyDetector.STATUS_EXPERIMENTAL_READY)
        self.assertIn("contributions", explanation)
        self.assertIn("ip_changed", explanation["contributions"])

        # Test save & load roundtrip
        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = os.path.join(tmpdir, "model.json")
            detector.save(model_path)
            self.assertTrue(os.path.isfile(model_path))

            loaded = SessionAnomalyDetector.load(model_path)
            self.assertEqual(loaded.status, SessionAnomalyDetector.STATUS_EXPERIMENTAL_READY)
            self.assertEqual(loaded.sample_count, 20)
            self.assertAlmostEqual(loaded.score(drifted), drift_score, places=4)

    def test_data_requirements_specification(self):
        spec = DataRequirements.get_specification()
        self.assertIn("current_project_data", spec)
        self.assertIn("production_ml_requirements", spec)
        self.assertTrue(len(spec["current_project_data"]["limitations"]) > 0)


if __name__ == "__main__":
    unittest.main()
