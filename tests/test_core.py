"""Regression tests for feature extraction and anomaly explanations."""

import ipaddress
import json
import math
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml" / "src"))

import explain
import features
import index_detections
import prepare


class FeatureTests(unittest.TestCase):
    def test_connection_direction_and_failed_ratio(self):
        timestamp = datetime(2026, 10, 24, 13, 32, tzinfo=timezone.utc)
        event = {
            "@timestamp": timestamp.isoformat(),
            "event": {"dataset": "zeek.connection", "duration": 2_000_000_000},
            "source": {"ip": "192.168.50.11", "bytes": 100, "packets": 2},
            "destination": {"ip": "192.168.50.12", "bytes": 30, "packets": 1, "port": 443},
            "network": {"transport": "tcp"},
            "zeek": {"connection": {"state": "S0"}},
        }
        rows = features.process_events([event], ipaddress.ip_network("192.168.50.0/24"), set(), {"192.168.50.11", "192.168.50.12"}, 5)
        source = features.finalize_row(rows[(timestamp.replace(minute=30), "192.168.50.11")])
        destination = features.finalize_row(rows[(timestamp.replace(minute=30), "192.168.50.12")])
        self.assertEqual((source["bytes_sent"], source["bytes_received"]), (100, 30))
        self.assertEqual((destination["bytes_sent"], destination["bytes_received"]), (30, 100))
        self.assertEqual(source["failed_connection_ratio"], 1)
        self.assertEqual(source["avg_flow_duration"], 2)
        self.assertEqual(source["training_eligible"], 1)

    def test_empty_window_is_not_training_eligible(self):
        start = datetime(2026, 10, 24, 13, 30, tzinfo=timezone.utc)
        rows = {}
        features.fill_empty_windows(rows, {"192.168.50.11"}, start, start.replace(minute=35), 5)
        row = features.finalize_row(rows[(start, "192.168.50.11")])
        self.assertEqual(row["training_eligible"], 0)
        self.assertEqual(row["failed_connection_ratio"], 0)


class ExplanationTests(unittest.TestCase):
    def test_constant_baseline_change_is_explicit(self):
        profile = explain.build_baseline_profile([{"features": {"bytes": 5}}], ["bytes"])
        unchanged = explain.calculate_deviation(5, profile["bytes"])
        changed = explain.calculate_deviation(9, profile["bytes"])
        self.assertEqual(unchanged["deviation"], 0)
        self.assertIsNone(changed["deviation"])
        self.assertTrue(changed["changed_from_constant"])
        self.assertEqual(explain.classify_direction(9, 5), "above")

    def test_mad_deviation_preserves_sign(self):
        rows = [{"features": {"bytes": value}} for value in (1, 2, 3)]
        profile = explain.build_baseline_profile(rows, ["bytes"])
        result = explain.calculate_deviation(1, profile["bytes"])
        self.assertEqual(result["method"], "mad")
        self.assertLess(result["deviation"], 0)


class PreparationTests(unittest.TestCase):
    def test_log_transform_and_invalid_numbers(self):
        feature = next(iter(prepare.LOG1P_FEATURES))
        self.assertAlmostEqual(prepare.transform_value(feature, "9", True), math.log1p(9))
        with self.assertRaises(ValueError):
            prepare.transform_value(feature, "-1", True)
        with self.assertRaises(ValueError):
            prepare.to_float("nan", feature)

    def test_missing_columns_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "missing required columns"):
            prepare.validate_header(["host_ip"])


class IndexingTests(unittest.TestCase):
    def test_bulk_document_is_stable_and_exposes_top_contributor(self):
        score = {"host_ip": "192.168.50.11", "window_start": "2026-10-24T13:30:00Z", "window_end": "2026-10-24T13:35:00Z", "decision_score": -0.1, "anomaly_score": 0.1, "prediction": -1}
        explanation = {"top_contributing_features": [{"feature": "bytes_sent", "raw_value": 0, "direction": "below", "robust_deviation": -3.0}]}
        metadata = {"model_type": "isolation_forest", "training_rows": 8, "created_at": "2026-10-24T12:00:00Z"}
        key = (score["window_start"], score["window_end"])
        args = ([score], {key: explanation}, metadata, "sentinelflow-detections")
        payload, count = index_detections.build_bulk_payload(*args)
        self.assertEqual((payload, count), index_detections.build_bulk_payload(*args))
        self.assertEqual(count, 1)
        action, document = [json.loads(line) for line in payload.decode().splitlines()]
        self.assertIn("_id", action["create"])
        self.assertEqual(action["create"]["_index"], "sentinelflow-detections-2026.10")
        self.assertEqual(document["sentinelflow"]["top_contributor"]["feature"], "bytes_sent")
        self.assertEqual(document["sentinelflow"]["top_contributors"][0]["direction"], "below")
        self.assertEqual(document["event"]["severity"], 60)
        updated_metadata = dict(metadata, created_at="2026-10-25T12:00:00Z")
        other_id, _ = index_detections.build_document(score, explanation, updated_metadata)
        self.assertNotEqual(action["create"]["_id"], other_id)

    def test_missing_explanation_rejected_before_indexing(self):
        score = {"window_start": "start", "window_end": "end"}
        with self.assertRaisesRegex(RuntimeError, "Missing explanation"):
            index_detections.build_bulk_payload([score], {}, {}, "sentinelflow-detections")

    def test_missing_model_version_rejected(self):
        score = {"host_ip": "192.168.50.11"}
        with self.assertRaisesRegex(ValueError, "created_at"):
            index_detections.build_document(score, {}, {"model_type": "IsolationForest"})

    def test_stable_id_and_distinct_window(self):
        args = ("192.168.50.11", "2026-10-24T13:30:00Z", "2026-10-24T13:35:00Z", "isolation_forest")
        self.assertEqual(index_detections.deterministic_id(*args), index_detections.deterministic_id(*args))
        self.assertNotEqual(index_detections.deterministic_id(*args), index_detections.deterministic_id(args[0], args[2], "2026-10-24T13:40:00Z", args[3]))

    def test_bulk_response_distinguishes_duplicates_and_failures(self):
        response = {"items": [{"create": {"status": 201}}, {"create": {"status": 409}}, {"create": {"status": 400, "_id": "bad", "error": "mapping"}}]}
        created, duplicates, failed = index_detections.evaluate_bulk_response(response)
        self.assertEqual((created, duplicates), (1, 1))
        self.assertEqual(failed[0]["id"], "bad")

    def test_severity_thresholds(self):
        for score, expected in [(0.049, 20), (0.05, 40), (0.10, 60), (0.15, 80)]:
            with self.subTest(score=score):
                self.assertEqual(index_detections.severity_from_score(score), expected)

    def test_timezone_normalization_and_month_boundary(self):
        self.assertEqual(index_detections.monthly_index("sentinelflow-alerts", "2026-11-01T00:30:00+01:00"), "sentinelflow-alerts-2026.10")
        self.assertEqual(index_detections.deterministic_id("host", "2026-10-24T13:30:00Z", "2026-10-24T13:35:00Z", "model"), index_detections.deterministic_id("host", "2026-10-24T15:30:00+02:00", "2026-10-24T15:35:00+02:00", "model"))
        with self.assertRaises(ValueError):
            index_detections.monthly_index("x", "2026-10-24T13:30:00")


if __name__ == "__main__":
    unittest.main()
