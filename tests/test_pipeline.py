import unittest
from pathlib import Path

from src.detector import run_detection_rules
from src.evaluator import evaluate_alerts
from src.parser import parse_csv_logs


class TestSecurityLogPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.project_root = Path(__file__).resolve().parent.parent
        self.logs_path = self.project_root / "data" / "auth_logs.csv"
        self.labels_path = self.project_root / "data" / "labels.csv"
        self.rules_config = {
            "brute_force": {"failed_threshold": 3, "window_seconds": 300},
            "success_after_failures": {"min_prior_failures": 3, "window_seconds": 300},
            "privilege_change": {
                "actions": ["role_change", "privilege_escalation", "sudo_grant"]
            },
            "repeated_access_denied": {"denied_threshold": 2, "window_seconds": 300},
        }

    def test_parser_handles_malformed_rows(self) -> None:
        parsed = parse_csv_logs(self.logs_path)
        self.assertGreater(len(parsed["valid_events"]), 0)
        self.assertGreater(parsed["total_rejected"], 0)

    def test_detector_and_evaluator_metrics(self) -> None:
        parsed = parse_csv_logs(self.logs_path)
        alerts = run_detection_rules(parsed["valid_events"], self.rules_config)
        metrics = evaluate_alerts(alerts, self.labels_path)

        self.assertGreater(len(alerts), 0)
        self.assertEqual(metrics["tp"], 7)
        self.assertEqual(metrics["fp"], 0)
        self.assertEqual(metrics["fn"], 0)
        self.assertEqual(metrics["f1_score"], 1.0)


if __name__ == "__main__":
    unittest.main()