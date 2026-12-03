"""Unit tests for src.detectors and src.scoring (predictable sample data)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src import detectors, scoring  # noqa: E402


def _record(url="", ip="10.0.0.1", status="FAILED", timestamp="2026-12-01 08:00:00", username="alice"):
    return {
        "timestamp": timestamp,
        "source_ip": ip,
        "method": "GET",
        "url": url,
        "status_code": 200,
        "username": username,
        "login_status": status,
    }


class BaseDetectorTest(unittest.TestCase):
    def test_base_detector_is_abstract(self):
        with self.assertRaises(TypeError):
            detectors.BaseDetector()  # cannot instantiate an abstract class

    def test_subclasses_implement_interface(self):
        self.assertTrue(issubclass(detectors.URLPatternDetector, detectors.BaseDetector))
        self.assertTrue(issubclass(detectors.BruteForceDetector, detectors.BaseDetector))


class URLPatternDetectorTest(unittest.TestCase):
    def setUp(self):
        self.detector = detectors.URLPatternDetector()

    def _categories(self, records):
        return [alert["category"] for alert in self.detector.detect(records)]

    def test_sql_injection_union(self):
        alerts = self.detector.detect([_record("/api/users?id=1 UNION SELECT username FROM users")])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "SQL_Injection")

    def test_sql_injection_tautology(self):
        alerts = self.detector.detect([_record("/products?id=1' OR '1'='1")])
        self.assertEqual(alerts[0]["category"], "SQL_Injection")

    def test_sql_injection_drop(self):
        alerts = self.detector.detect([_record("/item?cat=1'; DROP TABLE orders;--")])
        self.assertEqual(alerts[0]["category"], "SQL_Injection")

    def test_directory_traversal(self):
        alerts = self.detector.detect([_record("/file?name=../../../etc/passwd")])
        self.assertEqual(alerts[0]["category"], "Directory_Traversal")

    def test_encoded_directory_traversal(self):
        alerts = self.detector.detect([_record("/download?f=..%2f..%2fconfig")])
        self.assertEqual(alerts[0]["category"], "Directory_Traversal")

    def test_sensitive_env_file(self):
        alerts = self.detector.detect([_record("/.env")])
        self.assertEqual(alerts[0]["category"], "Sensitive_Path")

    def test_sensitive_admin_path(self):
        alerts = self.detector.detect([_record("/admin")])
        self.assertEqual(alerts[0]["category"], "Sensitive_Path")

    def test_normal_url_no_alert(self):
        alerts = self.detector.detect([_record("/products?id=5"), _record("/index.html")])
        self.assertEqual(alerts, [])

    def test_alert_structure(self):
        alert = self.detector.detect([_record("/admin")])[0]
        for key in ["detection_id", "timestamp", "source_ip", "category", "severity", "risk_score", "description", "evidence", "recommended_action"]:
            self.assertIn(key, alert)
        self.assertTrue(alert["evidence"].startswith("matched substring:"))

    def test_custom_patterns(self):
        import re

        detector = detectors.URLPatternDetector(patterns=[(re.compile(r"/custom"), "Sensitive_Path")])
        self.assertEqual(len(detector.detect([_record("/custom/path")])), 1)
        self.assertEqual(detector.detect([_record("/admin")]), [])


class BruteForceDetectorTest(unittest.TestCase):
    def _failures(self, start_second, count, step=5):
        from datetime import datetime, timedelta

        base = datetime(2026, 12, 1, 10, 0, 0)
        records = []
        for index in range(count):
            moment = base + timedelta(seconds=start_second + index * step)
            records.append(_record("/login", ip="203.0.113.1", timestamp=moment.strftime("%Y-%m-%d %H:%M:%S")))
        return records

    def test_brute_force_detected(self):
        detector = detectors.BruteForceDetector()
        alerts = detector.detect(self._failures(0, 6, step=10))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["category"], "Brute_Force")

    def test_threshold_configurable(self):
        detector = detectors.BruteForceDetector(threshold=3)
        alerts = detector.detect(self._failures(0, 3, step=10))
        self.assertEqual(len(alerts), 1)

    def test_window_configurable(self):
        records = self._failures(0, 6, step=120)  # 10 minutes apart -> outside a 60s window
        detector = detectors.BruteForceDetector(threshold=5, window_seconds=60)
        self.assertEqual(detector.detect(records), [])

    def test_no_false_positive_below_threshold(self):
        detector = detectors.BruteForceDetector()
        self.assertEqual(detector.detect(self._failures(0, 4, step=10)), [])

    def test_successful_logins_ignored(self):
        records = [_record("/login", status="SUCCESS") for _ in range(10)]
        self.assertEqual(detectors.BruteForceDetector().detect(records), [])


class ScoringTest(unittest.TestCase):
    def test_compute_login_stats(self):
        records = [
            _record(status="SUCCESS"),
            _record(status="FAILED"),
            _record(status="N/A"),
            _record(status="FAILED"),
        ]
        stats = scoring.compute_login_stats(records)
        self.assertEqual(stats["total_attempts"], 4)
        self.assertEqual(stats["successful_attempts"], 1)
        self.assertEqual(stats["failed_attempts"], 2)
        self.assertEqual(stats["failure_rate_pct"], 50.0)
        self.assertEqual(stats["unique_source_ips"], 1)

    def test_risk_label_bands(self):
        self.assertEqual(scoring.risk_label(10), "Low")
        self.assertEqual(scoring.risk_label(30), "Medium")
        self.assertEqual(scoring.risk_label(60), "High")
        self.assertEqual(scoring.risk_label(90), "Critical")

    def test_risk_score_in_range(self):
        records = [_record(url="/index.html", ip="10.0.0.1") for _ in range(10)]
        scores = scoring.compute_risk_scores(records)
        for details in scores.values():
            self.assertGreaterEqual(details["risk_score"], 0.0)
            self.assertLessEqual(details["risk_score"], 100.0)

    def test_attacker_scores_higher_than_normal(self):
        records = [_record(url="/index.html", ip="10.0.0.1") for _ in range(10)]
        records += [_record(url="/admin", ip="203.0.113.9", status="FAILED") for _ in range(10)]
        url_alerts = [{"source_ip": "203.0.113.9"} for _ in range(5)]
        scores = scoring.compute_risk_scores(records, url_alerts, [{"source_ip": "203.0.113.9"}])
        self.assertGreater(scores["203.0.113.9"]["risk_score"], scores["10.0.0.1"]["risk_score"])

    def test_top_risky_ips_sorted(self):
        records = [_record(url="/admin", ip="203.0.113.9") for _ in range(10)]
        records += [_record(url="/index.html", ip="10.0.0.1") for _ in range(10)]
        scores = scoring.compute_risk_scores(records, [{"source_ip": "203.0.113.9"}], [])
        top = scoring.top_risky_ips(scores, limit=2)
        self.assertEqual(top[0]["source_ip"], "203.0.113.9")


if __name__ == "__main__":
    unittest.main(verbosity=2)
