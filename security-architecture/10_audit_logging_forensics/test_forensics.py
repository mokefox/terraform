"""
Unit Tests for Audit Logging, WORM Preservation & Forensic Analytics
Verifies:
1. SQL syntax and essential investigative criteria in forensic_queries.sql
2. Tamper-proof WORM preservation and security compliance rules in main.tf
"""

import os
import re
import unittest
from pathlib import Path

MODULE_DIR = Path(__file__).parent


class TestForensicQueries(unittest.TestCase):
    def setUp(self):
        self.sql_path = MODULE_DIR / "forensic_queries.sql"
        self.assertTrue(self.sql_path.exists(), "forensic_queries.sql must exist")
        self.sql_content = self.sql_path.read_text(encoding="utf-8")

    def test_sql_contains_key_investigation_scenarios(self):
        """Ensure all 4 incident response forensic queries are present."""
        scenarios = [
            "大量データ照会・ダウンロード調査",
            "MFA変更 / パスワードリセット後の行動追跡",
            "管理API呼び出し調査",
            "ログ設定の変更・停止試行の検知",
        ]
        for scenario in scenarios:
            self.assertIn(
                scenario,
                self.sql_content,
                f"Scenario '{scenario}' missing from forensic_queries.sql",
            )

    def test_queries_have_time_boundaries(self):
        """Ensure queries contain time boundary filters to prevent expensive full scans."""
        self.assertIn("interval", self.sql_content.lower())
        self.assertIn("current_timestamp", self.sql_content.lower())

    def test_s3_exfiltration_query_has_threshold(self):
        """Ensure bulk data exfiltration query filters by count threshold."""
        self.assertIn("having count(*)", self.sql_content.lower())
        self.assertIn("s3.amazonaws.com", self.sql_content)
        self.assertIn("GetObject", self.sql_content)


class TestWormPreservationCompliance(unittest.TestCase):
    def setUp(self):
        self.tf_path = MODULE_DIR / "main.tf"
        self.assertTrue(self.tf_path.exists(), "main.tf must exist")
        self.tf_content = self.tf_path.read_text(encoding="utf-8")

    def test_s3_object_lock_compliance_mode(self):
        """Ensure S3 Object Lock is enforced in COMPLIANCE mode (cannot be disabled even by root)."""
        self.assertIn('mode  = "COMPLIANCE"', self.tf_content)
        self.assertIn("object_lock_enabled = true", self.tf_content)

    def test_cloudtrail_log_file_validation(self):
        """Ensure CloudTrail has digest-based cryptographic log validation enabled."""
        self.assertIn("enable_log_file_validation    = true", self.tf_content)
        self.assertIn("is_multi_region_trail         = true", self.tf_content)

    def test_s3_data_events_logged(self):
        """Ensure S3 Data events (object-level access) are audited for exfiltration forensics."""
        self.assertIn('equals = ["AWS::S3::Object"]', self.tf_content)
        self.assertIn('equals = ["Data"]', self.tf_content)

    def test_delete_denied_in_bucket_policy(self):
        """Ensure bucket policy explicitly denies s3:DeleteObject to all principals."""
        self.assertIn('"DenyAllDeletes"', self.tf_content)
        self.assertIn('"s3:DeleteObject"', self.tf_content)
        self.assertIn('"s3:DeleteObjectVersion"', self.tf_content)


if __name__ == "__main__":
    unittest.main()
