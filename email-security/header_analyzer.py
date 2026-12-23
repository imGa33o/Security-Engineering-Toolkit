"""
Unit tests for Email Security Header Analyzer.

Run from the repository root:

python -m unittest discover -s tests -v
"""

import importlib.util
import unittest
from email import policy
from email.parser import Parser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

MODULE_PATH = (
    ROOT / "email-security" / "header_analyzer.py"
)

spec = importlib.util.spec_from_file_location(
    "header_analyzer",
    MODULE_PATH
)

analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)


class TestHeaderAnalyzer(unittest.TestCase):

    def parse_headers(self, content):
        return Parser(
            policy=policy.default
        ).parsestr(content, headersonly=True)

    def test_spf_pass(self):

        message = self.parse_headers(
            "Authentication-Results: mx.example.org; "
            "spf=pass smtp.mailfrom=example.com\n\n"
        )

        results = analyzer.extract_authentication_results(
            message
        )

        self.assertEqual(results["spf"], ["pass"])

    def test_dkim_failure(self):

        message = self.parse_headers(
            "Authentication-Results: mx.example.org; "
            "dkim=fail header.d=example.com\n\n"
        )

        results = analyzer.extract_authentication_results(
            message
        )

        self.assertEqual(results["dkim"], ["fail"])

    def test_dmarc_failure_anomaly(self):

        authentication = {
            "spf": ["pass"],
            "dkim": ["pass"],
            "dmarc": ["fail"],
        }

        anomalies = analyzer.detect_anomalies(
            authentication
        )

        self.assertIn(
            "DMARC authentication failure detected",
            anomalies
        )

    def test_missing_authentication_results(self):

        authentication = {
            "spf": [],
            "dkim": [],
            "dmarc": [],
        }

        anomalies = analyzer.detect_anomalies(
            authentication
        )

        self.assertEqual(len(anomalies), 3)

    def test_sample_email(self):

        sample_path = (
            ROOT / "examples" / "sample_email.eml"
        )

        report = analyzer.analyze_email(sample_path)

        self.assertEqual(
            report["authentication"]["spf"],
            ["pass"]
        )

        self.assertEqual(
            report["authentication"]["dkim"],
            ["pass"]
        )

        self.assertEqual(
            report["authentication"]["dmarc"],
            ["pass"]
        )

        self.assertEqual(report["anomalies"], [])


if __name__ == "__main__":
    unittest.main()
