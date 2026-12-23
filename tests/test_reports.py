"""Unit tests for CSV, HTML, and Markdown report generation (Milestone 8)."""

import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from engine.assessment_engine import AssessmentEngine
from engine.models import Finding, Service
from reports.report_generator import (
    render_csv_report,
    render_html_report,
    render_json_report,
    render_markdown_report,
    write_csv_report,
    write_html_report,
    write_markdown_report,
)


class TestReports(unittest.TestCase):
    def setUp(self):
        self.engine = AssessmentEngine()
        self.services = [
            Service(
                name="telnet",
                port=23,
                state="open",
                raw={"host": "192.0.2.10", "protocol": "tcp"},
            )
        ]
        self.findings = self.engine.assess(self.services)
        self.counts = self.engine.summary(self.findings)
        self.risk_meta = self.engine.risk_summary(self.findings)

    def test_csv_report_contains_header_and_findings(self):
        csv_text = render_csv_report("192.0.2.10", self.findings)
        rows = list(csv.reader(io.StringIO(csv_text)))
        self.assertEqual(rows[0][0], "Target")
        self.assertIn("Applicability Status", rows[0])
        self.assertIn("Component", rows[0])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][1], "192.0.2.10")
        self.assertEqual(rows[1][3], "NET-TELNET-001")
        self.assertEqual(rows[1][8], "Confirmed")

    def test_json_report_contains_attribution_and_applicability_fields(self):
        cve_finding = Finding(
            title="CVE-2007-4559 affecting Python runtime 3.9.6",
            category="Known Vulnerability (CVE)",
            severity="Critical",
            confidence="Medium",
            port=5001,
            evidence="Component: Python runtime",
            description="tarfile issue",
            recommendation="Verify",
            cve="CVE-2007-4559",
            rule_id="CVE-MATCH-001",
            needs_manual_verification=True,
            host="127.0.0.1",
            cvss_score=9.8,
            cvss_severity="Critical",
            risk_score=46.6,
            risk_level="Medium",
            priority="P3 (Medium)",
            component="Python runtime",
            detected_product="Python",
            detected_version="3.9.6",
            matched_cpe="cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*",
            applicability_status="Potential",
            evidence_details={"component": "Python runtime", "applicability_status": "Potential"},
        )
        payload = json.loads(
            render_json_report(
                "127.0.0.1",
                self.services,
                [cve_finding],
                {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
                {"overall_risk": "Medium", "highest_score": 46.6, "status_counts": {"Potential": 1}},
            )
        )
        item = payload["findings"][0]
        self.assertEqual(item["cve_id"], "CVE-2007-4559")
        self.assertEqual(item["component"], "Python runtime")
        self.assertEqual(item["detected_product"], "Python")
        self.assertEqual(item["detected_version"], "3.9.6")
        self.assertEqual(item["applicability_status"], "Potential")
        self.assertEqual(item["cvss_severity"], "Critical")
        self.assertEqual(item["vulnscope_risk_score"], 46.6)
        self.assertTrue(item["verification_required"])

    def test_html_report_escapes_untrusted_text(self):
        xss_finding = Finding(
            title="<script>alert(1)</script>",
            category="Test",
            severity="Low",
            confidence="High",
            port=80,
            evidence="<img src=x onerror=alert(1)>",
            description="desc",
            recommendation="fix",
            rule_id="TEST-XSS",
            risk_score=25.0,
            priority="P4 (Low)",
        )
        html_doc = render_html_report(
            "<target>",
            self.services,
            [xss_finding],
            {"Critical": 0, "High": 0, "Medium": 0, "Low": 1, "Info": 0},
            {"overall_risk": "Low", "highest_score": 25.0},
        )
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("&lt;target&gt;", html_doc)

    def test_markdown_and_file_writers(self):
        md = render_markdown_report(
            "192.0.2.10", self.services, self.findings, self.counts, self.risk_meta
        )
        self.assertIn("# VulnScope Security Assessment Report", md)
        self.assertIn("NET-TELNET-001", md)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = write_csv_report(Path(tmpdir) / "out.csv", "192.0.2.10", self.findings)
            html_path = write_html_report(
                Path(tmpdir) / "out.html",
                "192.0.2.10",
                self.services,
                self.findings,
                self.counts,
                self.risk_meta,
            )
            md_path = write_markdown_report(
                Path(tmpdir) / "out.md",
                "192.0.2.10",
                self.services,
                self.findings,
                self.counts,
                self.risk_meta,
            )
            self.assertTrue(csv_path.exists() and html_path.exists() and md_path.exists())


if __name__ == "__main__":
    unittest.main()
