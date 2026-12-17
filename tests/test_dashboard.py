"""Unit tests for the Flask web dashboard and API (Milestone 7)."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

from dashboard.app import create_app
from engine.assessment_engine import AssessmentEngine
from scanner.nmap_scanner import parse_nmap_xml
from storage.db import AssessmentStore

FLASK_INSTALLED = importlib.util.find_spec("flask") is not None
SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"


@unittest.skipUnless(FLASK_INSTALLED, "Flask is not installed in this environment")
class TestDashboard(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "dash.db"
        store = AssessmentStore(self.db_path)

        services = parse_nmap_xml(SAMPLE_XML_PATH.read_text(encoding="utf-8"))
        engine = AssessmentEngine()
        findings = engine.assess(services)
        self.aid = store.save_assessment(
            target="sample_nmap.xml",
            source_mode="xml",
            services=services,
            findings=findings,
            severity_counts=engine.summary(findings),
            risk_summary=engine.risk_summary(findings),
        )
        self.client = create_app(self.db_path).test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_index_and_assessment_pages_render(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"sample_nmap.xml", resp.data)

        detail = self.client.get(f"/assessment/{self.aid}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"NET-TELNET-001", detail.data)

        missing = self.client.get("/assessment/999")
        self.assertEqual(missing.status_code, 404)

    def test_api_and_report_exports(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json(), {"status": "ok"})

        listing = self.client.get("/api/assessments")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(len(listing.get_json()["assessments"]), 1)

        item = self.client.get(f"/api/assessments/{self.aid}")
        self.assertEqual(item.status_code, 200)
        self.assertEqual(item.get_json()["target"], "sample_nmap.xml")

        csv_resp = self.client.get(f"/api/assessments/{self.aid}/report.csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn(b"NET-TELNET-001", csv_resp.data)

        html_resp = self.client.get(f"/api/assessments/{self.aid}/report.html")
        self.assertEqual(html_resp.status_code, 200)
        self.assertIn(b"VulnScope Security Assessment Report", html_resp.data)


if __name__ == "__main__":
    unittest.main()
