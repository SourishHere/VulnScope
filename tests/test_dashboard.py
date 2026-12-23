"""Unit tests for the Flask web dashboard and API (Milestone 7)."""

import importlib.util
import io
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
        self.assertIn(b"Confirmed", detail.data)
        self.assertIn(b"Potential", detail.data)
        self.assertEqual(detail.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(detail.headers.get("X-Frame-Options"), "DENY")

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

    def test_run_sample_upload_xml_and_delete_flows(self):
        sample_resp = self.client.post("/assessments/run-sample", follow_redirects=True)
        self.assertEqual(sample_resp.status_code, 200)
        self.assertIn(b"sample_services.json", sample_resp.data)

        xml_bytes = SAMPLE_XML_PATH.read_bytes()
        upload_resp = self.client.post(
            "/assessments/upload-xml",
            data={"xml_file": (io.BytesIO(xml_bytes), "lab_scan.xml"), "use_sample_cves": "1"},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(upload_resp.status_code, 200)
        self.assertIn(b"lab_scan.xml", upload_resp.data)
        self.assertIn(b"CVE-2011-2523", upload_resp.data)

        bad_resp = self.client.post(
            "/assessments/upload-xml",
            data={"xml_file": (io.BytesIO(b"<broken"), "bad.xml")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(bad_resp.status_code, 200)
        self.assertIn(b"Invalid Nmap XML", bad_resp.data)

        del_resp = self.client.post(f"/assessment/{self.aid}/delete", follow_redirects=True)
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(self.client.get(f"/assessment/{self.aid}").status_code, 404)

    def test_overview_overall_risk_uses_calculated_risk_not_raw_cvss_severity(self):
        from dashboard.app import _compute_overview
        from engine.models import Finding, Service

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "risk_sep.db"
            store = AssessmentStore(db_path)
            svc = Service(name="http", port=5001, state="open", product="Werkzeug httpd", version="3.1.9")
            finding = Finding(
                title="CVE-2007-4559 affecting Python runtime",
                category="Vulnerability (CVE)",
                severity="Critical",
                cvss_severity="Critical",
                confidence="Medium",
                port=5001,
                host="127.0.0.1",
                cve="CVE-2007-4559",
                cvss_score=9.8,
                risk_score=46.6,
                risk_level="Medium",
                priority="P3 (Medium)",
                applicability_status="Potential",
                needs_manual_verification=True,
                evidence="Python CPE matched",
                description="desc",
                recommendation="rec",
            )
            aid = store.save_assessment(
                target="127.0.0.1",
                source_mode="nmap",
                services=[svc],
                findings=[finding],
                severity_counts={"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
                risk_summary={
                    "overall_risk": "Medium",
                    "highest_score": 46.6,
                    "status_counts": {"Potential": 1},
                },
            )
            overview = _compute_overview(store.list_assessments())
            self.assertEqual(overview["overall_risk"], "Medium")
            self.assertEqual(overview["highest_score"], 46.6)
            self.assertEqual(overview["severity_totals"]["Critical"], 1)

            client = create_app(db_path).test_client()
            home = client.get("/")
            self.assertEqual(home.status_code, 200)
            self.assertIn(b'Overall: <span class="pill sev-medium">Medium</span>', home.data)
            self.assertIn(b"46.6", home.data)
            self.assertEqual(client.get(f"/api/assessments/{aid}").status_code, 200)


if __name__ == "__main__":
    unittest.main()
