"""Unit tests for SQLite AssessmentStore persistence (Milestone 6)."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from engine.assessment_engine import AssessmentEngine
from intel.cve_matcher import CVEMatcher
from intel.nvd_client import load_cve_catalog
from scanner.nmap_scanner import parse_nmap_xml
from storage.db import AssessmentStore

SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"
SAMPLE_CVES_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cves.json"


class TestAssessmentStore(unittest.TestCase):
    def test_save_list_get_and_delete_roundtrip(self):
        services = parse_nmap_xml(SAMPLE_XML_PATH.read_text(encoding="utf-8"))
        matcher = CVEMatcher(records=load_cve_catalog(SAMPLE_CVES_PATH))
        engine = AssessmentEngine()
        findings = engine.assess(services, context={"cve_matcher": matcher})
        sev_counts = engine.summary(findings)
        risk_meta = engine.risk_summary(findings)

        with tempfile.TemporaryDirectory() as tmpdir:
            store = AssessmentStore(Path(tmpdir) / "test_vulnscope.db")
            aid = store.save_assessment(
                target="sample_nmap.xml",
                source_mode="xml",
                services=services,
                findings=findings,
                severity_counts=sev_counts,
                risk_summary=risk_meta,
            )
            self.assertEqual(aid, 1)

            listed = store.list_assessments()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["target"], "sample_nmap.xml")
            self.assertEqual(listed[0]["overall_risk"], "Critical")
            self.assertEqual(listed[0]["total_services"], 5)
            self.assertEqual(listed[0]["total_findings"], 5)

            loaded = store.get_assessment(aid)
            self.assertIsNotNone(loaded)
            self.assertEqual(len(loaded["services"]), 5)
            self.assertEqual(len(loaded["findings"]), 5)
            self.assertEqual(loaded["findings"][0].cve, "CVE-2011-2523")
            self.assertEqual(loaded["findings"][0].host, "192.0.2.10")
            self.assertEqual(loaded["findings"][0].component, "vsftpd")
            self.assertEqual(loaded["findings"][0].applicability_status, "Confirmed")
            self.assertEqual(loaded["findings"][1].applicability_status, "Potential")
            self.assertTrue(loaded["findings"][1].evidence_details)
            self.assertEqual(loaded["services"][0].normalized_cpes, ["cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"])

            self.assertIsNone(store.get_assessment(999))
            self.assertTrue(store.delete_assessment(aid))
            self.assertFalse(store.delete_assessment(aid))
            self.assertEqual(store.list_assessments(), [])

    def test_migrates_legacy_database_without_new_columns(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            legacy_db = Path(tmpdir) / "legacy.db"
            with sqlite3.connect(str(legacy_db)) as conn:
                conn.executescript(
                    """
                    CREATE TABLE assessments (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL, source_mode TEXT NOT NULL, created_at TEXT NOT NULL,
                        overall_risk TEXT NOT NULL, highest_score REAL NOT NULL,
                        total_services INTEGER NOT NULL, total_findings INTEGER NOT NULL,
                        severity_counts_json TEXT NOT NULL, risk_summary_json TEXT NOT NULL
                    );
                    CREATE TABLE services (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id INTEGER NOT NULL,
                        host TEXT, port INTEGER NOT NULL, protocol TEXT NOT NULL,
                        state TEXT NOT NULL, name TEXT NOT NULL, product TEXT, version TEXT,
                        extrainfo TEXT, cpes_json TEXT NOT NULL, normalized_cpes_json TEXT NOT NULL
                    );
                    CREATE TABLE findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id INTEGER NOT NULL,
                        host TEXT, port INTEGER, rule_id TEXT NOT NULL, title TEXT NOT NULL,
                        category TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
                        cve TEXT, cvss_score REAL, risk_score REAL, priority TEXT,
                        needs_manual_verification INTEGER NOT NULL, evidence TEXT NOT NULL,
                        description TEXT NOT NULL, recommendation TEXT NOT NULL, risk_factors_json TEXT NOT NULL
                    );
                    """
                )
            store = AssessmentStore(legacy_db)
            cols = {
                r[1]
                for r in sqlite3.connect(str(legacy_db)).execute("PRAGMA table_info(findings)").fetchall()
            }
            self.assertIn("component", cols)
            self.assertIn("applicability_status", cols)
            self.assertIn("evidence_details_json", cols)
            self.assertEqual(store.list_assessments(), [])


if __name__ == "__main__":
    unittest.main()
