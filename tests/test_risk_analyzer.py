"""Unit tests for RiskAnalyzer scoring, exposure, and prioritisation (Milestone 4)."""

import unittest
from pathlib import Path

from engine.assessment_engine import AssessmentEngine
from engine.models import Finding
from intel.cve_matcher import CVEMatcher
from intel.nvd_client import load_cve_catalog
from risk.risk_analyzer import RiskAnalyzer
from scanner.nmap_scanner import parse_nmap_xml

SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"
SAMPLE_CVES_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cves.json"


class TestRiskAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = RiskAnalyzer()

    def test_confirmed_finding_scores_higher_than_unverified_same_severity(self):
        confirmed = Finding(
            title="Confirmed Medium Issue",
            category="Network Security",
            severity="Medium",
            confidence="High",
            port=23,
            evidence="Telnet detected on port 23 (state: open)",
            description="Plaintext protocol",
            recommendation="Disable Telnet",
            needs_manual_verification=False,
            host="192.0.2.10",
        )
        unverified = Finding(
            title="Unverified Medium Issue",
            category="Network Security",
            severity="Medium",
            confidence="Medium",
            port=21,
            evidence="FTP detected on port 21 (version: 2.3.4)",
            description="Needs verification",
            recommendation="Check FTP",
            needs_manual_verification=True,
            host="192.0.2.10",
        )

        ranked = self.analyzer.prioritize([unverified, confirmed])
        self.assertEqual(ranked[0].title, "Confirmed Medium Issue")
        self.assertGreater(confirmed.risk_score, unverified.risk_score)
        self.assertIn("base_score", confirmed.risk_factors)
        self.assertIn("verification_factor", unverified.risk_factors)

    def test_loopback_exposure_lowers_risk_score(self):
        net_finding = Finding(
            title="CVE-2024-6387",
            category="Known Vulnerability (CVE)",
            severity="High",
            confidence="Medium",
            port=22,
            evidence="Matched CPE cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
            description="OpenSSH race condition",
            recommendation="Patch OpenSSH",
            cve="CVE-2024-6387",
            cvss_score=8.1,
            needs_manual_verification=True,
            host="192.0.2.10",
        )
        local_finding = Finding(
            title="CVE-2024-6387",
            category="Known Vulnerability (CVE)",
            severity="High",
            confidence="Medium",
            port=2000,
            evidence="Matched CPE cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
            description="OpenSSH race condition",
            recommendation="Patch OpenSSH",
            cve="CVE-2024-6387",
            cvss_score=8.1,
            needs_manual_verification=True,
            host="127.0.0.1",
        )

        self.analyzer.score_finding(net_finding)
        self.analyzer.score_finding(local_finding)

        self.assertEqual(net_finding.risk_factors["exposure_scope"], "network")
        self.assertEqual(local_finding.risk_factors["exposure_scope"], "local")
        self.assertGreater(net_finding.risk_score, local_finding.risk_score)

    def test_info_finding_always_maps_to_info_priority(self):
        info = Finding(
            title="SSH Service Detected",
            category="Service Inventory",
            severity="Info",
            confidence="High",
            port=22,
            evidence="SSH detected on port 22",
            description="Normal admin service",
            recommendation="Keep patched",
            host="192.0.2.10",
        )
        self.analyzer.score_finding(info)
        self.assertEqual(info.priority, "Info")
        self.assertLess(info.risk_score, 15.0)

    def test_end_to_end_engine_prioritization_and_summary(self):
        services = parse_nmap_xml(SAMPLE_XML_PATH.read_text(encoding="utf-8"))
        matcher = CVEMatcher(records=load_cve_catalog(SAMPLE_CVES_PATH))
        engine = AssessmentEngine()

        findings = engine.assess(services, context={"cve_matcher": matcher})
        summary = engine.risk_summary(findings)

        # Highest risk finding should be Critical CVE-2011-2523, lowest should be Info SSH
        self.assertEqual(findings[0].cve, "CVE-2011-2523")
        self.assertEqual(findings[0].priority, "P1 (Immediate)")
        self.assertEqual(findings[-1].severity, "Info")
        self.assertEqual(findings[-1].priority, "Info")

        # Risk scores must be strictly non-increasing
        scores = [f.risk_score for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

        self.assertEqual(summary["overall_risk"], "Critical")
        # Telnet (Confirmed) + CVE-2011-2523 (Confirmed) = 2 confirmed actionable; CVE-2024-6387 (Potential) + FTP (Needs Verification) = 2
        self.assertEqual(summary["confirmed_actionable"], 2)
        self.assertEqual(summary["needs_verification"], 2)
        self.assertEqual(summary["informational"], 1)         # SSH info
        self.assertEqual(summary["status_counts"]["Confirmed"], 3)  # Telnet + CVE-2011-2523 + SSH Info
        self.assertEqual(summary["status_counts"]["Potential"], 1)
        self.assertEqual(summary["status_counts"]["Needs Verification"], 1)

    def test_unverified_and_unsupported_cannot_have_high_confidence_and_cvss_stays_separate(self):
        unverified = Finding(
            title="CVE-2099-0001",
            category="Known Vulnerability (CVE)",
            severity="Critical",
            confidence="High",
            port=5001,
            evidence="Matched CPE cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*",
            description="Unverified candidate",
            recommendation="Verify manually",
            cve="CVE-2099-0001",
            cvss_score=9.8,
            cvss_severity="Critical",
            applicability_status="Unverified",
            needs_manual_verification=True,
            host="127.0.0.1",
        )
        self.analyzer.score_finding(unverified)
        self.assertEqual(unverified.confidence, "Low")
        self.assertEqual(unverified.cvss_severity, "Critical")
        self.assertNotEqual(unverified.risk_level, "Critical")
        self.assertLess(unverified.risk_score, 35.0)


if __name__ == "__main__":
    unittest.main()
