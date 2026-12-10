"""Run with: python -m pytest tests/  (or: python tests/test_network_rules.py)"""

import unittest
from engine.assessment_engine import AssessmentEngine


class TestNetworkRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = AssessmentEngine()

    def test_telnet_flagged(self):
        findings = self.engine.assess([{"name": "telnet", "port": 23}])
        self.assertTrue(any(f.rule_id == "NET-TELNET-001" for f in findings))

    def test_ftp_flagged(self):
        findings = self.engine.assess([{"name": "ftp", "port": 21}])
        self.assertTrue(any(f.rule_id == "NET-FTP-001" for f in findings))

    def test_ssh_is_info_not_vulnerability(self):
        findings = self.engine.assess([{"name": "ssh", "port": 22}])
        vulns = [f for f in findings if f.severity in ("High", "Critical", "Medium")]
        self.assertEqual(vulns, [], "open SSH must not be reported as a vulnerability")
        self.assertTrue(any(f.severity == "Info" for f in findings))

    def test_service_triggers_multiple_rules(self):
        # a weird service on both telnet and ftp ports must not be skipped by elif
        findings = self.engine.assess([{"name": "unknown", "port": 21}])
        self.assertTrue(any(f.rule_id == "NET-FTP-001" for f in findings))

    def test_clean_service_has_no_medium_plus(self):
        findings = self.engine.assess([{"name": "http", "port": 8080}])
        self.assertFalse(any(f.severity in ("High", "Critical") for f in findings))

    def test_closed_and_filtered_services_are_ignored(self):
        findings = self.engine.assess([
            {"name": "telnet", "port": 23, "state": "closed"},
            {"name": "ftp", "port": 21, "state": "filtered"},
            {"name": "ssh", "port": 22, "state": "closed"},
        ])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
