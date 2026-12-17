"""Unit tests for M3.2 CPE/version matching, NVD payload parsing, and CVE rules."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from intel.cve_matcher import CVEMatcher, compare_versions, cpe_match_applies, parse_cpe23
from intel.nvd_client import NVDClient, NVDError, extract_cves_from_nvd_payload, load_cve_catalog

SAMPLE_CVES_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cves.json"


class TestVersionAndCPEMatching(unittest.TestCase):
    def test_compare_versions_dotted_and_patch_suffixes(self):
        self.assertEqual(compare_versions("2.3.4", "2.3.4"), 0)
        self.assertEqual(compare_versions("2.3.4", "2.3.5"), -1)
        self.assertEqual(compare_versions("8.9p1", "8.6"), 1)
        self.assertEqual(compare_versions("8.9p1", "9.8"), -1)
        self.assertEqual(compare_versions("9.8p1", "9.8"), 1)
        self.assertEqual(compare_versions("1.0rc1", "1.0"), -1)

    def test_parse_cpe23_handles_escaped_characters(self):
        parts = parse_cpe23(r"cpe:2.3:a:v:p:1\:2:*:*:*:*:*:*:*")
        self.assertIsNotNone(parts)
        self.assertEqual(len(parts), 11)
        self.assertEqual(parts[3], "1:2")
        self.assertIsNone(parse_cpe23("cpe:/a:v:p:1"))

    def test_exact_cpe_match_applies(self):
        match = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
        }
        self.assertTrue(
            cpe_match_applies("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*", match)
        )
        self.assertFalse(
            cpe_match_applies("cpe:2.3:a:vsftpd_project:vsftpd:3.0.3:*:*:*:*:*:*:*", match)
        )

    def test_version_range_and_update_field_matching(self):
        range_match = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "8.6",
            "versionEndIncluding": "9.8",
        }
        self.assertTrue(
            cpe_match_applies("cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*", range_match)
        )
        self.assertFalse(
            cpe_match_applies("cpe:2.3:a:openbsd:openssh:9.8p1:*:*:*:*:*:*:*", range_match)
        )
        self.assertFalse(
            cpe_match_applies("cpe:2.3:a:openbsd:openssh:8.4p1:*:*:*:*:*:*:*", range_match)
        )

        update_match = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:8.5:p1:*:*:*:*:*:*",
        }
        self.assertTrue(
            cpe_match_applies("cpe:2.3:a:openbsd:openssh:8.5p1:*:*:*:*:*:*:*", update_match)
        )

    def test_rejects_unversioned_cpe_and_non_vulnerable_entries(self):
        unbounded = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        }
        self.assertFalse(
            cpe_match_applies("cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*", unbounded)
        )
        self.assertFalse(
            cpe_match_applies(
                "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*:*",
                {**unbounded, "versionStartIncluding": "8.6"},
            )
        )
        self.assertFalse(
            cpe_match_applies(
                "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
                {
                    "vulnerable": False,
                    "criteria": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
                },
            )
        )


class TestNVDClientAndEngineIntegration(unittest.TestCase):
    def test_loads_verified_sample_nvd_catalog_and_matches_services(self):
        records = load_cve_catalog(SAMPLE_CVES_PATH)
        self.assertEqual(len(records), 2)

        matcher = CVEMatcher(records=records)
        engine = AssessmentEngine()

        services = [
            Service(
                name="ftp",
                port=21,
                state="open",
                product="vsftpd",
                version="2.3.4",
                raw={"host": "192.0.2.10", "protocol": "tcp"},
                cpes=["cpe:/a:vsftpd_project:vsftpd:2.3.4"],
                normalized_cpes=["cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"],
            ),
            Service(
                name="ssh",
                port=22,
                state="open",
                product="OpenSSH",
                version="8.9p1",
                extrainfo="Ubuntu Linux; protocol 2.0",
                raw={"host": "192.0.2.10", "protocol": "tcp"},
                cpes=["cpe:/a:openbsd:openssh:8.9p1"],
                normalized_cpes=["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"],
            ),
            # Closed service must not produce CVE findings
            Service(
                name="ftp",
                port=2121,
                state="closed",
                product="vsftpd",
                version="2.3.4",
                raw={"host": "192.0.2.10", "protocol": "tcp"},
                normalized_cpes=["cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"],
            ),
        ]

        findings = engine.assess(services, context={"cve_matcher": matcher})
        cve_findings = [f for f in findings if f.rule_id == "CVE-MATCH-001"]

        self.assertEqual(len(cve_findings), 2)
        by_cve = {f.cve: f for f in cve_findings}

        self.assertIn("CVE-2011-2523", by_cve)
        self.assertEqual(by_cve["CVE-2011-2523"].severity, "Critical")
        self.assertEqual(by_cve["CVE-2011-2523"].cvss_score, 9.8)
        self.assertEqual(by_cve["CVE-2011-2523"].confidence, "High")
        self.assertEqual(by_cve["CVE-2011-2523"].host, "192.0.2.10")
        self.assertTrue(by_cve["CVE-2011-2523"].needs_manual_verification)

        self.assertIn("CVE-2024-6387", by_cve)
        self.assertEqual(by_cve["CVE-2024-6387"].severity, "High")
        self.assertEqual(by_cve["CVE-2024-6387"].cvss_score, 8.1)
        # Distro-tagged range match is downgraded to Medium confidence and flagged for verification
        self.assertEqual(by_cve["CVE-2024-6387"].confidence, "Medium")
        self.assertTrue(by_cve["CVE-2024-6387"].needs_manual_verification)

    def test_skips_multinode_and_hardware_configurations(self):
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2099-0001",
                        "descriptions": [{"lang": "en", "value": "Hardware-specific combo"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                            ]
                        },
                        "configurations": [
                            {
                                "operator": "AND",
                                "nodes": [
                                    {
                                        "operator": "OR",
                                        "cpeMatch": [
                                            {"vulnerable": True, "criteria": "cpe:2.3:o:vendor:fw:1.0:*:*:*:*:*:*:*"}
                                        ],
                                    },
                                    {
                                        "operator": "OR",
                                        "cpeMatch": [
                                            {"vulnerable": False, "criteria": "cpe:2.3:h:vendor:hw:-:*:*:*:*:*:*:*"}
                                        ],
                                    },
                                ],
                            }
                        ],
                    }
                }
            ]
        }
        records = extract_cves_from_nvd_payload(payload)
        self.assertEqual(records[0]["cpe_matches"], [])

    @patch("intel.nvd_client.urllib.request.urlopen")
    def test_nvd_client_fetches_and_caches_results(self, mock_urlopen):
        sample_payload = json.loads(SAMPLE_CVES_PATH.read_text(encoding="utf-8"))
        vsftpd_only = {"vulnerabilities": [sample_payload["vulnerabilities"][0]]}

        resp = MagicMock()
        resp.read.return_value = json.dumps(vsftpd_only).encode("utf-8")
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        mock_urlopen.return_value = resp

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = Path(tmpdir) / "nvd_cache.json"
            client = NVDClient(cache_path=cache_file)
            cpe = "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"

            first = client.fetch_cves_for_cpe(cpe)
            second = client.fetch_cves_for_cpe(cpe)

            self.assertEqual(len(first), 1)
            self.assertEqual(first[0]["id"], "CVE-2011-2523")
            self.assertEqual(first, second)
            mock_urlopen.assert_called_once()
            self.assertTrue(cache_file.exists())

            # Reloading from disk cache avoids network calls
            reloaded_client = NVDClient(cache_path=cache_file)
            cached = reloaded_client.fetch_cves_for_cpe(cpe)
            self.assertEqual(cached[0]["id"], "CVE-2011-2523")
            mock_urlopen.assert_called_once()

    @patch("intel.nvd_client.urllib.request.urlopen")
    def test_nvd_network_error_is_recorded_not_silent_crash(self, mock_urlopen):
        mock_urlopen.side_effect = OSError("network unreachable")
        client = NVDClient()
        matcher = CVEMatcher(nvd_client=client)
        engine = AssessmentEngine()
        svc = Service(
            name="ftp",
            port=21,
            state="open",
            normalized_cpes=["cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"],
        )
        ctx = {"cve_matcher": matcher}
        findings = engine.assess([svc], context=ctx)
        self.assertTrue(any(f.rule_id == "NET-FTP-001" for f in findings))
        self.assertEqual(len(ctx.get("nvd_errors", [])), 1)


if __name__ == "__main__":
    unittest.main()
