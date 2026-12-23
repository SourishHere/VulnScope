"""Unit tests for M3+ component attribution, NVD config evaluation, and CVE matching."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from engine.assessment_engine import AssessmentEngine
from engine.models import Service, SoftwareComponent
from intel.cve_matcher import (
    CVEMatcher,
    compare_versions,
    cpe_match_applies,
    evaluate_cpe_match,
    evaluate_nvd_configurations,
    parse_cpe23,
)
from intel.nvd_client import NVDClient, extract_cves_from_nvd_payload, load_cve_catalog
from scanner.component_extractor import extract_service_components, resolve_components
from scanner.nmap_scanner import parse_nmap_xml

SAMPLE_CVES_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cves.json"


class TestComponentAttributionAndRTSP(unittest.TestCase):
    def test_werkzeug_and_python_runtime_separated(self):
        svc = Service(
            name="http",
            port=5001,
            state="open",
            product="Werkzeug httpd",
            version="3.1.9 Python 3.9.6",
            raw={"host": "127.0.0.1", "protocol": "tcp"},
            cpes=["cpe:/a:python:python:3.9.6"],
            normalized_cpes=["cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*"],
        )
        components, status = extract_service_components(svc)
        by_role = {c.role: c for c in components}

        self.assertEqual(status, "Identified")
        self.assertIn("application", by_role)
        self.assertIn("runtime", by_role)

        # Werkzeug application must keep its own version and NOT inherit Python's CPE
        self.assertEqual(by_role["application"].product, "Werkzeug httpd")
        self.assertEqual(by_role["application"].version, "3.1.9")
        self.assertIsNone(by_role["application"].cpe)

        # Python runtime owns the Python CPE
        self.assertEqual(by_role["runtime"].name, "Python runtime")
        self.assertEqual(by_role["runtime"].product, "Python")
        self.assertEqual(by_role["runtime"].version, "3.9.6")
        self.assertEqual(by_role["runtime"].cpe, "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*")

    def test_rtsp_without_product_marked_unknown_and_supports_manual_override(self):
        xml = """<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="5000"><state state="open"/><service name="rtsp"/></port>
          <port protocol="tcp" portid="7000"><state state="open"/><service name="rtsp"/></port>
        </ports></host></nmaprun>"""
        services = parse_nmap_xml(xml)
        self.assertEqual(len(services), 2)
        for svc in services:
            self.assertEqual(svc.product_identification, "Unknown")
            self.assertEqual(svc.cpes, [])
            self.assertEqual(svc.normalized_cpes, [])
            self.assertEqual(svc.components[0].product, "Unknown")
            self.assertIsNone(svc.components[0].cpe)

        # Missing CPE / Unknown product must not trigger CVE findings
        matcher = CVEMatcher(records=load_cve_catalog(SAMPLE_CVES_PATH))
        findings = AssessmentEngine().assess(services, context={"cve_matcher": matcher})
        self.assertEqual(findings, [])

        # Manual identification can be attached without mutating original scan evidence
        ctx = {
            "manual_identifications": {
                "127.0.0.1:5000": [
                    {
                        "role": "application",
                        "product": "CustomRTSP",
                        "version": "1.2.0",
                        "cpe": "cpe:/a:custom:rtsp:1.2.0",
                    }
                ]
            }
        }
        resolved = resolve_components(services[0], context=ctx)
        self.assertIsNone(services[0].product)  # original scan record untouched
        self.assertTrue(any(c.source == "manual" and c.product == "CustomRTSP" for c in resolved))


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

    def test_exact_vulnerable_version_is_confirmed(self):
        match = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*",
        }
        res = evaluate_cpe_match("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*", match)
        self.assertEqual(res["status"], "Confirmed")
        self.assertTrue(
            cpe_match_applies("cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*", match)
        )

        out = evaluate_cpe_match("cpe:2.3:a:vsftpd_project:vsftpd:3.0.3:*:*:*:*:*:*:*", match)
        self.assertEqual(out["status"], "Not Applicable")

    def test_version_range_inclusive_and_exclusive_boundaries(self):
        bounds = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "versionStartExcluding": "8.5",
            "versionEndExcluding": "9.8",
        }
        self.assertEqual(
            evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:8.5:*:*:*:*:*:*:*", bounds)["status"],
            "Not Applicable",
        )
        self.assertEqual(
            evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:8.6:*:*:*:*:*:*:*", bounds)["status"],
            "Potential",
        )
        self.assertEqual(
            evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:9.8:*:*:*:*:*:*:*", bounds)["status"],
            "Not Applicable",
        )

        inc_bounds = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "8.6",
            "versionEndIncluding": "9.8",
        }
        self.assertEqual(
            evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:8.6:*:*:*:*:*:*:*", inc_bounds)["status"],
            "Potential",
        )
        self.assertEqual(
            evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:9.8p1:*:*:*:*:*:*:*", inc_bounds)["status"],
            "Not Applicable",
        )

    def test_unknown_version_and_wildcard_cpe_never_confirm(self):
        wildcard_only = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
        }
        res_wild = evaluate_cpe_match("cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*", wildcard_only)
        self.assertEqual(res_wild["status"], "Unverified")
        self.assertFalse(cpe_match_applies("cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*", wildcard_only))

        unknown_ver = evaluate_cpe_match(
            "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            {**wildcard_only, "versionStartIncluding": "8.6"},
        )
        self.assertEqual(unknown_ver["status"], "Unverified")

    def test_platform_mismatch_and_unsupported_nvd_configurations(self):
        windows_only_record = {
            "id": "CVE-2099-1001",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*"}
                            ],
                        },
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}
                            ],
                        },
                    ],
                }
            ],
        }
        res_mismatch = evaluate_nvd_configurations(
            windows_only_record,
            "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*",
            platform_tokens={"ubuntu", "linux"},
        )
        self.assertEqual(res_mismatch["status"], "Not Applicable")

        res_unverified_plat = evaluate_nvd_configurations(
            windows_only_record,
            "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*",
            platform_tokens=set(),
        )
        self.assertEqual(res_unverified_plat["status"], "Potential")

        unsupported_record = {
            "id": "CVE-2099-1002",
            "configurations": [
                {
                    "operator": "XOR",
                    "nodes": [],
                }
            ],
        }
        res_unsup = evaluate_nvd_configurations(
            unsupported_record,
            "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*",
        )
        self.assertEqual(res_unsup["status"], "Unsupported")


class TestCVEAttributionAndNVDIntegration(unittest.TestCase):
    def test_python_runtime_cve_not_attributed_to_werkzeug_and_unrelated_cves_excluded(self):
        python_cve = {
            "id": "CVE-2007-4559",
            "description": "tarfile directory traversal in Python",
            "cvss_score": 9.8,
            "severity": "Critical",
            "cvss_severity": "Critical",
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "3.10.9",
                                }
                            ],
                        }
                    ]
                }
            ],
        }
        werkzeug_cve = {
            "id": "CVE-2023-25577",
            "description": "Werkzeug multipart parsing issue",
            "cvss_score": 7.5,
            "severity": "High",
            "cvss_severity": "High",
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:palletsprojects:werkzeug:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "2.2.3",
                                }
                            ],
                        }
                    ]
                }
            ],
        }
        bzip2_cve = {
            "id": "CVE-2019-12900",
            "description": "bzip2 out-of-bounds write",
            "cvss_score": 9.8,
            "severity": "Critical",
            "cvss_severity": "Critical",
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:bzip:bzip2:1.0.6:*:*:*:*:*:*:*",
                                }
                            ],
                        }
                    ]
                }
            ],
        }
        expat_cve = {
            "id": "CVE-2013-0340",
            "description": "Expat entity expansion issue",
            "cvss_score": 6.8,
            "severity": "Medium",
            "cvss_severity": "Medium",
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:libexpat_project:libexpat:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "2.4.0",
                                }
                            ],
                        }
                    ]
                }
            ],
        }

        svc = Service(
            name="http",
            port=5001,
            state="open",
            product="Werkzeug httpd",
            version="3.1.9 Python 3.9.6",
            raw={"host": "127.0.0.1", "protocol": "tcp"},
            cpes=["cpe:/a:python:python:3.9.6"],
            normalized_cpes=["cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*"],
        )

        matcher = CVEMatcher(records=[python_cve, werkzeug_cve, bzip2_cve, expat_cve])
        findings = AssessmentEngine().assess([svc], context={"cve_matcher": matcher})
        cve_findings = [f for f in findings if f.rule_id == "CVE-MATCH-001"]

        # Only Python CVE applies; Werkzeug, bzip2, and Expat CVEs must NOT attach
        self.assertEqual([f.cve for f in cve_findings], ["CVE-2007-4559"])
        f = cve_findings[0]
        self.assertEqual(f.component, "Python runtime")
        self.assertEqual(f.detected_product, "Python")
        self.assertEqual(f.detected_version, "3.9.6")
        self.assertEqual(f.applicability_status, "Potential")
        self.assertEqual(f.cvss_severity, "Critical")
        self.assertEqual(f.risk_level, "Medium")
        self.assertNotIn("affecting Werkzeug", f.title)

        # Werkzeug CVE only triggers when matching Werkzeug CPE evidence exists
        werkzeug_svc = Service(
            name="http",
            port=8000,
            state="open",
            product="Werkzeug httpd",
            version="2.2.2",
            normalized_cpes=["cpe:2.3:a:palletsprojects:werkzeug:2.2.2:*:*:*:*:*:*:*"],
        )
        wz_findings = AssessmentEngine().assess([werkzeug_svc], context={"cve_matcher": matcher})
        self.assertEqual([x.cve for x in wz_findings if x.rule_id == "CVE-MATCH-001"], ["CVE-2023-25577"])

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

        self.assertEqual(by_cve["CVE-2011-2523"].applicability_status, "Confirmed")
        self.assertEqual(by_cve["CVE-2011-2523"].cvss_score, 9.8)
        self.assertEqual(by_cve["CVE-2011-2523"].cvss_severity, "Critical")
        self.assertEqual(by_cve["CVE-2011-2523"].confidence, "High")
        self.assertEqual(by_cve["CVE-2011-2523"].component, "vsftpd")
        self.assertFalse(by_cve["CVE-2011-2523"].needs_manual_verification)

        self.assertEqual(by_cve["CVE-2024-6387"].applicability_status, "Potential")
        self.assertEqual(by_cve["CVE-2024-6387"].cvss_score, 8.1)
        self.assertEqual(by_cve["CVE-2024-6387"].cvss_severity, "High")
        self.assertEqual(by_cve["CVE-2024-6387"].confidence, "Medium")
        self.assertTrue(by_cve["CVE-2024-6387"].needs_manual_verification)

    def test_nvd_and_platform_configuration_preserved_in_payload(self):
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
        self.assertEqual(len(records[0]["configurations"]), 1)
        res = evaluate_nvd_configurations(records[0], "cpe:2.3:o:vendor:fw:1.0:*:*:*:*:*:*:*")
        self.assertEqual(res["status"], "Potential")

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

    @patch("intel.nvd_client.urllib.request.urlopen")
    def test_nvd_network_error_preserves_offline_findings_and_records_error(self, mock_urlopen):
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

    @patch("intel.nvd_client.urllib.request.urlopen")
    def test_nvd_persistent_cache_reload_with_new_client_instance(self, mock_urlopen):
        sample_payload = json.loads(SAMPLE_CVES_PATH.read_text(encoding="utf-8"))
        vsftpd_only = {"vulnerabilities": [sample_payload["vulnerabilities"][0]]}

        resp = MagicMock()
        resp.read.return_value = json.dumps(vsftpd_only).encode("utf-8")
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        mock_urlopen.return_value = resp

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = Path(tmpdir) / "persisted_cache.json"
            cpe = "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"

            client1 = NVDClient(cache_path=cache_file)
            first = client1.fetch_cves_for_cpe(cpe)

            client2 = NVDClient(cache_path=cache_file)
            reloaded = client2.fetch_cves_for_cpe(cpe)

            self.assertEqual(len(first), 1)
            self.assertEqual(reloaded, first)
            mock_urlopen.assert_called_once()


class TestPostReviewRegressionCases(unittest.TestCase):
    def test_unrelated_application_and_library_cpes_not_assigned_to_primary_app(self):
        unrelated_app_svc = Service(
            name="http",
            port=8080,
            state="open",
            product="CustomApp",
            version="1.2",
            normalized_cpes=["cpe:2.3:a:othervendor:otherapp:4.0:*:*:*:*:*:*:*"],
        )
        comps, _ = extract_service_components(unrelated_app_svc)
        app_comp = next(c for c in comps if c.role == "application")
        self.assertEqual(app_comp.product, "CustomApp")
        self.assertIsNone(app_comp.cpe)
        self.assertEqual(app_comp.identification_status, "Partial")

        unrelated_cve = {
            "id": "CVE-2099-2001",
            "cvss_score": 8.0,
            "severity": "High",
            "cvss_severity": "High",
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:othervendor:otherapp:4.0:*:*:*:*:*:*:*"}
                            ],
                        }
                    ]
                }
            ],
        }
        findings = AssessmentEngine().assess(
            [unrelated_app_svc],
            context={"cve_matcher": CVEMatcher(records=[unrelated_cve])},
        )
        self.assertTrue(
            all(f.component != "CustomApp" for f in findings if f.rule_id == "CVE-MATCH-001")
        )

        unrelated_lib_svc = Service(
            name="http",
            port=8081,
            state="open",
            product="Werkzeug httpd",
            version="3.1.9",
            normalized_cpes=["cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*"],
        )
        lib_comps, _ = extract_service_components(unrelated_lib_svc)
        wz_comp = next(c for c in lib_comps if c.role == "application")
        self.assertIsNone(wz_comp.cpe)
        self.assertEqual(wz_comp.identification_status, "Partial")

    def test_escaped_cpe_attributes_parsed_cleanly_in_component_extractor(self):
        svc = Service(
            name="http",
            port=8443,
            state="open",
            product="Web:Server",
            version="1:2",
            normalized_cpes=[r"cpe:2.3:a:acme\:corp:web\:server:1\:2:sp1:*:*:*:*:*:*"],
        )
        comps, prod_status = extract_service_components(svc)
        app_comp = next(c for c in comps if c.role == "application")
        self.assertEqual(prod_status, "Identified")
        self.assertEqual(app_comp.vendor, "acme:corp")
        self.assertEqual(app_comp.cpe, r"cpe:2.3:a:acme\:corp:web\:server:1\:2:sp1:*:*:*:*:*:*")

    def test_version_update_matching_within_ranges(self):
        crit = {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:vendor:app:*:sp1:*:*:*:*:*:*",
            "versionStartIncluding": "2.0",
            "versionEndExcluding": "2.5",
        }
        matched = evaluate_cpe_match("cpe:2.3:a:vendor:app:2.1:sp1:*:*:*:*:*:*", crit)
        mismatch_upd = evaluate_cpe_match("cpe:2.3:a:vendor:app:2.1:sp2:*:*:*:*:*:*", crit)
        unknown_upd = evaluate_cpe_match("cpe:2.3:a:vendor:app:2.1:*:*:*:*:*:*:*", crit)

        self.assertEqual(matched["status"], "Potential")
        self.assertEqual(mismatch_upd["status"], "Not Applicable")
        self.assertEqual(unknown_upd["status"], "Potential")
        self.assertIn("update='sp1' not verified", unknown_upd["platform_condition"])

    def test_banner_alone_does_not_prove_host_os_for_vulnerable_false_os_condition(self):
        win_only = {
            "id": "CVE-2099-3001",
            "cvss_score": 7.5,
            "severity": "High",
            "cvss_severity": "High",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"}
                            ],
                        },
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}
                            ],
                        },
                    ],
                }
            ],
        }
        banner_only_svc = Service(
            name="ssh",
            port=22,
            state="open",
            product="OpenSSH",
            version="8.9p1",
            extrainfo="Ubuntu Linux",
            raw={"host": "192.0.2.50", "protocol": "tcp"},
            normalized_cpes=["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"],
        )
        matcher = CVEMatcher(records=[win_only])
        res_banner_only = matcher.match_service(banner_only_svc)
        self.assertEqual(len(res_banner_only), 1)
        self.assertEqual(res_banner_only[0].applicability_status, "Potential")

        with_linux_os = Service(
            name="ssh",
            port=22,
            state="open",
            product="OpenSSH",
            version="8.9p1",
            raw={
                "host": "192.0.2.50",
                "protocol": "tcp",
                "platform_cpes": ["cpe:2.3:o:linux:linux_kernel:5.15:*:*:*:*:*:*:*"],
            },
            normalized_cpes=["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"],
        )
        self.assertEqual(matcher.match_service(with_linux_os), [])

        with_win_os = Service(
            name="ssh",
            port=22,
            state="open",
            product="OpenSSH",
            version="8.9p1",
            raw={
                "host": "192.0.2.51",
                "protocol": "tcp",
                "platform_cpes": ["cpe:2.3:o:microsoft:windows:10:*:*:*:*:*:*:*"],
            },
            normalized_cpes=["cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"],
        )
        res_win = matcher.match_service(with_win_os)
        self.assertEqual(len(res_win), 1)
        self.assertEqual(res_win[0].applicability_status, "Confirmed")

    def test_supporting_software_multiple_nested_and_negated_configurations(self):
        app_cpe = "cpe:2.3:a:palletsprojects:werkzeug:2.2.2:*:*:*:*:*:*:*"
        py_ok = "cpe:2.3:a:python:python:3.9.6:*:*:*:*:*:*:*"
        py_new = "cpe:2.3:a:python:python:3.11.2:*:*:*:*:*:*:*"
        ssl_ok = "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"

        single_sw_record = {
            "id": "CVE-2099-4001",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": app_cpe}]},
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "3.10.0",
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        self.assertEqual(
            evaluate_nvd_configurations(single_sw_record, app_cpe, supporting_cpes=[app_cpe, py_ok])["status"],
            "Confirmed",
        )
        self.assertEqual(
            evaluate_nvd_configurations(single_sw_record, app_cpe, supporting_cpes=[app_cpe, py_new])["status"],
            "Not Applicable",
        )
        self.assertEqual(
            evaluate_nvd_configurations(single_sw_record, app_cpe, supporting_cpes=[app_cpe])["status"],
            "Potential",
        )

        multi_sw_record = {
            "id": "CVE-2099-4002",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": app_cpe}]},
                        {
                            "operator": "AND",
                            "cpeMatch": [
                                {"vulnerable": False, "criteria": py_ok},
                                {"vulnerable": False, "criteria": ssl_ok},
                            ],
                        },
                    ],
                }
            ],
        }
        self.assertEqual(
            evaluate_nvd_configurations(multi_sw_record, app_cpe, supporting_cpes=[app_cpe, py_ok, ssl_ok])["status"],
            "Confirmed",
        )
        self.assertEqual(
            evaluate_nvd_configurations(multi_sw_record, app_cpe, supporting_cpes=[app_cpe, py_ok])["status"],
            "Potential",
        )

        nested_record = {
            "id": "CVE-2099-4003",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": app_cpe}]},
                        {
                            "operator": "OR",
                            "nodes": [
                                {
                                    "operator": "AND",
                                    "cpeMatch": [
                                        {"vulnerable": False, "criteria": py_ok},
                                        {"vulnerable": False, "criteria": ssl_ok},
                                    ],
                                },
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {"vulnerable": False, "criteria": "cpe:2.3:a:pypy:pypy:7.3:*:*:*:*:*:*:*"}
                                    ],
                                },
                            ],
                        },
                    ],
                }
            ],
        }
        self.assertEqual(
            evaluate_nvd_configurations(nested_record, app_cpe, supporting_cpes=[app_cpe, py_ok, ssl_ok])["status"],
            "Confirmed",
        )
        self.assertEqual(
            evaluate_nvd_configurations(nested_record, app_cpe, supporting_cpes=[app_cpe, py_new, ssl_ok])["status"],
            "Potential",
        )

        negated_record = {
            "id": "CVE-2099-4004",
            "configurations": [
                {
                    "operator": "AND",
                    "nodes": [
                        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": app_cpe}]},
                        {
                            "operator": "OR",
                            "negate": True,
                            "cpeMatch": [
                                {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}
                            ],
                        },
                    ],
                }
            ],
        }
        self.assertEqual(
            evaluate_nvd_configurations(
                negated_record,
                app_cpe,
                platform_cpes=["cpe:2.3:o:linux:linux_kernel:5.15:*:*:*:*:*:*:*"],
            )["status"],
            "Confirmed",
        )
        self.assertEqual(
            evaluate_nvd_configurations(
                negated_record,
                app_cpe,
                platform_cpes=["cpe:2.3:o:microsoft:windows:10:*:*:*:*:*:*:*"],
            )["status"],
            "Not Applicable",
        )
        self.assertEqual(
            evaluate_nvd_configurations(negated_record, app_cpe)["status"],
            "Potential",
        )


if __name__ == "__main__":
    unittest.main()
