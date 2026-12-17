"""Unit tests for HTTP header inspection and HTTP-HDR-001 rule."""

import unittest

from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from scanner.http_inspector import HTTPInspectionError


class TestHTTPRules(unittest.TestCase):
    def setUp(self):
        self.engine = AssessmentEngine()

    def test_http_without_headers_or_inspector_produces_no_findings(self):
        findings = self.engine.assess([Service(name="http", port=8080, state="open")])
        self.assertEqual(findings, [])

    def test_http_missing_security_headers_and_server_disclosure(self):
        svc = Service(
            name="https",
            port=443,
            state="open",
            raw={
                "host": "192.0.2.10",
                "http_url": "https://192.0.2.10:443/",
                "http_headers": {
                    "Server": "Apache/2.4.29 (Ubuntu)",
                    "X-Powered-By": "PHP/7.2",
                },
            },
        )
        findings = self.engine.assess([svc])
        titles = {f.title for f in findings}
        self.assertIn("Missing HTTP Security Headers", titles)
        self.assertIn("HTTP Server Technology Header Disclosure", titles)

        hdr_finding = next(f for f in findings if f.title == "Missing HTTP Security Headers")
        self.assertEqual(hdr_finding.severity, "Low")
        self.assertIn("Strict-Transport-Security", hdr_finding.evidence)
        self.assertIn("X-Content-Type-Options", hdr_finding.evidence)

    def test_hardened_https_headers_produce_no_findings(self):
        svc = Service(
            name="https",
            port=443,
            state="open",
            raw={
                "host": "192.0.2.10",
                "http_headers": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'self'",
                },
            },
        )
        findings = self.engine.assess([svc])
        self.assertEqual(findings, [])

    def test_http_inspector_error_recorded_in_context(self):
        def failing_inspector(_svc):
            raise HTTPInspectionError("connection refused")

        ctx = {"http_inspector": failing_inspector}
        svc = Service(name="http", port=80, state="open", raw={"host": "127.0.0.1"})
        findings = self.engine.assess([svc], context=ctx)
        self.assertEqual(findings, [])
        self.assertEqual(len(ctx.get("http_errors", [])), 1)


if __name__ == "__main__":
    unittest.main()
