"""Unit tests for HTTP header inspection, per-header checks, and server disclosure."""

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

    def test_http_missing_security_headers_checked_individually_with_purposes(self):
        svc = Service(
            name="https",
            port=443,
            state="open",
            product="Werkzeug httpd",
            version="3.1.9",
            raw={
                "host": "192.0.2.10",
                "http_url": "https://192.0.2.10:443/",
                "http_headers": {
                    "Server": "Werkzeug/3.1.9 Python/3.9.6",
                    "X-Powered-By": "Flask",
                },
            },
        )
        findings = self.engine.assess([svc])
        by_title = {f.title: f for f in findings}

        self.assertIn("Missing HTTP Security Header: Strict-Transport-Security", by_title)
        self.assertIn("Missing HTTP Security Header: Content-Security-Policy", by_title)
        self.assertIn("Missing HTTP Security Header: X-Frame-Options", by_title)
        self.assertIn("Missing HTTP Security Header: X-Content-Type-Options", by_title)
        self.assertIn("HTTP Server Technology Header Disclosure", by_title)

        # Missing HSTS on HTTPS should be more severe than X-Content-Type-Options
        self.assertEqual(
            by_title["Missing HTTP Security Header: Strict-Transport-Security"].severity,
            "Medium",
        )
        self.assertEqual(
            by_title["Missing HTTP Security Header: X-Content-Type-Options"].severity,
            "Low",
        )

        disclosure = by_title["HTTP Server Technology Header Disclosure"]
        self.assertEqual(disclosure.severity, "Info")
        self.assertIn("Werkzeug/3.1.9 Python/3.9.6", disclosure.evidence)
        self.assertIn("does not prove", disclosure.description.lower())

    def test_configurable_expected_http_headers(self):
        svc = Service(
            name="http",
            port=80,
            state="open",
            raw={
                "host": "192.0.2.10",
                "http_headers": {"X-Content-Type-Options": "nosniff"},
            },
        )
        findings = self.engine.assess(
            [svc],
            context={"expected_http_headers": ["X-Content-Type-Options", "Referrer-Policy"]},
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("Referrer-Policy", findings[0].title)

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
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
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
