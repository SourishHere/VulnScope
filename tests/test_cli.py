"""Unit tests for the main.py CLI (--sample, --xml, --target, --authorized)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main as cli
from engine.models import Service
from scanner.nmap_scanner import NmapScanError

SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"
SAMPLE_CVES_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cves.json"


class TestCLI(unittest.TestCase):
    def test_sample_mode_runs_without_nmap(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = cli.main(["--sample"])
        output = stdout.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("VULNSCOPE ASSESSMENT", output)
        self.assertIn("NET-TELNET-001", output)

    def test_xml_mode_runs_sample_nmap_fixture(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = cli.main(["--xml", str(SAMPLE_XML_PATH)])
        output = stdout.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("Discovered services (5):", output)
        self.assertIn("192.0.2.10:21/tcp", output)
        self.assertIn("NET-FTP-001", output)
        self.assertIn("NET-TELNET-001", output)

    def test_xml_mode_missing_file_returns_nonzero(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = cli.main(["--xml", "does_not_exist.xml"])
        self.assertEqual(rc, 1)
        self.assertIn("Error reading XML file", stderr.getvalue())

    def test_xml_mode_malformed_file_returns_nonzero(self):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as tmp:
            tmp.write("<nmaprun><broken")
            tmp_path = Path(tmp.name)
        try:
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = cli.main(["--xml", str(tmp_path)])
            self.assertEqual(rc, 1)
            self.assertIn("Error parsing Nmap XML", stderr.getvalue())
        finally:
            tmp_path.unlink(missing_ok=True)

    @patch("main.scan_target")
    def test_target_requires_authorized_flag(self, mock_scan):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = cli.main(["--target", "127.0.0.1"])
        self.assertEqual(rc, 1)
        self.assertIn("--authorized", stderr.getvalue())
        mock_scan.assert_not_called()

    @patch("main.scan_target")
    def test_target_with_authorized_prints_clean_zero_finding_scan(self, mock_scan):
        mock_scan.return_value = [
            Service(name="http", port=8080, state="open", raw={"host": "127.0.0.1", "protocol": "tcp"})
        ]
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = cli.main(["--target", "127.0.0.1", "--authorized"])
        output = stdout.getvalue()
        self.assertEqual(rc, 0)
        mock_scan.assert_called_once_with("127.0.0.1", timeout=120)
        self.assertIn("Target: 127.0.0.1", output)
        self.assertIn("Total findings: 0", output)

    @patch("main.scan_target")
    def test_target_scan_failure_returns_nonzero(self, mock_scan):
        mock_scan.side_effect = NmapScanError("Nmap executable not found.")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = cli.main(["--target", "127.0.0.1", "--authorized"])
        self.assertEqual(rc, 1)
        self.assertIn("Scan error for target '127.0.0.1'", stderr.getvalue())

    def test_xml_with_cve_db_reports_cve_findings(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = cli.main(["--xml", str(SAMPLE_XML_PATH), "--cve-db", str(SAMPLE_CVES_PATH)])
        output = stdout.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("CVE-MATCH-001", output)
        self.assertIn("CVE-2011-2523", output)
        self.assertIn("CVE-2024-6387", output)
        self.assertIn("CVSS       : 9.8", output)
        self.assertIn("Host       : 192.0.2.10", output)

    def test_missing_cve_db_returns_nonzero(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = cli.main(["--xml", str(SAMPLE_XML_PATH), "--cve-db", "missing_cves.json"])
        self.assertEqual(rc, 1)
        self.assertIn("CVE intelligence error", stderr.getvalue())

    def test_top_and_json_out_options(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = Path(tmpdir) / "report.json"
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = cli.main([
                    "--xml",
                    str(SAMPLE_XML_PATH),
                    "--cve-db",
                    str(SAMPLE_CVES_PATH),
                    "--top",
                    "2",
                    "--json-out",
                    str(report_path),
                ])
            output = stdout.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("showing top 2 of 5 by risk score", output)
            self.assertIn("Overall Risk: Critical", output)
            self.assertTrue(report_path.exists())

            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["total_findings"], 5)
            self.assertEqual(len(data["findings"]), 5)
            self.assertEqual(data["findings"][0]["cve"], "CVE-2011-2523")
            self.assertIn("risk_score", data["findings"][0])

    def test_save_history_show_and_report_exports(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli.db"
            csv_path = Path(tmpdir) / "out.csv"
            html_path = Path(tmpdir) / "out.html"
            md_path = Path(tmpdir) / "out.md"

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = cli.main([
                    "--xml", str(SAMPLE_XML_PATH),
                    "--cve-db", str(SAMPLE_CVES_PATH),
                    "--save", "--db", str(db_path),
                    "--csv-out", str(csv_path),
                    "--html-out", str(html_path),
                    "--md-out", str(md_path),
                ])
            self.assertEqual(rc, 0)
            self.assertIn("Saved assessment #1", stdout.getvalue())
            self.assertTrue(csv_path.exists() and html_path.exists() and md_path.exists())

            hist_out = io.StringIO()
            with redirect_stdout(hist_out):
                rc_hist = cli.main(["--history", "--db", str(db_path)])
            self.assertEqual(rc_hist, 0)
            self.assertIn("#1 |", hist_out.getvalue())

            show_out = io.StringIO()
            with redirect_stdout(show_out):
                rc_show = cli.main(["--show-assessment", "1", "--db", str(db_path)])
            self.assertEqual(rc_show, 0)
            self.assertIn("Assessment ID: #1", show_out.getvalue())
            self.assertIn("CVE-2011-2523", show_out.getvalue())


if __name__ == "__main__":
    unittest.main()
