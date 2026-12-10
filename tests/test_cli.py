"""Unit tests for the main.py CLI (--sample, --xml, --target, --authorized)."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main as cli
from engine.models import Service
from scanner.nmap_scanner import NmapScanError

SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"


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


if __name__ == "__main__":
    unittest.main()
