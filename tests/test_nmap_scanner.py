"""Unit tests for Nmap subprocess runner and target validation (mocked)."""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from scanner.nmap_scanner import (
    NmapParseError,
    NmapScanError,
    run_nmap_scan,
    scan_target,
    validate_target,
)


VALID_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNmapScanner(unittest.TestCase):
    def test_validate_target_accepts_ipv4_ipv6_and_hostname(self):
        self.assertEqual(validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_target("::1"), "::1")
        self.assertEqual(validate_target("localhost"), "localhost")
        self.assertEqual(validate_target("lab-01.example.local"), "lab-01.example.local")

    def test_validate_target_rejects_options_and_unsafe_inputs(self):
        bad_targets = [
            "",
            "   ",
            "-sV",
            "--script=vuln",
            " -oN out.txt",
            "127.0.0.1/24",
            "127.0.0.1;whoami",
            "127.0.0.1 127.0.0.2",
        ]
        for bad in bad_targets:
            with self.assertRaises(NmapScanError):
                validate_target(bad)

    @patch("scanner.nmap_scanner.subprocess.run")
    def test_valid_xml_from_mocked_nmap_process(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout=VALID_XML, stderr="")
        services = scan_target("127.0.0.1", timeout=30)

        mock_run.assert_called_once()
        args, kwargs = mock_run.call_args
        self.assertEqual(args[0], ["nmap", "-sV", "-oX", "-", "127.0.0.1"])
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], 30)

        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].name, "ssh")
        self.assertEqual(services[0].port, 22)
        self.assertEqual(services[0].version, "9.0")
        self.assertEqual(services[0].raw["host"], "127.0.0.1")

    @patch("scanner.nmap_scanner.subprocess.run")
    def test_missing_nmap_executable_raises_clear_error(self, mock_run):
        mock_run.side_effect = FileNotFoundError("nmap not found")
        with self.assertRaises(NmapScanError) as ctx:
            run_nmap_scan("127.0.0.1")
        self.assertIn("not found", str(ctx.exception).lower())

    @patch("scanner.nmap_scanner.subprocess.run")
    def test_timeout_raises_nmap_scan_error(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(cmd=["nmap"], timeout=5)
        with self.assertRaises(NmapScanError) as ctx:
            run_nmap_scan("127.0.0.1", timeout=5)
        self.assertIn("timed out", str(ctx.exception).lower())

    @patch("scanner.nmap_scanner.subprocess.run")
    def test_nonzero_exit_code_raises_nmap_scan_error(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1, stdout="", stderr="Failed to resolve target."
        )
        with self.assertRaises(NmapScanError) as ctx:
            run_nmap_scan("127.0.0.1")
        self.assertIn("Failed to resolve target", str(ctx.exception))

    @patch("scanner.nmap_scanner.subprocess.run")
    def test_invalid_xml_from_nmap_raises_parse_error(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0, stdout="<broken", stderr="")
        with self.assertRaises(NmapParseError):
            scan_target("127.0.0.1")


if __name__ == "__main__":
    unittest.main()
