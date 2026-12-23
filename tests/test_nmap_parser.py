"""Unit tests for Nmap XML parsing (no live Nmap scan required)."""

import unittest
from pathlib import Path

from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from scanner.nmap_scanner import NmapParseError, parse_nmap_xml

SAMPLE_XML_PATH = Path(__file__).resolve().parent.parent / "sample_data" / "sample_nmap.xml"


class TestNmapParser(unittest.TestCase):
    def test_sample_fixture_multiple_hosts_and_open_ports_only(self):
        xml_data = SAMPLE_XML_PATH.read_text(encoding="utf-8")
        services = parse_nmap_xml(xml_data)

        # Fixture has 5 open ports across 2 hosts (closed port 23 and filtered port 80 skipped)
        self.assertEqual(len(services), 5)
        self.assertTrue(all(isinstance(s, Service) for s in services))
        self.assertTrue(all(s.state == "open" for s in services))

        hosts = {s.raw["host"] for s in services}
        self.assertEqual(hosts, {"192.0.2.10", "2001:db8::10"})

    def test_one_host_multiple_open_ports_and_protocols(self):
        xml_data = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <address addr="10.0.0.5" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="22">
                <state state="open"/>
                <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="protocol 2.0"/>
              </port>
              <port protocol="udp" portid="161">
                <state state="open"/>
                <service name="snmp"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        services = parse_nmap_xml(xml_data)
        self.assertEqual(len(services), 2)

        ssh, snmp = services
        self.assertEqual(ssh.port, 22)
        self.assertEqual(ssh.name, "ssh")
        self.assertEqual(ssh.product, "OpenSSH")
        self.assertEqual(ssh.version, "8.9p1")
        self.assertEqual(ssh.extrainfo, "protocol 2.0")
        self.assertEqual(ssh.raw["host"], "10.0.0.5")
        self.assertEqual(ssh.raw["protocol"], "tcp")

        self.assertEqual(snmp.port, 161)
        self.assertEqual(snmp.name, "snmp")
        self.assertIsNone(snmp.version)
        self.assertIsNone(snmp.product)
        self.assertEqual(snmp.raw["protocol"], "udp")

    def test_missing_service_element_and_missing_version(self):
        xml_data = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="8080">
                <state state="open"/>
              </port>
              <port protocol="tcp" portid="8443">
                <state state="open"/>
                <service name="https"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        services = parse_nmap_xml(xml_data)
        self.assertEqual(len(services), 2)
        self.assertEqual(services[0].name, "")
        self.assertIsNone(services[0].version)
        self.assertIsNone(services[0].product)
        self.assertEqual(services[1].name, "https")
        self.assertIsNone(services[1].version)

    def test_closed_filtered_and_open_filtered_ports_skipped(self):
        xml_data = """<?xml version="1.0"?>
        <nmaprun scanner="nmap">
          <host>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="21">
                <state state="closed"/>
                <service name="ftp"/>
              </port>
              <port protocol="tcp" portid="23">
                <state state="filtered"/>
                <service name="telnet"/>
              </port>
              <port protocol="udp" portid="53">
                <state state="open|filtered"/>
                <service name="domain"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        services = parse_nmap_xml(xml_data)
        self.assertEqual(services, [])

    def test_malformed_or_non_nmap_xml_raises(self):
        for bad_xml in ("", "   ", "<nmaprun><host></nmaprun>", "<notnmap/>"):
            with self.assertRaises(NmapParseError):
                parse_nmap_xml(bad_xml)

    def test_extracts_original_and_normalized_cpes(self):
        xml_data = """<nmaprun><host><address addr="192.0.2.20" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="4.7p1">
        <cpe>cpe:/a:openbsd:openssh:4.7p1</cpe></service></port></ports></host></nmaprun>"""
        service = parse_nmap_xml(xml_data)[0]
        self.assertEqual(service.cpes, ["cpe:/a:openbsd:openssh:4.7p1"])
        self.assertEqual(service.normalized_cpes, ["cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*"])
        self.assertEqual(service.version, "4.7p1")

    def test_missing_cpe_does_not_drop_service(self):
        xml_data = """<nmaprun><host><address addr="192.0.2.21" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="3306"><state state="open"/>
        <service name="mysql"/></port></ports></host></nmaprun>"""
        service = parse_nmap_xml(xml_data)[0]
        self.assertEqual(service.cpes, [])
        self.assertEqual(service.normalized_cpes, [])
        self.assertEqual(service.name, "mysql")
    def test_parsed_services_integrate_with_assessment_engine(self):
        xml_data = SAMPLE_XML_PATH.read_text(encoding="utf-8")
        services = parse_nmap_xml(xml_data)
        findings = AssessmentEngine().assess(services)
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("NET-FTP-001", rule_ids)
        self.assertIn("NET-TELNET-001", rule_ids)
        self.assertIn("NET-SSH-INFO", rule_ids)
        # Closed telnet on 192.0.2.10 must not trigger a second telnet finding
        self.assertEqual(rule_ids.count("NET-TELNET-001"), 1)

    def test_extracts_host_os_evidence_and_skips_low_accuracy_guesses(self):
        xml_data = """<nmaprun><host>
        <address addr="192.0.2.40" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/></port></ports>
        <os>
          <osmatch name="Ubuntu 22.04 Linux" accuracy="96">
            <osclass type="general purpose" vendor="Linux" osfamily="Linux" accuracy="96">
              <cpe>cpe:/o:linux:linux_kernel:5</cpe>
            </osclass>
          </osmatch>
          <osmatch name="Microsoft Windows 10" accuracy="40">
            <osclass type="general purpose" vendor="Microsoft" osfamily="Windows" accuracy="40">
              <cpe>cpe:/o:microsoft:windows:10</cpe>
            </osclass>
          </osmatch>
        </os>
        </host></nmaprun>"""
        svc = parse_nmap_xml(xml_data)[0]
        self.assertEqual(svc.raw["platform_cpes"], ["cpe:2.3:o:linux:linux_kernel:5:*:*:*:*:*:*:*"])
        self.assertEqual(len(svc.raw["os_matches"]), 2)
        self.assertEqual(svc.raw["os_matches"][0]["name"], "Ubuntu 22.04 Linux")


if __name__ == "__main__":
    unittest.main()
