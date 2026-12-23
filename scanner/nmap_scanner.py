"""Nmap subprocess runner and XML parser (Milestone 2).

Keeps subprocess execution, XML parsing, and target validation separate so
parser and scanner behaviour can be tested independently without live scans.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Optional

from engine.models import Service
from scanner.component_extractor import extract_service_components
from scanner.cpe import normalize_cpe

DEFAULT_TIMEOUT = 120

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class NmapError(Exception):
    """Base exception for Nmap scanning and XML parsing failures."""


class NmapScanError(NmapError):
    """Raised when target validation or Nmap subprocess execution fails."""


class NmapParseError(NmapError):
    """Raised when Nmap XML output is empty, malformed, or invalid."""


def validate_target(target: str) -> str:
    """Validate and return a single IPv4/IPv6 address or hostname.

    Rejects option-like values (starting with '-'), whitespace, CIDR ranges,
    and shell metacharacters so targets cannot be interpreted as Nmap flags or
    broaden scan scope.
    """
    if not isinstance(target, str):
        raise NmapScanError("Target must be a non-empty string.")

    cleaned = target.strip()
    if not cleaned:
        raise NmapScanError("Target must not be empty.")
    if cleaned.startswith("-"):
        raise NmapScanError("Invalid target: must not start with '-'.")
    if any(ch.isspace() for ch in cleaned):
        raise NmapScanError("Invalid target: whitespace is not allowed.")

    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    if len(cleaned) > 253 or cleaned.endswith("."):
        raise NmapScanError(f"Invalid target hostname or IP: '{cleaned}'.")

    labels = cleaned.split(".")
    if all(_HOSTNAME_LABEL_RE.match(label) for label in labels):
        return cleaned

    raise NmapScanError(f"Invalid target hostname or IP: '{cleaned}'.")


def build_nmap_command(target: str) -> list[str]:
    """Build the Nmap command list for service/version detection with XML stdout."""
    clean_target = validate_target(target)
    cmd = ["nmap"]
    try:
        if ipaddress.ip_address(clean_target).version == 6:
            cmd.append("-6")
    except ValueError:
        pass
    cmd.extend(["-sV", "-oX", "-", clean_target])
    return cmd


def _extract_host_address(host_elem: ET.Element) -> tuple[str, Optional[str]]:
    """Return the primary IPv4/IPv6 address and addrtype for a <host> element."""
    fallback_addr: Optional[str] = None
    fallback_type: Optional[str] = None
    for addr_elem in host_elem.findall("address"):
        addr = addr_elem.get("addr")
        addr_type = addr_elem.get("addrtype")
        if not addr:
            continue
        if addr_type in ("ipv4", "ipv6"):
            return addr, addr_type
        if fallback_addr is None:
            fallback_addr, fallback_type = addr, addr_type
    return (fallback_addr or "unknown"), fallback_type


def _extract_hostnames(host_elem: ET.Element) -> list[str]:
    """Return any hostnames recorded under <hostnames> for a <host> element."""
    names: list[str] = []
    for hn_elem in host_elem.findall("./hostnames/hostname"):
        name = hn_elem.get("name")
        if name:
            names.append(name)
    return names


def _extract_host_os(host_elem: ET.Element) -> tuple[list[str], list[dict[str, Any]]]:
    """Extract verified Nmap <os> CPEs and OS match descriptions when available."""
    platform_cpes: list[str] = []
    seen_cpes: set[str] = set()
    os_matches: list[dict[str, Any]] = []

    os_elem = host_elem.find("os")
    if os_elem is None:
        return platform_cpes, os_matches

    for osmatch in os_elem.findall("osmatch"):
        name = (osmatch.get("name") or "").strip()
        acc_raw = osmatch.get("accuracy")
        try:
            acc: Optional[int] = int(acc_raw) if acc_raw is not None else None
        except ValueError:
            acc = None
        if name:
            entry: dict[str, Any] = {"name": name}
            if acc is not None:
                entry["accuracy"] = acc
            os_matches.append(entry)

        if acc is not None and acc < 80:
            continue

        for cpe_elem in osmatch.findall(".//cpe"):
            raw_cpe = (cpe_elem.text or "").strip()
            norm = normalize_cpe(raw_cpe) if raw_cpe else None
            if norm and norm.startswith(("cpe:2.3:o:", "cpe:2.3:h:")) and norm not in seen_cpes:
                seen_cpes.add(norm)
                platform_cpes.append(norm)

    for cpe_elem in os_elem.findall("./cpe") + os_elem.findall("./osclass/cpe"):
        raw_cpe = (cpe_elem.text or "").strip()
        norm = normalize_cpe(raw_cpe) if raw_cpe else None
        if norm and norm.startswith(("cpe:2.3:o:", "cpe:2.3:h:")) and norm not in seen_cpes:
            seen_cpes.add(norm)
            platform_cpes.append(norm)

    return platform_cpes, os_matches


def parse_nmap_xml(xml_data: str) -> list[Service]:
    """Parse Nmap XML output into Service records for open ports only.

    Host IP, protocol, and auxiliary Nmap metadata are stored in Service.raw to
    preserve compatibility with the Milestone 1 Service dataclass.
    """
    if not isinstance(xml_data, str) or not xml_data.strip():
        raise NmapParseError("Nmap XML input is empty.")

    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as exc:
        raise NmapParseError(f"Malformed Nmap XML: {exc}") from exc

    if root.tag != "nmaprun":
        raise NmapParseError(
            f"Invalid Nmap XML: expected <nmaprun> root element, got <{root.tag}>."
        )

    services: list[Service] = []
    for host_elem in root.findall("host"):
        host_ip, addr_type = _extract_host_address(host_elem)
        hostnames = _extract_hostnames(host_elem)
        platform_cpes, os_matches = _extract_host_os(host_elem)

        for port_elem in host_elem.findall("./ports/port"):
            state_elem = port_elem.find("state")
            state = state_elem.get("state", "") if state_elem is not None else ""
            if state != "open":
                continue

            port_raw = port_elem.get("portid")
            if port_raw is None:
                raise NmapParseError("Malformed Nmap XML: <port> missing 'portid'.")
            try:
                port = int(port_raw)
            except ValueError as exc:
                raise NmapParseError(
                    f"Malformed Nmap XML: invalid portid '{port_raw}'."
                ) from exc

            protocol = port_elem.get("protocol") or "tcp"
            svc_elem = port_elem.find("service")

            if svc_elem is not None:
                name = svc_elem.get("name") or ""
                product = svc_elem.get("product") or None
                version = svc_elem.get("version") or None
                extrainfo = svc_elem.get("extrainfo") or None
            else:
                name = ""
                product = None
                version = None
                extrainfo = None

            cpes = []
            normalized_cpes = []
            if svc_elem is not None:
                for cpe_elem in svc_elem.findall("cpe"):
                    cpe_value = (cpe_elem.text or "").strip()
                    if cpe_value and cpe_value not in cpes:
                        cpes.append(cpe_value)
                        normalized = normalize_cpe(cpe_value)
                        if normalized is not None:
                            normalized_cpes.append(normalized)

            raw: dict = {"host": host_ip, "protocol": protocol}
            if cpes:
                raw["cpes"] = list(cpes)
            if addr_type:
                raw["addrtype"] = addr_type
            if hostnames:
                raw["hostnames"] = hostnames
            if platform_cpes:
                raw["platform_cpes"] = list(platform_cpes)
            if os_matches:
                raw["os_matches"] = list(os_matches)
            if state_elem is not None and state_elem.get("reason"):
                raw["reason"] = state_elem.get("reason")
            if svc_elem is not None:
                if svc_elem.get("tunnel"):
                    raw["tunnel"] = svc_elem.get("tunnel")
                if svc_elem.get("conf"):
                    raw["service_conf"] = svc_elem.get("conf")

            svc_obj = Service(
                name=name,
                port=port,
                state=state,
                version=version,
                product=product,
                extrainfo=extrainfo,
                raw=raw,
                cpes=cpes,
                normalized_cpes=normalized_cpes,
            )
            components, prod_status = extract_service_components(svc_obj)
            svc_obj.components = components
            svc_obj.product_identification = prod_status
            services.append(svc_obj)

    return services


def run_nmap_scan(target: str, timeout: int = DEFAULT_TIMEOUT) -> str:
    """Execute Nmap with -sV -oX - against a validated target and return XML."""
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise NmapScanError("Timeout must be a positive number of seconds.")

    cmd = build_nmap_command(target)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise NmapScanError(
            "Nmap executable not found. Install Nmap and ensure it is on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise NmapScanError(
            f"Nmap scan timed out after {timeout} seconds."
        ) from exc
    except OSError as exc:
        raise NmapScanError(f"Failed to run Nmap: {exc}") from exc

    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        detail = f": {stderr}" if stderr else ""
        raise NmapScanError(
            f"Nmap exited with non-zero status {result.returncode}{detail}"
        )

    if not result.stdout or not result.stdout.strip():
        raise NmapScanError("Nmap completed without producing XML output.")

    return result.stdout


def scan_target(target: str, timeout: int = DEFAULT_TIMEOUT) -> list[Service]:
    """Run an Nmap service/version scan on target and parse open services."""
    xml_data = run_nmap_scan(target, timeout=timeout)
    return parse_nmap_xml(xml_data)
