"""Nmap scanner and XML parsing package for VulnScope."""

from scanner.cpe import cpe22_uri_to_cpe23, normalize_cpe

from scanner.nmap_scanner import (
    DEFAULT_TIMEOUT,
    NmapError,
    NmapParseError,
    NmapScanError,
    build_nmap_command,
    parse_nmap_xml,
    run_nmap_scan,
    scan_target,
    validate_target,
)

__all__ = [
    "cpe22_uri_to_cpe23",
    "normalize_cpe",
    "DEFAULT_TIMEOUT",
    "NmapError",
    "NmapParseError",
    "NmapScanError",
    "build_nmap_command",
    "parse_nmap_xml",
    "run_nmap_scan",
    "scan_target",
    "validate_target",
]
