"""Vulnerability intelligence package for VulnScope (Milestone 3)."""

from intel.cve_matcher import CVEMatch, CVEMatcher, compare_versions, cpe_match_applies, parse_cpe23
from intel.nvd_client import NVDClient, NVDError, extract_cves_from_nvd_payload, load_cve_catalog

__all__ = [
    "CVEMatch",
    "CVEMatcher",
    "NVDClient",
    "NVDError",
    "compare_versions",
    "cpe_match_applies",
    "extract_cves_from_nvd_payload",
    "load_cve_catalog",
    "parse_cpe23",
]
