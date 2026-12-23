"""Vulnerability intelligence package for VulnScope (Milestone 3+)."""

from intel.cve_matcher import (
    CVEMatch,
    CVEMatcher,
    compare_versions,
    cpe_match_applies,
    evaluate_cpe_match,
    evaluate_nvd_configurations,
    parse_cpe23,
)
from intel.nvd_client import NVDClient, NVDError, extract_cves_from_nvd_payload, load_cve_catalog

__all__ = [
    "CVEMatch",
    "CVEMatcher",
    "NVDClient",
    "NVDError",
    "compare_versions",
    "cpe_match_applies",
    "evaluate_cpe_match",
    "evaluate_nvd_configurations",
    "extract_cves_from_nvd_payload",
    "load_cve_catalog",
    "parse_cpe23",
]
