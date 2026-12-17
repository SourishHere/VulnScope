"""CPE 2.3 and version-range matching for CVE intelligence (Milestone 3)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from engine.models import Service
from intel.nvd_client import NVDClient
from scanner.cpe import normalize_cpe

_VERSION_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
_PRERELEASE_TAGS = {"a", "alpha", "b", "beta", "dev", "pre", "rc"}
_DISTRO_MARKERS = ("ubuntu", "debian", "el7", "el8", "el9", "rhel", "centos", "alpine", "fedora", "suse")


@dataclass
class CVEMatch:
    """Matched CVE candidate for a discovered Service."""

    cve_id: str
    severity: str
    cvss_score: Optional[float]
    vector: Optional[str]
    description: str
    matched_cpe: str
    match_criteria: str
    confidence: str
    needs_manual_verification: bool = True
    references: list[str] = field(default_factory=list)


def parse_cpe23(cpe: str) -> Optional[list[str]]:
    """Split a CPE 2.3 formatted string into its 11 unescaped attributes."""
    if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
        return None
    body = cpe[8:]
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for ch in body:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    if escaped:
        return None
    fields.append("".join(current))
    if len(fields) != 11:
        return None
    return fields


def _version_key(version: str) -> list[tuple[int, Any]]:
    """Convert a version string (e.g. '8.9p1', '2.4.29', '1.0rc1') into a sortable key."""
    tokens = _VERSION_TOKEN_RE.findall(version.strip())
    key: list[tuple[int, Any]] = []
    for tok in tokens:
        if tok.isdigit():
            key.append((1, int(tok)))
        else:
            lower = tok.lower()
            # Pre-release tags (rc, beta, alpha) sort before numeric patch/release segments;
            # post-release patch suffixes like 'p1' sort after the base version (e.g. 9.8p1 > 9.8).
            rank = 0 if lower in _PRERELEASE_TAGS else 2
            key.append((rank, lower))
    return key


def compare_versions(v1: str, v2: str) -> int:
    """Compare two version strings: -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    k1 = _version_key(v1)
    k2 = _version_key(v2)
    length = max(len(k1), len(k2))
    for idx in range(length):
        t1 = k1[idx] if idx < len(k1) else None
        t2 = k2[idx] if idx < len(k2) else None
        if t1 == t2:
            continue
        if t1 is None:
            # Missing trailing token: pre-release on t2 means v1 > v2; otherwise v1 < v2.
            return 1 if t2[0] == 0 else -1
        if t2 is None:
            return -1 if t1[0] == 0 else 1
        if t1[0] != t2[0]:
            return -1 if t1[0] < t2[0] else 1
        return -1 if t1[1] < t2[1] else 1
    return 0


def _combine_version_and_update(version: str, update: str) -> str:
    if update in ("*", "-", ""):
        return version
    return f"{version}{update}" if update.startswith(("p", "-")) else f"{version}-{update}"


def _is_concrete(value: str) -> bool:
    return value not in ("*", "-", "")


def cpe_match_applies(service_cpe: str, match: dict[str, Any]) -> bool:
    """Return True if a service CPE 2.3 satisfies a vulnerable NVD cpeMatch entry."""
    if match.get("vulnerable") is not True:
        return False

    svc_parts = parse_cpe23(service_cpe)
    crit_parts = parse_cpe23(match.get("criteria", ""))
    if svc_parts is None or crit_parts is None:
        return False

    svc_part, svc_vendor, svc_product, svc_ver, svc_upd = svc_parts[:5]
    crit_part, crit_vendor, crit_product, crit_ver, crit_upd = crit_parts[:5]

    if not (_is_concrete(svc_vendor) and _is_concrete(svc_product)):
        return False
    if not (_is_concrete(crit_vendor) and _is_concrete(crit_product)):
        return False

    if crit_part != "*" and svc_part != crit_part:
        return False
    if svc_vendor.lower() != crit_vendor.lower() or svc_product.lower() != crit_product.lower():
        return False

    if not _is_concrete(svc_ver):
        return False

    svc_full_ver = _combine_version_and_update(svc_ver, svc_upd)

    has_bounds = any(
        match.get(k)
        for k in (
            "versionStartIncluding",
            "versionStartExcluding",
            "versionEndIncluding",
            "versionEndExcluding",
        )
    )

    if _is_concrete(crit_ver) and not has_bounds:
        crit_full_ver = _combine_version_and_update(crit_ver, crit_upd)
        return compare_versions(svc_full_ver, crit_full_ver) == 0

    if not has_bounds:
        return False

    v_start_inc = match.get("versionStartIncluding")
    v_start_exc = match.get("versionStartExcluding")
    v_end_inc = match.get("versionEndIncluding")
    v_end_exc = match.get("versionEndExcluding")

    if v_start_inc and compare_versions(svc_full_ver, v_start_inc) < 0:
        return False
    if v_start_exc and compare_versions(svc_full_ver, v_start_exc) <= 0:
        return False
    if v_end_inc and compare_versions(svc_full_ver, v_end_inc) > 0:
        return False
    if v_end_exc and compare_versions(svc_full_ver, v_end_exc) >= 0:
        return False

    return True


def _service_normalized_cpes(service: Service) -> list[str]:
    cpes = list(service.normalized_cpes)
    for raw_cpe in service.cpes:
        norm = normalize_cpe(raw_cpe)
        if norm and norm not in cpes:
            cpes.append(norm)
    return cpes


def _assess_confidence(service: Service, match_entry: dict[str, Any]) -> tuple[str, bool]:
    """Return honest (confidence, needs_manual_verification) for a CPE match."""
    context_text = " ".join(
        part for part in (service.version or "", service.extrainfo or "") if part
    ).lower()
    has_distro_tag = any(marker in context_text for marker in _DISTRO_MARKERS)

    crit_parts = parse_cpe23(match_entry.get("criteria", ""))
    is_exact_version = crit_parts is not None and _is_concrete(crit_parts[3])

    if is_exact_version and not has_distro_tag:
        return "High", True
    return "Medium", True


class CVEMatcher:
    """Matches Service CPEs against local CVE records and optional NVD API queries."""

    def __init__(
        self,
        records: Optional[list[dict[str, Any]]] = None,
        nvd_client: Optional[NVDClient] = None,
    ) -> None:
        self.records: list[dict[str, Any]] = list(records or [])
        self.nvd_client = nvd_client
        self._queried_cpes: set[str] = set()
        self._seen_cve_ids: set[str] = {
            r["id"] for r in self.records if isinstance(r, dict) and r.get("id")
        }

    def _ensure_nvd_records_for_cpe(self, cpe23: str) -> None:
        if self.nvd_client is None or cpe23 in self._queried_cpes:
            return
        self._queried_cpes.add(cpe23)
        fetched = self.nvd_client.fetch_cves_for_cpe(cpe23)
        for rec in fetched:
            cid = rec.get("id")
            if cid and cid not in self._seen_cve_ids:
                self._seen_cve_ids.add(cid)
                self.records.append(rec)

    def match_service(self, service: Service) -> list[CVEMatch]:
        """Return deduplicated CVEMatch items for all normalized CPEs on service."""
        service_cpes = _service_normalized_cpes(service)
        if not service_cpes:
            return []

        for cpe23 in service_cpes:
            parts = parse_cpe23(cpe23)
            if parts and _is_concrete(parts[3]):
                self._ensure_nvd_records_for_cpe(cpe23)

        matches: list[CVEMatch] = []
        seen_ids: set[str] = set()

        for cpe23 in service_cpes:
            for record in self.records:
                cve_id = record.get("id")
                if not cve_id or cve_id in seen_ids:
                    continue
                for cpe_entry in record.get("cpe_matches", []):
                    if cpe_match_applies(cpe23, cpe_entry):
                        confidence, needs_verify = _assess_confidence(service, cpe_entry)
                        matches.append(
                            CVEMatch(
                                cve_id=cve_id,
                                severity=record.get("severity", "Info"),
                                cvss_score=record.get("cvss_score"),
                                vector=record.get("vector"),
                                description=record.get("description", ""),
                                matched_cpe=cpe23,
                                match_criteria=cpe_entry.get("criteria", ""),
                                confidence=confidence,
                                needs_manual_verification=needs_verify,
                                references=list(record.get("references", [])),
                            )
                        )
                        seen_ids.add(cve_id)
                        break

        matches.sort(key=lambda m: (m.cvss_score is not None, m.cvss_score or -1.0), reverse=True)
        return matches
