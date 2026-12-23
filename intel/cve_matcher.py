"""CPE 2.3, NVD configuration tree, and version-range matching (Milestone 3+)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

from engine.models import Service, SoftwareComponent
from intel.nvd_client import NVDClient
from scanner.component_extractor import resolve_components
from scanner.cpe import normalize_cpe, parse_cpe23

_VERSION_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
_PRERELEASE_TAGS = {"a", "alpha", "b", "beta", "dev", "pre", "rc"}
_DISTRO_MARKERS = (
    "ubuntu",
    "debian",
    "el7",
    "el8",
    "el9",
    "rhel",
    "centos",
    "alpine",
    "fedora",
    "suse",
)
_CPE_EXTRA_ATTRS = (
    (5, "edition"),
    (6, "language"),
    (7, "sw_edition"),
    (8, "target_sw"),
    (9, "target_hw"),
    (10, "other"),
)

_STATUS_PRECEDENCE = {
    "Confirmed": 5,
    "Potential": 4,
    "Needs Verification": 3,
    "Unverified": 2,
    "Unsupported": 1,
    "Not Applicable": 0,
}


@dataclass
class CVEMatch:
    """Matched CVE candidate attributed to a specific SoftwareComponent."""

    cve_id: str
    severity: str
    cvss_severity: str
    cvss_score: Optional[float]
    vector: Optional[str]
    description: str
    matched_cpe: str
    match_criteria: str
    confidence: str
    applicability_status: str
    component: str
    detected_product: Optional[str]
    detected_version: Optional[str]
    needs_manual_verification: bool = True
    references: list[str] = field(default_factory=list)
    evidence_details: dict[str, Any] = field(default_factory=dict)


def _version_key(version: str) -> list[tuple[int, Any]]:
    """Convert a version string (e.g. '8.9p1', '2.4.29', '1.0rc1') into a sortable key."""
    tokens = _VERSION_TOKEN_RE.findall(version.strip())
    key: list[tuple[int, Any]] = []
    for tok in tokens:
        if tok.isdigit():
            key.append((1, int(tok)))
        else:
            lower = tok.lower()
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


def _describe_version_range(match: dict[str, Any], crit_ver: str, crit_upd: str) -> str:
    bounds = []
    if match.get("versionStartIncluding"):
        bounds.append(f">= {match['versionStartIncluding']}")
    if match.get("versionStartExcluding"):
        bounds.append(f"> {match['versionStartExcluding']}")
    if match.get("versionEndIncluding"):
        bounds.append(f"<= {match['versionEndIncluding']}")
    if match.get("versionEndExcluding"):
        bounds.append(f"< {match['versionEndExcluding']}")
    if bounds:
        return " and ".join(bounds)
    if _is_concrete(crit_ver):
        return f"== {_combine_version_and_update(crit_ver, crit_upd)}"
    return "unspecified (wildcard)"


def _infer_platform_tokens(service: Optional[Service], context: Optional[dict[str, Any]]) -> set[str]:
    """Collect verified host OS/platform tokens; never infer host OS from app banners."""
    tokens: set[str] = set()
    parts: list[str] = []
    if service is not None:
        for cpe in service.normalized_cpes:
            if cpe.startswith(("cpe:2.3:o:", "cpe:2.3:h:")):
                parts.append(cpe)
        if isinstance(service.raw, dict):
            for pc in service.raw.get("platform_cpes", []) or []:
                parts.append(str(pc))
            for osm in service.raw.get("os_matches", []) or []:
                if isinstance(osm, dict):
                    acc = osm.get("accuracy")
                    try:
                        acc_val = int(acc) if acc is not None else 100
                    except (TypeError, ValueError):
                        acc_val = 0
                    if acc_val >= 80 and osm.get("name"):
                        parts.append(str(osm["name"]))
                elif isinstance(osm, str):
                    parts.append(osm)
    if isinstance(context, dict):
        if context.get("platform"):
            parts.append(str(context["platform"]))
        for pc in context.get("platform_cpes", []) or []:
            parts.append(str(pc))
        for osm in context.get("os_matches", []) or []:
            if isinstance(osm, dict) and osm.get("name"):
                parts.append(str(osm["name"]))
            elif isinstance(osm, str):
                parts.append(osm)
    text = " ".join(parts).lower()
    for name in ("ubuntu", "debian", "linux", "rhel", "centos", "alpine", "windows", "macos", "darwin", "freebsd"):
        if name in text:
            tokens.add(name)
    if tokens & {"ubuntu", "debian", "rhel", "centos", "alpine"}:
        tokens.add("linux")
    return tokens


def _platform_contradicts(required_value: str, platform_tokens: set[str]) -> bool:
    if not platform_tokens:
        return False
    req = required_value.lower()
    is_linux = bool(platform_tokens & {"linux", "ubuntu", "debian", "rhel", "centos", "alpine"})
    is_windows = "windows" in platform_tokens
    is_macos = bool(platform_tokens & {"macos", "darwin"})
    if "windows" in req and (is_linux or is_macos):
        return True
    if "linux" in req and (is_windows or is_macos):
        return True
    if ("macos" in req or "mac_os" in req) and (is_linux or is_windows):
        return True
    if "ubuntu" in req and (is_windows or is_macos or "debian" in platform_tokens):
        return True
    return False


def evaluate_cpe_match(
    component_cpe: str,
    match: dict[str, Any],
    *,
    platform_tokens: Optional[set[str]] = None,
    has_distro_tag: bool = False,
    allow_non_vulnerable_node: bool = False,
) -> dict[str, Any]:
    """Evaluate a single NVD cpeMatch entry against a component CPE 2.3 string."""
    criteria = match.get("criteria", "")
    is_vulnerable_flag = match.get("vulnerable")
    if is_vulnerable_flag is not True and not (allow_non_vulnerable_node and is_vulnerable_flag is False):
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Skipped (non-vulnerable CPE entry)",
            "platform_condition": "N/A",
            "reason": "NVD cpeMatch is marked vulnerable=false.",
            "is_exact": False,
        }

    svc_parts = parse_cpe23(component_cpe)
    crit_parts = parse_cpe23(criteria)
    if svc_parts is None or crit_parts is None:
        return {
            "status": "Unsupported",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Could not parse CPE 2.3",
            "platform_condition": "Unknown",
            "reason": "Malformed or unsupported CPE 2.3 criteria syntax.",
            "is_exact": False,
        }

    svc_part, svc_vendor, svc_product, svc_ver, svc_upd = svc_parts[:5]
    crit_part, crit_vendor, crit_product, crit_ver, crit_upd = crit_parts[:5]
    range_desc = _describe_version_range(match, crit_ver, crit_upd)

    if not (_is_concrete(crit_vendor) and _is_concrete(crit_product)):
        return {
            "status": "Unsupported",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": "Not evaluated",
            "platform_condition": "Unknown",
            "reason": "NVD criterion lacks concrete vendor or product.",
            "is_exact": False,
        }

    if not (_is_concrete(svc_vendor) and _is_concrete(svc_product)):
        return {
            "status": "Unverified",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": "Not evaluated",
            "platform_condition": "Unknown",
            "reason": "Detected component lacks concrete vendor or product.",
            "is_exact": False,
        }

    if crit_part != "*" and svc_part != "*":
        if svc_part != crit_part:
            return {
                "status": "Not Applicable",
                "criteria": criteria,
                "version_range": range_desc,
                "version_comparison": "Part mismatch",
                "platform_condition": "N/A",
                "reason": f"CPE part mismatch: component '{svc_part}' != NVD '{crit_part}'.",
                "is_exact": False,
            }

    if svc_vendor.lower() != crit_vendor.lower() or svc_product.lower() != crit_product.lower():
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": "Product mismatch",
            "platform_condition": "N/A",
            "reason": f"Component '{svc_vendor}:{svc_product}' does not match '{crit_vendor}:{crit_product}'.",
            "is_exact": False,
        }

    attr_unverified_reasons: list[str] = []
    ptokens = platform_tokens or set()

    if crit_part != "*" and svc_part == "*":
        attr_unverified_reasons.append(f"part='{crit_part}' unverified")

    for idx, attr_name in _CPE_EXTRA_ATTRS:
        crit_val = crit_parts[idx]
        svc_val = svc_parts[idx]
        if not _is_concrete(crit_val):
            continue
        if _is_concrete(svc_val):
            if svc_val.lower() != crit_val.lower():
                return {
                    "status": "Not Applicable",
                    "criteria": criteria,
                    "version_range": range_desc,
                    "version_comparison": f"{attr_name} mismatch",
                    "platform_condition": f"Mismatch on {attr_name}",
                    "reason": f"CPE {attr_name} mismatch: '{svc_val}' != '{crit_val}'.",
                    "is_exact": False,
                }
        else:
            if attr_name in ("target_sw", "target_hw", "edition") and _platform_contradicts(crit_val, ptokens):
                return {
                    "status": "Not Applicable",
                    "criteria": criteria,
                    "version_range": range_desc,
                    "version_comparison": "Platform mismatch",
                    "platform_condition": f"Mismatch: requires {attr_name}='{crit_val}'",
                    "reason": f"Detected platform contradicts required {attr_name} '{crit_val}'.",
                    "is_exact": False,
                }
            attr_unverified_reasons.append(f"{attr_name}='{crit_val}' not verified")

    has_bounds = any(
        match.get(k)
        for k in (
            "versionStartIncluding",
            "versionStartExcluding",
            "versionEndIncluding",
            "versionEndExcluding",
        )
    )

    if not _is_concrete(svc_ver):
        # A non-vulnerable platform/OS CPE (e.g. cpe:2.3:o:vendor:os:-:*) may intentionally have '-' version.
        if allow_non_vulnerable_node and is_vulnerable_flag is False and not _is_concrete(crit_ver) and not has_bounds:
            return {
                "status": "Confirmed",
                "criteria": criteria,
                "version_range": "platform match",
                "version_comparison": "Platform CPE matched",
                "platform_condition": f"Matched {criteria}",
                "reason": "Platform CPE satisfies criterion.",
                "is_exact": True,
            }
        return {
            "status": "Unverified",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": "Component version unknown",
            "platform_condition": ", ".join(attr_unverified_reasons) or "Not verified",
            "reason": "Component version is unknown; cannot verify affected version criteria.",
            "is_exact": False,
        }

    svc_full_ver = _combine_version_and_update(svc_ver, svc_upd)

    if not _is_concrete(crit_ver) and not has_bounds:
        if allow_non_vulnerable_node and is_vulnerable_flag is False:
            return {
                "status": "Confirmed",
                "criteria": criteria,
                "version_range": "platform match",
                "version_comparison": "Platform CPE matched",
                "platform_condition": f"Matched {criteria}",
                "reason": "Platform CPE satisfies criterion.",
                "is_exact": True,
            }
        return {
            "status": "Unverified",
            "criteria": criteria,
            "version_range": "unspecified (wildcard)",
            "version_comparison": f"Detected {svc_full_ver}, NVD criterion has wildcard version and no bounds",
            "platform_condition": ", ".join(attr_unverified_reasons) or "Not verified",
            "reason": "NVD criterion specifies a wildcard CPE without version bounds; cannot confirm vulnerability.",
            "is_exact": False,
        }

    if _is_concrete(crit_ver) and not has_bounds:
        crit_full_ver = _combine_version_and_update(crit_ver, crit_upd)
        cmp_res = compare_versions(svc_full_ver, crit_full_ver)
        if cmp_res != 0:
            return {
                "status": "Not Applicable",
                "criteria": criteria,
                "version_range": range_desc,
                "version_comparison": f"{svc_full_ver} != {crit_full_ver}",
                "platform_condition": "N/A",
                "reason": f"Version {svc_full_ver} does not equal required version {crit_full_ver}.",
                "is_exact": False,
            }

        if attr_unverified_reasons or has_distro_tag:
            reasons = list(attr_unverified_reasons)
            if has_distro_tag:
                reasons.append("distro package backports not verified")
            return {
                "status": "Potential",
                "criteria": criteria,
                "version_range": range_desc,
                "version_comparison": f"{svc_full_ver} == {crit_full_ver} (Matched)",
                "platform_condition": "; ".join(reasons),
                "reason": f"Exact version matched, but {'; '.join(reasons)}.",
                "is_exact": True,
            }

        return {
            "status": "Confirmed",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} == {crit_full_ver} (Matched)",
            "platform_condition": "Satisfied",
            "reason": "All CPE attributes and exact version criteria are satisfied.",
            "is_exact": True,
        }

    # Range-bounded evaluation
    if _is_concrete(crit_upd):
        if _is_concrete(svc_upd):
            if svc_upd.lower() != crit_upd.lower():
                return {
                    "status": "Not Applicable",
                    "criteria": criteria,
                    "version_range": range_desc,
                    "version_comparison": f"update mismatch: {svc_upd} != {crit_upd}",
                    "platform_condition": "N/A",
                    "reason": f"CPE update mismatch: '{svc_upd}' != '{crit_upd}'.",
                    "is_exact": False,
                }
        else:
            attr_unverified_reasons.append(f"update='{crit_upd}' not verified")

    v_start_inc = match.get("versionStartIncluding")
    v_start_exc = match.get("versionStartExcluding")
    v_end_inc = match.get("versionEndIncluding")
    v_end_exc = match.get("versionEndExcluding")

    if v_start_inc and compare_versions(svc_full_ver, v_start_inc) < 0:
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} < {v_start_inc}",
            "platform_condition": "N/A",
            "reason": f"Version {svc_full_ver} is below versionStartIncluding {v_start_inc}.",
            "is_exact": False,
        }
    if v_start_exc and compare_versions(svc_full_ver, v_start_exc) <= 0:
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} <= {v_start_exc}",
            "platform_condition": "N/A",
            "reason": f"Version {svc_full_ver} does not exceed versionStartExcluding {v_start_exc}.",
            "is_exact": False,
        }
    if v_end_inc and compare_versions(svc_full_ver, v_end_inc) > 0:
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} > {v_end_inc}",
            "platform_condition": "N/A",
            "reason": f"Version {svc_full_ver} exceeds versionEndIncluding {v_end_inc}.",
            "is_exact": False,
        }
    if v_end_exc and compare_versions(svc_full_ver, v_end_exc) >= 0:
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} >= {v_end_exc}",
            "platform_condition": "N/A",
            "reason": f"Version {svc_full_ver} is at or above fixed versionEndExcluding {v_end_exc}.",
            "is_exact": False,
        }

    # Matched within version range.
    uncertainty_reasons = list(attr_unverified_reasons)
    if has_distro_tag:
        uncertainty_reasons.append("distro package backports not verified")
    if not _is_concrete(crit_ver) and not allow_non_vulnerable_node:
        uncertainty_reasons.append("matched via banner version within wildcard CPE range")

    if uncertainty_reasons:
        return {
            "status": "Potential",
            "criteria": criteria,
            "version_range": range_desc,
            "version_comparison": f"{svc_full_ver} within [{range_desc}] (Matched)",
            "platform_condition": ", ".join(attr_unverified_reasons) or "Not verified",
            "reason": f"Version {svc_full_ver} falls in NVD range ({range_desc}); {'; '.join(uncertainty_reasons)}.",
            "is_exact": False,
        }

    return {
        "status": "Confirmed",
        "criteria": criteria,
        "version_range": range_desc,
        "version_comparison": f"{svc_full_ver} within [{range_desc}] (Matched)",
        "platform_condition": "Satisfied",
        "reason": f"Version {svc_full_ver} and all CPE criteria match affected range ({range_desc}).",
        "is_exact": False,
    }


def cpe_match_applies(service_cpe: str, match: dict[str, Any]) -> bool:
    """Boolean compatibility helper: True if status is Confirmed or Potential."""
    res = evaluate_cpe_match(service_cpe, match)
    return res["status"] in ("Confirmed", "Potential")


def _negate_status(status: str) -> str:
    if status == "Confirmed":
        return "Not Applicable"
    if status == "Not Applicable":
        return "Confirmed"
    if status == "Unsupported":
        return "Unsupported"
    return "Needs Verification"


def _combine_or(results: list[dict[str, Any]]) -> dict[str, Any]:
    if not results:
        return {
            "status": "Not Applicable",
            "criteria": "",
            "version_range": "",
            "version_comparison": "",
            "platform_condition": "N/A",
            "config_condition": "OR (empty)",
            "reason": "No matching OR criteria.",
            "is_exact": False,
        }
    best = max(results, key=lambda r: _STATUS_PRECEDENCE.get(r["status"], 0))
    return dict(best)


def _combine_and(results: list[dict[str, Any]]) -> dict[str, Any]:
    if not results:
        return {
            "status": "Unsupported",
            "criteria": "",
            "version_range": "",
            "version_comparison": "",
            "platform_condition": "Unknown",
            "config_condition": "AND (empty)",
            "reason": "Empty AND configuration node cannot be evaluated.",
            "is_exact": False,
        }

    statuses = [r["status"] for r in results]
    if "Not Applicable" in statuses:
        na = next(r for r in results if r["status"] == "Not Applicable")
        return {
            **na,
            "config_condition": "AND (condition not satisfied)",
        }
    if "Unsupported" in statuses:
        uns = next(r for r in results if r["status"] == "Unsupported")
        return {
            **uns,
            "config_condition": "AND (unsupported condition)",
        }
    if all(s == "Confirmed" for s in statuses):
        primary = results[0]
        return {
            **primary,
            "status": "Confirmed",
            "config_condition": "AND (all conditions satisfied)",
        }

    # At least one node matched (Potential/Confirmed) and another is Unverified/Potential.
    primary = next((r for r in results if r.get("criteria")), results[0])
    reasons = [r["reason"] for r in results if r.get("reason")]
    platform_notes = [r["platform_condition"] for r in results if r.get("platform_condition") not in ("N/A", "Satisfied", "")]
    return {
        **primary,
        "status": "Unverified" if all(s == "Unverified" for s in statuses) else "Potential",
        "platform_condition": "; ".join(platform_notes) or "Platform condition not verified",
        "config_condition": "AND (partial / unverified platform condition)",
        "reason": "; ".join(reasons),
    }


def _evaluate_platform_entry(
    match: dict[str, Any],
    platform_cpes: list[str],
    platform_tokens: set[str],
) -> dict[str, Any]:
    criteria = match.get("criteria", "")
    crit_parts = parse_cpe23(criteria)
    if crit_parts is None:
        return {
            "status": "Unsupported",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Malformed platform CPE",
            "platform_condition": "Unsupported",
            "reason": f"Unsupported platform criterion '{criteria}'.",
            "is_exact": False,
        }

    crit_part, crit_vendor, crit_product = crit_parts[:3]

    if platform_cpes:
        all_evals = [
            evaluate_cpe_match(
                pc,
                match,
                platform_tokens=platform_tokens,
                allow_non_vulnerable_node=True,
            )
            for pc in platform_cpes
        ]
        product_matched = [
            ev for ev in all_evals
            if ev.get("version_comparison") not in ("Product mismatch", "Part mismatch")
        ]
        if product_matched:
            return _combine_or(product_matched)

        if _platform_contradicts(f"{crit_vendor} {crit_product}", platform_tokens):
            return {
                "status": "Not Applicable",
                "criteria": criteria,
                "version_range": "",
                "version_comparison": "Platform mismatch",
                "platform_condition": f"Mismatch with required {criteria}",
                "reason": f"Detected OS/platform contradicts required platform '{criteria}'.",
                "is_exact": False,
            }

        for pc in platform_cpes:
            pc_parts = parse_cpe23(pc)
            if not pc_parts:
                continue
            if crit_part == "h" and pc_parts[0] == "h":
                return {
                    "status": "Not Applicable",
                    "criteria": criteria,
                    "version_range": "",
                    "version_comparison": "Hardware platform mismatch",
                    "platform_condition": f"Mismatch with required {criteria}",
                    "reason": f"Detected hardware '{pc}' does not match '{criteria}'.",
                    "is_exact": False,
                }
            if (
                crit_part == "o"
                and pc_parts[0] == "o"
                and crit_product.lower() != "linux_kernel"
                and pc_parts[2].lower() != "linux_kernel"
            ):
                return {
                    "status": "Not Applicable",
                    "criteria": criteria,
                    "version_range": "",
                    "version_comparison": "Platform mismatch",
                    "platform_condition": f"Mismatch with required {criteria}",
                    "reason": f"Detected OS '{pc}' does not match required '{criteria}'.",
                    "is_exact": False,
                }

    # No matching OS/hardware CPE in scan data: check explicit host OS token contradiction.
    if _platform_contradicts(f"{crit_vendor} {crit_product}", platform_tokens):
        return {
            "status": "Not Applicable",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Platform mismatch",
            "platform_condition": f"Mismatch with required {criteria}",
            "reason": f"Detected OS/platform contradicts required platform '{criteria}'.",
            "is_exact": False,
        }

    return {
        "status": "Potential",
        "criteria": criteria,
        "version_range": "",
        "version_comparison": "Platform not present in scan",
        "platform_condition": f"Requires {criteria} (not verified)",
        "reason": f"Additional platform condition '{criteria}' could not be verified from scan.",
        "is_exact": False,
    }


def _evaluate_supporting_software_entry(
    match: dict[str, Any],
    supporting_cpes: list[str],
    platform_tokens: set[str],
    has_distro_tag: bool,
) -> dict[str, Any]:
    criteria = match.get("criteria", "")
    crit_parts = parse_cpe23(criteria)
    if crit_parts is None:
        return {
            "status": "Unsupported",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Malformed supporting software CPE",
            "platform_condition": "Unsupported",
            "reason": f"Unsupported supporting software criterion '{criteria}'.",
            "is_exact": False,
        }

    if supporting_cpes:
        all_evals = [
            evaluate_cpe_match(
                sc,
                match,
                platform_tokens=platform_tokens,
                has_distro_tag=has_distro_tag,
                allow_non_vulnerable_node=True,
            )
            for sc in supporting_cpes
        ]
        product_matched = [
            ev for ev in all_evals
            if ev.get("version_comparison") not in ("Product mismatch", "Part mismatch")
        ]
        if product_matched:
            return _combine_or(product_matched)

    return {
        "status": "Potential",
        "criteria": criteria,
        "version_range": _describe_version_range(match, crit_parts[3], crit_parts[4]),
        "version_comparison": "Supporting component not present in scan",
        "platform_condition": f"Requires supporting software {criteria} (not verified)",
        "reason": f"Supporting software condition '{criteria}' could not be verified from scan.",
        "is_exact": False,
    }


def _evaluate_non_vulnerable_entry(
    match: dict[str, Any],
    component_cpe: str,
    *,
    supporting_cpes: list[str],
    platform_cpes: list[str],
    platform_tokens: set[str],
    has_distro_tag: bool,
) -> dict[str, Any]:
    criteria = match.get("criteria", "")
    crit_parts = parse_cpe23(criteria)
    if crit_parts is None:
        return {
            "status": "Unsupported",
            "criteria": criteria,
            "version_range": "",
            "version_comparison": "Malformed CPE",
            "platform_condition": "Unsupported",
            "reason": f"Unsupported non-vulnerable criterion '{criteria}'.",
            "is_exact": False,
        }

    crit_part = crit_parts[0]
    if crit_part in ("o", "h"):
        return _evaluate_platform_entry(match, platform_cpes, platform_tokens)

    candidates = list(supporting_cpes)
    if component_cpe and component_cpe not in candidates and not component_cpe.startswith(("cpe:2.3:o:", "cpe:2.3:h:")):
        candidates.append(component_cpe)

    if crit_part == "*":
        sw_res = _evaluate_supporting_software_entry(match, candidates, platform_tokens, has_distro_tag)
        if sw_res["status"] != "Potential" or sw_res.get("version_comparison") != "Supporting component not present in scan":
            return sw_res
        return _evaluate_platform_entry(match, platform_cpes, platform_tokens)

    return _evaluate_supporting_software_entry(match, candidates, platform_tokens, has_distro_tag)


def _evaluate_node(
    node: dict[str, Any],
    component_cpe: str,
    *,
    supporting_cpes: list[str],
    platform_cpes: list[str],
    platform_tokens: set[str],
    has_distro_tag: bool,
) -> dict[str, Any]:
    operator = (node.get("operator") or "OR").upper()
    if operator not in ("OR", "AND"):
        return {
            "status": "Unsupported",
            "criteria": "",
            "version_range": "",
            "version_comparison": "",
            "platform_condition": "Unknown",
            "config_condition": f"Unsupported operator '{operator}'",
            "reason": f"NVD node operator '{operator}' is not supported.",
            "is_exact": False,
        }

    child_results: list[dict[str, Any]] = []
    for item in node.get("cpeMatch", []):
        if item.get("vulnerable") is False:
            child_results.append(
                _evaluate_non_vulnerable_entry(
                    item,
                    component_cpe,
                    supporting_cpes=supporting_cpes,
                    platform_cpes=platform_cpes,
                    platform_tokens=platform_tokens,
                    has_distro_tag=has_distro_tag,
                )
            )
        else:
            child_results.append(
                evaluate_cpe_match(
                    component_cpe,
                    item,
                    platform_tokens=platform_tokens,
                    has_distro_tag=has_distro_tag,
                )
            )

    for subnode in node.get("nodes", []):
        child_results.append(
            _evaluate_node(
                subnode,
                component_cpe,
                supporting_cpes=supporting_cpes,
                platform_cpes=platform_cpes,
                platform_tokens=platform_tokens,
                has_distro_tag=has_distro_tag,
            )
        )

    combined = _combine_and(child_results) if operator == "AND" else _combine_or(child_results)
    combined.setdefault("config_condition", f"{operator} node")

    if node.get("negate"):
        combined["status"] = _negate_status(combined["status"])
        combined["config_condition"] = f"NOT ({combined['config_condition']})"
        combined["reason"] = f"Negated criterion: {combined['reason']}"

    return combined


def evaluate_nvd_configurations(
    record: dict[str, Any],
    component_cpe: str,
    *,
    supporting_cpes: Optional[list[str]] = None,
    platform_cpes: Optional[list[str]] = None,
    platform_tokens: Optional[set[str]] = None,
    has_distro_tag: bool = False,
) -> dict[str, Any]:
    """Evaluate a CVE record's NVD configurations (or fallback cpe_matches) against component_cpe."""
    s_cpes = list(supporting_cpes or [])
    p_cpes = list(platform_cpes or [])
    p_tokens = set(platform_tokens or set())
    if p_cpes:
        p_tokens |= _infer_platform_tokens(None, {"platform_cpes": p_cpes})

    configs = record.get("configurations")
    if configs:
        cfg_results: list[dict[str, Any]] = []
        for cfg in configs:
            if not isinstance(cfg, dict):
                cfg_results.append(
                    {
                        "status": "Unsupported",
                        "criteria": "",
                        "version_range": "",
                        "version_comparison": "",
                        "platform_condition": "Unknown",
                        "config_condition": "Malformed configuration entry",
                        "reason": "Unsupported NVD configuration entry.",
                        "is_exact": False,
                    }
                )
                continue

            nodes = cfg.get("nodes", [])
            cfg_op = (cfg.get("operator") or ("OR" if len(nodes) <= 1 else "AND")).upper()
            if cfg_op not in ("OR", "AND"):
                cfg_results.append(
                    {
                        "status": "Unsupported",
                        "criteria": "",
                        "version_range": "",
                        "version_comparison": "",
                        "platform_condition": "Unknown",
                        "config_condition": f"Unsupported operator '{cfg_op}'",
                        "reason": f"NVD configuration operator '{cfg_op}' is not supported.",
                        "is_exact": False,
                    }
                )
                continue

            node_results = [
                _evaluate_node(
                    n,
                    component_cpe,
                    supporting_cpes=s_cpes,
                    platform_cpes=p_cpes,
                    platform_tokens=p_tokens,
                    has_distro_tag=has_distro_tag,
                )
                for n in nodes
            ]
            combined = _combine_and(node_results) if cfg_op == "AND" else _combine_or(node_results)
            if cfg.get("negate"):
                combined["status"] = _negate_status(combined["status"])
                combined["config_condition"] = f"NOT ({combined.get('config_condition', cfg_op)})"
            cfg_results.append(combined)
        return _combine_or(cfg_results)

    flat_matches = record.get("cpe_matches", [])
    if not flat_matches:
        return {
            "status": "Unsupported",
            "criteria": "",
            "version_range": "",
            "version_comparison": "",
            "platform_condition": "Unknown",
            "config_condition": "No NVD CPE criteria provided",
            "reason": "CVE record contains no evaluable NVD CPE criteria.",
            "is_exact": False,
        }

    evals = [
        evaluate_cpe_match(
            component_cpe,
            m,
            platform_tokens=p_tokens,
            has_distro_tag=has_distro_tag,
        )
        for m in flat_matches
    ]
    best = _combine_or(evals)
    best.setdefault("config_condition", "Flat cpeMatch OR")
    return best


def _confidence_for_status(status: str, is_exact: bool, has_distro_tag: bool) -> tuple[str, bool]:
    if status == "Confirmed":
        return "High", False
    if status == "Potential":
        return ("Medium" if (is_exact or not has_distro_tag) else "Medium"), True
    if status == "Needs Verification":
        return "Medium", True
    if status in ("Unverified", "Unsupported"):
        return "Low", True
    return "Low", False


class CVEMatcher:
    """Matches identified SoftwareComponents against local CVE records or NVD API 2.0."""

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

    def evaluate_component(
        self,
        component: SoftwareComponent,
        record: dict[str, Any],
        *,
        service: Optional[Service] = None,
        context: Optional[dict[str, Any]] = None,
        supporting_cpes: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Evaluate a single CVE record against a specific SoftwareComponent."""
        if not component.cpe:
            return {
                "status": "Unverified",
                "criteria": "",
                "version_range": "",
                "version_comparison": "No CPE available",
                "platform_condition": "Not verified",
                "config_condition": "Skipped (missing component CPE)",
                "reason": f"Component '{component.name}' has no verified CPE; cannot attribute CVEs.",
                "is_exact": False,
            }

        platform_tokens = _infer_platform_tokens(service, context)
        raw_platform_cpes = (
            list(service.raw.get("platform_cpes", []) or [])
            if service and isinstance(service.raw, dict)
            else []
        )
        platform_cpes: list[str] = []
        seen_plat: set[str] = set()
        for c in (
            (service.normalized_cpes if service else [])
            + raw_platform_cpes
            + (list(context.get("platform_cpes", [])) if isinstance(context, dict) else [])
        ):
            if c and c.startswith(("cpe:2.3:o:", "cpe:2.3:h:")) and c not in seen_plat:
                seen_plat.add(c)
                platform_cpes.append(c)

        if supporting_cpes is not None:
            s_cpes = list(supporting_cpes)
        else:
            resolved = resolve_components(service, context=context) if service is not None else [component]
            s_cpes = []
            seen_supp: set[str] = set()
            for comp_item in resolved:
                if comp_item.cpe and not comp_item.cpe.startswith(("cpe:2.3:o:", "cpe:2.3:h:")) and comp_item.cpe not in seen_supp:
                    seen_supp.add(comp_item.cpe)
                    s_cpes.append(comp_item.cpe)
            if component.cpe not in seen_supp and not component.cpe.startswith(("cpe:2.3:o:", "cpe:2.3:h:")):
                seen_supp.add(component.cpe)
                s_cpes.append(component.cpe)
            if isinstance(context, dict):
                for sc in context.get("supporting_cpes", []) or []:
                    if sc and sc not in seen_supp:
                        seen_supp.add(sc)
                        s_cpes.append(sc)

        ctx_text = " ".join(
            p for p in (
                component.version or "",
                service.version if service else "",
                service.extrainfo if service else "",
            )
            if p
        ).lower()
        has_distro_tag = any(marker in ctx_text for marker in _DISTRO_MARKERS)

        return evaluate_nvd_configurations(
            record,
            component.cpe,
            supporting_cpes=s_cpes,
            platform_cpes=platform_cpes,
            platform_tokens=platform_tokens,
            has_distro_tag=has_distro_tag,
        )

    def match_service(
        self,
        service: Service,
        context: Optional[dict[str, Any]] = None,
        include_unverified: bool = True,
    ) -> list[CVEMatch]:
        """Return deduplicated CVEMatch items attributed strictly to matching components."""
        components = resolve_components(service, context=context)
        cped_components = [c for c in components if c.cpe]
        if not cped_components:
            return []

        for comp in cped_components:
            parts = parse_cpe23(comp.cpe or "")
            if parts and _is_concrete(parts[3]):
                self._ensure_nvd_records_for_cpe(comp.cpe)

        matches: list[CVEMatch] = []
        seen_pairs: set[tuple[str, str]] = set()

        for comp in cped_components:
            comp_cpe = comp.cpe or ""
            ctx_text = " ".join(
                p for p in (comp.version or "", service.version or "", service.extrainfo or "") if p
            ).lower()
            has_distro_tag = any(marker in ctx_text for marker in _DISTRO_MARKERS)

            for record in self.records:
                cve_id = record.get("id")
                if not cve_id or (cve_id, comp.name) in seen_pairs:
                    continue

                eval_res = self.evaluate_component(
                    comp,
                    record,
                    service=service,
                    context=context,
                )
                status = eval_res["status"]

                if status == "Not Applicable":
                    continue
                if status in ("Unverified", "Unsupported") and not include_unverified:
                    continue
                # Avoid attaching completely unrelated Unverified records when even product didn't match.
                if status == "Unverified" and eval_res.get("version_comparison") == "Product mismatch":
                    continue

                confidence, needs_verify = _confidence_for_status(
                    status,
                    bool(eval_res.get("is_exact")),
                    has_distro_tag,
                )

                evidence_details = {
                    "component": comp.name,
                    "component_role": comp.role,
                    "detected_product": comp.product,
                    "detected_version": comp.version,
                    "matched_cpe": comp_cpe,
                    "nvd_criterion": eval_res.get("criteria", ""),
                    "version_range": eval_res.get("version_range", ""),
                    "version_comparison": eval_res.get("version_comparison", ""),
                    "platform_condition": eval_res.get("platform_condition", ""),
                    "configuration_condition": eval_res.get("config_condition", ""),
                    "applicability_status": status,
                    "evidence_complete": status == "Confirmed",
                    "verification_required": needs_verify,
                    "reason": eval_res.get("reason", ""),
                }

                matches.append(
                    CVEMatch(
                        cve_id=cve_id,
                        severity=record.get("severity", "Info"),
                        cvss_severity=record.get("cvss_severity") or record.get("severity", "Unknown"),
                        cvss_score=record.get("cvss_score"),
                        vector=record.get("vector"),
                        description=record.get("description", ""),
                        matched_cpe=comp_cpe,
                        match_criteria=eval_res.get("criteria", ""),
                        confidence=confidence,
                        applicability_status=status,
                        component=comp.name,
                        detected_product=comp.product,
                        detected_version=comp.version,
                        needs_manual_verification=needs_verify,
                        references=list(record.get("references", [])),
                        evidence_details=evidence_details,
                    )
                )
                seen_pairs.add((cve_id, comp.name))

        matches.sort(
            key=lambda m: (
                _STATUS_PRECEDENCE.get(m.applicability_status, 0),
                m.cvss_score is not None,
                m.cvss_score or -1.0,
            ),
            reverse=True,
        )
        return matches
