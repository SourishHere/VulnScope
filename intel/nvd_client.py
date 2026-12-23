"""NVD API 2.0 client, local cache, and JSON catalog loader (Milestone 3+)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_NVD_TIMEOUT = 15

_SEVERITY_MAP = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "NONE": "None",
}


class NVDError(Exception):
    """Raised when NVD data cannot be loaded, fetched, or parsed."""


def _normalize_severity(raw_severity: Optional[str]) -> str:
    if not raw_severity:
        return "Info"
    mapped = _SEVERITY_MAP.get(raw_severity.strip().upper(), "Info")
    return "Info" if mapped == "None" else mapped


def _normalize_cvss_severity(raw_severity: Optional[str]) -> str:
    if not raw_severity:
        return "Unknown"
    return _SEVERITY_MAP.get(raw_severity.strip().upper(), "Unknown")


def _extract_english_description(cve_obj: dict[str, Any]) -> str:
    for desc in cve_obj.get("descriptions", []):
        if desc.get("lang") == "en" and desc.get("value"):
            return str(desc["value"]).strip()
    for desc in cve_obj.get("descriptions", []):
        if desc.get("value"):
            return str(desc["value"]).strip()
    return "No description provided by NVD."


def _extract_cvss(metrics: dict[str, Any]) -> tuple[Optional[float], str, str, Optional[str]]:
    """Extract (baseScore, engine_severity, cvss_severity, vectorString)."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = primary.get("cvssData") or {}
            score = data.get("baseScore")
            raw_sev = data.get("baseSeverity")
            return score, _normalize_severity(raw_sev), _normalize_cvss_severity(raw_sev), data.get("vectorString")

    v2_entries = metrics.get("cvssMetricV2") or []
    if v2_entries:
        primary = next((e for e in v2_entries if e.get("type") == "Primary"), v2_entries[0])
        data = primary.get("cvssData") or {}
        score = data.get("baseScore")
        raw_sev = primary.get("baseSeverity") or data.get("baseSeverity")
        return score, _normalize_severity(raw_sev), _normalize_cvss_severity(raw_sev), data.get("vectorString")

    return None, "Info", "Unknown", None


def _collect_node_cpe_matches(node: dict[str, Any]) -> list[dict[str, Any]]:
    if node.get("negate"):
        return []
    matches: list[dict[str, Any]] = []
    for item in node.get("cpeMatch", []):
        if item.get("vulnerable") is True and item.get("criteria"):
            entry: dict[str, Any] = {
                "vulnerable": True,
                "criteria": item["criteria"],
            }
            for bound in (
                "versionStartIncluding",
                "versionStartExcluding",
                "versionEndIncluding",
                "versionEndExcluding",
            ):
                if item.get(bound):
                    entry[bound] = item[bound]
            matches.append(entry)
    for child in node.get("nodes", []):
        matches.extend(_collect_node_cpe_matches(child))
    return matches


def _extract_cpe_matches(cve_obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract flat vulnerable CPE match criteria for summary/fallback inspection."""
    collected: list[dict[str, Any]] = []
    for cfg in cve_obj.get("configurations", []):
        if cfg.get("negate"):
            continue
        nodes = cfg.get("nodes", [])
        if cfg.get("operator") == "AND" and len(nodes) > 1:
            continue
        for node in nodes:
            if node.get("operator") == "AND" and len(node.get("cpeMatch", [])) > 1:
                continue
            collected.extend(_collect_node_cpe_matches(node))
    return collected


def extract_cves_from_nvd_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert an NVD API 2.0 response payload into normalized CVE records."""
    if not isinstance(payload, dict) or "vulnerabilities" not in payload:
        raise NVDError("Invalid NVD payload: missing 'vulnerabilities' list.")

    records: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve_obj = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve_obj, dict) or not cve_obj.get("id"):
            continue
        score, severity, cvss_severity, vector = _extract_cvss(cve_obj.get("metrics") or {})
        refs = [
            ref["url"]
            for ref in cve_obj.get("references", [])
            if isinstance(ref, dict) and ref.get("url")
        ]
        records.append(
            {
                "id": cve_obj["id"],
                "description": _extract_english_description(cve_obj),
                "cvss_score": score,
                "severity": severity,
                "cvss_severity": cvss_severity,
                "vector": vector,
                "published": cve_obj.get("published"),
                "last_modified": cve_obj.get("lastModified"),
                "references": refs[:5],
                "configurations": cve_obj.get("configurations", []),
                "cpe_matches": _extract_cpe_matches(cve_obj),
            }
        )
    return records


def load_cve_catalog(path: Path | str) -> list[dict[str, Any]]:
    """Load CVE records from a local NVD 2.0 JSON file or normalized CVE list."""
    file_path = Path(path)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise NVDError(f"Could not read CVE catalog '{file_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise NVDError(f"Invalid JSON in CVE catalog '{file_path}': {exc}") from exc

    if isinstance(data, dict) and "vulnerabilities" in data:
        return extract_cves_from_nvd_payload(data)
    if isinstance(data, dict) and isinstance(data.get("cves"), list):
        return data["cves"]
    if isinstance(data, list):
        return data

    raise NVDError(
        f"Unsupported CVE catalog format in '{file_path}': expected NVD JSON or CVE list."
    )


class NVDClient:
    """Thin NVD API 2.0 client with optional local JSON caching."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        cache_path: Optional[Path | str] = None,
        timeout: int = DEFAULT_NVD_TIMEOUT,
        base_url: str = NVD_API_URL,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.cache_path = Path(cache_path) if cache_path else None
        self.timeout = timeout
        self.base_url = base_url
        self._cache: dict[str, list[dict[str, Any]]] = self._load_cache()

    def _load_cache(self) -> dict[str, list[dict[str, Any]]]:
        if not self.cache_path or not self.cache_path.exists():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                # Discard stale pre-M9 cache entries that lack full NVD configuration trees.
                return {
                    k: v
                    for k, v in data.items()
                    if isinstance(v, list) and all(isinstance(r, dict) and "configurations" in r for r in v)
                }
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _save_cache(self) -> None:
        if not self.cache_path:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")

    def fetch_cves_for_cpe(self, cpe23: str, use_cache: bool = True) -> list[dict[str, Any]]:
        """Fetch CVE records matching a CPE 2.3 string from cache or NVD API 2.0."""
        if use_cache and cpe23 in self._cache:
            return self._cache[cpe23]

        query = urllib.parse.urlencode({"cpeName": cpe23})
        url = f"{self.base_url}?{query}"
        headers = {"User-Agent": "VulnScope/1.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                raw_body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise NVDError(f"NVD API returned HTTP {exc.code} for '{cpe23}'.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise NVDError(f"Failed to query NVD API for '{cpe23}': {exc}") from exc

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise NVDError(f"NVD API returned invalid JSON for '{cpe23}': {exc}") from exc

        records = extract_cves_from_nvd_payload(payload)
        self._cache[cpe23] = records
        self._save_cache()
        return records
