"""Software component extraction and attribution helpers.

Separates application software (e.g., Werkzeug httpd 3.1.9) from runtime
dependencies (e.g., Python 3.9.6) and marks unidentified services explicitly
without fabricating CPEs or product identities.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from engine.models import Service, SoftwareComponent
from scanner.cpe import normalize_cpe

# Known runtime/library CPE (vendor, product) pairs that should not be conflated
# with a distinct web/application server product running on top of them.
_RUNTIME_CPE_PRODUCTS: dict[tuple[str, str], str] = {
    ("python", "python"): "Python runtime",
    ("openssl", "openssl"): "OpenSSL library",
    ("nodejs", "node.js"): "Node.js runtime",
    ("oracle", "jre"): "Java runtime",
    ("oracle", "jdk"): "Java runtime",
    ("openjdk", "openjdk"): "OpenJDK runtime",
    ("php", "php"): "PHP runtime",
    ("ruby-lang", "ruby"): "Ruby runtime",
}

_EMBEDDED_RUNTIME_RE = re.compile(
    r"\b(Python|OpenSSL|PHP|Ruby|Node\.js)\s+([0-9][A-Za-z0-9._-]*)",
    re.IGNORECASE,
)


from scanner.cpe import parse_cpe23


def _split_cpe_fields(cpe23: str) -> Optional[list[str]]:
    return parse_cpe23(cpe23)


def _clean_app_version(product: Optional[str], version: Optional[str]) -> tuple[Optional[str], list[tuple[str, str]]]:
    """Separate embedded runtime version tokens (e.g. '3.1.9 Python 3.9.6') cleanly."""
    if not version:
        return None, []

    found_runtimes: list[tuple[str, str]] = []
    prod_lower = (product or "").lower()

    def _collect(match: re.Match) -> str:
        rt_name = match.group(1)
        rt_ver = match.group(2)
        if rt_name.lower() in prod_lower:
            return match.group(0)
        found_runtimes.append((rt_name, rt_ver))
        return ""

    cleaned = _EMBEDDED_RUNTIME_RE.sub(_collect, version).strip(" ;,/-")
    return (cleaned or None), found_runtimes


def _cpe_matches_product(cpe23: str, product_name: Optional[str]) -> bool:
    if not product_name:
        return False
    parts = parse_cpe23(cpe23)
    if not parts:
        return False
    cpe_vendor = parts[1].lower()
    cpe_product = parts[2].lower()
    prod_lower = product_name.lower()
    prod_tokens = {tok for tok in re.split(r"[^a-z0-9]+", prod_lower) if len(tok) >= 3}
    cpe_prod_norm = re.sub(r"[^a-z0-9]+", "_", cpe_product).strip("_")
    prod_norm = re.sub(r"[^a-z0-9]+", "_", prod_lower).strip("_")
    return (
        cpe_product in prod_tokens
        or cpe_vendor in prod_tokens
        or (bool(cpe_prod_norm) and cpe_prod_norm == prod_norm)
    )


def extract_service_components(service: Service) -> tuple[list[SoftwareComponent], str]:
    """Extract separated SoftwareComponent records and product_identification status."""
    norm_cpes: list[str] = list(service.normalized_cpes)
    for raw_cpe in service.cpes:
        norm = normalize_cpe(raw_cpe)
        if norm and norm not in norm_cpes:
            norm_cpes.append(norm)

    components: list[SoftwareComponent] = []
    used_cpes: set[str] = set()

    clean_version, embedded_runtimes = _clean_app_version(service.product, service.version)

    # 1. Identify runtime/OS CPEs first so they never get misattributed to an application.
    for cpe23 in norm_cpes:
        parts = _split_cpe_fields(cpe23)
        if not parts:
            continue
        cpe_part, cpe_vendor, cpe_product, cpe_ver = parts[0], parts[1], parts[2], parts[3]
        key = (cpe_vendor.lower(), cpe_product.lower())
        ver_val = None if cpe_ver in ("*", "-", "") else cpe_ver

        if cpe_part == "o":
            components.append(
                SoftwareComponent(
                    role="os",
                    name=f"{cpe_product} OS",
                    vendor=cpe_vendor,
                    product=cpe_product,
                    version=ver_val,
                    cpe=cpe23,
                    identification_status="Identified" if ver_val else "Partial",
                )
            )
            used_cpes.add(cpe23)
        elif key in _RUNTIME_CPE_PRODUCTS and not _cpe_matches_product(cpe23, service.product):
            rt_label = _RUNTIME_CPE_PRODUCTS[key]
            components.append(
                SoftwareComponent(
                    role="runtime",
                    name=rt_label,
                    vendor=cpe_vendor,
                    product=cpe_product.capitalize() if cpe_product == "python" else cpe_product,
                    version=ver_val,
                    cpe=cpe23,
                    identification_status="Identified" if ver_val else "Partial",
                )
            )
            used_cpes.add(cpe23)

    # 2. Extract embedded runtimes noted in banners when no CPE was emitted for them.
    known_rt_products = {(c.product or "").lower() for c in components if c.role == "runtime"}
    for rt_name, rt_ver in embedded_runtimes:
        if rt_name.lower() not in known_rt_products:
            components.append(
                SoftwareComponent(
                    role="runtime",
                    name=f"{rt_name} runtime",
                    product=rt_name,
                    version=rt_ver,
                    cpe=None,
                    identification_status="Partial",
                )
            )

    # 3. Extract the primary application component (or Unknown when product/version absent).
    remaining_cpes = [c for c in norm_cpes if c not in used_cpes]
    if service.product:
        matched_app_cpe: Optional[str] = None
        for cpe23 in remaining_cpes:
            if _cpe_matches_product(cpe23, service.product):
                matched_app_cpe = cpe23
                break

        app_vendor: Optional[str] = None
        if matched_app_cpe:
            parts = parse_cpe23(matched_app_cpe)
            if parts and parts[1] not in ("*", "-"):
                app_vendor = parts[1]

        id_status = "Identified" if (clean_version and matched_app_cpe) else "Partial"
        components.insert(
            0,
            SoftwareComponent(
                role="application",
                name=service.product,
                vendor=app_vendor,
                product=service.product,
                version=clean_version,
                cpe=matched_app_cpe,
                identification_status=id_status,
            ),
        )
        if matched_app_cpe:
            used_cpes.add(matched_app_cpe)

        for extra_cpe in remaining_cpes:
            if extra_cpe not in used_cpes:
                parts = _split_cpe_fields(extra_cpe)
                if parts:
                    ver_val = None if parts[3] in ("*", "-", "") else parts[3]
                    components.append(
                        SoftwareComponent(
                            role="application",
                            name=parts[2],
                            vendor=None if parts[1] in ("*", "-") else parts[1],
                            product=parts[2],
                            version=ver_val,
                            cpe=extra_cpe,
                            identification_status="Identified" if ver_val else "Partial",
                        )
                    )
    elif remaining_cpes:
        for extra_cpe in remaining_cpes:
            parts = _split_cpe_fields(extra_cpe)
            if parts:
                ver_val = None if parts[3] in ("*", "-", "") else parts[3]
                components.append(
                    SoftwareComponent(
                        role="application",
                        name=parts[2],
                        vendor=None if parts[1] in ("*", "-") else parts[1],
                        product=parts[2],
                        version=ver_val,
                        cpe=extra_cpe,
                        identification_status="Identified" if ver_val else "Partial",
                    )
                )
    else:
        svc_label = f"{service.name.upper()} service" if service.name else "Unidentified service"
        components.append(
            SoftwareComponent(
                role="unknown",
                name=svc_label,
                product="Unknown",
                version=None,
                cpe=None,
                identification_status="Unknown",
            )
        )

    if any(c.identification_status == "Identified" for c in components):
        overall_status = "Identified"
    elif any(c.identification_status == "Partial" for c in components):
        overall_status = "Partial"
    else:
        overall_status = "Unknown"

    return components, overall_status


def resolve_components(service: Service, context: Optional[dict[str, Any]] = None) -> list[SoftwareComponent]:
    """Return service components merged with any optional manual identifications."""
    if service.components:
        base = list(service.components)
    else:
        base, _ = extract_service_components(service)

    manual_entries: list[Any] = []
    if isinstance(service.raw, dict) and isinstance(service.raw.get("manual_components"), list):
        manual_entries.extend(service.raw["manual_components"])

    if isinstance(context, dict):
        manual_map = context.get("manual_identifications")
        if isinstance(manual_map, dict):
            host = service.raw.get("host") if isinstance(service.raw, dict) else None
            for key in ((host, service.port), f"{host}:{service.port}", service.port, str(service.port)):
                if key in manual_map and isinstance(manual_map[key], list):
                    manual_entries.extend(manual_map[key])

    for entry in manual_entries:
        if isinstance(entry, SoftwareComponent):
            base.append(entry)
        elif isinstance(entry, dict) and entry.get("product"):
            raw_cpe = entry.get("cpe")
            norm_cpe = normalize_cpe(raw_cpe) if raw_cpe else None
            base.append(
                SoftwareComponent(
                    role=entry.get("role", "application"),
                    name=entry.get("name") or entry["product"],
                    vendor=entry.get("vendor"),
                    product=entry["product"],
                    version=entry.get("version"),
                    cpe=norm_cpe,
                    identification_status="Identified" if (entry.get("version") and norm_cpe) else "Partial",
                    source="manual",
                )
            )

    return base
