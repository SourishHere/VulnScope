"""HTTP security header and technology disclosure rules (independent of CVE matching)."""

from __future__ import annotations

from engine.models import Finding, Service
from scanner.http_inspector import HTTPInspectionError, _is_http_service, _is_https_service

DEFAULT_HEADER_SPECS = {
    "strict-transport-security": {
        "display": "Strict-Transport-Security",
        "https_only": True,
        "severity": "Medium",
        "purpose": "Enforces HTTPS connections and protects against protocol downgrade and SSL-stripping attacks.",
        "recommendation": "Configure Strict-Transport-Security (e.g., max-age=31536000; includeSubDomains) on HTTPS responses.",
    },
    "content-security-policy": {
        "display": "Content-Security-Policy",
        "https_only": False,
        "severity": "Low",
        "purpose": "Restricts script, frame, and resource origins to reduce cross-site scripting (XSS) and injection impact.",
        "recommendation": "Define a restrictive Content-Security-Policy appropriate for the application.",
    },
    "x-frame-options": {
        "display": "X-Frame-Options",
        "https_only": False,
        "severity": "Low",
        "purpose": "Prevents the site from being embedded in external frames (clickjacking protection).",
        "recommendation": "Return X-Frame-Options: DENY or SAMEORIGIN (or frame-ancestors in CSP).",
    },
    "x-content-type-options": {
        "display": "X-Content-Type-Options",
        "https_only": False,
        "severity": "Low",
        "purpose": "Disables browser MIME-type sniffing so responses are interpreted strictly as declared.",
        "recommendation": "Return X-Content-Type-Options: nosniff on HTTP responses.",
    },
}


def _is_open(svc: Service) -> bool:
    return bool(svc.state and svc.state.strip().lower() == "open")


def _service_host(svc: Service):
    return svc.raw.get("host") if isinstance(svc.raw, dict) else None


def _expected_headers(ctx, scheme: str) -> list[tuple[str, str]]:
    if isinstance(ctx, dict) and ctx.get("expected_http_headers") is not None:
        return [
            (str(h).strip().lower(), str(h).strip())
            for h in ctx["expected_http_headers"]
            if str(h).strip()
        ]
    return [
        (hdr, spec["display"])
        for hdr, spec in DEFAULT_HEADER_SPECS.items()
        if not spec["https_only"] or scheme == "https"
    ]


def register_http_rules(rm):
    @rm.register("HTTP-HDR-001")
    def http_headers_rule(svc: Service, ctx):
        if not (_is_open(svc) and _is_http_service(svc)):
            return []

        inspection = None
        if isinstance(svc.raw, dict) and isinstance(svc.raw.get("http_headers"), dict):
            inspection = {
                "url": svc.raw.get("http_url", f"port {svc.port}"),
                "scheme": "https" if _is_https_service(svc) else "http",
                "status": svc.raw.get("http_status"),
                "headers": {str(k).lower(): str(v) for k, v in svc.raw["http_headers"].items()},
            }
        elif isinstance(ctx, dict) and ctx.get("http_inspector") is not None:
            try:
                inspection = ctx["http_inspector"](svc)
            except HTTPInspectionError as exc:
                ctx.setdefault("http_errors", []).append(str(exc))
                return []

        if not inspection:
            return []

        headers = inspection.get("headers", {})
        scheme = inspection.get("scheme", "http")
        url = inspection.get("url", f"port {svc.port}")
        host = _service_host(svc)
        component_name = svc.product or "HTTP service"
        findings = []

        for hdr_key, hdr_display in _expected_headers(ctx, scheme):
            spec = DEFAULT_HEADER_SPECS.get(
                hdr_key,
                {
                    "display": hdr_display,
                    "https_only": False,
                    "severity": "Low",
                    "purpose": f"Provides browser security hardening via the {hdr_display} header.",
                    "recommendation": f"Configure the HTTP service to return {hdr_display}.",
                },
            )
            if spec.get("https_only") and scheme != "https":
                continue
            if hdr_key == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", "").lower():
                continue
            if hdr_key not in headers:
                findings.append(
                    Finding(
                        title=f"Missing HTTP Security Header: {spec['display']}",
                        category="Web Security",
                        severity=spec["severity"],
                        confidence="High",
                        port=svc.port,
                        evidence=f"HTTP response from {url} lacked header '{spec['display']}'",
                        description=spec["purpose"],
                        recommendation=spec["recommendation"],
                        needs_manual_verification=False,
                        host=host,
                        component=component_name,
                        detected_product=svc.product or "Unknown",
                        detected_version=svc.version,
                        applicability_status="Confirmed",
                        evidence_details={
                            "missing_header": spec["display"],
                            "url": url,
                            "scheme": scheme,
                            "purpose": spec["purpose"],
                        },
                    )
                )

        server_hdr = headers.get("server")
        powered_by = headers.get("x-powered-by")
        disclosed = []
        if server_hdr:
            disclosed.append(f"Server: {server_hdr}")
        if powered_by:
            disclosed.append(f"X-Powered-By: {powered_by}")
        if disclosed:
            findings.append(
                Finding(
                    title="HTTP Server Technology Header Disclosure",
                    category="Information Disclosure",
                    severity="Info",
                    confidence="High",
                    port=svc.port,
                    evidence=f"Response headers from {url} exposed {'; '.join(disclosed)}",
                    description=(
                        "Server response headers reveal software product or runtime version details, "
                        "increasing information exposure. Version disclosure alone does not prove the "
                        "service is exploitable."
                    ),
                    recommendation="Minimise or suppress detailed Server and X-Powered-By headers in production.",
                    needs_manual_verification=False,
                    host=host,
                    component=component_name,
                    detected_product=svc.product or "Unknown",
                    detected_version=svc.version,
                    applicability_status="Confirmed",
                    evidence_details={
                        "disclosed_headers": disclosed,
                        "url": url,
                        "note": "Information disclosure only; does not establish exploitability.",
                    },
                )
            )

        return findings
