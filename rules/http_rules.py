"""HTTP security header and configuration assessment rules."""

from engine.models import Finding, Service
from scanner.http_inspector import HTTPInspectionError, _is_http_service, _is_https_service


def _is_open(svc: Service) -> bool:
    return bool(svc.state and svc.state.strip().lower() == "open")


def _service_host(svc: Service):
    return svc.raw.get("host") if isinstance(svc.raw, dict) else None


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
        findings = []

        missing = []
        if "x-content-type-options" not in headers:
            missing.append("X-Content-Type-Options")
        if "x-frame-options" not in headers and "content-security-policy" not in headers:
            missing.append("X-Frame-Options / Content-Security-Policy")
        if scheme == "https" and "strict-transport-security" not in headers:
            missing.append("Strict-Transport-Security")

        if missing:
            findings.append(
                Finding(
                    title="Missing HTTP Security Headers",
                    category="Web Security",
                    severity="Low",
                    confidence="High",
                    port=svc.port,
                    evidence=f"HTTP response from {url} lacked: {', '.join(missing)}",
                    description="Browser security hardening headers were not returned by the HTTP service.",
                    recommendation=f"Configure the web server to return: {', '.join(missing)}.",
                    needs_manual_verification=False,
                    host=host,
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
                    description="Server response headers reveal software product or framework details.",
                    recommendation="Minimise or suppress detailed Server and X-Powered-By headers in production.",
                    needs_manual_verification=False,
                    host=host,
                )
            )

        return findings
