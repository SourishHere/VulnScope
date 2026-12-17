"""Opt-in HTTP security header inspection for discovered HTTP/HTTPS services."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from typing import Optional

from engine.models import Service

DEFAULT_HTTP_TIMEOUT = 5


class HTTPInspectionError(Exception):
    """Raised when an HTTP header inspection fails."""


def _is_https_service(svc: Service) -> bool:
    name = (svc.name or "").lower()
    tunnel = svc.raw.get("tunnel", "").lower() if isinstance(svc.raw, dict) else ""
    return name in ("https", "https-alt") or tunnel == "ssl" or svc.port in (443, 8443)


def _is_http_service(svc: Service) -> bool:
    name = (svc.name or "").lower()
    return name.startswith("http") or svc.port in (80, 443, 8000, 8080, 8443)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def inspect_http_service(
    svc: Service,
    timeout: int = DEFAULT_HTTP_TIMEOUT,
) -> Optional[dict]:
    """Fetch HTTP response headers for an open HTTP/HTTPS service without following redirects.

    Returns a dict with keys: url, status, scheme, headers (lowercased keys).
    Returns None if the service is not HTTP/HTTPS or lacks a host.
    """
    if not _is_http_service(svc):
        return None

    host = svc.raw.get("host") if isinstance(svc.raw, dict) else None
    if not host or host == "unknown":
        return None

    scheme = "https" if _is_https_service(svc) else "http"
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    url = f"{scheme}://{formatted_host}:{svc.port}/"

    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if scheme == "https":
        # Inspection only checks response headers on authorised lab targets (including self-signed certs).
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))

    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, headers={"User-Agent": "VulnScope/1.0"}, method="HEAD")

    try:
        with opener.open(request, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return {"url": url, "status": resp.status, "scheme": scheme, "headers": headers}
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return {"url": url, "status": exc.code, "scheme": scheme, "headers": headers}
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        raise HTTPInspectionError(f"HTTP check failed for {url}: {exc}") from exc
