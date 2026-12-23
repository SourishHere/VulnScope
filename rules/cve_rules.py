"""CVE matching assessment rules with component attribution and evidence (Milestone 3+)."""

from engine.models import Finding, Service
from intel.nvd_client import NVDError


def _is_open(svc: Service) -> bool:
    return bool(svc.state and svc.state.strip().lower() == "open")


def _service_host(svc: Service):
    return svc.raw.get("host") if isinstance(svc.raw, dict) else None


def register_cve_rules(rm):
    @rm.register("CVE-MATCH-001")
    def cve_match_rule(svc: Service, ctx):
        if not _is_open(svc):
            return []

        matcher = ctx.get("cve_matcher") if isinstance(ctx, dict) else None
        if matcher is None:
            return []

        try:
            matches = matcher.match_service(svc, context=ctx)
        except NVDError as exc:
            if isinstance(ctx, dict):
                ctx.setdefault("nvd_errors", []).append(str(exc))
            return []

        findings = []
        host = _service_host(svc)
        service_context = " ".join(
            part for part in (svc.product or svc.name or "service", svc.version) if part
        )

        for match in matches:
            comp_label = match.component
            if match.detected_version:
                comp_label = f"{match.component} {match.detected_version}"

            # Keep component attribution strictly accurate (e.g. Python runtime, not Werkzeug).
            if match.evidence_details.get("component_role") == "runtime" and svc.product:
                title = f"{match.cve_id} affecting {comp_label} (detected with {svc.product})"
            else:
                title = f"{match.cve_id} affecting {comp_label or service_context}"

            details = match.evidence_details
            evidence_parts = [
                f"Component: {match.component}",
                f"Applicability: {match.applicability_status}",
                f"Matched CPE: {match.matched_cpe}",
            ]
            if details.get("version_range"):
                evidence_parts.append(f"Version range: {details['version_range']}")
            if match.cvss_score is not None:
                cvss_info = f"CVSS {match.cvss_score} ({match.cvss_severity})"
                if match.vector:
                    cvss_info += f" [{match.vector}]"
                evidence_parts.append(cvss_info)
            if details.get("reason"):
                evidence_parts.append(f"Reason: {details['reason']}")

            recommendation = (
                "Verify exact package version, build flags, and vendor security advisories; "
                "upgrade or apply security patches if affected."
            )
            if match.references:
                recommendation += f" Reference: {match.references[0]}"

            findings.append(
                Finding(
                    title=title,
                    category="Known Vulnerability (CVE)",
                    severity=match.severity,
                    confidence=match.confidence,
                    port=svc.port,
                    evidence="; ".join(evidence_parts),
                    description=match.description,
                    recommendation=recommendation,
                    cve=match.cve_id,
                    needs_manual_verification=match.needs_manual_verification,
                    host=host,
                    cvss_score=match.cvss_score,
                    component=match.component,
                    detected_product=match.detected_product,
                    detected_version=match.detected_version,
                    matched_cpe=match.matched_cpe,
                    applicability_status=match.applicability_status,
                    cvss_severity=match.cvss_severity,
                    evidence_details=details,
                )
            )
        return findings
