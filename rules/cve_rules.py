"""CVE matching assessment rules (Milestone 3)."""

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
            matches = matcher.match_service(svc)
        except NVDError as exc:
            if isinstance(ctx, dict):
                ctx.setdefault("nvd_errors", []).append(str(exc))
            return []

        findings = []
        host = _service_host(svc)
        service_label = " ".join(
            part for part in (svc.product or svc.name or "service", svc.version) if part
        )

        for match in matches:
            evidence_parts = [f"Matched CPE {match.matched_cpe}"]
            if match.cvss_score is not None:
                cvss_info = f"CVSS {match.cvss_score}"
                if match.vector:
                    cvss_info += f" ({match.vector})"
                evidence_parts.append(cvss_info)
            if match.match_criteria:
                evidence_parts.append(f"NVD criteria {match.match_criteria}")

            recommendation = (
                "Verify exact package version and vendor security advisories; "
                "upgrade or apply security patches if affected."
            )
            if match.references:
                recommendation += f" Reference: {match.references[0]}"

            findings.append(
                Finding(
                    title=f"{match.cve_id} affecting {service_label}",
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
                )
            )
        return findings
