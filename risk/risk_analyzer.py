"""Deterministic, evidence-based risk scoring and prioritisation (Milestone 4)."""

from __future__ import annotations

import ipaddress
from typing import Any, Optional

from engine.models import SEVERITY_ORDER, Finding

SEVERITY_BASE_SCORE = {
    "Critical": 90.0,
    "High": 75.0,
    "Medium": 50.0,
    "Low": 25.0,
    "Info": 5.0,
}

CONFIDENCE_FACTOR = {
    "High": 1.0,
    "Medium": 0.8,
    "Low": 0.6,
}

PRIORITY_ORDER = [
    "P1 (Immediate)",
    "P2 (High)",
    "P3 (Medium)",
    "P4 (Low)",
    "Info",
]

DEFAULT_VERIFICATION_FACTOR = 0.85
LOCAL_EXPOSURE_FACTOR = 0.70
NETWORK_EXPOSURE_FACTOR = 1.0


def _is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _determine_exposure_factor(finding: Finding, exposure_override: Optional[str]) -> tuple[str, float]:
    if exposure_override == "local":
        return "local", LOCAL_EXPOSURE_FACTOR
    if exposure_override == "network":
        return "network", NETWORK_EXPOSURE_FACTOR
    if _is_loopback_host(finding.host):
        return "local", LOCAL_EXPOSURE_FACTOR
    return "network", NETWORK_EXPOSURE_FACTOR


def _determine_evidence_factor(finding: Finding) -> tuple[str, float]:
    evidence = (finding.evidence or "").strip()
    if not evidence:
        return "minimal", 0.90
    if finding.cve or "version:" in evidence or "state: open" in evidence or "Matched CPE" in evidence:
        return "strong", 1.0
    return "standard", 0.95


def _assign_priority(score: float, severity: str) -> str:
    if severity == "Info" or score < 15.0:
        return "Info"
    if score >= 80.0:
        return "P1 (Immediate)"
    if score >= 60.0:
        return "P2 (High)"
    if score >= 35.0:
        return "P3 (Medium)"
    return "P4 (Low)"


class RiskAnalyzer:
    """Computes transparent risk scores and prioritises findings."""

    def score_finding(
        self,
        finding: Finding,
        exposure: Optional[str] = None,
    ) -> Finding:
        """Populate risk_score, priority, and risk_factors on a Finding."""
        if finding.cvss_score is not None:
            base_score = max(0.0, min(100.0, float(finding.cvss_score) * 10.0))
            base_source = f"CVSS {finding.cvss_score}"
        else:
            base_score = SEVERITY_BASE_SCORE.get(finding.severity, 5.0)
            base_source = f"Severity {finding.severity}"

        conf_factor = CONFIDENCE_FACTOR.get(finding.confidence, 0.7)
        verify_factor = DEFAULT_VERIFICATION_FACTOR if finding.needs_manual_verification else 1.0
        exposure_scope, exposure_factor = _determine_exposure_factor(finding, exposure)
        evidence_quality, evidence_factor = _determine_evidence_factor(finding)

        raw_score = base_score * conf_factor * verify_factor * exposure_factor * evidence_factor
        final_score = round(min(100.0, max(0.0, raw_score)), 1)

        finding.risk_score = final_score
        finding.priority = _assign_priority(final_score, finding.severity)
        finding.risk_factors = {
            "base_score": round(base_score, 1),
            "base_source": base_source,
            "confidence_factor": conf_factor,
            "verification_factor": verify_factor,
            "exposure_scope": exposure_scope,
            "exposure_factor": exposure_factor,
            "evidence_quality": evidence_quality,
            "evidence_factor": evidence_factor,
        }
        return finding

    def prioritize(
        self,
        findings: list[Finding],
        exposure: Optional[str] = None,
    ) -> list[Finding]:
        """Score and sort findings from highest to lowest actionable risk."""
        for finding in findings:
            self.score_finding(finding, exposure=exposure)

        findings.sort(
            key=lambda f: (
                f.risk_score if f.risk_score is not None else -1.0,
                SEVERITY_ORDER.get(f.severity, -1),
                0 if not f.needs_manual_verification else -1,
                -(f.port or 0),
            ),
            reverse=True,
        )
        return findings

    def summarize(self, findings: list[Finding]) -> dict[str, Any]:
        """Return priority counts, actionability breakdown, and overall risk level."""
        priority_counts = {label: 0 for label in PRIORITY_ORDER}
        confirmed_actionable = 0
        needs_verification = 0
        informational = 0
        highest_score = 0.0

        for f in findings:
            if f.risk_score is None or f.priority is None:
                self.score_finding(f)
            priority_counts[f.priority] = priority_counts.get(f.priority, 0) + 1
            if f.severity == "Info":
                informational += 1
            else:
                if f.risk_score and f.risk_score > highest_score:
                    highest_score = f.risk_score
                if f.needs_manual_verification:
                    needs_verification += 1
                else:
                    confirmed_actionable += 1

        if priority_counts["P1 (Immediate)"] > 0:
            overall = "Critical"
        elif priority_counts["P2 (High)"] > 0:
            overall = "High"
        elif priority_counts["P3 (Medium)"] > 0:
            overall = "Medium"
        elif priority_counts["P4 (Low)"] > 0:
            overall = "Low"
        else:
            overall = "Minimal"

        return {
            "overall_risk": overall,
            "highest_score": highest_score,
            "priority_counts": priority_counts,
            "confirmed_actionable": confirmed_actionable,
            "needs_verification": needs_verification,
            "informational": informational,
        }
