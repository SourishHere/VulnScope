"""CSV, print-ready HTML, Markdown, and JSON report generators (Milestone 8+)."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from engine.models import APPLICABILITY_STATUSES, Finding, Service


def build_json_report_payload(
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
) -> dict[str, Any]:
    """Build a structured JSON report preserving both legacy and attribution fields."""
    return {
        "target": target,
        "services": [
            {
                "name": s.name,
                "port": s.port,
                "state": s.state,
                "product": s.product,
                "version": s.version,
                "extrainfo": s.extrainfo,
                "product_identification": s.product_identification,
                "host": s.raw.get("host") if isinstance(s.raw, dict) else None,
                "protocol": s.raw.get("protocol") if isinstance(s.raw, dict) else None,
                "cpes": s.cpes,
                "normalized_cpes": s.normalized_cpes,
                "components": [c.to_dict() for c in s.components],
            }
            for s in services
        ],
        "summary": {
            "severity_counts": severity_counts,
            "risk": risk_summary,
            "applicability_counts": risk_summary.get("status_counts", {}),
            "total_findings": len(findings),
        },
        "findings": [
            {
                **f.to_dict(),
                "cve_id": f.cve,
                "vulnscope_risk_score": f.risk_score,
                "verification_required": f.needs_manual_verification,
            }
            for f in findings
        ],
    }


def render_json_report(
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
) -> str:
    payload = build_json_report_payload(target, services, findings, severity_counts, risk_summary)
    return json.dumps(payload, indent=2)


def render_csv_report(target: str, findings: list[Finding]) -> str:
    """Render findings to CSV format with component attribution and applicability status."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Target",
            "Host",
            "Port",
            "Rule ID",
            "Component",
            "Detected Product",
            "Detected Version",
            "Matched CPE",
            "Applicability Status",
            "Priority",
            "VulnScope Risk Score",
            "VulnScope Risk Level",
            "CVSS Score",
            "CVSS Severity",
            "Confidence",
            "CVE",
            "Verification Required",
            "Title",
            "Evidence",
            "Recommendation",
        ]
    )
    for f in findings:
        writer.writerow(
            [
                target,
                f.host or "",
                f.port if f.port is not None else "",
                f.rule_id,
                f.component or "",
                f.detected_product or "",
                f.detected_version or "",
                f.matched_cpe or "",
                f.applicability_status,
                f.priority or "",
                f.risk_score if f.risk_score is not None else "",
                f.risk_level or "",
                f.cvss_score if f.cvss_score is not None else "",
                f.cvss_severity or f.severity,
                f.confidence,
                f.cve or "",
                "Yes" if f.needs_manual_verification else "No",
                f.title,
                f.evidence,
                f.recommendation,
            ]
        )
    return buf.getvalue()


def write_csv_report(output_path: Path | str, target: str, findings: list[Finding]) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_csv_report(target, findings), encoding="utf-8")
    return path


def render_markdown_report(
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
    generated_at: Optional[str] = None,
) -> str:
    """Render a structured Markdown vulnerability assessment report."""
    timestamp = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status_counts = risk_summary.get("status_counts", {})
    status_summary = ", ".join(
        f"{st}: {status_counts.get(st, 0)}"
        for st in APPLICABILITY_STATUSES
        if status_counts.get(st, 0) > 0
    ) or "None"

    lines = [
        "# VulnScope Security Assessment Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Generated:** {timestamp}",
        f"- **Overall VulnScope Risk:** **{risk_summary.get('overall_risk', 'Minimal')}** "
        f"(Highest Score: {risk_summary.get('highest_score', 0.0)}/100)",
        f"- **Applicability Statuses:** {status_summary}",
        f"- **Actionability:** {risk_summary.get('confirmed_actionable', 0)} confirmed actionable, "
        f"{risk_summary.get('needs_verification', 0)} requiring verification, "
        f"{risk_summary.get('informational', 0)} informational",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {severity_counts.get('Critical', 0)} | {severity_counts.get('High', 0)} | "
        f"{severity_counts.get('Medium', 0)} | {severity_counts.get('Low', 0)} | "
        f"{severity_counts.get('Info', 0)} | {len(findings)} |",
        "",
        f"## Discovered Open Services ({len(services)})",
        "",
    ]

    if not services:
        lines.append("_No open services discovered._")
    else:
        lines.extend(
            [
                "| Host | Port / Protocol | State | Service | Identification | Product / Version |",
                "|---|---|---|---|---|---|",
            ]
        )
        for s in services:
            host = (s.raw.get("host") if isinstance(s.raw, dict) else None) or "-"
            proto = (s.raw.get("protocol") if isinstance(s.raw, dict) else None) or "tcp"
            details = " ".join(p for p in (s.product, s.version, s.extrainfo) if p) or "Unknown"
            lines.append(
                f"| {host} | {s.port}/{proto} | {s.state} | {s.name or 'unknown'} | "
                f"{s.product_identification} | {details} |"
            )

    lines.extend(["", f"## Prioritised Findings ({len(findings)})", ""])
    if not findings:
        lines.append("_No security findings reported._")
    else:
        for idx, f in enumerate(findings, start=1):
            lines.append(f"### {idx}. [{f.applicability_status}] {f.title}")
            lines.append("")
            lines.append(f"- **Rule ID:** `{f.rule_id}`")
            if f.component:
                lines.append(
                    f"- **Component:** {f.component} "
                    f"(Product: {f.detected_product or 'Unknown'}, Version: {f.detected_version or 'Unknown'})"
                )
            if f.matched_cpe:
                lines.append(f"- **Matched CPE:** `{f.matched_cpe}`")
            if f.host:
                lines.append(f"- **Host:** `{f.host}`")
            if f.port is not None:
                lines.append(f"- **Port:** {f.port}")
            lines.append(f"- **Applicability Status:** {f.applicability_status}")
            if f.cve:
                lines.append(
                    f"- **CVSS:** {f.cvss_score if f.cvss_score is not None else 'N/A'} "
                    f"({f.cvss_severity or 'Unknown'})"
                )
            if f.risk_score is not None and f.priority:
                lines.append(
                    f"- **VulnScope Risk:** {f.risk_score}/100 ({f.risk_level or f.priority})"
                )
            lines.append(f"- **Confidence:** {f.confidence}")
            lines.append(
                f"- **Verification Required:** {'Yes' if f.needs_manual_verification else 'No'}"
            )
            lines.append(f"- **Evidence:** {f.evidence}")
            lines.append(f"- **Description:** {f.description}")
            lines.append(f"- **Remediation:** {f.recommendation}")
            lines.append("")

    return "\n".join(lines)


def write_markdown_report(
    output_path: Path | str,
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_markdown_report(target, services, findings, severity_counts, risk_summary),
        encoding="utf-8",
    )
    return path


def render_html_report(
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
    generated_at: Optional[str] = None,
) -> str:
    """Render a self-contained, print-ready HTML assessment report."""
    esc = html.escape
    timestamp = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status_counts = risk_summary.get("status_counts", {})

    service_rows = []
    for s in services:
        host = (s.raw.get("host") if isinstance(s.raw, dict) else None) or "-"
        proto = (s.raw.get("protocol") if isinstance(s.raw, dict) else None) or "tcp"
        details = " ".join(p for p in (s.product, s.version, s.extrainfo) if p) or "Unknown"
        service_rows.append(
            f"<tr><td>{esc(str(host))}</td><td>{esc(f'{s.port}/{proto}')}</td>"
            f"<td>{esc(s.state)}</td><td>{esc(s.name or 'unknown')}</td>"
            f"<td>{esc(s.product_identification)}</td><td>{esc(details)}</td></tr>"
        )
    services_html = (
        "\n".join(service_rows)
        if service_rows
        else '<tr><td colspan="6">No open services discovered.</td></tr>'
    )

    finding_cards = []
    for f in findings:
        sev_cls = f.severity.lower()
        cvss_label = f.cvss_severity or f.severity
        cve_badge = (
            f'<span class="badge">{esc(f.cve)} &middot; CVSS {esc(str(f.cvss_score))} ({esc(cvss_label)})</span>'
            if f.cve
            else ""
        )
        comp_badge = (
            f'<span class="badge">{esc(f.component)}</span>'
            if f.component
            else ""
        )
        status_cls = "ok" if f.applicability_status == "Confirmed" else "warn"
        status_badge = f'<span class="badge {status_cls}">{esc(f.applicability_status)}</span>'
        host_port = f"{f.host}:{f.port}" if f.host and f.port is not None else f"Port {f.port}"
        finding_cards.append(
            f"""
            <article class="finding sev-{esc(sev_cls)}">
              <div class="finding-head">
                <span class="sev-pill sev-{esc(sev_cls)}">{esc(f.severity)}</span>
                <h3>{esc(f.title)}</h3>
                {comp_badge}
                {cve_badge}
                {status_badge}
              </div>
              <p class="meta">
                Rule: <code>{esc(f.rule_id)}</code> &middot;
                Target: <code>{esc(host_port)}</code> &middot;
                VulnScope Risk: <strong>{esc(str(f.risk_score))}/100 ({esc(f.risk_level or f.priority or '-')})</strong> &middot;
                Confidence: {esc(f.confidence)}
              </p>
              <p><strong>Evidence:</strong> {esc(f.evidence)}</p>
              <p><strong>Description:</strong> {esc(f.description)}</p>
              <p><strong>Remediation:</strong> {esc(f.recommendation)}</p>
            </article>
            """
        )
    findings_html = "\n".join(finding_cards) if finding_cards else "<p>No security findings reported.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>VulnScope Report - {esc(target)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem auto; max-width: 980px; color: #1e293b; line-height: 1.5; padding: 0 1rem; }}
    h1, h2, h3 {{ margin-top: 0; color: #0f172a; }}
    .meta {{ color: #475569; font-size: 0.92rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 0.75rem; margin: 1.25rem 0; }}
    .card {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 0.75rem; }}
    .card .val {{ font-size: 1.35rem; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0 2rem; font-size: 0.92rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.65rem; text-align: left; }}
    th {{ background: #f1f5f9; }}
    .finding {{ border: 1px solid #cbd5e1; border-left: 5px solid #64748b; border-radius: 6px; padding: 1rem; margin-bottom: 1rem; background: #fff; }}
    .finding.sev-critical {{ border-left-color: #b91c1c; }}
    .finding.sev-high {{ border-left-color: #d97706; }}
    .finding.sev-medium {{ border-left-color: #ca8a04; }}
    .finding.sev-low {{ border-left-color: #2563eb; }}
    .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; margin-bottom: 0.4rem; }}
    .finding-head h3 {{ margin: 0; font-size: 1.05rem; }}
    .sev-pill {{ color: #fff; font-size: 0.78rem; font-weight: 700; padding: 0.15rem 0.5rem; border-radius: 999px; background: #64748b; }}
    .sev-pill.sev-critical {{ background: #b91c1c; }}
    .sev-pill.sev-high {{ background: #d97706; }}
    .sev-pill.sev-medium {{ background: #ca8a04; }}
    .sev-pill.sev-low {{ background: #2563eb; }}
    .badge {{ background: #e2e8f0; color: #0f172a; font-size: 0.78rem; padding: 0.15rem 0.45rem; border-radius: 4px; }}
    .badge.warn {{ background: #fef3c7; color: #92400e; }}
    .badge.ok {{ background: #dcfce7; color: #166534; }}
    @media print {{ body {{ margin: 0.5rem; }} .finding {{ break-inside: avoid; }} }}
  </style>
</head>
<body>
  <header>
    <h1>VulnScope Security Assessment Report</h1>
    <p class="meta">Target: <code>{esc(target)}</code> &middot; Generated: {esc(timestamp)} &middot;
    Overall Risk: <strong>{esc(str(risk_summary.get("overall_risk", "Minimal")))}</strong>
    ({esc(str(risk_summary.get("highest_score", 0.0)))}/100)</p>
  </header>
  <section class="grid">
    <div class="card"><div>Confirmed</div><div class="val">{status_counts.get("Confirmed", 0)}</div></div>
    <div class="card"><div>Potential</div><div class="val">{status_counts.get("Potential", 0)}</div></div>
    <div class="card"><div>Needs Verify</div><div class="val">{status_counts.get("Needs Verification", 0)}</div></div>
    <div class="card"><div>Unverified</div><div class="val">{status_counts.get("Unverified", 0)}</div></div>
    <div class="card"><div>Unsupported</div><div class="val">{status_counts.get("Unsupported", 0)}</div></div>
    <div class="card"><div>Total Findings</div><div class="val">{len(findings)}</div></div>
  </section>
  <h2>Discovered Open Services ({len(services)})</h2>
  <table>
    <thead><tr><th>Host</th><th>Port / Protocol</th><th>State</th><th>Service</th><th>Identification</th><th>Product / Version</th></tr></thead>
    <tbody>{services_html}</tbody>
  </table>
  <h2>Prioritised Findings ({len(findings)})</h2>
  {findings_html}
</body>
</html>
"""


def write_html_report(
    output_path: Path | str,
    target: str,
    services: list[Service],
    findings: list[Finding],
    severity_counts: dict[str, int],
    risk_summary: dict[str, Any],
) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_html_report(target, services, findings, severity_counts, risk_summary),
        encoding="utf-8",
    )
    return path
