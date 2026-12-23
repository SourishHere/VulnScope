"""Flask web dashboard and JSON API for VulnScope (Milestone 7)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from engine.assessment_engine import AssessmentEngine
from engine.models import APPLICABILITY_STATUSES, Service
from intel.cve_matcher import CVEMatcher
from intel.nvd_client import load_cve_catalog
from reports.report_generator import render_csv_report, render_html_report
from scanner.nmap_scanner import NmapParseError, parse_nmap_xml
from storage.db import DEFAULT_DB_PATH, AssessmentStore

try:
    from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for
except ImportError:  # pragma: no cover - handled cleanly when Flask is not installed
    Flask = None  # type: ignore[assignment]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SERVICES_PATH = PROJECT_ROOT / "sample_data" / "sample_services.json"
SAMPLE_CVES_PATH = PROJECT_ROOT / "sample_data" / "sample_cves.json"
MAX_XML_UPLOAD_BYTES = 2 * 1024 * 1024


def _serialize_assessment(assessment: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": assessment["id"],
        "target": assessment["target"],
        "source_mode": assessment["source_mode"],
        "created_at": assessment["created_at"],
        "overall_risk": assessment["overall_risk"],
        "highest_score": assessment["highest_score"],
        "total_services": assessment["total_services"],
        "total_findings": assessment["total_findings"],
        "severity_counts": assessment["severity_counts"],
        "risk_summary": assessment["risk_summary"],
        "services": [
            {
                "host": s.raw.get("host") if isinstance(s.raw, dict) else None,
                "port": s.port,
                "protocol": s.raw.get("protocol", "tcp") if isinstance(s.raw, dict) else "tcp",
                "state": s.state,
                "name": s.name,
                "product": s.product,
                "version": s.version,
                "extrainfo": s.extrainfo,
                "product_identification": s.product_identification,
                "components": [c.to_dict() for c in s.components],
                "cpes": s.cpes,
                "normalized_cpes": s.normalized_cpes,
            }
            for s in assessment["services"]
        ],
        "findings": [
            {
                **f.to_dict(),
                "cve_id": f.cve,
                "vulnscope_risk_score": f.risk_score,
                "verification_required": f.needs_manual_verification,
            }
            for f in assessment["findings"]
        ],
    }


def _compute_overview(assessments: list[dict[str, Any]]) -> dict[str, Any]:
    severity_totals = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    status_totals = {st: 0 for st in APPLICABILITY_STATUSES}
    if not assessments:
        return {
            "total_assessments": 0,
            "highest_score": 0.0,
            "overall_risk": "Minimal",
            "total_services": 0,
            "total_findings": 0,
            "severity_totals": severity_totals,
            "status_totals": status_totals,
        }

    for item in assessments:
        counts = item.get("severity_counts") or {}
        for sev in severity_totals:
            severity_totals[sev] += int(counts.get(sev, 0))
        st_counts = (item.get("risk_summary") or {}).get("status_counts") or {}
        for st in status_totals:
            status_totals[st] += int(st_counts.get(st, 0))

    highest_score = max(float(a.get("highest_score", 0.0)) for a in assessments)
    if severity_totals["Critical"] > 0 or highest_score >= 80.0:
        overall_risk = "Critical"
    elif severity_totals["High"] > 0 or highest_score >= 60.0:
        overall_risk = "High"
    elif severity_totals["Medium"] > 0 or highest_score >= 35.0:
        overall_risk = "Medium"
    elif severity_totals["Low"] > 0 or highest_score >= 15.0:
        overall_risk = "Low"
    else:
        overall_risk = "Minimal"

    return {
        "total_assessments": len(assessments),
        "highest_score": highest_score,
        "overall_risk": overall_risk,
        "total_services": sum(int(a.get("total_services", 0)) for a in assessments),
        "total_findings": sum(int(a.get("total_findings", 0)) for a in assessments),
        "severity_totals": severity_totals,
        "status_totals": status_totals,
    }


def _run_and_save_assessment(
    store: AssessmentStore,
    target: str,
    source_mode: str,
    services: list[Service],
    use_sample_cves: bool = False,
) -> int:
    engine = AssessmentEngine()
    ctx: dict[str, Any] = {}
    if use_sample_cves and SAMPLE_CVES_PATH.exists():
        ctx["cve_matcher"] = CVEMatcher(records=load_cve_catalog(SAMPLE_CVES_PATH))

    findings = engine.assess(services, context=ctx)
    return store.save_assessment(
        target=target,
        source_mode=source_mode,
        services=services,
        findings=findings,
        severity_counts=engine.summary(findings),
        risk_summary=engine.risk_summary(findings),
    )


def create_app(db_path: Path | str = DEFAULT_DB_PATH):
    """Create and configure the VulnScope Flask application."""
    if Flask is None:
        raise RuntimeError(
            "Flask is required for the web dashboard. Install it with: pip install flask"
        )

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config["MAX_CONTENT_LENGTH"] = MAX_XML_UPLOAD_BYTES
    store = AssessmentStore(db_path)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
        )
        return response

    @app.get("/")
    def index():
        assessments = store.list_assessments()
        overview = _compute_overview(assessments)
        error = request.args.get("error")
        return render_template(
            "index.html",
            assessments=assessments,
            overview=overview,
            error=error,
        )

    @app.post("/assessments/run-sample")
    def run_sample_assessment():
        raw_services = json.loads(SAMPLE_SERVICES_PATH.read_text(encoding="utf-8"))
        services = [Service(**s) for s in raw_services]
        use_cves = request.form.get("use_sample_cves") == "1"
        aid = _run_and_save_assessment(
            store=store,
            target="sample_data/sample_services.json",
            source_mode="sample",
            services=services,
            use_sample_cves=use_cves,
        )
        return redirect(url_for("view_assessment", assessment_id=aid))

    @app.post("/assessments/upload-xml")
    def upload_xml_assessment():
        uploaded = request.files.get("xml_file")
        if uploaded is None or not uploaded.filename:
            return redirect(url_for("index", error="Please select an Nmap XML file to upload."))

        try:
            xml_text = uploaded.read().decode("utf-8")
            services = parse_nmap_xml(xml_text)
        except UnicodeDecodeError:
            return redirect(url_for("index", error="Uploaded file must be UTF-8 encoded XML."))
        except NmapParseError as exc:
            return redirect(url_for("index", error=f"Invalid Nmap XML: {exc}"))

        use_cves = request.form.get("use_sample_cves") == "1"
        safe_name = Path(uploaded.filename).name
        aid = _run_and_save_assessment(
            store=store,
            target=safe_name,
            source_mode="xml-upload",
            services=services,
            use_sample_cves=use_cves,
        )
        return redirect(url_for("view_assessment", assessment_id=aid))

    @app.post("/assessment/<int:assessment_id>/delete")
    def delete_assessment(assessment_id: int):
        store.delete_assessment(assessment_id)
        return redirect(url_for("index"))

    @app.get("/assessment/<int:assessment_id>")
    def view_assessment(assessment_id: int):
        assessment = store.get_assessment(assessment_id)
        if assessment is None:
            abort(404)
        return render_template("assessment.html", assessment=assessment)

    @app.get("/api/health")
    def api_health():
        return jsonify({"status": "ok"})

    @app.get("/api/assessments")
    def api_list_assessments():
        return jsonify({"assessments": store.list_assessments()})

    @app.get("/api/assessments/<int:assessment_id>")
    def api_get_assessment(assessment_id: int):
        assessment = store.get_assessment(assessment_id)
        if assessment is None:
            return jsonify({"error": "Assessment not found"}), 404
        return jsonify(_serialize_assessment(assessment))

    @app.get("/api/assessments/<int:assessment_id>/report.csv")
    def download_csv(assessment_id: int):
        assessment = store.get_assessment(assessment_id)
        if assessment is None:
            abort(404)
        csv_body = render_csv_report(assessment["target"], assessment["findings"])
        return Response(
            csv_body,
            mimetype="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename=vulnscope_{assessment_id}.csv"
            },
        )

    @app.get("/api/assessments/<int:assessment_id>/report.html")
    def download_html(assessment_id: int):
        assessment = store.get_assessment(assessment_id)
        if assessment is None:
            abort(404)
        html_body = render_html_report(
            assessment["target"],
            assessment["services"],
            assessment["findings"],
            assessment["severity_counts"],
            assessment["risk_summary"],
            generated_at=assessment["created_at"],
        )
        return Response(html_body, mimetype="text/html")

    return app


def run_dashboard(
    db_path: Path | str = DEFAULT_DB_PATH,
    host: str = "127.0.0.1",
    port: int = 5000,
) -> None:
    """Start the Flask development dashboard server."""
    app = create_app(db_path=db_path)
    app.run(host=host, port=port, debug=False)
