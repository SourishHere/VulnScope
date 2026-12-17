"""Flask web dashboard and JSON API for VulnScope (Milestone 7)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reports.report_generator import render_csv_report, render_html_report
from storage.db import DEFAULT_DB_PATH, AssessmentStore

try:
    from flask import Flask, Response, abort, jsonify, render_template
except ImportError:  # pragma: no cover - handled cleanly when Flask is not installed
    Flask = None  # type: ignore[assignment]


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
                "cpes": s.cpes,
                "normalized_cpes": s.normalized_cpes,
            }
            for s in assessment["services"]
        ],
        "findings": [f.to_dict() for f in assessment["findings"]],
    }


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
    store = AssessmentStore(db_path)

    @app.get("/")
    def index():
        assessments = store.list_assessments()
        return render_template("index.html", assessments=assessments)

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
