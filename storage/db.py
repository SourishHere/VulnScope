"""SQLite storage layer for VulnScope assessment history (Milestone 6+)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from engine.models import Finding, Service, SoftwareComponent
from scanner.component_extractor import extract_service_components

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "vulnscope.db"

CURRENT_MATCHER_VERSION = "2.0"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    source_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    overall_risk TEXT NOT NULL,
    highest_score REAL NOT NULL,
    total_services INTEGER NOT NULL,
    total_findings INTEGER NOT NULL,
    severity_counts_json TEXT NOT NULL,
    risk_summary_json TEXT NOT NULL,
    matcher_version TEXT NOT NULL DEFAULT '2.0'
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL,
    host TEXT,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    name TEXT NOT NULL,
    product TEXT,
    version TEXT,
    extrainfo TEXT,
    cpes_json TEXT NOT NULL,
    normalized_cpes_json TEXT NOT NULL,
    components_json TEXT NOT NULL DEFAULT '[]',
    product_identification TEXT NOT NULL DEFAULT 'Identified',
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL,
    host TEXT,
    port INTEGER,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    cve TEXT,
    cvss_score REAL,
    risk_score REAL,
    priority TEXT,
    needs_manual_verification INTEGER NOT NULL,
    evidence TEXT NOT NULL,
    description TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    risk_factors_json TEXT NOT NULL,
    component TEXT,
    detected_product TEXT,
    detected_version TEXT,
    matched_cpe TEXT,
    applicability_status TEXT NOT NULL DEFAULT 'Confirmed',
    cvss_severity TEXT,
    risk_level TEXT,
    evidence_details_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);
"""

_ASSESSMENT_MIGRATIONS = {
    "matcher_version": "TEXT NOT NULL DEFAULT 'legacy'",
}

_SERVICE_MIGRATIONS = {
    "components_json": "TEXT NOT NULL DEFAULT '[]'",
    "product_identification": "TEXT NOT NULL DEFAULT 'Identified'",
}

_FINDING_MIGRATIONS = {
    "component": "TEXT",
    "detected_product": "TEXT",
    "detected_version": "TEXT",
    "matched_cpe": "TEXT",
    "applicability_status": "TEXT NOT NULL DEFAULT 'Unverified'",
    "cvss_severity": "TEXT",
    "risk_level": "TEXT",
    "evidence_details_json": "TEXT NOT NULL DEFAULT '{}'",
}


class AssessmentStore:
    """Persists and queries VulnScope assessments, services, and findings in SQLite."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _ensure_columns(self, conn: sqlite3.Connection, table: str, migrations: dict[str, str]) -> set[str]:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        added: set[str] = set()
        for col, col_def in migrations.items():
            if col not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
                added.add(col)
        return added

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            added_assessment_cols = self._ensure_columns(conn, "assessments", _ASSESSMENT_MIGRATIONS)
            self._ensure_columns(conn, "services", _SERVICE_MIGRATIONS)
            added_finding_cols = self._ensure_columns(conn, "findings", _FINDING_MIGRATIONS)

            if "applicability_status" in added_finding_cols:
                conn.execute(
                    """
                    UPDATE findings
                    SET applicability_status = CASE
                        WHEN needs_manual_verification = 1 THEN 'Needs Verification'
                        ELSE 'Unverified'
                    END
                    """
                )
            elif "matcher_version" in added_assessment_cols:
                conn.execute(
                    """
                    UPDATE findings
                    SET applicability_status = 'Needs Verification'
                    WHERE needs_manual_verification = 1
                      AND applicability_status = 'Confirmed'
                      AND (evidence_details_json IS NULL OR evidence_details_json = '{}')
                    """
                )

    def save_assessment(
        self,
        target: str,
        source_mode: str,
        services: list[Service],
        findings: list[Finding],
        severity_counts: dict[str, int],
        risk_summary: dict[str, Any],
        matcher_version: str = CURRENT_MATCHER_VERSION,
    ) -> int:
        """Persist an assessment and return its assigned assessment ID."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO assessments (
                    target, source_mode, created_at, overall_risk, highest_score,
                    total_services, total_findings, severity_counts_json, risk_summary_json,
                    matcher_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target,
                    source_mode,
                    created_at,
                    risk_summary.get("overall_risk", "Minimal"),
                    float(risk_summary.get("highest_score", 0.0)),
                    len(services),
                    len(findings),
                    json.dumps(severity_counts),
                    json.dumps(risk_summary),
                    matcher_version,
                ),
            )
            assessment_id = int(cur.lastrowid)

            service_rows = []
            for svc in services:
                comps = svc.components
                prod_id = svc.product_identification
                if not comps:
                    comps, prod_id = extract_service_components(svc)
                service_rows.append(
                    (
                        assessment_id,
                        svc.raw.get("host") if isinstance(svc.raw, dict) else None,
                        svc.port,
                        svc.raw.get("protocol", "tcp") if isinstance(svc.raw, dict) else "tcp",
                        svc.state,
                        svc.name,
                        svc.product,
                        svc.version,
                        svc.extrainfo,
                        json.dumps(svc.cpes),
                        json.dumps(svc.normalized_cpes),
                        json.dumps([c.to_dict() for c in comps]),
                        prod_id,
                    )
                )

            conn.executemany(
                """
                INSERT INTO services (
                    assessment_id, host, port, protocol, state, name,
                    product, version, extrainfo, cpes_json, normalized_cpes_json,
                    components_json, product_identification
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                service_rows,
            )

            conn.executemany(
                """
                INSERT INTO findings (
                    assessment_id, host, port, rule_id, title, category,
                    severity, confidence, cve, cvss_score, risk_score, priority,
                    needs_manual_verification, evidence, description, recommendation,
                    risk_factors_json, component, detected_product, detected_version,
                    matched_cpe, applicability_status, cvss_severity, risk_level,
                    evidence_details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        assessment_id,
                        f.host,
                        f.port,
                        f.rule_id,
                        f.title,
                        f.category,
                        f.severity,
                        f.confidence,
                        f.cve,
                        f.cvss_score,
                        f.risk_score,
                        f.priority,
                        1 if f.needs_manual_verification else 0,
                        f.evidence,
                        f.description,
                        f.recommendation,
                        json.dumps(f.risk_factors),
                        f.component,
                        f.detected_product,
                        f.detected_version,
                        f.matched_cpe,
                        f.applicability_status,
                        f.cvss_severity,
                        f.risk_level,
                        json.dumps(f.evidence_details),
                    )
                    for f in findings
                ],
            )

        return assessment_id

    def list_assessments(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return saved assessment summaries ordered newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target, source_mode, created_at, overall_risk,
                       highest_score, total_services, total_findings,
                       severity_counts_json, risk_summary_json, matcher_version
                FROM assessments
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "id": row["id"],
                    "target": row["target"],
                    "source_mode": row["source_mode"],
                    "created_at": row["created_at"],
                    "overall_risk": row["overall_risk"],
                    "highest_score": row["highest_score"],
                    "total_services": row["total_services"],
                    "total_findings": row["total_findings"],
                    "severity_counts": json.loads(row["severity_counts_json"]),
                    "risk_summary": json.loads(row["risk_summary_json"]),
                    "matcher_version": row["matcher_version"],
                }
            )
        return results

    def get_assessment(self, assessment_id: int) -> Optional[dict[str, Any]]:
        """Return a complete assessment dict with reconstructed Service and Finding objects."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, target, source_mode, created_at, overall_risk,
                       highest_score, total_services, total_findings,
                       severity_counts_json, risk_summary_json, matcher_version
                FROM assessments
                WHERE id = ?
                """,
                (assessment_id,),
            ).fetchone()
            if row is None:
                return None

            svc_rows = conn.execute(
                """
                SELECT host, port, protocol, state, name, product, version,
                       extrainfo, cpes_json, normalized_cpes_json,
                       components_json, product_identification
                FROM services
                WHERE assessment_id = ?
                ORDER BY id ASC
                """,
                (assessment_id,),
            ).fetchall()

            finding_rows = conn.execute(
                """
                SELECT host, port, rule_id, title, category, severity, confidence,
                       cve, cvss_score, risk_score, priority,
                       needs_manual_verification, evidence, description,
                       recommendation, risk_factors_json,
                       component, detected_product, detected_version, matched_cpe,
                       applicability_status, cvss_severity, risk_level, evidence_details_json
                FROM findings
                WHERE assessment_id = ?
                ORDER BY COALESCE(risk_score, -1) DESC, id ASC
                """,
                (assessment_id,),
            ).fetchall()

        services: list[Service] = []
        for s in svc_rows:
            raw_comps = json.loads(s["components_json"] or "[]")
            comps = [SoftwareComponent(**c) for c in raw_comps] if raw_comps else []
            svc = Service(
                name=s["name"],
                port=s["port"],
                state=s["state"],
                version=s["version"],
                product=s["product"],
                extrainfo=s["extrainfo"],
                raw={
                    **({"host": s["host"]} if s["host"] else {}),
                    "protocol": s["protocol"],
                },
                cpes=json.loads(s["cpes_json"]),
                normalized_cpes=json.loads(s["normalized_cpes_json"]),
                components=comps,
                product_identification=s["product_identification"] or "Identified",
            )
            if not svc.components:
                svc.components, svc.product_identification = extract_service_components(svc)
            services.append(svc)

        findings = [
            Finding(
                title=f["title"],
                category=f["category"],
                severity=f["severity"],
                confidence=f["confidence"],
                port=f["port"],
                evidence=f["evidence"],
                description=f["description"],
                recommendation=f["recommendation"],
                cve=f["cve"],
                rule_id=f["rule_id"],
                needs_manual_verification=bool(f["needs_manual_verification"]),
                host=f["host"],
                cvss_score=f["cvss_score"],
                risk_score=f["risk_score"],
                priority=f["priority"],
                risk_factors=json.loads(f["risk_factors_json"]),
                component=f["component"],
                detected_product=f["detected_product"],
                detected_version=f["detected_version"],
                matched_cpe=f["matched_cpe"],
                applicability_status=f["applicability_status"] or (
                    "Needs Verification" if f["needs_manual_verification"] else "Unverified"
                ),
                cvss_severity=f["cvss_severity"],
                risk_level=f["risk_level"],
                evidence_details=json.loads(f["evidence_details_json"] or "{}"),
            )
            for f in finding_rows
        ]

        return {
            "id": row["id"],
            "target": row["target"],
            "source_mode": row["source_mode"],
            "created_at": row["created_at"],
            "overall_risk": row["overall_risk"],
            "highest_score": row["highest_score"],
            "total_services": row["total_services"],
            "total_findings": row["total_findings"],
            "severity_counts": json.loads(row["severity_counts_json"]),
            "risk_summary": json.loads(row["risk_summary_json"]),
            "matcher_version": row["matcher_version"],
            "services": services,
            "findings": findings,
        }

    def delete_assessment(self, assessment_id: int) -> bool:
        """Delete a stored assessment and its cascaded services/findings."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
            return cur.rowcount > 0
