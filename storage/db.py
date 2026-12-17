"""SQLite storage layer for VulnScope assessment history (Milestone 6)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from engine.models import Finding, Service

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "vulnscope.db"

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
    risk_summary_json TEXT NOT NULL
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
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);
"""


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

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def save_assessment(
        self,
        target: str,
        source_mode: str,
        services: list[Service],
        findings: list[Finding],
        severity_counts: dict[str, int],
        risk_summary: dict[str, Any],
    ) -> int:
        """Persist an assessment and return its assigned assessment ID."""
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO assessments (
                    target, source_mode, created_at, overall_risk, highest_score,
                    total_services, total_findings, severity_counts_json, risk_summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                ),
            )
            assessment_id = int(cur.lastrowid)

            conn.executemany(
                """
                INSERT INTO services (
                    assessment_id, host, port, protocol, state, name,
                    product, version, extrainfo, cpes_json, normalized_cpes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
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
                    )
                    for svc in services
                ],
            )

            conn.executemany(
                """
                INSERT INTO findings (
                    assessment_id, host, port, rule_id, title, category,
                    severity, confidence, cve, cvss_score, risk_score, priority,
                    needs_manual_verification, evidence, description, recommendation,
                    risk_factors_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                       severity_counts_json, risk_summary_json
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
                       severity_counts_json, risk_summary_json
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
                       extrainfo, cpes_json, normalized_cpes_json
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
                       recommendation, risk_factors_json
                FROM findings
                WHERE assessment_id = ?
                ORDER BY COALESCE(risk_score, -1) DESC, id ASC
                """,
                (assessment_id,),
            ).fetchall()

        services = [
            Service(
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
            )
            for s in svc_rows
        ]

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
            "services": services,
            "findings": findings,
        }

    def delete_assessment(self, assessment_id: int) -> bool:
        """Delete a stored assessment and its cascaded services/findings."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
            return cur.rowcount > 0
