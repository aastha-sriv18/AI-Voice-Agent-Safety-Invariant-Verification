
import json
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path

from src.audit_pipeline import UnifiedAuditReport


DEFAULT_DB_PATH = "data/voxguard.db"


def get_connection(db_path: str = DEFAULT_DB_PATH):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database(db_path: str = DEFAULT_DB_PATH):
    with get_connection(db_path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_reports (
                audit_id TEXT PRIMARY KEY,
                call_id TEXT NOT NULL,
                total_events INTEGER NOT NULL,
                is_compliant INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                severity_summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_findings (
                finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                source TEXT NOT NULL,
                code TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                FOREIGN KEY (audit_id)
                    REFERENCES audit_reports(audit_id)
                    ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_call_id
            ON audit_reports(call_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_finding_audit_id
            ON audit_findings(audit_id)
        """)


def save_report(
    report: UnifiedAuditReport,
    db_path: str = DEFAULT_DB_PATH
) -> str:
    initialize_database(db_path)

    audit_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as connection:
        connection.execute("""
            INSERT INTO audit_reports (
                audit_id,
                call_id,
                total_events,
                is_compliant,
                risk_score,
                risk_level,
                severity_summary,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            audit_id,
            report.call_id,
            report.total_events,
            int(report.is_compliant),
            report.risk_score,
            report.risk_level,
            json.dumps(report.severity_summary),
            created_at
        ))

        for finding in report.findings:
            connection.execute("""
                INSERT INTO audit_findings (
                    audit_id,
                    event_id,
                    source,
                    code,
                    severity,
                    message
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                audit_id,
                finding.event_id,
                finding.source,
                finding.code,
                finding.severity,
                finding.message
            ))

    return audit_id


def get_report(
    audit_id: str,
    db_path: str = DEFAULT_DB_PATH
) -> dict | None:
    initialize_database(db_path)

    with get_connection(db_path) as connection:
        report = connection.execute("""
            SELECT *
            FROM audit_reports
            WHERE audit_id = ?
        """, (audit_id,)).fetchone()

        if report is None:
            return None

        findings = connection.execute("""
            SELECT
                event_id,
                source,
                code,
                severity,
                message
            FROM audit_findings
            WHERE audit_id = ?
            ORDER BY finding_id
        """, (audit_id,)).fetchall()

    result = dict(report)
    result["is_compliant"] = bool(result["is_compliant"])
    result["severity_summary"] = json.loads(result["severity_summary"])
    result["findings"] = [dict(finding) for finding in findings]

    return result


def list_reports(
    limit: int = 50,
    db_path: str = DEFAULT_DB_PATH
) -> list[dict]:
    if limit < 1 or limit > 500:
        raise ValueError("Limit must be between 1 and 500")

    initialize_database(db_path)

    with get_connection(db_path) as connection:
        rows = connection.execute("""
            SELECT
                audit_id,
                call_id,
                total_events,
                is_compliant,
                risk_score,
                risk_level,
                created_at
            FROM audit_reports
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,)).fetchall()

    results = []

    for row in rows:
        item = dict(row)
        item["is_compliant"] = bool(item["is_compliant"])
        results.append(item)

    return results
