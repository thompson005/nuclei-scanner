"""
Technieum Recon Workflow — SQLite Database Layer
Tables: scans, vulnerabilities
"""
import sqlite3
import os
from datetime import datetime
from config import DATABASE_PATH


def _connect():
    """Return a connection with row_factory set to sqlite3.Row."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """Create tables if they don't exist."""
    conn = _connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            target      TEXT    NOT NULL,
            status      TEXT    DEFAULT 'queued',
            phase       TEXT    DEFAULT 'initializing',
            started_at  TEXT    DEFAULT (datetime('now')),
            completed_at TEXT,
            total_findings INTEGER DEFAULT 0,
            error_msg   TEXT
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id         INTEGER NOT NULL REFERENCES scans(id),
            template_id     TEXT,
            name            TEXT,
            severity        TEXT,
            host            TEXT,
            url             TEXT,
            matched_at      TEXT,
            description     TEXT,
            ai_validated    INTEGER DEFAULT 0,
            ai_confidence   REAL    DEFAULT 0.0,
            created_at      TEXT    DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_vuln_scan_id ON vulnerabilities(scan_id);
        CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
        """
    )
    # Add ai_reason if DB was created before this column existed
    try:
        conn.execute("ALTER TABLE vulnerabilities ADD COLUMN ai_reason TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE vulnerabilities ADD COLUMN ai_remediation TEXT")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    conn.close()


# ── Scan CRUD ──────────────────────────────────────────────────────────

def create_scan(target: str) -> int:
    """Insert a new scan record and return its id."""
    conn = _connect()
    cur = conn.execute(
        "INSERT INTO scans (target, status, phase) VALUES (?, 'running', 'phase1')",
        (target,),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def update_scan(scan_id: int, **kwargs):
    """Update scan fields by keyword. Allowed: status, phase, total_findings, error_msg, completed_at."""
    allowed = {"status", "phase", "total_findings", "error_msg", "completed_at"}
    fields = {k: v for k, v in kwargs.items() if k in allowed}
    if not fields:
        return
    set_clause = ", ".join(f"{k} = ?" for k in fields)
    values = list(fields.values()) + [scan_id]
    conn = _connect()
    conn.execute(f"UPDATE scans SET {set_clause} WHERE id = ?", values)
    conn.commit()
    conn.close()


def get_scan(scan_id: int) -> dict | None:
    conn = _connect()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_scans() -> list[dict]:
    conn = _connect()
    rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_scan(scan_id: int) -> bool:
    """Delete a scan and all associated vulnerabilities. Returns True if the scan existed."""
    conn = _connect()
    conn.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
    cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


# ── Vulnerability CRUD ─────────────────────────────────────────────────

def insert_vulnerability(scan_id: int, vuln: dict):
    """Insert a single vulnerability record."""
    conn = _connect()
    conn.execute(
        """INSERT INTO vulnerabilities
        (scan_id, template_id, name, severity, host, url, matched_at,
         description, ai_validated, ai_confidence, ai_reason, ai_remediation)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            scan_id,
            vuln.get("template-id", vuln.get("template_id", "")),
            vuln.get("name", vuln.get("info", {}).get("name", "Unknown")),
            vuln.get("severity", vuln.get("info", {}).get("severity", "unknown")),
            vuln.get("host", ""),
            vuln.get("url", vuln.get("matched-at", "")),
            vuln.get("matched-at", vuln.get("matched_at", "")),
            vuln.get("description", vuln.get("info", {}).get("description", "")),
            1 if vuln.get("ai_validated") else 0,
            vuln.get("ai_confidence", 0.0),
            vuln.get("reason", vuln.get("ai_reason", "")) or "",
            vuln.get("ai_remediation", "") or "",
        ),
    )
    conn.commit()
    conn.close()


def bulk_insert_vulnerabilities(scan_id: int, vulns: list[dict]):
    """Insert multiple vulnerabilities in a single transaction."""
    conn = _connect()
    for v in vulns:
        conn.execute(
            """INSERT INTO vulnerabilities
            (scan_id, template_id, name, severity, host, url, matched_at,
             description, ai_validated, ai_confidence, ai_reason, ai_remediation)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan_id,
                v.get("template-id", v.get("template_id", "")),
                v.get("name", v.get("info", {}).get("name", "Unknown")),
                v.get("severity", v.get("info", {}).get("severity", "unknown")),
                v.get("host", ""),
                v.get("url", v.get("matched-at", "")),
                v.get("matched-at", v.get("matched_at", "")),
                v.get("description", v.get("info", {}).get("description", "")),
                1 if v.get("ai_validated") else 0,
                v.get("ai_confidence", 0.0),
                v.get("reason", v.get("ai_reason", "")) or "",
                v.get("ai_remediation", "") or "",
            ),
        )
    conn.commit()
    conn.close()


def get_vulnerabilities(scan_id: int) -> list[dict]:
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY severity, name",
        (scan_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_vulnerabilities() -> list[dict]:
    conn = _connect()
    rows = conn.execute(
        "SELECT v.*, s.target FROM vulnerabilities v JOIN scans s ON v.scan_id = s.id ORDER BY v.created_at DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_vulnerability(vuln_id: int) -> bool:
    """Delete a vulnerability row by primary key. Returns True if a row was removed."""
    conn = _connect()
    cur = conn.execute("DELETE FROM vulnerabilities WHERE id = ?", (vuln_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def vulnerability_belongs_to_scan(vuln_id: int, scan_id: int) -> bool:
    conn = _connect()
    row = conn.execute(
        "SELECT 1 FROM vulnerabilities WHERE id = ? AND scan_id = ?",
        (vuln_id, scan_id),
    ).fetchone()
    conn.close()
    return row is not None


def get_dashboard_stats() -> dict:
    """Aggregate stats for the dashboard."""
    conn = _connect()
    total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    completed = conn.execute("SELECT COUNT(*) FROM scans WHERE status='completed'").fetchone()[0]

    severity_counts = {}
    for sev in ["critical", "high", "medium", "low", "info", "unknown"]:
        count = conn.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE LOWER(severity) = ?", (sev,)
        ).fetchone()[0]
        severity_counts[sev] = count

    total_vulns = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]

    recent_scans = conn.execute(
        "SELECT * FROM scans ORDER BY started_at DESC LIMIT 10"
    ).fetchall()

    conn.close()
    return {
        "total_scans": total_scans,
        "completed_scans": completed,
        "total_vulns": total_vulns,
        "severity": severity_counts,
        "recent_scans": [dict(r) for r in recent_scans],
    }
