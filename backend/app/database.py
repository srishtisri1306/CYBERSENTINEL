import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .config import settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS threat_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_hash TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    published_date TEXT,
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    description TEXT NOT NULL DEFAULT '',
    affected_technologies_json TEXT NOT NULL DEFAULT '[]',
    threat_category TEXT NOT NULL DEFAULT 'Uncategorized',
    severity TEXT NOT NULL DEFAULT 'Unknown',
    exploitation_status TEXT NOT NULL DEFAULT 'Not specified',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    raw_evidence_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    investigation_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_score INTEGER,
    risk_category TEXT NOT NULL,
    risk_incomplete INTEGER NOT NULL DEFAULT 0,
    risk_reasons_json TEXT NOT NULL DEFAULT '[]',
    confidence_score INTEGER NOT NULL DEFAULT 0,
    classification TEXT NOT NULL DEFAULT 'Unknown',
    summary TEXT NOT NULL DEFAULT '',
    findings_json TEXT NOT NULL DEFAULT '{}',
    correlations_json TEXT NOT NULL DEFAULT '[]',
    recommendations_json TEXT NOT NULL DEFAULT '[]',
    report_json TEXT NOT NULL DEFAULT '{}',
    source_links_json TEXT NOT NULL DEFAULT '[]',
    errors_json TEXT NOT NULL DEFAULT '[]',
    tinyfish_runs_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT,
    source_node TEXT NOT NULL,
    source_type TEXT NOT NULL,
    target_node TEXT NOT NULL,
    target_type TEXT NOT NULL,
    relationship TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    evidence_url TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON threat_findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_source ON threat_findings(source_name);
CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_correlations_inv ON correlations(investigation_id);
"""


def init_db() -> None:
    settings.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(settings.DATABASE_PATH), check_same_thread=False, timeout=15.0)
    try:
        conn.executescript(_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    if not settings.DATABASE_PATH.exists() or settings.DATABASE_PATH.stat().st_size == 0:
        init_db()
    conn = sqlite3.connect(str(settings.DATABASE_PATH), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def log_activity(action: str, target: str, status: str, detail: str = "") -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO activity_logs (action, target, status, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (action, target, status, detail[:500], utc_now_iso()),
        )


def json_loads_safe(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except Exception:
        return default
