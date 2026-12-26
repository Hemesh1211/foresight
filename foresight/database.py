"""SQLite database management and schema initialisation for Foresight."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from flask import current_app, g


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    lead_investigator TEXT NOT NULL,
    organization TEXT NOT NULL DEFAULT '',
    authorisation_ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    priority TEXT NOT NULL DEFAULT 'Standard',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_uid TEXT UNIQUE NOT NULL,
    case_id INTEGER NOT NULL,
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    storage_mode TEXT NOT NULL DEFAULT 'vault',
    category TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT '',
    file_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    sha1 TEXT NOT NULL DEFAULT '',
    md5 TEXT NOT NULL DEFAULT '',
    integrity_status TEXT NOT NULL DEFAULT 'Verified',
    last_verified_at TEXT,
    acquisition_source TEXT NOT NULL DEFAULT '',
    acquisition_method TEXT NOT NULL DEFAULT 'Logical Upload',
    acquired_by TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    is_synthetic INTEGER NOT NULL DEFAULT 0,
    analysis_status TEXT NOT NULL DEFAULT 'Pending',
    analysis_summary TEXT NOT NULL DEFAULT '',
    registered_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS integrity_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    checked_by TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    computed_sha256 TEXT,
    status TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT 'Foresight Vault',
    details TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    timestamp_utc TEXT NOT NULL,
    prev_entry_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS metadata_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    tool TEXT NOT NULL,
    group_name TEXT NOT NULL,
    tag TEXT NOT NULL,
    value TEXT NOT NULL,
    extracted_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS browser_artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    case_id INTEGER NOT NULL,
    browser TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    url TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    timestamp_utc TEXT,
    visit_count INTEGER NOT NULL DEFAULT 1,
    transition_or_status TEXT NOT NULL DEFAULT '',
    flagged INTEGER NOT NULL DEFAULT 0,
    flag_reason TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER,
    timestamp_utc TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS investigator_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER,
    author TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Observation',
    severity TEXT NOT NULL DEFAULT 'info',
    include_in_report INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS report_exports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    report_uid TEXT UNIQUE NOT NULL,
    format TEXT NOT NULL,
    generated_by TEXT NOT NULL,
    file_path TEXT,
    sha256 TEXT NOT NULL DEFAULT '',
    generated_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256);
CREATE INDEX IF NOT EXISTS idx_metadata_evidence ON metadata_records(evidence_id);
CREATE INDEX IF NOT EXISTS idx_metadata_tag ON metadata_records(tag);
CREATE INDEX IF NOT EXISTS idx_browser_case ON browser_artifacts(case_id);
CREATE INDEX IF NOT EXISTS idx_browser_domain ON browser_artifacts(domain);
CREATE INDEX IF NOT EXISTS idx_browser_ts ON browser_artifacts(timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_timeline_case_ts ON timeline_events(case_id, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_custody_case ON chain_of_custody(case_id, id);
CREATE INDEX IF NOT EXISTS idx_notes_case ON investigator_notes(case_id);

CREATE TABLE IF NOT EXISTS evidence_anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER NOT NULL,
    rule_code TEXT NOT NULL,
    title TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    detected_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS watchlist_keywords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL DEFAULT 'Custom',
    severity TEXT NOT NULL DEFAULT 'high',
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(
    kind UNINDEXED,
    case_id UNINDEXED,
    evidence_id UNINDEXED,
    item_id UNINDEXED,
    title,
    body,
    subtitle,
    meta_tag,
    url,
    timestamp_utc UNINDEXED,
    severity UNINDEXED,
    flagged UNINDEXED,
    tokenize = 'porter unicode61'
);

CREATE INDEX IF NOT EXISTS idx_anomalies_case ON evidence_anomalies(case_id);
CREATE INDEX IF NOT EXISTS idx_anomalies_evidence ON evidence_anomalies(evidence_id);

-- Enforce append-only immutability on the chain_of_custody audit ledger
CREATE TRIGGER IF NOT EXISTS trg_custody_no_update
BEFORE UPDATE ON chain_of_custody
BEGIN
    SELECT RAISE(ABORT, 'Chain of custody ledger is append-only: updates are prohibited.');
END;

CREATE TRIGGER IF NOT EXISTS trg_custody_no_delete
BEFORE DELETE ON chain_of_custody
BEGIN
    SELECT RAISE(ABORT, 'Chain of custody ledger is append-only: deletions are prohibited.');
END;
"""

DEFAULT_WATCHLIST_CATEGORIES = {
    "exfiltrat": "Exfiltration",
    "anonfiles": "Exfiltration",
    "gofile.io": "Exfiltration",
    "mega.nz": "Exfiltration",
    "pastebin": "Exfiltration",
    "transfer.sh": "Exfiltration",
    "wetransfer": "Exfiltration",
    "dropbox.com/transfer": "Exfiltration",
    "proton.me/drive": "Exfiltration",
    "usb-wipe": "Anti-Forensics",
    "sdelete": "Anti-Forensics",
    "bleachbit": "Anti-Forensics",
    "exif-remover": "Anti-Forensics",
    "metadata-cleaner": "Anti-Forensics",
    "shred": "Anti-Forensics",
    "temp-mail": "Anonymity",
    "guerrillamail": "Anonymity",
    "torproject": "Anonymity",
    "tails.net": "Anonymity",
    "confidential": "Sensitive Data",
    "payroll": "Sensitive Data",
    "credentials": "Sensitive Data",
    "token": "Sensitive Data",
    "dump": "Sensitive Data",
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def connect_db(db_path: str | Path) -> sqlite3.Connection:
    """Create a configured SQLite connection."""
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _seed_default_watchlist(conn: sqlite3.Connection) -> None:
    from .config import Config

    existing = conn.execute("SELECT COUNT(*) FROM watchlist_keywords").fetchone()[0]
    if existing > 0:
        return
    now = utc_now_iso()
    rows = [
        (kw.lower(), DEFAULT_WATCHLIST_CATEGORIES.get(kw, "Custom"), "high", 1, "Default forensic triage keyword", now)
        for kw in Config.SUSPICIOUS_KEYWORDS
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO watchlist_keywords (keyword, category, severity, enabled, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def init_db(db_path: str | Path) -> None:
    """Initialise database file, schema, and default watchlist keywords."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with connect_db(path) as conn:
        conn.executescript(SCHEMA_SQL)
        _seed_default_watchlist(conn)
        conn.commit()


def get_db() -> sqlite3.Connection:
    """Get request-scoped SQLite connection."""
    if "db" not in g:
        g.db = connect_db(current_app.config["DB_PATH"])
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """Close request-scoped SQLite connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


@contextmanager
def standalone_db(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Context manager for scripts/tests outside Flask request context."""
    conn = connect_db(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def generate_next_case_number(conn: sqlite3.Connection) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"CASE-{year}-"
    row = conn.execute(
        "SELECT case_number FROM cases WHERE case_number LIKE ? ORDER BY id DESC LIMIT 1",
        (f"{prefix}%",),
    ).fetchone()
    if not row:
        return f"{prefix}001"
    try:
        seq = int(row["case_number"].split("-")[-1]) + 1
    except ValueError:
        seq = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] + 1
    return f"{prefix}{seq:03d}"


def generate_next_evidence_uid(conn: sqlite3.Connection) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"EV-{year}-"
    row = conn.execute(
        "SELECT evidence_uid FROM evidence WHERE evidence_uid LIKE ? ORDER BY id DESC LIMIT 1",
        (f"{prefix}%",),
    ).fetchone()
    if not row:
        return f"{prefix}0001"
    try:
        seq = int(row["evidence_uid"].split("-")[-1]) + 1
    except ValueError:
        seq = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] + 1
    return f"{prefix}{seq:04d}"
