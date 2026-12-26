"""Safe CSV export helpers with formula-injection neutralization and custody logging."""

from __future__ import annotations

import csv
import hashlib
import io
import sqlite3
from typing import Any, Iterable

from .custody import record_custody_event
from .timeline import load_timeline_dataframe

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in untrusted forensic strings."""
    text = "" if value is None else str(value)
    if text and text.startswith(FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _build_csv(headers: list[str], rows: Iterable[Iterable[Any]]) -> tuple[bytes, str]:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for row in rows:
        writer.writerow([_safe_cell(cell) for cell in row])
    data = buf.getvalue().encode("utf-8-sig")  # UTF-8 BOM for clean Excel import
    digest = hashlib.sha256(data).hexdigest()
    return data, digest


def export_timeline_csv(
    conn: sqlite3.Connection,
    case_id: int | None = None,
    source_type: str | None = None,
    severity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    query: str | None = None,
    actor: str = "Investigator",
) -> tuple[bytes, str]:
    """Export filtered timeline events to CSV and log custody when scoped to a case."""
    df = load_timeline_dataframe(
        conn,
        case_id=case_id,
        source_type=source_type,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        query=query,
        limit=10000,
    )
    headers = ["timestamp_utc", "case_number", "evidence_uid", "original_filename", "source_type", "event_type", "severity", "summary", "details"]
    rows = []
    if not df.empty:
        for rec in df.to_dict(orient="records"):
            rows.append([rec.get(h, "") for h in headers])

    data, digest = _build_csv(headers, rows)
    filename = f"foresight_timeline_{'case' + str(case_id) if case_id else 'all'}.csv"
    if case_id is not None:
        record_custody_event(
            conn=conn,
            case_id=case_id,
            actor=actor,
            action="EXPORTED",
            details=f"Exported {len(rows)} timeline event(s) to {filename} (SHA-256: {digest[:16]}...).",
            evidence_sha256=digest,
        )
    return data, filename


def export_browser_csv(
    conn: sqlite3.Connection,
    case_id: int,
    b_filter: str = "all",
    b_query: str = "",
    actor: str = "Investigator",
) -> tuple[bytes, str]:
    """Export parsed browser artefacts for a case to CSV."""
    clauses = ["b.case_id = ?"]
    params: list[Any] = [case_id]
    if b_filter == "flagged":
        clauses.append("b.flagged = 1")
    elif b_filter in {"visit", "download", "bookmark", "search_term"}:
        clauses.append("b.artifact_type = ?")
        params.append(b_filter)
    if b_query:
        like = f"%{b_query}%"
        clauses.append("(b.url LIKE ? OR b.title LIKE ? OR b.domain LIKE ?)")
        params.extend([like] * 3)

    db_rows = conn.execute(
        f"""
        SELECT b.timestamp_utc, e.evidence_uid, b.browser, b.artifact_type, b.domain,
               b.title, b.url, b.visit_count, b.transition_or_status, b.flagged, b.flag_reason
        FROM browser_artifacts b
        JOIN evidence e ON e.id = b.evidence_id
        WHERE {' AND '.join(clauses)}
        ORDER BY b.flagged DESC, b.timestamp_utc DESC
        """,
        params,
    ).fetchall()

    headers = ["timestamp_utc", "evidence_uid", "browser", "artifact_type", "domain", "title", "url", "visit_count", "transition_or_status", "flagged", "flag_reason"]
    data, digest = _build_csv(headers, ([r[h] for h in headers] for r in db_rows))
    filename = f"foresight_browser_case{case_id}.csv"
    record_custody_event(
        conn=conn,
        case_id=case_id,
        actor=actor,
        action="EXPORTED",
        details=f"Exported {len(db_rows)} browser artefact(s) to {filename} (SHA-256: {digest[:16]}...).",
        evidence_sha256=digest,
    )
    return data, filename


def export_metadata_csv(
    conn: sqlite3.Connection,
    case_id: int | None = None,
    evidence_id: int | None = None,
    actor: str = "Investigator",
) -> tuple[bytes, str]:
    """Export extracted EXIF/document/archive metadata for a case or single exhibit."""
    if evidence_id is not None:
        ev = conn.execute("SELECT id, case_id, evidence_uid FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        if not ev:
            raise ValueError(f"Evidence ID {evidence_id} not found")
        db_rows = conn.execute(
            """
            SELECT e.evidence_uid, e.original_filename, m.tool, m.group_name, m.tag, m.value, m.extracted_at
            FROM metadata_records m
            JOIN evidence e ON e.id = m.evidence_id
            WHERE m.evidence_id = ?
            ORDER BY m.group_name ASC, m.tag ASC
            """,
            (evidence_id,),
        ).fetchall()
        target_case_id = int(ev["case_id"])
        filename = f"foresight_metadata_{ev['evidence_uid']}.csv"
    elif case_id is not None:
        db_rows = conn.execute(
            """
            SELECT e.evidence_uid, e.original_filename, m.tool, m.group_name, m.tag, m.value, m.extracted_at
            FROM metadata_records m
            JOIN evidence e ON e.id = m.evidence_id
            WHERE e.case_id = ?
            ORDER BY e.id ASC, m.group_name ASC, m.tag ASC
            """,
            (case_id,),
        ).fetchall()
        target_case_id = case_id
        filename = f"foresight_metadata_case{case_id}.csv"
    else:
        raise ValueError("Provide either case_id or evidence_id")

    headers = ["evidence_uid", "original_filename", "tool", "group_name", "tag", "value", "extracted_at"]
    data, digest = _build_csv(headers, ([r[h] for h in headers] for r in db_rows))
    record_custody_event(
        conn=conn,
        case_id=target_case_id,
        evidence_id=evidence_id,
        actor=actor,
        action="EXPORTED",
        details=f"Exported {len(db_rows)} metadata record(s) to {filename} (SHA-256: {digest[:16]}...).",
        evidence_sha256=digest,
    )
    return data, filename
