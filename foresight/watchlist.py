"""Editable forensic triage watchlist management & browser re-scanner."""

from __future__ import annotations

import sqlite3
from typing import Any

from .anomalies import detect_case_anomalies
from .config import Config
from .database import utc_now_iso
from .file_timeline import rebuild_evidence_timeline
from .search import rebuild_search_index


def get_active_keywords(conn: sqlite3.Connection | None = None) -> list[str]:
    """Return active lowercase watchlist keywords from SQLite (with Config fallback)."""
    if conn is None:
        return list(Config.SUSPICIOUS_KEYWORDS)
    try:
        rows = conn.execute(
            "SELECT keyword FROM watchlist_keywords WHERE enabled = 1 ORDER BY keyword ASC"
        ).fetchall()
        if rows:
            return [r["keyword"].lower() for r in rows]
        return []
    except sqlite3.Error:
        return list(Config.SUSPICIOUS_KEYWORDS)


def list_watchlist(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT w.*,
               (SELECT COUNT(*) FROM browser_artifacts b WHERE b.flagged = 1 AND lower(b.flag_reason) LIKE '%' || lower(w.keyword) || '%') AS match_count
        FROM watchlist_keywords w
        ORDER BY w.enabled DESC, w.category ASC, w.keyword ASC
        """
    ).fetchall()
    return [dict(r) for r in rows]


def add_keyword(
    conn: sqlite3.Connection,
    keyword: str,
    category: str = "Custom",
    severity: str = "high",
    notes: str = "",
) -> dict[str, Any]:
    kw = keyword.strip().lower()
    if not kw:
        raise ValueError("Keyword cannot be empty.")
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO watchlist_keywords (keyword, category, severity, enabled, notes, created_at)
        VALUES (?, ?, ?, 1, ?, ?)
        """,
        (kw, category.strip() or "Custom", severity.strip() or "high", notes.strip(), now),
    )
    return {"id": int(cur.lastrowid), "keyword": kw, "category": category, "severity": severity, "enabled": 1}


def toggle_keyword(conn: sqlite3.Connection, keyword_id: int) -> dict[str, Any]:
    row = conn.execute("SELECT id, keyword, enabled FROM watchlist_keywords WHERE id = ?", (keyword_id,)).fetchone()
    if not row:
        raise ValueError("Keyword not found.")
    new_val = 0 if row["enabled"] else 1
    conn.execute("UPDATE watchlist_keywords SET enabled = ? WHERE id = ?", (new_val, keyword_id))
    return {"id": keyword_id, "keyword": row["keyword"], "enabled": new_val}


def delete_keyword(conn: sqlite3.Connection, keyword_id: int) -> None:
    conn.execute("DELETE FROM watchlist_keywords WHERE id = ?", (keyword_id,))


def rescan_all_browser_artifacts(conn: sqlite3.Connection) -> dict[str, Any]:
    """Re-evaluate every stored browser artefact against the active SQLite watchlist."""
    keywords = get_active_keywords(conn)
    rows = conn.execute(
        "SELECT id, case_id, evidence_id, url, title, extra_json FROM browser_artifacts"
    ).fetchall()

    flagged_total = 0
    changed_evidence: dict[int, int] = {}
    affected_cases: set[int] = set()

    for r in rows:
        haystack = f"{r['url']} {r['title']} {r['extra_json']}".lower()
        matched = [kw for kw in keywords if kw in haystack]
        new_flagged = 1 if matched else 0
        new_reason = f"Matched keyword(s): {', '.join(matched[:4])}" if matched else ""
        if new_flagged:
            flagged_total += 1
        conn.execute(
            "UPDATE browser_artifacts SET flagged = ?, flag_reason = ? WHERE id = ?",
            (new_flagged, new_reason, r["id"]),
        )
        changed_evidence[int(r["evidence_id"])] = int(r["case_id"])
        affected_cases.add(int(r["case_id"]))

    # Rebuild timeline events & anomalies for affected evidence/cases
    from pathlib import Path

    for eid, cid in changed_evidence.items():
        ev = conn.execute(
            "SELECT evidence_uid, original_filename, stored_path FROM evidence WHERE id = ?",
            (eid,),
        ).fetchone()
        if ev:
            rebuild_evidence_timeline(conn, cid, eid, ev["evidence_uid"], ev["original_filename"], Path(ev["stored_path"]))
    for cid in affected_cases:
        detect_case_anomalies(conn, cid)
    rebuild_search_index(conn)

    return {
        "keywords_active": len(keywords),
        "records_scanned": len(rows),
        "flagged_total": flagged_total,
        "cases_updated": len(affected_cases),
    }
