"""Unified search and multi-facet filtering powered by SQLite FTS5 + BM25."""

from __future__ import annotations

import re
import sqlite3
from typing import Any


def _sanitize_fts_query(raw: str) -> str:
    """Convert investigator input into a safe FTS5 query supporting phrases & prefixes."""
    text = (raw or "").strip()
    if not text:
        return ""
    # Preserve quoted phrases; tokenize remaining words safely
    tokens: list[str] = []
    for match in re.finditer(r'"([^"]+)"|([A-Za-z0-9_.\-/:@]+)', text):
        phrase, word = match.group(1), match.group(2)
        if phrase:
            clean_p = phrase.replace('"', "").strip()
            if clean_p:
                tokens.append(f'"{clean_p}"')
        elif word:
            # Wrap punctuation-heavy words (domains, hashes, tags) in quotes for safe FTS5 matching
            if any(ch in word for ch in "-.:/@"):
                tokens.append(f'"{word}"')
            else:
                tokens.append(f"{word}*")
    return " AND ".join(tokens)


def rebuild_search_index(conn: sqlite3.Connection) -> int:
    """Rebuild the SQLite FTS5 unified search index from authoritative tables."""
    conn.execute("DELETE FROM search_index")
    entries: list[tuple] = []

    # 1. Evidence items
    for r in conn.execute("SELECT * FROM evidence").fetchall():
        entries.append(
            (
                "evidence",
                r["case_id"],
                r["id"],
                r["id"],
                r["original_filename"],
                f"{r['evidence_uid']} {r['sha256']} {r['tags']} {r['description']} {r['acquisition_source']} {r['analysis_summary']}",
                r["acquisition_source"],
                r["category"],
                "",
                r["registered_at"],
                "high" if r["integrity_status"] != "Verified" else "info",
                0,
            )
        )

    # 2. Metadata records
    for r in conn.execute(
        "SELECT m.*, e.case_id, e.evidence_uid, e.original_filename FROM metadata_records m JOIN evidence e ON e.id = m.evidence_id"
    ).fetchall():
        entries.append(
            (
                "metadata",
                r["case_id"],
                r["evidence_id"],
                r["id"],
                f"{r['group_name']}:{r['tag']}",
                f"{r['tag']} {r['value']} {r['group_name']} {r['tool']} {r['original_filename']}",
                r["original_filename"],
                r["tag"],
                "",
                r["extracted_at"],
                "info",
                0,
            )
        )

    # 3. Browser artefacts
    for r in conn.execute("SELECT * FROM browser_artifacts").fetchall():
        entries.append(
            (
                "browser",
                r["case_id"],
                r["evidence_id"],
                r["id"],
                r["title"] or r["domain"] or r["url"][:80],
                f"{r['url']} {r['domain']} {r['title']} {r['flag_reason']} {r['browser']} {r['artifact_type']}",
                r["browser"],
                r["artifact_type"],
                r["url"],
                r["timestamp_utc"] or "",
                "high" if r["flagged"] else "info",
                int(r["flagged"]),
            )
        )

    # 4. Notes
    for r in conn.execute("SELECT * FROM investigator_notes").fetchall():
        entries.append(
            (
                "note",
                r["case_id"],
                r["evidence_id"],
                r["id"],
                r["title"],
                f"{r['title']} {r['content']} {r['category']} {r['author']}",
                r["category"],
                r["author"],
                "",
                r["updated_at"],
                r["severity"],
                0,
            )
        )

    # 5. Timeline events
    for r in conn.execute("SELECT * FROM timeline_events").fetchall():
        entries.append(
            (
                "timeline",
                r["case_id"],
                r["evidence_id"],
                r["id"],
                r["summary"],
                f"{r['event_type']} {r['summary']} {r['details']} {r['source_type']}",
                r["event_type"],
                r["source_type"],
                "",
                r["timestamp_utc"],
                r["severity"],
                0,
            )
        )

    # 6. Detected anomalies
    for r in conn.execute("SELECT * FROM evidence_anomalies").fetchall():
        entries.append(
            (
                "anomaly",
                r["case_id"],
                r["evidence_id"],
                r["id"],
                r["title"],
                f"{r['rule_code']} {r['title']} {r['details']}",
                r["rule_code"],
                r["severity"],
                "",
                r["detected_at"],
                r["severity"],
                1,
            )
        )

    if entries:
        conn.executemany(
            """
            INSERT INTO search_index (
                kind, case_id, evidence_id, item_id, title, body, subtitle, meta_tag, url, timestamp_utc, severity, flagged
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            entries,
        )
    return len(entries)


def ensure_search_index(conn: sqlite3.Connection) -> None:
    """Populate FTS5 index lazily if empty while cases/evidence exist."""
    try:
        idx_count = conn.execute("SELECT COUNT(*) FROM search_index").fetchone()[0]
        if idx_count == 0:
            ev_count = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            if ev_count > 0:
                rebuild_search_index(conn)
    except sqlite3.Error:
        pass


def _fts_ids_by_kind(conn: sqlite3.Connection, fts_query: str, case_id: int | None, limit: int) -> dict[str, list[int]] | None:
    if not fts_query:
        return None
    ensure_search_index(conn)
    try:
        params: list[Any] = [fts_query]
        case_clause = ""
        if case_id is not None:
            case_clause = "AND case_id = ?"
            params.append(case_id)
        params.append(limit * 6)
        rows = conn.execute(
            f"""
            SELECT kind, item_id, bm25(search_index) AS rank
            FROM search_index
            WHERE search_index MATCH ? {case_clause}
            ORDER BY rank ASC
            LIMIT ?
            """,
            params,
        ).fetchall()
    except sqlite3.OperationalError:
        return None

    grouped: dict[str, list[int]] = {}
    for r in rows:
        bucket = grouped.setdefault(r["kind"], [])
        iid = int(r["item_id"])
        if iid not in bucket and len(bucket) < limit:
            bucket.append(iid)
    return grouped


def unified_search(
    conn: sqlite3.Connection,
    query: str = "",
    case_id: int | None = None,
    category: str = "all",
    integrity_status: str = "all",
    flagged_only: bool = False,
    limit: int = 60,
) -> dict[str, Any]:
    """Search across evidence, metadata, browser artefacts, timeline events, notes, and anomalies using FTS5."""
    q = (query or "").strip()
    like = f"%{q}%"
    fts_expr = _sanitize_fts_query(q)
    fts_ids = _fts_ids_by_kind(conn, fts_expr, case_id, limit) if q else None
    engine = "FTS5 (BM25)" if fts_ids is not None else "SQL Filter"

    def _id_in_clause(col: str, ids: list[int]) -> tuple[str, list[int]]:
        placeholders = ",".join("?" for _ in ids)
        return f"{col} IN ({placeholders})", list(ids)

    def _order_by_ids(rows: list[dict[str, Any]], ids: list[int]) -> list[dict[str, Any]]:
        pos = {iid: idx for idx, iid in enumerate(ids)}
        return sorted(rows, key=lambda r: pos.get(int(r["id"]), 999999))

    # 1. Evidence matches
    ev_clauses = ["1=1"]
    ev_params: list[Any] = []
    if case_id is not None:
        ev_clauses.append("e.case_id = ?")
        ev_params.append(case_id)
    if category and category != "all":
        ev_clauses.append("e.category = ?")
        ev_params.append(category)
    if integrity_status and integrity_status != "all":
        ev_clauses.append("e.integrity_status = ?")
        ev_params.append(integrity_status)

    evidence_hits: list[dict[str, Any]] = []
    if q and fts_ids is not None:
        ids = fts_ids.get("evidence", [])
        if ids:
            ic, ip = _id_in_clause("e.id", ids)
            ev_clauses.append(ic)
            ev_params.extend(ip)
            ev_params.append(limit)
            rows = [
                dict(r)
                for r in conn.execute(
                    f"SELECT e.*, c.case_number, c.title AS case_title FROM evidence e JOIN cases c ON c.id = e.case_id WHERE {' AND '.join(ev_clauses)} LIMIT ?",
                    ev_params,
                ).fetchall()
            ]
            evidence_hits = _order_by_ids(rows, ids)
    else:
        if q:
            ev_clauses.append("(e.evidence_uid LIKE ? OR e.original_filename LIKE ? OR e.sha256 LIKE ? OR e.tags LIKE ? OR e.description LIKE ? OR e.acquisition_source LIKE ?)")
            ev_params.extend([like] * 6)
        ev_params.append(limit)
        evidence_hits = [
            dict(r)
            for r in conn.execute(
                f"SELECT e.*, c.case_number, c.title AS case_title FROM evidence e JOIN cases c ON c.id = e.case_id WHERE {' AND '.join(ev_clauses)} ORDER BY e.id DESC LIMIT ?",
                ev_params,
            ).fetchall()
        ]

    # 2. Metadata matches
    meta_hits: list[dict[str, Any]] = []
    if q:
        m_clauses = ["1=1"]
        m_params: list[Any] = []
        if case_id is not None:
            m_clauses.append("e.case_id = ?")
            m_params.append(case_id)
        if category and category != "all":
            m_clauses.append("e.category = ?")
            m_params.append(category)
        if integrity_status and integrity_status != "all":
            m_clauses.append("e.integrity_status = ?")
            m_params.append(integrity_status)
        if fts_ids is not None:
            ids = fts_ids.get("metadata", [])
            if ids:
                ic, ip = _id_in_clause("m.id", ids)
                m_clauses.append(ic)
                m_params.extend(ip)
                m_params.append(limit)
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT m.*, e.evidence_uid, e.original_filename, e.case_id, c.case_number FROM metadata_records m JOIN evidence e ON e.id = m.evidence_id JOIN cases c ON c.id = e.case_id WHERE {' AND '.join(m_clauses)} LIMIT ?",
                        m_params,
                    ).fetchall()
                ]
                meta_hits = _order_by_ids(rows, ids)
        else:
            m_clauses.append("(m.tag LIKE ? OR m.value LIKE ? OR m.group_name LIKE ?)")
            m_params.extend([like, like, like, limit])
            meta_hits = [
                dict(r)
                for r in conn.execute(
                    f"SELECT m.*, e.evidence_uid, e.original_filename, e.case_id, c.case_number FROM metadata_records m JOIN evidence e ON e.id = m.evidence_id JOIN cases c ON c.id = e.case_id WHERE {' AND '.join(m_clauses)} LIMIT ?",
                    m_params,
                ).fetchall()
            ]

    # 3. Browser artefact matches
    browser_hits: list[dict[str, Any]] = []
    if q or flagged_only:
        b_clauses = ["1=1"]
        b_params: list[Any] = []
        if case_id is not None:
            b_clauses.append("b.case_id = ?")
            b_params.append(case_id)
        if flagged_only:
            b_clauses.append("b.flagged = 1")
        if q and fts_ids is not None:
            ids = fts_ids.get("browser", [])
            if ids:
                ic, ip = _id_in_clause("b.id", ids)
                b_clauses.append(ic)
                b_params.extend(ip)
                b_params.append(limit)
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT b.*, e.evidence_uid, e.original_filename, c.case_number FROM browser_artifacts b JOIN evidence e ON e.id = b.evidence_id JOIN cases c ON c.id = b.case_id WHERE {' AND '.join(b_clauses)} LIMIT ?",
                        b_params,
                    ).fetchall()
                ]
                browser_hits = _order_by_ids(rows, ids)
        else:
            if q:
                b_clauses.append("(b.url LIKE ? OR b.title LIKE ? OR b.domain LIKE ? OR b.flag_reason LIKE ?)")
                b_params.extend([like] * 4)
            b_params.append(limit)
            browser_hits = [
                dict(r)
                for r in conn.execute(
                    f"SELECT b.*, e.evidence_uid, e.original_filename, c.case_number FROM browser_artifacts b JOIN evidence e ON e.id = b.evidence_id JOIN cases c ON c.id = b.case_id WHERE {' AND '.join(b_clauses)} ORDER BY b.flagged DESC, b.timestamp_utc DESC LIMIT ?",
                    b_params,
                ).fetchall()
            ]

    # 4. Notes matches
    note_hits: list[dict[str, Any]] = []
    if q:
        n_clauses = ["1=1"]
        n_params: list[Any] = []
        if case_id is not None:
            n_clauses.append("n.case_id = ?")
            n_params.append(case_id)
        if fts_ids is not None:
            ids = fts_ids.get("note", [])
            if ids:
                ic, ip = _id_in_clause("n.id", ids)
                n_clauses.append(ic)
                n_params.extend(ip)
                n_params.append(limit)
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT n.*, c.case_number, e.evidence_uid FROM investigator_notes n JOIN cases c ON c.id = n.case_id LEFT JOIN evidence e ON e.id = n.evidence_id WHERE {' AND '.join(n_clauses)} LIMIT ?",
                        n_params,
                    ).fetchall()
                ]
                note_hits = _order_by_ids(rows, ids)
        else:
            n_clauses.append("(n.title LIKE ? OR n.content LIKE ? OR n.category LIKE ? OR n.author LIKE ?)")
            n_params.extend([like] * 4 + [limit])
            note_hits = [
                dict(r)
                for r in conn.execute(
                    f"SELECT n.*, c.case_number, e.evidence_uid FROM investigator_notes n JOIN cases c ON c.id = n.case_id LEFT JOIN evidence e ON e.id = n.evidence_id WHERE {' AND '.join(n_clauses)} ORDER BY n.updated_at DESC LIMIT ?",
                    n_params,
                ).fetchall()
            ]

    # 5. Timeline matches
    timeline_hits: list[dict[str, Any]] = []
    if q:
        t_clauses = ["1=1"]
        t_params: list[Any] = []
        if case_id is not None:
            t_clauses.append("t.case_id = ?")
            t_params.append(case_id)
        if fts_ids is not None:
            ids = fts_ids.get("timeline", [])
            if ids:
                ic, ip = _id_in_clause("t.id", ids)
                t_clauses.append(ic)
                t_params.extend(ip)
                t_params.append(limit)
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT t.*, c.case_number, e.evidence_uid FROM timeline_events t JOIN cases c ON c.id = t.case_id LEFT JOIN evidence e ON e.id = t.evidence_id WHERE {' AND '.join(t_clauses)} LIMIT ?",
                        t_params,
                    ).fetchall()
                ]
                timeline_hits = _order_by_ids(rows, ids)
        else:
            t_clauses.append("(t.summary LIKE ? OR t.details LIKE ? OR t.event_type LIKE ?)")
            t_params.extend([like] * 3 + [limit])
            timeline_hits = [
                dict(r)
                for r in conn.execute(
                    f"SELECT t.*, c.case_number, e.evidence_uid FROM timeline_events t JOIN cases c ON c.id = t.case_id LEFT JOIN evidence e ON e.id = t.evidence_id WHERE {' AND '.join(t_clauses)} ORDER BY t.timestamp_utc DESC LIMIT ?",
                    t_params,
                ).fetchall()
            ]

    # 6. Anomaly matches
    anomaly_hits: list[dict[str, Any]] = []
    if q:
        a_clauses = ["1=1"]
        a_params: list[Any] = []
        if case_id is not None:
            a_clauses.append("a.case_id = ?")
            a_params.append(case_id)
        if fts_ids is not None:
            ids = fts_ids.get("anomaly", [])
            if ids:
                ic, ip = _id_in_clause("a.id", ids)
                a_clauses.append(ic)
                a_params.extend(ip)
                a_params.append(limit)
                rows = [
                    dict(r)
                    for r in conn.execute(
                        f"SELECT a.*, c.case_number, e.evidence_uid FROM evidence_anomalies a JOIN cases c ON c.id = a.case_id JOIN evidence e ON e.id = a.evidence_id WHERE {' AND '.join(a_clauses)} LIMIT ?",
                        a_params,
                    ).fetchall()
                ]
                anomaly_hits = _order_by_ids(rows, ids)
        else:
            a_clauses.append("(a.title LIKE ? OR a.details LIKE ? OR a.rule_code LIKE ?)")
            a_params.extend([like] * 3 + [limit])
            anomaly_hits = [
                dict(r)
                for r in conn.execute(
                    f"SELECT a.*, c.case_number, e.evidence_uid FROM evidence_anomalies a JOIN cases c ON c.id = a.case_id JOIN evidence e ON e.id = a.evidence_id WHERE {' AND '.join(a_clauses)} LIMIT ?",
                    a_params,
                ).fetchall()
            ]

    return {
        "query": q,
        "engine": engine,
        "evidence": evidence_hits,
        "metadata": meta_hits,
        "browser": browser_hits,
        "notes": note_hits,
        "timeline": timeline_hits,
        "anomalies": anomaly_hits,
        "total_hits": (
            len(evidence_hits) + len(meta_hits) + len(browser_hits) + len(note_hits) + len(timeline_hits) + len(anomaly_hits)
        ),
    }
