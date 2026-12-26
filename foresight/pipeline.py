"""End-to-end evidence ingestion & forensic analysis pipeline."""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from werkzeug.utils import secure_filename

from .anomalies import detect_and_store_anomalies
from .browser_trace import parse_and_store_browser_artifacts
from .custody import record_custody_event
from .database import generate_next_evidence_uid, utc_now_iso
from .evidence_hash import compute_file_hashes, detect_category, detect_mime_type, verify_evidence_integrity
from .file_timeline import rebuild_evidence_timeline
from .meta_trace import analyze_and_store_metadata
from .search import rebuild_search_index


def find_duplicate_evidence(conn: sqlite3.Connection, sha256: str, exclude_id: int | None = None) -> list[dict[str, Any]]:
    """Return any existing evidence items matching the given SHA-256 digest."""
    if exclude_id is not None:
        rows = conn.execute(
            """
            SELECT e.id, e.evidence_uid, e.case_id, e.original_filename, c.case_number
            FROM evidence e
            JOIN cases c ON c.id = e.case_id
            WHERE lower(e.sha256) = lower(?) AND e.id != ?
            ORDER BY e.id ASC
            """,
            (sha256, exclude_id),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT e.id, e.evidence_uid, e.case_id, e.original_filename, c.case_number
            FROM evidence e
            JOIN cases c ON c.id = e.case_id
            WHERE lower(e.sha256) = lower(?)
            ORDER BY e.id ASC
            """,
            (sha256,),
        ).fetchall()
    return [dict(r) for r in rows]


def ingest_evidence_file(
    conn: sqlite3.Connection,
    vault_dir: Path,
    case_id: int,
    source_path: Path,
    original_filename: str | None = None,
    acquired_by: str = "Investigator",
    acquisition_source: str = "Authorised Upload",
    acquisition_method: str = "Logical Upload",
    tags: str = "",
    description: str = "",
    category_override: str | None = None,
    storage_mode: str = "vault",
    is_synthetic: int = 0,
    run_analysis: bool = True,
) -> dict[str, Any]:
    """Register an evidence file, preserve it read-only, hash it, detect duplicates, log custody, and analyse."""
    if not source_path.is_file():
        raise FileNotFoundError(f"Source evidence file does not exist: {source_path}")

    safe_orig = original_filename or source_path.name
    clean_name = secure_filename(safe_orig) or "evidence.bin"
    evidence_uid = generate_next_evidence_uid(conn)
    now = utc_now_iso()

    if storage_mode == "vault":
        case_vault = vault_dir / f"case_{case_id}"
        case_vault.mkdir(parents=True, exist_ok=True)
        dest_path = case_vault / f"{evidence_uid}_{clean_name}"
        shutil.copy2(source_path, dest_path)
        os.chmod(dest_path, 0o444)
        stored_path = dest_path.resolve()
    else:
        stored_path = source_path.resolve()

    hashes = compute_file_hashes(stored_path)
    duplicates = find_duplicate_evidence(conn, hashes["sha256"])
    category = category_override if (category_override and category_override != "auto") else detect_category(safe_orig, stored_path)
    mime_type = detect_mime_type(safe_orig, stored_path)

    cur = conn.execute(
        """
        INSERT INTO evidence (
            evidence_uid, case_id, original_filename, stored_path, storage_mode,
            category, mime_type, file_size, sha256, sha1, md5,
            integrity_status, last_verified_at, acquisition_source, acquisition_method,
            acquired_by, tags, description, is_synthetic, analysis_status, analysis_summary, registered_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Verified', ?, ?, ?, ?, ?, ?, ?, 'Pending', '', ?)
        """,
        (
            evidence_uid,
            case_id,
            safe_orig,
            str(stored_path),
            storage_mode,
            category,
            mime_type,
            hashes["file_size"],
            hashes["sha256"],
            hashes["sha1"],
            hashes["md5"],
            now,
            acquisition_source,
            acquisition_method,
            acquired_by,
            tags,
            description,
            is_synthetic,
            now,
        ),
    )
    evidence_id = int(cur.lastrowid)

    # Initial baseline integrity check record
    baseline_note = "Baseline SHA-256 established on evidence registration (vault copy set read-only)." if storage_mode == "vault" else "Baseline SHA-256 established on linked evidence registration."
    if duplicates:
        dup_refs = ", ".join(f"{d['case_number']}/{d['evidence_uid']}" for d in duplicates[:5])
        baseline_note += f" Duplicate SHA-256 matches: {dup_refs}."

    conn.execute(
        """
        INSERT INTO integrity_checks (evidence_id, checked_by, checked_at, expected_sha256, computed_sha256, status, notes)
        VALUES (?, ?, ?, ?, ?, 'Verified', ?)
        """,
        (
            evidence_id,
            acquired_by,
            now,
            hashes["sha256"],
            hashes["sha256"],
            baseline_note,
        ),
    )

    custody_details = f"Registered {safe_orig} ({hashes['file_size']} bytes) via {acquisition_method}. Source: {acquisition_source}."
    if storage_mode == "vault":
        custody_details += " Vault copy locked read-only (0444)."
    if duplicates:
        dup_refs = ", ".join(f"{d['case_number']}/{d['evidence_uid']}" for d in duplicates[:5])
        custody_details += f" DUPLICATE SHA-256 detected matching: {dup_refs}."

    # Chain of Custody: REGISTERED
    record_custody_event(
        conn=conn,
        case_id=case_id,
        evidence_id=evidence_id,
        actor=acquired_by,
        action="REGISTERED",
        location="Foresight Vault" if storage_mode == "vault" else str(stored_path.parent),
        details=custody_details,
        evidence_sha256=hashes["sha256"],
        timestamp_utc=now,
    )

    analysis_result = {}
    if run_analysis:
        analysis_result = run_evidence_analysis(conn, evidence_id, actor=acquired_by)

    conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    return {
        "evidence_id": evidence_id,
        "evidence_uid": evidence_uid,
        "filename": safe_orig,
        "category": category,
        "sha256": hashes["sha256"],
        "file_size": hashes["file_size"],
        "duplicates": duplicates,
        "read_only": storage_mode == "vault",
        "analysis": analysis_result,
    }


def verify_case_evidence(conn: sqlite3.Connection, case_id: int, actor: str = "Investigator") -> dict[str, Any]:
    """Batch-verify SHA-256 integrity for all evidence registered under a case."""
    rows = conn.execute("SELECT id FROM evidence WHERE case_id = ? ORDER BY id ASC", (case_id,)).fetchall()
    results = []
    verified = mismatched = missing = 0
    for row in rows:
        res = verify_evidence_integrity(conn, int(row["id"]), actor=actor, notes="Batch case verification.")
        results.append(res)
        if res["status"] == "Verified":
            verified += 1
        elif res["status"] == "Mismatch":
            mismatched += 1
        else:
            missing += 1
    return {
        "case_id": case_id,
        "total": len(rows),
        "verified": verified,
        "mismatched": mismatched,
        "missing": missing,
        "results": results,
    }


def analyse_case_evidence(conn: sqlite3.Connection, case_id: int, actor: str = "Investigator") -> dict[str, Any]:
    """Batch re-run MetaTrace, BrowserTrace, and timeline extraction across a case."""
    rows = conn.execute("SELECT id FROM evidence WHERE case_id = ? ORDER BY id ASC", (case_id,)).fetchall()
    complete = errors = 0
    results = []
    for row in rows:
        res = run_evidence_analysis(conn, int(row["id"]), actor=actor)
        results.append(res)
        if res.get("status") == "Complete":
            complete += 1
        else:
            errors += 1
    conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utc_now_iso(), case_id))
    return {
        "case_id": case_id,
        "total": len(rows),
        "complete": complete,
        "errors": errors,
        "results": results,
    }


def run_evidence_analysis(
    conn: sqlite3.Connection,
    evidence_id: int,
    actor: str = "System",
) -> dict[str, Any]:
    """Run MetaTrace, BrowserTrace, and timeline extraction on a registered evidence item."""
    row = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if not row:
        raise ValueError(f"Evidence ID {evidence_id} not found")

    file_path = Path(row["stored_path"])
    if not file_path.is_file():
        conn.execute(
            "UPDATE evidence SET analysis_status = 'Error', analysis_summary = ? WHERE id = ?",
            ("Stored evidence file missing on disk.", evidence_id),
        )
        return {"status": "Error", "error": "File missing"}

    now = utc_now_iso()
    meta_res = analyze_and_store_metadata(conn, evidence_id, file_path, row["category"])
    browser_res = parse_and_store_browser_artifacts(conn, row["case_id"], evidence_id, file_path)
    tl_count = rebuild_evidence_timeline(
        conn=conn,
        case_id=row["case_id"],
        evidence_id=evidence_id,
        evidence_uid=row["evidence_uid"],
        filename=row["original_filename"],
        file_path=file_path,
    )

    anomalies = detect_and_store_anomalies(conn, evidence_id)

    parts = [f"{meta_res['count']} metadata tags ({', '.join(meta_res['tools'])})"]
    if meta_res.get("has_gps"):
        parts.append("GPS coordinates detected")
    if browser_res["count"] > 0:
        parts.append(
            f"{browser_res['count']} browser records ({browser_res['flagged']} flagged, {browser_res['domains']} domains)"
        )
    parts.append(f"{tl_count} timeline events")
    if anomalies:
        parts.append(f"{len(anomalies)} anomaly alert(s)")
    summary = " | ".join(parts)

    conn.execute(
        "UPDATE evidence SET analysis_status = 'Complete', analysis_summary = ? WHERE id = ?",
        (summary, evidence_id),
    )
    record_custody_event(
        conn=conn,
        case_id=row["case_id"],
        evidence_id=evidence_id,
        actor=actor,
        action="ANALYSED",
        details=f"Automated analysis completed: {summary}",
        evidence_sha256=row["sha256"],
        timestamp_utc=now,
    )
    rebuild_search_index(conn)
    return {
        "status": "Complete",
        "metadata_count": meta_res["count"],
        "browser_count": browser_res["count"],
        "browser_flagged": browser_res["flagged"],
        "timeline_count": tl_count,
        "anomaly_count": len(anomalies),
        "summary": summary,
    }
