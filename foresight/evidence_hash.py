"""EvidenceHash adapter — cryptographic hashing & integrity verification.

Designed as a standalone module so an external ``EvidenceHash`` package can
be integrated without altering calling code.
"""

from __future__ import annotations

import hashlib
import mimetypes
import sqlite3
from pathlib import Path
from typing import Any

from .config import Config
from .custody import record_custody_event
from .database import utc_now_iso

BUFFER_SIZE = 1024 * 1024  # 1 MiB streaming chunks


def compute_file_hashes(file_path: str | Path) -> dict[str, Any]:
    """Stream-compute SHA-256 (primary), SHA-1, and MD5 digests for a file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path}")

    sha256_h = hashlib.sha256()
    sha1_h = hashlib.sha1()
    md5_h = hashlib.md5()
    size = 0

    with path.open("rb") as fh:
        while True:
            chunk = fh.read(BUFFER_SIZE)
            if not chunk:
                break
            sha256_h.update(chunk)
            sha1_h.update(chunk)
            md5_h.update(chunk)
            size += len(chunk)

    return {
        "sha256": sha256_h.hexdigest(),
        "sha1": sha1_h.hexdigest(),
        "md5": md5_h.hexdigest(),
        "file_size": size,
    }


def compute_sha256(file_path: str | Path) -> str:
    """Compute SHA-256 digest only (fast path for re-verification)."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(BUFFER_SIZE):
            h.update(chunk)
    return h.hexdigest()


def detect_category(filename: str, file_path: str | Path | None = None) -> str:
    """Infer forensic evidence category from extension and SQLite header sniffing."""
    suffix = Path(filename).suffix.lower()
    name_lower = Path(filename).name.lower()

    # Common browser history DB filenames without extensions
    if name_lower in {"history", "places.sqlite", "web data", "cookies"}:
        return "browser_db"

    for category, exts in Config.CATEGORY_EXTENSIONS.items():
        if suffix in exts:
            return category

    if file_path is not None and Path(file_path).is_file():
        try:
            with Path(file_path).open("rb") as fh:
                magic = fh.read(16)
            if magic.startswith(b"SQLite format 3\x00"):
                return "browser_db"
            if magic.startswith(b"%PDF-"):
                return "document"
            if magic.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n")):
                return "image"
            if magic.startswith(b"PK\x03\x04"):
                return "archive"
        except OSError:
            pass

    return "other"


def detect_mime_type(filename: str, file_path: str | Path | None = None) -> str:
    """Best-effort MIME type detection."""
    guessed, _ = mimetypes.guess_type(filename)
    if guessed:
        return guessed
    if file_path and Path(file_path).is_file():
        try:
            with Path(file_path).open("rb") as fh:
                magic = fh.read(16)
            if magic.startswith(b"SQLite format 3\x00"):
                return "application/vnd.sqlite3"
            if magic.startswith(b"%PDF-"):
                return "application/pdf"
            if magic.startswith(b"\xff\xd8\xff"):
                return "image/jpeg"
            if magic.startswith(b"\x89PNG\r\n\x1a\n"):
                return "image/png"
        except OSError:
            pass
    return "application/octet-stream"


def verify_evidence_integrity(
    conn: sqlite3.Connection,
    evidence_id: int,
    actor: str = "System",
    notes: str = "",
) -> dict[str, Any]:
    """Re-hash an evidence file on disk and compare with its baseline SHA-256."""
    row = conn.execute(
        "SELECT id, case_id, evidence_uid, original_filename, stored_path, sha256 FROM evidence WHERE id = ?",
        (evidence_id,),
    ).fetchone()
    if not row:
        raise ValueError(f"Evidence ID {evidence_id} not found")

    now = utc_now_iso()
    stored_path = Path(row["stored_path"])
    expected = row["sha256"]

    if not stored_path.is_file():
        computed = None
        status = "Missing"
        detail = f"Stored file missing on disk: {stored_path.name}. {notes}".strip()
        action = "HASH_MISMATCH"
    else:
        computed = compute_sha256(stored_path)
        if computed.lower() == expected.lower():
            status = "Verified"
            detail = f"SHA-256 matched baseline ({computed[:16]}...). {notes}".strip()
            action = "HASH_VERIFIED"
        else:
            status = "Mismatch"
            detail = (
                f"INTEGRITY ALERT: expected {expected[:16]}... "
                f"but computed {computed[:16]}... {notes}".strip()
            )
            action = "HASH_MISMATCH"

    conn.execute(
        """
        INSERT INTO integrity_checks (evidence_id, checked_by, checked_at, expected_sha256, computed_sha256, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (row["id"], actor, now, expected, computed, status, detail),
    )
    conn.execute(
        "UPDATE evidence SET integrity_status = ?, last_verified_at = ? WHERE id = ?",
        (status, now, row["id"]),
    )
    conn.execute(
        "UPDATE cases SET updated_at = ? WHERE id = ?",
        (now, row["case_id"]),
    )

    custody_entry = record_custody_event(
        conn=conn,
        case_id=row["case_id"],
        evidence_id=row["id"],
        actor=actor,
        action=action,
        details=detail,
        evidence_sha256=computed or expected,
        timestamp_utc=now,
    )

    # Also record in unified timeline when notable
    conn.execute(
        """
        INSERT INTO timeline_events (case_id, evidence_id, timestamp_utc, source_type, event_type, summary, details, severity)
        VALUES (?, ?, ?, 'custody', ?, ?, ?, ?)
        """,
        (
            row["case_id"],
            row["id"],
            now,
            "Hash Verified" if status == "Verified" else f"Integrity {status}",
            f"{row['evidence_uid']} ({row['original_filename']}): {status}",
            detail,
            "info" if status == "Verified" else "high",
        ),
    )

    return {
        "evidence_id": row["id"],
        "evidence_uid": row["evidence_uid"],
        "filename": row["original_filename"],
        "expected_sha256": expected,
        "computed_sha256": computed,
        "status": status,
        "checked_at": now,
        "checked_by": actor,
        "details": detail,
        "custody_entry_hash": custody_entry["entry_hash"],
    }


def format_bytes(size: int | float) -> str:
    """Human-readable file size formatter."""
    num = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(num) < 1024.0:
            return f"{int(num)} B" if unit == "B" else f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} PB"
