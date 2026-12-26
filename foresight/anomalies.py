"""Automated forensic anomaly detector for Foresight.

Analyses extracted metadata, timestamps, integrity state, duplicate hashes,
archive flags, and browser hits to highlight high-signal investigative leads.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any

from .database import utc_now_iso
from .meta_trace import normalize_timestamp

SCRUBBER_TOOLS = (
    "exifcleaner",
    "exiftool",
    "mat2",
    "metadata-cleaner",
    "metagoofil",
    "scrutiny",
    "wipe",
    "shred",
)
EDITOR_TOOLS = (
    "photoshop",
    "gimp",
    "imagemagick",
    "lightroom",
    "canva",
    "affinity",
    "paint.net",
    "snapseed",
    "preview",
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _parse_utc(raw: str | None) -> datetime | None:
    norm = normalize_timestamp(raw) if raw else None
    if not norm:
        return None
    try:
        return datetime.fromisoformat(norm.replace("Z", "+00:00"))
    except ValueError:
        return None


def _meta_map(conn: sqlite3.Connection, evidence_id: int) -> dict[str, list[str]]:
    rows = conn.execute(
        "SELECT tag, value FROM metadata_records WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchall()
    out: dict[str, list[str]] = {}
    for r in rows:
        out.setdefault(r["tag"], []).append(r["value"])
    return out


def _first(mmap: dict[str, list[str]], *tags: str) -> str | None:
    for tag in tags:
        vals = mmap.get(tag)
        if vals:
            return vals[0]
    return None


def detect_and_store_anomalies(conn: sqlite3.Connection, evidence_id: int) -> list[dict[str, Any]]:
    """Run all anomaly rules for a single evidence item and store results idempotently."""
    ev = conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if not ev:
        return []

    conn.execute("DELETE FROM evidence_anomalies WHERE evidence_id = ?", (evidence_id,))
    now = utc_now_iso()
    findings: list[tuple[str, str, str, str]] = []  # (rule_code, title, details, severity)

    # 1. Integrity state alert
    if ev["integrity_status"] in {"Mismatch", "Missing"}:
        findings.append(
            (
                "INTEGRITY_ALERT",
                f"Evidence integrity status is {ev['integrity_status']}",
                f"{ev['evidence_uid']} ({ev['original_filename']}) failed SHA-256 verification against baseline {ev['sha256'][:16]}... .",
                "critical",
            )
        )

    # 2. Duplicate exhibit check
    dup_rows = conn.execute(
        """
        SELECT e.evidence_uid, c.case_number
        FROM evidence e
        JOIN cases c ON c.id = e.case_id
        WHERE lower(e.sha256) = lower(?) AND e.id != ?
        """,
        (ev["sha256"], evidence_id),
    ).fetchall()
    if dup_rows:
        refs = ", ".join(f"{r['case_number']}/{r['evidence_uid']}" for r in dup_rows[:5])
        findings.append(
            (
                "DUPLICATE_EXHIBIT",
                f"Exact binary duplicate of {len(dup_rows)} other exhibit(s)",
                f"Identical SHA-256 ({ev['sha256'][:16]}...) matches: {refs}.",
                "low",
            )
        )

    mmap = _meta_map(conn, evidence_id)

    # 3. Timestamp reversal & skew checks
    orig_raw = _first(mmap, "DateTimeOriginal", "SubSecDateTimeOriginal")
    create_raw = _first(mmap, "CreateDate", "CreationDate", "created")
    modify_raw = _first(mmap, "ModifyDate", "ModDate", "modified")
    fs_mod_raw = _first(mmap, "ModifiedUTC")

    dt_orig = _parse_utc(orig_raw)
    dt_create = _parse_utc(create_raw)
    dt_modify = _parse_utc(modify_raw)
    dt_fs_mod = _parse_utc(fs_mod_raw)

    if dt_create and dt_modify and dt_modify < dt_create:
        delta_hr = (dt_create - dt_modify).total_seconds() / 3600.0
        findings.append(
            (
                "TIME_ORDER_REVERSAL",
                "Modify timestamp precedes Create timestamp",
                f"Modified ({modify_raw}) is {delta_hr:.1f} hr earlier than Created ({create_raw}), which may indicate clock skew or timestamp manipulation.",
                "high",
            )
        )

    if dt_orig and dt_modify:
        skew_hr = abs((dt_modify - dt_orig).total_seconds()) / 3600.0
        if skew_hr >= 12.0:
            findings.append(
                (
                    "EXIF_CREATE_MODIFY_SKEW",
                    f"Embedded capture & modify timestamps differ by {skew_hr:.1f} hr",
                    f"DateTimeOriginal={orig_raw} vs ModifyDate={modify_raw}. Suggests post-capture re-saving or editing.",
                    "medium",
                )
            )

    if dt_orig and dt_fs_mod:
        skew_hr = abs((dt_fs_mod - dt_orig).total_seconds()) / 3600.0
        if skew_hr >= 24.0:
            findings.append(
                (
                    "EXIF_FS_SKEW",
                    f"Filesystem mtime differs from capture time by {skew_hr:.1f} hr",
                    f"DateTimeOriginal={orig_raw} vs Filesystem ModifiedUTC={fs_mod_raw}. File may have been copied, re-encoded, or modified after capture.",
                    "medium",
                )
            )

    # 4. Metadata scrubbing / editing software detection
    sw_candidates = [
        ("Software", _first(mmap, "Software")),
        ("Creator", _first(mmap, "Creator")),
        ("Producer", _first(mmap, "Producer")),
        ("CreatorTool", _first(mmap, "CreatorTool")),
    ]
    matched_scrubber = False
    matched_editor = False
    for tag_name, sw_val in sw_candidates:
        if not sw_val:
            continue
        low = sw_val.lower()
        hit_scrubber = [t for t in SCRUBBER_TOOLS if t in low]
        if hit_scrubber and not matched_scrubber:
            matched_scrubber = True
            findings.append(
                (
                    "EDITING_SOFTWARE",
                    f"Metadata cleaning / scrubbing tool detected ({tag_name})",
                    f"{tag_name}='{sw_val}' matches anti-metadata/scrubbing indicator(s): {', '.join(hit_scrubber)}.",
                    "high",
                )
            )
            continue
        hit_editor = [t for t in EDITOR_TOOLS if t in low]
        if hit_editor and not matched_editor:
            matched_editor = True
            findings.append(
                (
                    "EDITING_SOFTWARE",
                    f"Post-processing software detected ({tag_name})",
                    f"{tag_name}='{sw_val}' indicates editing/export software ({', '.join(hit_editor)}).",
                    "low",
                )
            )

    # 5. Image missing GPS alongside editing/scrubbing software
    if ev["category"] == "image" and (matched_scrubber or matched_editor):
        if "GPSLatitude" not in mmap and "GPSLongitude" not in mmap:
            findings.append(
                (
                    "GPS_STRIPPED_WITH_EDITOR",
                    "No GPS metadata present on edited/cleaned image",
                    "Image contains editing or metadata-cleaning software tags but no GPS coordinates. Cross-check against any original capture.",
                    "medium" if matched_scrubber else "low",
                )
            )

    # 6. Encrypted ZIP archive entries
    enc_val = _first(mmap, "EncryptedEntries")
    if enc_val:
        try:
            enc_count = int(enc_val)
            if enc_count > 0:
                findings.append(
                    (
                        "ARCHIVE_ENCRYPTED_ENTRIES",
                        f"Archive contains {enc_count} encrypted member(s)",
                        "Password-protected entries inside a staging archive warrant manual authorised review.",
                        "medium",
                    )
                )
        except ValueError:
            pass

    # 7. Browser flagged keyword cluster
    flagged_rows = conn.execute(
        "SELECT flag_reason, domain FROM browser_artifacts WHERE evidence_id = ? AND flagged = 1",
        (evidence_id,),
    ).fetchall()
    if flagged_rows:
        domains = sorted({r["domain"] for r in flagged_rows if r["domain"]})
        findings.append(
            (
                "BROWSER_FLAGGED_CLUSTER",
                f"{len(flagged_rows)} flagged browser artefact(s) detected",
                f"Watchlist matches across domain(s): {', '.join(domains[:6]) or 'local'}. Review Browser Artefacts tab for temporal correlation.",
                "high" if len(flagged_rows) >= 2 else "medium",
            )
        )

    if findings:
        conn.executemany(
            """
            INSERT INTO evidence_anomalies (case_id, evidence_id, rule_code, title, details, severity, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [(ev["case_id"], evidence_id, code, title, details, sev, now) for code, title, details, sev in findings],
        )

    return [
        {
            "case_id": ev["case_id"],
            "evidence_id": evidence_id,
            "rule_code": code,
            "title": title,
            "details": details,
            "severity": sev,
            "detected_at": now,
        }
        for code, title, details, sev in findings
    ]


def list_case_anomalies(conn: sqlite3.Connection, case_id: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT a.*, e.evidence_uid, e.original_filename
        FROM evidence_anomalies a
        JOIN evidence e ON e.id = a.evidence_id
        WHERE a.case_id = ?
        ORDER BY
            CASE a.severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            a.id ASC
        """,
        (case_id,),
    ).fetchall()
    return [dict(r) for r in rows]


def detect_case_anomalies(conn: sqlite3.Connection, case_id: int) -> int:
    rows = conn.execute("SELECT id FROM evidence WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
    total = 0
    for r in rows:
        total += len(detect_and_store_anomalies(conn, int(r["id"])))
    return total
