"""File activity & artefact timeline builder for Foresight."""

from __future__ import annotations

import json
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .meta_trace import EXIF_TIMESTAMP_TAGS, normalize_timestamp


def rebuild_evidence_timeline(
    conn: sqlite3.Connection,
    case_id: int,
    evidence_id: int,
    evidence_uid: str,
    filename: str,
    file_path: Path,
) -> int:
    """Populate normalized UTC timeline events derived from an evidence item."""
    # Preserve custody verification events recorded separately; replace derived artefact events
    conn.execute(
        """
        DELETE FROM timeline_events
        WHERE evidence_id = ?
          AND source_type IN ('filesystem', 'exif', 'document', 'archive', 'browser_visit', 'browser_download')
        """,
        (evidence_id,),
    )

    events: list[tuple] = []

    # 1. Filesystem timestamps
    if file_path.is_file():
        st = file_path.stat()
        fs_map = [
            ("Modified", st.st_mtime, "File modification timestamp (mtime)"),
            ("Accessed", st.st_atime, "File access timestamp (atime)"),
            ("Metadata Changed", st.st_ctime, "Filesystem metadata change timestamp (ctime)"),
        ]
        seen_fs = set()
        for label, epoch, desc in fs_map:
            ts = datetime.fromtimestamp(epoch, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            key = (label, ts)
            if key in seen_fs:
                continue
            seen_fs.add(key)
            events.append((case_id, evidence_id, ts, "filesystem", label, f"{evidence_uid} {filename} — {label}", desc, "info"))

    # 2. Embedded EXIF & document metadata timestamps
    meta_rows = conn.execute(
        "SELECT tool, group_name, tag, value FROM metadata_records WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchall()
    seen_meta = set()
    for row in meta_rows:
        tag = row["tag"]
        group = row["group_name"]
        tool = row["tool"]
        is_doc_date = tool in {"pypdf", "python-docx"} and any(
            tok in tag.lower() for tok in ("date", "created", "modified", "printed")
        ) and not tag.endswith("_UTC")
        is_exif_date = tag in EXIF_TIMESTAMP_TAGS and tool == "exiftool"
        if not (is_doc_date or is_exif_date):
            continue
        ts = normalize_timestamp(row["value"])
        if not ts:
            continue
        source_type = "document" if tool in {"pypdf", "python-docx"} or group in {"PDF", "XMP-pdf"} else "exif"
        dedup_key = (source_type, tag, ts)
        if dedup_key in seen_meta:
            continue
        seen_meta.add(dedup_key)
        events.append(
            (
                case_id,
                evidence_id,
                ts,
                source_type,
                tag,
                f"{evidence_uid} {filename} — {tag}",
                f"Extracted by {tool} ({group}): {row['value']}",
                "info",
            )
        )

    # 3. ZIP archive member timestamps
    if file_path.suffix.lower() == ".zip" and file_path.is_file():
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                for info in zf.infolist()[:100]:
                    ts = datetime(*info.date_time, tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
                    events.append(
                        (
                            case_id,
                            evidence_id,
                            ts,
                            "archive",
                            "Archive Member",
                            f"{evidence_uid} contains {info.filename}",
                            f"Uncompressed size: {info.file_size} B, compressed: {info.compress_size} B",
                            "info",
                        )
                    )
        except zipfile.BadZipFile:
            pass

    # 4. Browser artefacts (visits, downloads, search terms)
    b_rows = conn.execute(
        """
        SELECT browser, artifact_type, url, domain, title, timestamp_utc, flagged, flag_reason, extra_json
        FROM browser_artifacts
        WHERE evidence_id = ? AND timestamp_utc IS NOT NULL
        """,
        (evidence_id,),
    ).fetchall()
    for row in b_rows:
        atype = row["artifact_type"]
        source_type = "browser_download" if atype == "download" else "browser_visit"
        ev_label = f"{row['browser']} {atype.replace('_', ' ').title()}"
        severity = "high" if row["flagged"] else ("low" if atype == "download" else "info")
        label = row["title"] or row["domain"] or row["url"][:60]
        detail_parts = [row["url"]]
        if row["flag_reason"]:
            detail_parts.append(row["flag_reason"])
        if atype == "download" and row["extra_json"]:
            try:
                extra = json.loads(row["extra_json"])
                if extra.get("target_path"):
                    detail_parts.append(f"Target: {extra['target_path']}")
            except json.JSONDecodeError:
                pass
        events.append(
            (
                case_id,
                evidence_id,
                row["timestamp_utc"],
                source_type,
                ev_label,
                f"{ev_label}: {label[:90]}",
                " | ".join(detail_parts)[:500],
                severity,
            )
        )

    if events:
        conn.executemany(
            """
            INSERT INTO timeline_events (case_id, evidence_id, timestamp_utc, source_type, event_type, summary, details, severity)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            events,
        )
    return len(events)
