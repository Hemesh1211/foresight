"""MetaTrace adapter — EXIF, GPS, and document metadata extraction.

Integrates ExifTool (JSON structured output) with pure-Python parsers for PDF
(pypdf), DOCX (python-docx), ZIP archives, and text/log files so it remains
ready for future integration with an external ``MetaTrace`` package.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from docx import Document
from pypdf import PdfReader

from .config import Config
from .database import utc_now_iso

# Metadata tags that carry meaningful timestamps for the investigation timeline
EXIF_TIMESTAMP_TAGS = {
    "DateTimeOriginal",
    "CreateDate",
    "ModifyDate",
    "MediaCreateDate",
    "MediaModifyDate",
    "TrackCreateDate",
    "TrackModifyDate",
    "DateCreated",
    "GPSDateTime",
    "MetadataDate",
    "SubSecDateTimeOriginal",
}

EXCLUDED_EXIF_KEYS = {"SourceFile", "Directory", "ExifToolVersion"}


def exiftool_available() -> bool:
    return shutil.which(Config.EXIFTOOL_PATH) is not None or Path(Config.EXIFTOOL_PATH).is_file()


def get_exiftool_version() -> str:
    if not exiftool_available():
        return "Not installed"
    try:
        proc = subprocess.run(
            [Config.EXIFTOOL_PATH, "-ver"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else "Unknown"
    except Exception:
        return "Unavailable"


def normalize_timestamp(raw: Any) -> str | None:
    """Best-effort normalization of EXIF, PDF, ISO, and SQLite timestamps to UTC ISO-8601."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text in {"0000:00:00 00:00:00", "None", "N/A"}:
        return None

    # PDF date format: D:20261210142530+05'30' or D:20261210142530Z
    pdf_match = re.match(
        r"^D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?(Z|[+-]\d{2}'?\d{2}'?)?",
        text,
    )
    if pdf_match:
        y, mo, d = int(pdf_match.group(1)), int(pdf_match.group(2)), int(pdf_match.group(3))
        hh = int(pdf_match.group(4) or 0)
        mm = int(pdf_match.group(5) or 0)
        ss = int(pdf_match.group(6) or 0)
        tz_raw = (pdf_match.group(7) or "Z").replace("'", "")
        try:
            dt = datetime(y, mo, d, hh, mm, ss)
            if tz_raw == "Z":
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                sign = 1 if tz_raw[0] == "+" else -1
                off_h = int(tz_raw[1:3])
                off_m = int(tz_raw[3:5]) if len(tz_raw) >= 5 else 0
                from datetime import timedelta

                dt = dt.replace(tzinfo=timezone(timedelta(hours=sign * off_h, minutes=sign * off_m)))
            return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except ValueError:
            return None

    # EXIF format: 2026:12:10 14:25:30 or 2026:12:10 14:25:30.123+05:30 or Z
    exif_match = re.match(
        r"^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?",
        text,
    )
    if exif_match:
        iso_candidate = (
            f"{exif_match.group(1)}-{exif_match.group(2)}-{exif_match.group(3)}"
            f"T{exif_match.group(4)}:{exif_match.group(5)}:{exif_match.group(6)}"
            f"{exif_match.group(7) or 'Z'}"
        )
        text = iso_candidate

    # Standard ISO-8601
    try:
        cleaned = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    return None


def _stringify_value(val: Any) -> str:
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val).strip()


def run_exiftool(file_path: Path) -> list[dict[str, str]]:
    """Run ExifTool on a file and return normalized metadata records."""
    if not exiftool_available() or not file_path.is_file():
        return []
    try:
        proc = subprocess.run(
            [Config.EXIFTOOL_PATH, "-j", "-G1", "-n", "-s", str(file_path)],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        payload = json.loads(proc.stdout)
        if not payload:
            return []
        raw_map = payload[0]
        records: list[dict[str, str]] = []
        for full_key, val in raw_map.items():
            if full_key in EXCLUDED_EXIF_KEYS:
                continue
            if ":" in full_key:
                group_name, tag = full_key.split(":", 1)
            else:
                group_name, tag = "General", full_key
            if tag in EXCLUDED_EXIF_KEYS:
                continue
            str_val = _stringify_value(val)
            if not str_val:
                continue
            records.append(
                {
                    "tool": "exiftool",
                    "group_name": group_name,
                    "tag": tag,
                    "value": str_val[:2000],
                }
            )
        return records
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
        return []


def extract_pdf_metadata(file_path: Path) -> list[dict[str, str]]:
    """Extract PDF document properties and structural info using pypdf."""
    records: list[dict[str, str]] = []
    try:
        reader = PdfReader(str(file_path))
        records.append({"tool": "pypdf", "group_name": "PDF", "tag": "PageCount", "value": str(len(reader.pages))})
        records.append({"tool": "pypdf", "group_name": "PDF", "tag": "IsEncrypted", "value": str(reader.is_encrypted)})
        meta = reader.metadata
        if meta:
            for key, value in meta.items():
                if value is None:
                    continue
                tag = str(key).lstrip("/")
                str_val = _stringify_value(value)
                if str_val:
                    records.append({"tool": "pypdf", "group_name": "PDF", "tag": tag, "value": str_val[:2000]})
                    norm = normalize_timestamp(str_val)
                    if norm and ("Date" in tag):
                        records.append({"tool": "pypdf", "group_name": "PDF_Normalized", "tag": f"{tag}_UTC", "value": norm})

        # Extract short text preview length for triage
        total_chars = 0
        for page in reader.pages[:20]:
            try:
                total_chars += len(page.extract_text() or "")
            except Exception:
                continue
        records.append({"tool": "pypdf", "group_name": "PDF", "tag": "ExtractedTextChars", "value": str(total_chars)})
    except Exception as exc:
        records.append({"tool": "pypdf", "group_name": "PDF", "tag": "ParseError", "value": str(exc)[:300]})
    return records


def extract_docx_metadata(file_path: Path) -> list[dict[str, str]]:
    """Extract DOCX core properties, statistics, and comments presence."""
    records: list[dict[str, str]] = []
    try:
        doc = Document(str(file_path))
        props = doc.core_properties
        fields = [
            "author",
            "title",
            "subject",
            "keywords",
            "comments",
            "category",
            "last_modified_by",
            "revision",
            "created",
            "modified",
            "last_printed",
            "identifier",
            "language",
            "version",
        ]
        for field in fields:
            val = getattr(props, field, None)
            if val is None or val == "":
                continue
            if isinstance(val, datetime):
                if val.tzinfo is None:
                    val = val.replace(tzinfo=timezone.utc)
                str_val = val.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            else:
                str_val = _stringify_value(val)
            records.append(
                {
                    "tool": "python-docx",
                    "group_name": "DOCX",
                    "tag": field,
                    "value": str_val[:2000],
                }
            )

        para_count = len(doc.paragraphs)
        word_count = sum(len((p.text or "").split()) for p in doc.paragraphs)
        table_count = len(doc.tables)
        records.extend(
            [
                {"tool": "python-docx", "group_name": "DOCX", "tag": "ParagraphCount", "value": str(para_count)},
                {"tool": "python-docx", "group_name": "DOCX", "tag": "WordCount", "value": str(word_count)},
                {"tool": "python-docx", "group_name": "DOCX", "tag": "TableCount", "value": str(table_count)},
            ]
        )
    except Exception as exc:
        records.append({"tool": "python-docx", "group_name": "DOCX", "tag": "ParseError", "value": str(exc)[:300]})
    return records


def extract_zip_metadata(file_path: Path) -> list[dict[str, str]]:
    """Inspect ZIP archive container metadata and member entries without extracting."""
    records: list[dict[str, str]] = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            total_uncompressed = sum(i.file_size for i in infos)
            total_compressed = sum(i.compress_size for i in infos)
            encrypted_count = sum(1 for i in infos if i.flag_bits & 0x1)
            records.extend(
                [
                    {"tool": "zipfile", "group_name": "Archive", "tag": "EntryCount", "value": str(len(infos))},
                    {"tool": "zipfile", "group_name": "Archive", "tag": "TotalUncompressedBytes", "value": str(total_uncompressed)},
                    {"tool": "zipfile", "group_name": "Archive", "tag": "TotalCompressedBytes", "value": str(total_compressed)},
                    {"tool": "zipfile", "group_name": "Archive", "tag": "EncryptedEntries", "value": str(encrypted_count)},
                ]
            )
            for idx, info in enumerate(infos[:100], start=1):
                dt = datetime(*info.date_time, tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
                records.append(
                    {
                        "tool": "zipfile",
                        "group_name": "ArchiveMember",
                        "tag": f"Member_{idx:03d}",
                        "value": f"{info.filename} | {info.file_size} B | modified {dt}",
                    }
                )
    except Exception as exc:
        records.append({"tool": "zipfile", "group_name": "Archive", "tag": "ParseError", "value": str(exc)[:300]})
    return records


def extract_text_stats(file_path: Path) -> list[dict[str, str]]:
    """Extract structural statistics and basic indicator counts from text/log files."""
    records: list[dict[str, str]] = []
    try:
        raw = file_path.read_text(encoding="utf-8", errors="replace")
        lines = raw.splitlines()
        urls = set(re.findall(r"https?://[^\s'\"<>]+", raw))
        ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw))
        emails = set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw))
        records.extend(
            [
                {"tool": "text_stats", "group_name": "Text", "tag": "LineCount", "value": str(len(lines))},
                {"tool": "text_stats", "group_name": "Text", "tag": "WordCount", "value": str(len(raw.split()))},
                {"tool": "text_stats", "group_name": "Text", "tag": "CharacterCount", "value": str(len(raw))},
                {"tool": "text_stats", "group_name": "Text", "tag": "URLCount", "value": str(len(urls))},
                {"tool": "text_stats", "group_name": "Text", "tag": "IPv4Count", "value": str(len(ips))},
                {"tool": "text_stats", "group_name": "Text", "tag": "EmailCount", "value": str(len(emails))},
            ]
        )
        if ips:
            records.append({"tool": "text_stats", "group_name": "Indicators", "tag": "SampleIPs", "value": ", ".join(sorted(ips)[:10])})
        if emails:
            records.append({"tool": "text_stats", "group_name": "Indicators", "tag": "SampleEmails", "value": ", ".join(sorted(emails)[:10])})
    except Exception as exc:
        records.append({"tool": "text_stats", "group_name": "Text", "tag": "ParseError", "value": str(exc)[:300]})
    return records


def extract_filesystem_metadata(file_path: Path) -> list[dict[str, str]]:
    """Extract filesystem MAC-style metadata from the vault file."""
    stat = file_path.stat()
    mtime = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    atime = datetime.fromtimestamp(stat.st_atime, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    ctime = datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return [
        {"tool": "filesystem", "group_name": "Filesystem", "tag": "SizeBytes", "value": str(stat.st_size)},
        {"tool": "filesystem", "group_name": "Filesystem", "tag": "ModifiedUTC", "value": mtime},
        {"tool": "filesystem", "group_name": "Filesystem", "tag": "AccessedUTC", "value": atime},
        {"tool": "filesystem", "group_name": "Filesystem", "tag": "MetadataChangedUTC", "value": ctime},
        {"tool": "filesystem", "group_name": "Filesystem", "tag": "ModeOctal", "value": oct(stat.st_mode & 0o777)},
    ]


def analyze_and_store_metadata(
    conn: sqlite3.Connection,
    evidence_id: int,
    file_path: Path,
    category: str,
) -> dict[str, Any]:
    """Run all applicable metadata extractors and store results idempotently."""
    now = utc_now_iso()
    conn.execute("DELETE FROM metadata_records WHERE evidence_id = ?", (evidence_id,))

    records: list[dict[str, str]] = []
    records.extend(extract_filesystem_metadata(file_path))
    records.extend(run_exiftool(file_path))

    suffix = file_path.suffix.lower()
    if suffix == ".pdf":
        records.extend(extract_pdf_metadata(file_path))
    elif suffix == ".docx":
        records.extend(extract_docx_metadata(file_path))
    elif suffix == ".zip":
        records.extend(extract_zip_metadata(file_path))
    elif category == "log_text" or suffix in {".txt", ".log", ".csv", ".json", ".md"}:
        records.extend(extract_text_stats(file_path))

    conn.executemany(
        """
        INSERT INTO metadata_records (evidence_id, tool, group_name, tag, value, extracted_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        [(evidence_id, r["tool"], r["group_name"], r["tag"], r["value"], now) for r in records],
    )

    tools_used = sorted({r["tool"] for r in records})
    has_gps = any(r["tag"] in {"GPSLatitude", "GPSLongitude"} for r in records)
    return {
        "count": len(records),
        "tools": tools_used,
        "has_gps": has_gps,
        "records": records,
    }


def extract_gps_summary(metadata_rows: list[sqlite3.Row] | list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return decimal latitude/longitude if present in extracted metadata."""
    lat = lon = alt = None
    for row in metadata_rows:
        tag = row["tag"]
        val = row["value"]
        try:
            if tag == "GPSLatitude" and lat is None:
                lat = float(val)
            elif tag == "GPSLongitude" and lon is None:
                lon = float(val)
            elif tag == "GPSAltitude" and alt is None:
                alt = float(str(val).split()[0])
        except ValueError:
            continue
    if lat is not None and lon is not None:
        return {"lat": round(lat, 6), "lon": round(lon, 6), "alt": round(alt, 2) if alt is not None else None}
    return None
