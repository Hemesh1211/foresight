"""BrowserTrace adapter — browser history, downloads & artefact parser.

Supports:
- Chromium / Chrome / Edge / Brave ``History`` SQLite databases
- Mozilla Firefox ``places.sqlite`` databases
- Structured CSV / JSON browser history exports

Designed so a standalone ``BrowserTrace`` package can plug in later.
"""

from __future__ import annotations

import csv
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import Config
from .meta_trace import normalize_timestamp

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

CHROMIUM_TRANSITIONS = {
    0: "LINK",
    1: "TYPED",
    2: "AUTO_BOOKMARK",
    3: "AUTO_SUBFRAME",
    4: "MANUAL_SUBFRAME",
    5: "GENERATED",
    6: "AUTO_TOPLEVEL",
    7: "FORM_SUBMIT",
    8: "RELOAD",
    9: "KEYWORD",
    10: "KEYWORD_GENERATED",
}

FIREFOX_TRANSITIONS = {
    1: "LINK",
    2: "TYPED",
    3: "BOOKMARK",
    4: "EMBED",
    5: "REDIRECT_PERMANENT",
    6: "REDIRECT_TEMPORARY",
    7: "DOWNLOAD",
    8: "FRAMED_LINK",
    9: "RELOAD",
}


def webkit_to_iso(value: int | float | None) -> str | None:
    """Convert Chromium WebKit timestamp (microseconds since 1601-01-01 UTC) to ISO-8601."""
    if not value or value <= 0:
        return None
    try:
        dt = WEBKIT_EPOCH + timedelta(microseconds=int(value))
        if dt.year < 1990 or dt.year > 2100:
            return None
        return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except (OverflowError, ValueError):
        return None


def prtime_to_iso(value: int | float | None) -> str | None:
    """Convert Firefox PRTime (microseconds since Unix epoch) to ISO-8601."""
    if not value or value <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(float(value) / 1_000_000.0, tz=timezone.utc)
        if dt.year < 1990 or dt.year > 2100:
            return None
        return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def extract_domain(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return host.removeprefix("www.")
    except ValueError:
        return ""


def flag_artifact(url: str, title: str, target_path: str = "") -> tuple[int, str]:
    """Flag URLs/titles/downloads matching forensic triage keywords."""
    haystack = f"{url} {title} {target_path}".lower()
    matched = [kw for kw in Config.SUSPICIOUS_KEYWORDS if kw in haystack]
    if matched:
        return 1, f"Matched keyword(s): {', '.join(matched[:3])}"
    return 0, ""


def _parse_chromium_sqlite(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

    if "urls" in tables and "visits" in tables:
        query = """
            SELECT u.url, u.title, u.visit_count, v.visit_time, v.transition
            FROM visits v
            JOIN urls u ON u.id = v.url
            ORDER BY v.visit_time DESC
            LIMIT 5000
        """
        rows = conn.execute(query).fetchall()
        for url, title, visit_count, visit_time, transition in rows:
            ts = webkit_to_iso(visit_time)
            trans_code = (transition or 0) & 0xFF
            trans_label = CHROMIUM_TRANSITIONS.get(trans_code, f"TYPE_{trans_code}")
            flagged, reason = flag_artifact(url or "", title or "")
            artifacts.append(
                {
                    "browser": "Chrome/Chromium",
                    "artifact_type": "visit",
                    "url": url or "",
                    "domain": extract_domain(url or ""),
                    "title": title or "",
                    "timestamp_utc": ts,
                    "visit_count": int(visit_count or 1),
                    "transition_or_status": trans_label,
                    "flagged": flagged,
                    "flag_reason": reason,
                    "extra_json": "{}",
                }
            )
    elif "urls" in tables:
        rows = conn.execute(
            "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 5000"
        ).fetchall()
        for url, title, visit_count, last_visit_time in rows:
            ts = webkit_to_iso(last_visit_time)
            flagged, reason = flag_artifact(url or "", title or "")
            artifacts.append(
                {
                    "browser": "Chrome/Chromium",
                    "artifact_type": "visit",
                    "url": url or "",
                    "domain": extract_domain(url or ""),
                    "title": title or "",
                    "timestamp_utc": ts,
                    "visit_count": int(visit_count or 1),
                    "transition_or_status": "URL_RECORD",
                    "flagged": flagged,
                    "flag_reason": reason,
                    "extra_json": "{}",
                }
            )

    if "downloads" in tables:
        dl_cols = {r[1] for r in conn.execute("PRAGMA table_info(downloads)").fetchall()}
        url_expr = "tab_url" if "tab_url" in dl_cols else "''"
        target_expr = "target_path" if "target_path" in dl_cols else "''"
        bytes_expr = "total_bytes" if "total_bytes" in dl_cols else "0"
        mime_expr = "mime_type" if "mime_type" in dl_cols else "''"
        state_expr = "state" if "state" in dl_cols else "0"

        dl_rows = conn.execute(
            f"SELECT {target_expr}, {url_expr}, start_time, {bytes_expr}, {mime_expr}, {state_expr} FROM downloads ORDER BY start_time DESC LIMIT 2000"
        ).fetchall()
        state_map = {0: "IN_PROGRESS", 1: "COMPLETE", 2: "CANCELLED", 3: "INTERRUPTED"}

        for target_path, tab_url, start_time, total_bytes, mime_type, state in dl_rows:
            ts = webkit_to_iso(start_time)
            filename = Path(target_path).name if target_path else (tab_url or "download")
            flagged, reason = flag_artifact(tab_url or "", filename, target_path or "")
            artifacts.append(
                {
                    "browser": "Chrome/Chromium",
                    "artifact_type": "download",
                    "url": tab_url or "",
                    "domain": extract_domain(tab_url or ""),
                    "title": filename,
                    "timestamp_utc": ts,
                    "visit_count": 1,
                    "transition_or_status": state_map.get(state, str(state)),
                    "flagged": flagged,
                    "flag_reason": reason,
                    "extra_json": json.dumps(
                        {"target_path": target_path or "", "total_bytes": total_bytes or 0, "mime_type": mime_type or ""}
                    ),
                }
            )

    if "keyword_search_terms" in tables and "urls" in tables:
        try:
            q_rows = conn.execute(
                """
                SELECT k.term, u.url, u.title, u.last_visit_time
                FROM keyword_search_terms k
                JOIN urls u ON u.id = k.url_id
                LIMIT 1000
                """
            ).fetchall()
            for term, url, title, lvt in q_rows:
                flagged, reason = flag_artifact(url or "", f"{term} {title or ''}")
                artifacts.append(
                    {
                        "browser": "Chrome/Chromium",
                        "artifact_type": "search_term",
                        "url": url or "",
                        "domain": extract_domain(url or ""),
                        "title": f"Search: {term}",
                        "timestamp_utc": webkit_to_iso(lvt),
                        "visit_count": 1,
                        "transition_or_status": "SEARCH",
                        "flagged": flagged,
                        "flag_reason": reason,
                        "extra_json": json.dumps({"term": term}),
                    }
                )
        except sqlite3.Error:
            pass

    return artifacts


def _parse_firefox_sqlite(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    artifacts: list[dict[str, Any]] = []
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}

    if "moz_places" in tables and "moz_historyvisits" in tables:
        rows = conn.execute(
            """
            SELECT p.url, p.title, p.visit_count, v.visit_date, v.visit_type
            FROM moz_historyvisits v
            JOIN moz_places p ON p.id = v.place_id
            ORDER BY v.visit_date DESC
            LIMIT 5000
            """
        ).fetchall()
        for url, title, visit_count, visit_date, visit_type in rows:
            ts = prtime_to_iso(visit_date)
            vtype = FIREFOX_TRANSITIONS.get(visit_type, f"TYPE_{visit_type}")
            flagged, reason = flag_artifact(url or "", title or "")
            artifacts.append(
                {
                    "browser": "Firefox",
                    "artifact_type": "download" if visit_type == 7 else "visit",
                    "url": url or "",
                    "domain": extract_domain(url or ""),
                    "title": title or "",
                    "timestamp_utc": ts,
                    "visit_count": int(visit_count or 1),
                    "transition_or_status": vtype,
                    "flagged": flagged,
                    "flag_reason": reason,
                    "extra_json": "{}",
                }
            )
    elif "moz_places" in tables:
        rows = conn.execute(
            "SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT 5000"
        ).fetchall()
        for url, title, visit_count, last_visit_date in rows:
            ts = prtime_to_iso(last_visit_date)
            flagged, reason = flag_artifact(url or "", title or "")
            artifacts.append(
                {
                    "browser": "Firefox",
                    "artifact_type": "visit",
                    "url": url or "",
                    "domain": extract_domain(url or ""),
                    "title": title or "",
                    "timestamp_utc": ts,
                    "visit_count": int(visit_count or 1),
                    "transition_or_status": "URL_RECORD",
                    "flagged": flagged,
                    "flag_reason": reason,
                    "extra_json": "{}",
                }
            )

    if "moz_bookmarks" in tables and "moz_places" in tables:
        try:
            bm_rows = conn.execute(
                """
                SELECT b.title, p.url, b.dateAdded
                FROM moz_bookmarks b
                JOIN moz_places p ON p.id = b.fk
                WHERE b.type = 1
                LIMIT 1000
                """
            ).fetchall()
            for title, url, date_added in bm_rows:
                flagged, reason = flag_artifact(url or "", title or "")
                artifacts.append(
                    {
                        "browser": "Firefox",
                        "artifact_type": "bookmark",
                        "url": url or "",
                        "domain": extract_domain(url or ""),
                        "title": title or "",
                        "timestamp_utc": prtime_to_iso(date_added),
                        "visit_count": 1,
                        "transition_or_status": "BOOKMARK",
                        "flagged": flagged,
                        "flag_reason": reason,
                        "extra_json": "{}",
                    }
                )
        except sqlite3.Error:
            pass

    return artifacts


def _parse_structured_export(file_path: Path) -> list[dict[str, Any]]:
    """Parse CSV or JSON browser history exports if they contain URL/timestamp fields."""
    suffix = file_path.suffix.lower()
    rows: list[dict[str, Any]] = []

    if suffix == ".json":
        try:
            data = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            for key in ("history", "Browser History", "items", "records", "visits"):
                if key in data and isinstance(data[key], list):
                    data = data[key]
                    break
        if not isinstance(data, list):
            return []
        rows = [r for r in data if isinstance(r, dict)]
    elif suffix == ".csv":
        try:
            with file_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh)
                if not reader.fieldnames:
                    return []
                lower_fields = {f.lower() for f in reader.fieldnames}
                if not (lower_fields & {"url", "uri", "link"}):
                    return []
                for rec in reader:
                    rows.append({k.lower().strip(): v for k, v in rec.items() if k})
        except csv.Error:
            return []
    else:
        return []

    artifacts: list[dict[str, Any]] = []
    for rec in rows[:5000]:
        lower = {str(k).lower().strip(): v for k, v in rec.items()}
        url = str(lower.get("url") or lower.get("uri") or lower.get("link") or "").strip()
        if not url:
            continue
        title = str(lower.get("title") or "").strip()
        ts_raw = (
            lower.get("timestamp_utc")
            or lower.get("timestamp")
            or lower.get("visit_time")
            or lower.get("last_visit_time")
            or lower.get("time_usec")
            or lower.get("date")
        )
        ts = None
        if isinstance(ts_raw, (int, float)) or (isinstance(ts_raw, str) and ts_raw.isdigit()):
            val = int(ts_raw)
            if val > 10**16:
                ts = webkit_to_iso(val)
            elif val > 10**13:
                ts = prtime_to_iso(val)
            elif val > 10**9:
                ts = datetime.fromtimestamp(val, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        else:
            ts = normalize_timestamp(ts_raw)

        browser = str(lower.get("browser") or "CSV/JSON Import")
        atype = str(lower.get("artifact_type") or lower.get("type") or "visit").lower()
        if atype not in {"visit", "download", "bookmark", "search_term"}:
            atype = "visit"
        flagged, reason = flag_artifact(url, title)
        try:
            vc = int(lower.get("visit_count") or 1)
        except (ValueError, TypeError):
            vc = 1
        artifacts.append(
            {
                "browser": browser,
                "artifact_type": atype,
                "url": url,
                "domain": extract_domain(url),
                "title": title,
                "timestamp_utc": ts,
                "visit_count": vc,
                "transition_or_status": str(lower.get("transition") or lower.get("status") or "IMPORT"),
                "flagged": flagged,
                "flag_reason": reason,
                "extra_json": "{}",
            }
        )
    return artifacts


def is_sqlite_file(file_path: Path) -> bool:
    try:
        with file_path.open("rb") as fh:
            return fh.read(16).startswith(b"SQLite format 3\x00")
    except OSError:
        return False


def parse_and_store_browser_artifacts(
    conn: sqlite3.Connection,
    case_id: int,
    evidence_id: int,
    file_path: Path,
) -> dict[str, Any]:
    """Detect browser artefact format, parse read-only, and persist to SQLite."""
    conn.execute("DELETE FROM browser_artifacts WHERE evidence_id = ?", (evidence_id,))

    artifacts: list[dict[str, Any]] = []
    source_format = None

    if is_sqlite_file(file_path):
        # Open read-only URI so the vault evidence file is never modified
        uri = f"file:{file_path.resolve()}?mode=ro&immutable=1"
        try:
            src_conn = sqlite3.connect(uri, uri=True)
            try:
                tables = {r[0] for r in src_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "moz_places" in tables:
                    source_format = "Firefox places.sqlite"
                    artifacts = _parse_firefox_sqlite(src_conn)
                elif "urls" in tables or "downloads" in tables:
                    source_format = "Chromium History SQLite"
                    artifacts = _parse_chromium_sqlite(src_conn)
            finally:
                src_conn.close()
        except sqlite3.Error:
            return {"count": 0, "flagged": 0, "format": None, "artifacts": []}
    elif file_path.suffix.lower() in {".csv", ".json"}:
        artifacts = _parse_structured_export(file_path)
        if artifacts:
            source_format = f"Browser export ({file_path.suffix.lower()})"

    if not artifacts:
        return {"count": 0, "flagged": 0, "format": source_format, "artifacts": []}

    # Apply dynamic SQLite watchlist (falls back to Config.SUSPICIOUS_KEYWORDS if table unavailable)
    try:
        kw_rows = conn.execute("SELECT keyword FROM watchlist_keywords WHERE enabled = 1 ORDER BY keyword ASC").fetchall()
        active_keywords = [r[0].lower() for r in kw_rows]
    except sqlite3.Error:
        active_keywords = [k.lower() for k in Config.SUSPICIOUS_KEYWORDS]

    for a in artifacts:
        haystack = f"{a['url']} {a['title']} {a['extra_json']}".lower()
        matched = [kw for kw in active_keywords if kw in haystack]
        if matched:
            a["flagged"] = 1
            a["flag_reason"] = f"Matched keyword(s): {', '.join(matched[:4])}"
        else:
            a["flagged"] = 0
            a["flag_reason"] = ""

    conn.executemany(
        """
        INSERT INTO browser_artifacts (
            evidence_id, case_id, browser, artifact_type, url, domain, title,
            timestamp_utc, visit_count, transition_or_status, flagged, flag_reason, extra_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                evidence_id,
                case_id,
                a["browser"],
                a["artifact_type"],
                a["url"],
                a["domain"],
                a["title"],
                a["timestamp_utc"],
                a["visit_count"],
                a["transition_or_status"],
                a["flagged"],
                a["flag_reason"],
                a["extra_json"],
            )
            for a in artifacts
        ],
    )

    flagged_count = sum(1 for a in artifacts if a["flagged"])
    return {
        "count": len(artifacts),
        "flagged": flagged_count,
        "format": source_format,
        "domains": len({a["domain"] for a in artifacts if a["domain"]}),
    }
