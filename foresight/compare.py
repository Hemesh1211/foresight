"""Evidence comparison engine for side-by-side forensic triage."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Any


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _human_delta(seconds: float) -> str:
    abs_s = abs(seconds)
    direction = "later" if seconds > 0 else ("earlier" if seconds < 0 else "identical")
    if abs_s == 0:
        return "0 s (identical)"
    if abs_s < 60:
        return f"{int(abs_s)} s ({direction})"
    if abs_s < 3600:
        return f"{abs_s / 60:.1f} min ({direction})"
    if abs_s < 86400:
        return f"{abs_s / 3600:.2f} hr ({direction})"
    return f"{abs_s / 86400:.2f} days ({direction})"


def compare_evidence_items(
    conn: sqlite3.Connection,
    evidence_a_id: int,
    evidence_b_id: int,
) -> dict[str, Any]:
    """Produce a structured forensic diff between two evidence records."""
    sql = """
        SELECT e.*, c.case_number, c.title AS case_title
        FROM evidence e
        JOIN cases c ON c.id = e.case_id
        WHERE e.id = ?
    """
    ev_a = conn.execute(sql, (evidence_a_id,)).fetchone()
    ev_b = conn.execute(sql, (evidence_b_id,)).fetchone()
    if not ev_a or not ev_b:
        raise ValueError("One or both evidence items could not be found.")

    hash_match = ev_a["sha256"].lower() == ev_b["sha256"].lower()
    size_delta = ev_b["file_size"] - ev_a["file_size"]

    # Build metadata dictionaries keyed by (group_name, tag)
    meta_a_rows = conn.execute(
        "SELECT group_name, tag, value FROM metadata_records WHERE evidence_id = ? ORDER BY group_name, tag",
        (evidence_a_id,),
    ).fetchall()
    meta_b_rows = conn.execute(
        "SELECT group_name, tag, value FROM metadata_records WHERE evidence_id = ? ORDER BY group_name, tag",
        (evidence_b_id,),
    ).fetchall()

    map_a = {f"{r['group_name']}:{r['tag']}": r["value"] for r in meta_a_rows}
    map_b = {f"{r['group_name']}:{r['tag']}": r["value"] for r in meta_b_rows}
    all_keys = sorted(set(map_a.keys()) | set(map_b.keys()))

    meta_diff = []
    match_count = diff_count = only_a_count = only_b_count = 0
    for key in all_keys:
        val_a = map_a.get(key)
        val_b = map_b.get(key)
        if val_a is not None and val_b is not None:
            if val_a == val_b:
                status = "match"
                match_count += 1
            else:
                status = "different"
                diff_count += 1
        elif val_a is not None:
            status = "only_a"
            only_a_count += 1
        else:
            status = "only_b"
            only_b_count += 1
        meta_diff.append(
            {
                "key": key,
                "value_a": val_a,
                "value_b": val_b,
                "status": status,
            }
        )

    # Sort differences first so investigators immediately see anomalies
    order = {"different": 0, "only_a": 1, "only_b": 2, "match": 3}
    meta_diff.sort(key=lambda r: (order[r["status"]], r["key"]))

    # Compare earliest/latest timeline timestamps
    def _range(eid: int) -> tuple[str | None, str | None, int]:
        r = conn.execute(
            "SELECT MIN(timestamp_utc), MAX(timestamp_utc), COUNT(*) FROM timeline_events WHERE evidence_id = ?",
            (eid,),
        ).fetchone()
        return r[0], r[1], r[2]

    min_a, max_a, count_a = _range(evidence_a_id)
    min_b, max_b, count_b = _range(evidence_b_id)
    dt_min_a, dt_min_b = _parse_iso(min_a), _parse_iso(min_b)
    dt_max_a, dt_max_b = _parse_iso(max_a), _parse_iso(max_b)

    earliest_delta = _human_delta((dt_min_b - dt_min_a).total_seconds()) if (dt_min_a and dt_min_b) else "N/A"
    latest_delta = _human_delta((dt_max_b - dt_max_a).total_seconds()) if (dt_max_a and dt_max_b) else "N/A"

    # Compare browser domains if both have browser artefacts
    dom_a = {
        r["domain"]
        for r in conn.execute(
            "SELECT DISTINCT domain FROM browser_artifacts WHERE evidence_id = ? AND domain != ''",
            (evidence_a_id,),
        ).fetchall()
    }
    dom_b = {
        r["domain"]
        for r in conn.execute(
            "SELECT DISTINCT domain FROM browser_artifacts WHERE evidence_id = ? AND domain != ''",
            (evidence_b_id,),
        ).fetchall()
    }

    url_a = {
        r["url"]
        for r in conn.execute(
            "SELECT DISTINCT url FROM browser_artifacts WHERE evidence_id = ? AND url != ''",
            (evidence_a_id,),
        ).fetchall()
    }
    url_b = {
        r["url"]
        for r in conn.execute(
            "SELECT DISTINCT url FROM browser_artifacts WHERE evidence_id = ? AND url != ''",
            (evidence_b_id,),
        ).fetchall()
    }

    browser_overlap = None
    if dom_a or dom_b:
        shared_domains = sorted(dom_a & dom_b)
        shared_urls = sorted(url_a & url_b)
        browser_overlap = {
            "has_overlap_data": True,
            "domains_a": len(dom_a),
            "domains_b": len(dom_b),
            "shared_domains": shared_domains,
            "only_a_domains": sorted(dom_a - dom_b)[:30],
            "only_b_domains": sorted(dom_b - dom_a)[:30],
            "shared_urls_count": len(shared_urls),
            "shared_urls": shared_urls[:30],
        }

    return {
        "item_a": dict(ev_a),
        "item_b": dict(ev_b),
        "hash_match": hash_match,
        "sha1_match": ev_a["sha1"] == ev_b["sha1"] and bool(ev_a["sha1"]),
        "md5_match": ev_a["md5"] == ev_b["md5"] and bool(ev_a["md5"]),
        "size_delta": size_delta,
        "same_category": ev_a["category"] == ev_b["category"],
        "same_mime": ev_a["mime_type"] == ev_b["mime_type"],
        "metadata_stats": {
            "total_keys": len(all_keys),
            "matches": match_count,
            "differences": diff_count,
            "only_a": only_a_count,
            "only_b": only_b_count,
        },
        "metadata_diff": meta_diff,
        "timeline_comparison": {
            "a_min": min_a,
            "a_max": max_a,
            "a_count": count_a,
            "b_min": min_b,
            "b_max": max_b,
            "b_count": count_b,
            "earliest_delta": earliest_delta,
            "latest_delta": latest_delta,
        },
        "browser_overlap": browser_overlap,
    }
