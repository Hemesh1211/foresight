"""Append-only, hash-chained Chain of Custody ledger for Foresight."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .database import utc_now_iso

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_entry_hash: str,
    case_id: int,
    evidence_id: int | None,
    actor: str,
    action: str,
    location: str,
    details: str,
    evidence_sha256: str,
    timestamp_utc: str,
) -> str:
    payload = {
        "prev_entry_hash": prev_entry_hash,
        "case_id": case_id,
        "evidence_id": evidence_id,
        "actor": actor,
        "action": action,
        "location": location,
        "details": details,
        "evidence_sha256": evidence_sha256,
        "timestamp_utc": timestamp_utc,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def record_custody_event(
    conn: sqlite3.Connection,
    case_id: int,
    actor: str,
    action: str,
    details: str = "",
    evidence_id: int | None = None,
    location: str = "Foresight Vault",
    evidence_sha256: str = "",
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident hash-chained custody record for a case."""
    ts = timestamp_utc or utc_now_iso()
    last_row = conn.execute(
        "SELECT entry_hash FROM chain_of_custody WHERE case_id = ? ORDER BY id DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    prev_hash = last_row["entry_hash"] if last_row else GENESIS_HASH

    entry_hash = _compute_entry_hash(
        prev_entry_hash=prev_hash,
        case_id=case_id,
        evidence_id=evidence_id,
        actor=actor,
        action=action,
        location=location,
        details=details,
        evidence_sha256=evidence_sha256,
        timestamp_utc=ts,
    )

    cur = conn.execute(
        """
        INSERT INTO chain_of_custody (
            case_id, evidence_id, actor, action, location, details,
            evidence_sha256, timestamp_utc, prev_entry_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (case_id, evidence_id, actor, action, location, details, evidence_sha256, ts, prev_hash, entry_hash),
    )

    return {
        "id": cur.lastrowid,
        "case_id": case_id,
        "evidence_id": evidence_id,
        "actor": actor,
        "action": action,
        "location": location,
        "details": details,
        "evidence_sha256": evidence_sha256,
        "timestamp_utc": ts,
        "prev_entry_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_custody_chain(conn: sqlite3.Connection, case_id: int | None = None) -> dict[str, Any]:
    """Verify hash-chain integrity for one case or all cases."""
    if case_id is not None:
        case_ids = [case_id]
    else:
        case_ids = [r["id"] for r in conn.execute("SELECT id FROM cases ORDER BY id").fetchall()]

    results = []
    all_valid = True
    total_entries = 0

    for cid in case_ids:
        rows = conn.execute(
            "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC",
            (cid,),
        ).fetchall()
        expected_prev = GENESIS_HASH
        broken_at = None
        reason = None

        for row in rows:
            total_entries += 1
            if row["prev_entry_hash"] != expected_prev:
                broken_at = row["id"]
                reason = "Previous hash pointer mismatch"
                all_valid = False
                break
            recomputed = _compute_entry_hash(
                prev_entry_hash=row["prev_entry_hash"],
                case_id=row["case_id"],
                evidence_id=row["evidence_id"],
                actor=row["actor"],
                action=row["action"],
                location=row["location"],
                details=row["details"],
                evidence_sha256=row["evidence_sha256"],
                timestamp_utc=row["timestamp_utc"],
            )
            if recomputed != row["entry_hash"]:
                broken_at = row["id"]
                reason = "Entry hash mismatch (record modified)"
                all_valid = False
                break
            expected_prev = row["entry_hash"]

        results.append(
            {
                "case_id": cid,
                "entries": len(rows),
                "valid": broken_at is None,
                "head_hash": expected_prev if rows else GENESIS_HASH,
                "broken_at_id": broken_at,
                "reason": reason,
            }
        )

    return {
        "valid": all_valid,
        "total_entries": total_entries,
        "cases": results,
        "verified_at": utc_now_iso(),
    }
