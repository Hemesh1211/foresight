"""Tests for SHA-256 hashing, read-only vault, duplicate detection, and append-only custody ledger."""

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from foresight.custody import record_custody_event, verify_custody_chain
from foresight.database import init_db, standalone_db, utc_now_iso
from foresight.evidence_hash import compute_file_hashes, verify_evidence_integrity
from foresight.pipeline import ingest_evidence_file, verify_case_evidence


def _create_case(conn, number="CASE-TEST-001"):
    now = utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO cases (case_number, title, lead_investigator, authorisation_ref, created_at, updated_at)
        VALUES (?, 'Unit Test Case', 'Tester', 'AUTH-TEST', ?, ?)
        """,
        (number, now, now),
    )
    return int(cur.lastrowid)


def test_hashing_readonly_vault_duplicates_and_tamper_detection(tmp_path: Path):
    db_path = tmp_path / "test.db"
    vault_dir = tmp_path / "vault"
    init_db(db_path)

    src = tmp_path / "sample.txt"
    src.write_text("original authorised evidence content", encoding="utf-8")
    expected = compute_file_hashes(src)

    with standalone_db(db_path) as conn:
        case_id = _create_case(conn)
        ing = ingest_evidence_file(conn, vault_dir, case_id, src, acquired_by="Tester")
        assert ing["sha256"] == expected["sha256"]
        assert ing["read_only"] is True
        assert ing["duplicates"] == []

        stored = Path(conn.execute("SELECT stored_path FROM evidence WHERE id = ?", (ing["evidence_id"],)).fetchone()[0])
        mode = stat.S_IMODE(stored.stat().st_mode)
        assert mode == 0o444, f"Expected read-only vault file (0o444), got {oct(mode)}"

        # Duplicate SHA-256 detection on second ingest
        dup_src = tmp_path / "sample_copy.txt"
        dup_src.write_text("original authorised evidence content", encoding="utf-8")
        dup_ing = ingest_evidence_file(conn, vault_dir, case_id, dup_src, acquired_by="Tester")
        assert len(dup_ing["duplicates"]) == 1
        assert dup_ing["duplicates"][0]["evidence_uid"] == ing["evidence_uid"]

        # Verify intact
        res_ok = verify_evidence_integrity(conn, ing["evidence_id"], actor="Tester")
        assert res_ok["status"] == "Verified"

        # Batch verify all
        batch = verify_case_evidence(conn, case_id, actor="Tester")
        assert batch["total"] == 2
        assert batch["verified"] == 2

        # Simulate tampering on disk (unlock first to prove vault was protected)
        os.chmod(stored, 0o644)
        stored.write_text("tampered content!", encoding="utf-8")

        res_bad = verify_evidence_integrity(conn, ing["evidence_id"], actor="Tester")
        assert res_bad["status"] == "Mismatch"
        assert res_bad["computed_sha256"] != res_bad["expected_sha256"]

        # Simulate missing file
        stored.unlink()
        res_miss = verify_evidence_integrity(conn, ing["evidence_id"], actor="Tester")
        assert res_miss["status"] == "Missing"

        # Chain itself must remain valid
        chain = verify_custody_chain(conn, case_id)
        assert chain["valid"] is True


def test_custody_triggers_and_hash_chain_defense_in_depth(tmp_path: Path):
    db_path = tmp_path / "custody.db"
    init_db(db_path)

    with standalone_db(db_path) as conn:
        case_id = _create_case(conn)
        e1 = record_custody_event(conn, case_id, "Alice", "CASE_CREATED", "Opened")
        record_custody_event(conn, case_id, "Bob", "ACQUIRED", "Imaged drive")
        assert verify_custody_chain(conn, case_id)["valid"] is True

        # Database triggers must block direct UPDATE and DELETE
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE chain_of_custody SET details = 'Altered history' WHERE id = ?", (e1["id"],))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM chain_of_custody WHERE id = ?", (e1["id"],))

        # Defense-in-depth: even if triggers are dropped offline, hash-chain detects tampering
        conn.execute("DROP TRIGGER trg_custody_no_update")
        conn.execute("UPDATE chain_of_custody SET details = 'Altered history' WHERE id = ?", (e1["id"],))
        check = verify_custody_chain(conn, case_id)
        assert check["valid"] is False
        assert check["cases"][0]["broken_at_id"] == e1["id"]
