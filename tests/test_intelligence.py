"""Tests for Pack B forensic intelligence: anomalies, watchlists, FTS5 search, and PDF vector charts."""

from pathlib import Path

import pytest

from app import create_app
from foresight.anomalies import detect_and_store_anomalies, list_case_anomalies
from foresight.database import init_db, standalone_db, utc_now_iso
from foresight.reports import generate_pdf_report
from foresight.sample_generator import seed_demo_case
from foresight.search import rebuild_search_index, unified_search
from foresight.watchlist import add_keyword, delete_keyword, rescan_all_browser_artifacts, toggle_keyword


def test_anomaly_detector_and_time_reversal(tmp_path: Path):
    db_path = tmp_path / "anom.db"
    vault_dir = tmp_path / "vault"
    sample_dir = tmp_path / "samples"
    reports_dir = tmp_path / "reports"
    init_db(db_path)

    with standalone_db(db_path) as conn:
        res = seed_demo_case(conn, vault_dir, sample_dir)
        case_id = res["case_id"]

        anomalies = list_case_anomalies(conn, case_id)
        codes = {a["rule_code"] for a in anomalies}
        assert "EDITING_SOFTWARE" in codes
        assert "GPS_STRIPPED_WITH_EDITOR" in codes
        assert "EXIF_CREATE_MODIFY_SKEW" in codes
        assert "BROWSER_FLAGGED_CLUSTER" in codes

        # Synthetic TIME_ORDER_REVERSAL test
        now = utc_now_iso()
        ev = conn.execute("SELECT id FROM evidence WHERE original_filename = 'Q4_Vendor_Briefing.pdf'").fetchone()
        conn.execute(
            "INSERT INTO metadata_records (evidence_id, tool, group_name, tag, value, extracted_at) VALUES (?, 'pypdf', 'PDF', 'CreationDate', 'D:20261220120000Z', ?)",
            (ev["id"], now),
        )
        conn.execute(
            "INSERT INTO metadata_records (evidence_id, tool, group_name, tag, value, extracted_at) VALUES (?, 'pypdf', 'PDF', 'ModDate', 'D:20261210120000Z', ?)",
            (ev["id"], now),
        )
        # Replace existing dates so _first picks our reversed pair
        conn.execute("DELETE FROM metadata_records WHERE evidence_id = ? AND tag IN ('CreateDate', 'ModifyDate')", (ev["id"],))
        conn.execute("UPDATE metadata_records SET value = 'D:20261220120000Z' WHERE evidence_id = ? AND tag = 'CreationDate'", (ev["id"],))
        conn.execute("UPDATE metadata_records SET value = 'D:20261210120000Z' WHERE evidence_id = ? AND tag = 'ModDate'", (ev["id"],))
        new_anoms = detect_and_store_anomalies(conn, int(ev["id"]))
        assert any(a["rule_code"] == "TIME_ORDER_REVERSAL" for a in new_anoms)

        # PDF report with embedded vector charts & anomalies section
        pdf_res = generate_pdf_report(conn, reports_dir, case_id, generated_by="PackB Tester")
        assert pdf_res["path"].is_file()
        assert pdf_res["path"].stat().st_size > 6000


def test_dynamic_watchlist_rescan_and_fts5_search(tmp_path: Path):
    db_path = tmp_path / "wl.db"
    vault_dir = tmp_path / "vault"
    sample_dir = tmp_path / "samples"
    init_db(db_path)

    with standalone_db(db_path) as conn:
        seed_demo_case(conn, vault_dir, sample_dir)
        before_flagged = conn.execute("SELECT COUNT(*) FROM browser_artifacts WHERE flagged = 1").fetchone()[0]

        kw = add_keyword(conn, "nvd.nist.gov", category="Custom", severity="medium", notes="Test rule")
        summary = rescan_all_browser_artifacts(conn)
        assert summary["flagged_total"] > before_flagged

        toggle_keyword(conn, kw["id"])
        after_disable = rescan_all_browser_artifacts(conn)
        assert after_disable["flagged_total"] == before_flagged

        delete_keyword(conn, kw["id"])

        # FTS5 BM25 ranked search including anomalies & quoted phrase
        indexed = rebuild_search_index(conn)
        assert indexed > 50

        hits = unified_search(conn, query="exifcleaner")
        assert hits["engine"] == "FTS5 (BM25)"
        assert len(hits["anomalies"]) >= 1
        assert len(hits["metadata"]) >= 1

        phrase_hits = unified_search(conn, query='"exif-remover online"')
        assert phrase_hits["engine"] == "FTS5 (BM25)"
        assert len(phrase_hits["browser"]) >= 1


def test_pack_b_web_and_api_routes(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "DATA_DIR": tmp_path / "data",
            "DB_PATH": tmp_path / "data" / "foresight.db",
            "VAULT_DIR": tmp_path / "data" / "vault",
            "REPORTS_DIR": tmp_path / "data" / "reports",
            "SAMPLE_DIR": tmp_path / "data" / "samples",
            "AUTO_SEED_DEMO": True,
        }
    )
    with app.test_client() as client:
        import re

        wl_page = client.get("/watchlist")
        assert wl_page.status_code == 200
        csrf = re.search(r'<meta name="csrf-token" content="([^"]+)"', wl_page.get_data(as_text=True)).group(1)

        assert client.get("/cases/1").status_code == 200
        assert b"Automated Forensic Anomalies" in client.get("/cases/1").data
        assert b"FTS5 (BM25)" in client.get("/search?q=exifcleaner").data

        # Add keyword & rescan via API (with X-CSRF-Token since session cookie is present)
        r = client.post(
            "/api/watchlist",
            json={"keyword": "python.org", "category": "Custom", "severity": "low"},
            headers={"X-CSRF-Token": csrf},
        )
        assert r.status_code == 201
        rescan = client.post("/api/watchlist/rescan", headers={"X-CSRF-Token": csrf}).get_json()
        assert rescan["records_scanned"] >= 20

        anoms = client.get("/api/cases/1/anomalies").get_json()
        assert len(anoms) >= 3
