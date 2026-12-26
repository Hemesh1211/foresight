"""Tests for MetaTrace, BrowserTrace, timeline, comparison, and report generation."""

from pathlib import Path

from foresight.compare import compare_evidence_items
from foresight.database import init_db, standalone_db
from foresight.meta_trace import extract_gps_summary
from foresight.reports import generate_json_report, generate_pdf_report
from foresight.sample_generator import seed_demo_case
from foresight.search import unified_search
from foresight.timeline import build_browser_charts, build_timeline_charts, load_timeline_dataframe


def test_demo_case_end_to_end_analysis(tmp_path: Path):
    db_path = tmp_path / "demo.db"
    vault_dir = tmp_path / "vault"
    sample_dir = tmp_path / "samples"
    reports_dir = tmp_path / "reports"
    init_db(db_path)

    with standalone_db(db_path) as conn:
        res = seed_demo_case(conn, vault_dir, sample_dir)
        assert res["created"] is True
        assert res["evidence_count"] == 8
        case_id = res["case_id"]

        # Verify GPS extracted from whiteboard_original.jpg
        orig_ev = conn.execute(
            "SELECT id FROM evidence WHERE original_filename = 'whiteboard_original.jpg'"
        ).fetchone()
        edit_ev = conn.execute(
            "SELECT id FROM evidence WHERE original_filename = 'whiteboard_edited.jpg'"
        ).fetchone()
        m_rows = conn.execute("SELECT tag, value FROM metadata_records WHERE evidence_id = ?", (orig_ev["id"],)).fetchall()
        gps = extract_gps_summary(m_rows)
        assert gps is not None
        assert abs(gps["lat"] - 12.9716) < 0.01
        assert abs(gps["lon"] - 77.5946) < 0.01

        # Compare original vs edited photo
        diff = compare_evidence_items(conn, orig_ev["id"], edit_ev["id"])
        assert diff["hash_match"] is False
        assert diff["metadata_stats"]["differences"] >= 1

        # Compare Chrome vs Firefox browser DBs for domain overlap
        chrome_ev = conn.execute("SELECT id FROM evidence WHERE original_filename = 'Chrome_History.sqlite'").fetchone()
        ff_ev = conn.execute("SELECT id FROM evidence WHERE original_filename = 'Firefox_places.sqlite'").fetchone()
        b_diff = compare_evidence_items(conn, chrome_ev["id"], ff_ev["id"])
        assert b_diff["browser_overlap"] is not None
        assert "github.com" in b_diff["browser_overlap"]["shared_domains"]

        # Timeline DataFrame & Plotly specs
        df = load_timeline_dataframe(conn, case_id=case_id)
        assert len(df) >= 20
        tl_charts = build_timeline_charts(df)
        assert tl_charts["scatter"] is not None
        assert tl_charts["summary"]["high_severity"] >= 2

        # Browser charts
        b_charts = build_browser_charts(conn, case_id=case_id)
        assert b_charts["domains"] is not None
        assert b_charts["stats"]["flagged"] >= 3

        # Search
        s = unified_search(conn, query="exif-remover")
        assert len(s["browser"]) >= 1

        # PDF & JSON report generation
        pdf_res = generate_pdf_report(conn, reports_dir, case_id, generated_by="QA Examiner")
        assert pdf_res["path"].is_file()
        assert pdf_res["path"].stat().st_size > 2000

        json_res = generate_json_report(conn, reports_dir, case_id, generated_by="QA Examiner")
        assert json_res["path"].is_file()
        assert json_res["data"]["stats"]["evidence_count"] == 8
