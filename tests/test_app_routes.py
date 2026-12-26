"""Integration tests for Foresight Flask web routes, Pack A features, and JSON API."""

import io
from pathlib import Path

import pytest

from app import create_app
from foresight.exports import _safe_cell


@pytest.fixture()
def client(tmp_path: Path):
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
    with app.test_client() as c:
        yield c


def test_core_pages_render_and_conditional_plotly(client):
    chart_pages = ["/", "/cases/1?tab=browser", "/cases/1?tab=timeline", "/timeline", "/cases/1/report"]
    light_pages = ["/cases", "/cases/1", "/cases/1?tab=evidence", "/cases/1?tab=metadata", "/cases/1?tab=notes", "/cases/1?tab=custody", "/cases/1?tab=reports", "/evidence/1", "/compare", "/search?q=cedar", "/custody"]

    for path in chart_pages:
        resp = client.get(path)
        assert resp.status_code == 200, f"GET {path} returned {resp.status_code}"
        assert b"plotly.min.js" in resp.data, f"Expected plotly.min.js on {path}"

    for path in light_pages:
        resp = client.get(path)
        assert resp.status_code == 200, f"GET {path} returned {resp.status_code}"
        assert b"plotly.min.js" not in resp.data, f"Did NOT expect 4.5MB plotly.min.js on {path}"


def test_api_multifile_batch_and_csv_exports(client):
    health = client.get("/api/health").get_json()
    assert health["status"] == "ok"
    assert health["cases"] >= 1
    assert health["evidence"] >= 8

    import re

    page_html = client.get("/cases/1?tab=evidence").get_data(as_text=True)
    csrf = re.search(r'<meta name="csrf-token" content="([^"]+)"', page_html).group(1)

    # Multi-file upload including a duplicate pair
    payload = {
        "csrf_token": csrf,
        "files": [
            (io.BytesIO(b"2026-12-20T10:00:00Z TEST alpha 192.0.2.1\n"), "batch_a.log"),
            (io.BytesIO(b"2026-12-20T10:00:00Z TEST alpha 192.0.2.1\n"), "batch_dup.log"),
        ],
        "acquired_by": "Integration Test",
        "acquisition_source": "Pytest Batch",
    }
    resp = client.post("/cases/1/evidence/upload", data=payload, content_type="multipart/form-data", follow_redirects=True)
    assert resp.status_code == 200
    assert b"batch_a.log" in resp.data
    assert b"batch_dup.log" in resp.data
    assert b"Duplicate SHA-256" in resp.data

    # Batch verify-all & analyse-all via API (with X-CSRF-Token since session cookie is present)
    v_res = client.post("/api/cases/1/verify-all", headers={"X-CSRF-Token": csrf}).get_json()
    assert v_res["total"] == 10
    assert v_res["verified"] == 10
    a_res = client.post("/api/cases/1/analyse-all", headers={"X-CSRF-Token": csrf}).get_json()
    assert a_res["total"] == 10
    assert a_res["complete"] == 10

    # Batch verify-all via web route
    web_v = client.post("/cases/1/evidence/verify-all", data={"csrf_token": csrf}, follow_redirects=True)
    assert web_v.status_code == 200
    assert b"10/10 verified" in web_v.data

    # CSV exports + formula neutralization check
    assert _safe_cell("=SUM(A1:A2)") == "'=SUM(A1:A2)"
    for csv_path in [
        "/cases/1/export/timeline.csv",
        "/cases/1/export/browser.csv",
        "/cases/1/export/metadata.csv",
        "/evidence/1/export/metadata.csv",
        "/timeline/export.csv",
    ]:
        r = client.get(csv_path)
        assert r.status_code == 200, f"GET {csv_path} returned {r.status_code}"
        assert r.mimetype == "text/csv"
        assert r.data.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM

    # PDF & JSON report download
    pdf_resp = client.get("/cases/1/report/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF-")

    json_resp = client.get("/cases/1/report/json")
    assert json_resp.status_code == 200
    assert json_resp.mimetype == "application/json"

    # Custody still valid after all mutations
    assert client.get("/api/custody/verify").get_json()["valid"] is True
