"""Tests for Pack C security hardening: persistent SECRET_KEY, CSRF, and HTTP headers."""

import re
import stat
from pathlib import Path

from app import create_app


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m is not None, "Expected csrf-token meta tag in page"
    return m.group(1)


def _make_app(tmp_path: Path):
    return create_app(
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


def test_persistent_secret_key_generation(tmp_path: Path):
    app1 = _make_app(tmp_path)
    key_file = tmp_path / "data" / ".secret_key"
    assert key_file.is_file()
    assert len(app1.config["SECRET_KEY"]) == 64
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    # Second instance reuses the persisted key
    app2 = _make_app(tmp_path)
    assert app2.config["SECRET_KEY"] == app1.config["SECRET_KEY"]


def test_csrf_protection_and_security_headers(tmp_path: Path):
    app = _make_app(tmp_path)
    with app.test_client() as client:
        page = client.get("/cases/1?tab=evidence")
        assert page.status_code == 200
        assert page.headers["X-Content-Type-Options"] == "nosniff"
        assert page.headers["X-Frame-Options"] == "SAMEORIGIN"
        assert page.headers["Referrer-Policy"] == "same-origin"
        assert "Content-Security-Policy" in page.headers
        assert "Permissions-Policy" in page.headers

        token = _extract_csrf(page.get_data(as_text=True))

        # Missing CSRF token on HTML form POST -> 403
        bad = client.post("/cases/1/evidence/verify-all")
        assert bad.status_code == 403

        # Wrong CSRF token -> 403
        wrong = client.post("/cases/1/evidence/verify-all", data={"csrf_token": "bogus"})
        assert wrong.status_code == 403

        # Valid CSRF token -> succeeds
        ok = client.post("/cases/1/evidence/verify-all", data={"csrf_token": token}, follow_redirects=True)
        assert ok.status_code == 200
        assert b"8/8 verified" in ok.data

        # Cookie-authenticated browser API POST without X-CSRF-Token -> 403
        api_bad = client.post("/api/notes/1/toggle-report")
        assert api_bad.status_code == 403

        # With valid X-CSRF-Token header -> 200
        api_ok = client.post("/api/notes/1/toggle-report", headers={"X-CSRF-Token": token})
        assert api_ok.status_code == 200
