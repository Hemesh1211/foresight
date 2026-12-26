"""Security utilities: persistent secret key, CSRF protection, and HTTP security headers."""

from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

from flask import Flask, abort, jsonify, request, session

CSRF_SESSION_KEY = "_csrf_token"
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def load_or_create_secret_key(data_dir: Path) -> str:
    """Return FORESIGHT_SECRET_KEY or load/generate a persistent 256-bit key in data_dir."""
    env_key = os.environ.get("FORESIGHT_SECRET_KEY", "").strip()
    if env_key:
        return env_key

    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / ".secret_key"
    if key_file.is_file():
        existing = key_file.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            return existing

    generated = secrets.token_hex(32)
    try:
        fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
        return generated
    except FileExistsError:
        existing = key_file.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            return existing
        raise


def generate_csrf_token() -> str:
    """Return the session-bound CSRF token, creating one if absent."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def validate_csrf_token(submitted: str | None) -> bool:
    """Constant-time validation of a submitted CSRF token against the active session."""
    expected = session.get(CSRF_SESSION_KEY)
    if not expected or not submitted:
        return False
    return hmac.compare_digest(str(expected), str(submitted))


def register_security_hooks(app: Flask) -> None:
    """Register Jinja CSRF helper, request CSRF validation, and HTTP security headers."""
    app.jinja_env.globals["csrf_token"] = generate_csrf_token

    @app.before_request
    def _enforce_csrf() -> None:
        if not app.config.get("CSRF_ENABLED", True):
            return
        if request.method not in STATE_CHANGING_METHODS:
            return

        is_api = request.path.startswith("/api/")
        cookie_name = app.config.get("SESSION_COOKIE_NAME", "session")

        # Stateless API clients (no browser session cookie) bypass CSRF;
        # browser-originated cookie requests to /api/* and all HTML form POSTs require a valid token.
        if is_api and cookie_name not in request.cookies:
            return

        submitted = (
            request.headers.get("X-CSRF-Token")
            or request.form.get("csrf_token")
        )
        if not validate_csrf_token(submitted):
            if is_api:
                return jsonify({"error": "Invalid or missing CSRF token."}), 403
            abort(403, description="Invalid or missing CSRF token.")

    @app.after_request
    def _add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data:; "
            "frame-ancestors 'self';",
        )
        return response
