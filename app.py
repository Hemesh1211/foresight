"""Foresight — Digital Forensics Workbench entrypoint."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask

from foresight.config import Config
from foresight.database import close_db, init_db, standalone_db
from foresight.evidence_hash import format_bytes
from foresight.routes.api import api_bp
from foresight.routes.web import web_bp
from foresight.sample_generator import seed_demo_case
from foresight.security import load_or_create_secret_key, register_security_hooks
from foresight.timeline import SOURCE_COLORS, SOURCE_LABELS


def create_app(config_overrides: dict[str, Any] | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    # Ensure runtime directories exist
    for key in ("DATA_DIR", "VAULT_DIR", "REPORTS_DIR", "SAMPLE_DIR"):
        Path(app.config[key]).mkdir(parents=True, exist_ok=True)

    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = load_or_create_secret_key(Path(app.config["DATA_DIR"]))

    init_db(app.config["DB_PATH"])
    app.teardown_appcontext(close_db)
    register_security_hooks(app)

    # Register blueprints
    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp)

    # Template helpers & filters
    app.jinja_env.filters["bytes"] = format_bytes
    app.jinja_env.filters["short_hash"] = lambda h: f"{h[:12]}…{h[-8:]}" if h and len(h) > 22 else (h or "—")
    app.jinja_env.globals["source_labels"] = SOURCE_LABELS
    app.jinja_env.globals["source_colors"] = SOURCE_COLORS

    # Auto-seed synthetic authorised demo case on fresh database
    if app.config.get("AUTO_SEED_DEMO", True):
        with standalone_db(app.config["DB_PATH"]) as conn:
            case_count = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            if case_count == 0:
                seed_demo_case(conn, Path(app.config["VAULT_DIR"]), Path(app.config["SAMPLE_DIR"]))

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("FORESIGHT_HOST", "127.0.0.1")
    port = int(os.environ.get("FORESIGHT_PORT", "5000"))
    debug = os.environ.get("FORESIGHT_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
