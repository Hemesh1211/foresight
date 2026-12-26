"""Configuration constants and paths for Foresight."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _default_data_dir() -> Path:
    env_dir = os.environ.get("FORESIGHT_DATA_DIR")
    if env_dir:
        return Path(env_dir).resolve()
    return BASE_DIR / "data"


class Config:
    SECRET_KEY = os.environ.get("FORESIGHT_SECRET_KEY") or None
    CSRF_ENABLED = os.environ.get("FORESIGHT_CSRF_ENABLED", "1") == "1"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = int(os.environ.get("FORESIGHT_MAX_UPLOAD_MB", "100")) * 1024 * 1024
    DATA_DIR = _default_data_dir()
    DB_PATH = DATA_DIR / "foresight.db"
    VAULT_DIR = DATA_DIR / "vault"
    REPORTS_DIR = DATA_DIR / "reports"
    SAMPLE_DIR = DATA_DIR / "samples"
    EXIFTOOL_PATH = os.environ.get("EXIFTOOL_PATH") or shutil.which("exiftool") or "exiftool"
    AUTO_SEED_DEMO = os.environ.get("FORESIGHT_AUTO_SEED", "1") == "1"

    SUSPICIOUS_KEYWORDS = (
        "exfiltrat",
        "temp-mail",
        "guerrillamail",
        "proton.me/drive",
        "anonfiles",
        "gofile.io",
        "mega.nz",
        "pastebin",
        "transfer.sh",
        "wetransfer",
        "dropbox.com/transfer",
        "usb-wipe",
        "sdelete",
        "bleachbit",
        "exif-remover",
        "metadata-cleaner",
        "torproject",
        "tails.net",
        "shred",
        "confidential",
        "payroll",
        "credentials",
        "token",
        "dump",
    )

    CATEGORY_EXTENSIONS = {
        "image": {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".gif", ".heic", ".bmp", ".dng"},
        "document": {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".odt", ".rtf"},
        "browser_db": {".sqlite", ".sqlite3", ".db", ".history"},
        "archive": {".zip", ".tar", ".gz", ".tgz", ".7z"},
        "log_text": {".txt", ".log", ".csv", ".json", ".xml", ".md", ".yaml", ".yml", ".ini", ".cfg"},
        "media": {".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".m4a", ".flac"},
    }
