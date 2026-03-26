from __future__ import annotations

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"
UPLOADS_DIR = BASE_DIR / "uploads"
SAMPLE_DATA_DIR = BASE_DIR / "sample_data"

_db_override = os.environ.get("MAILSCOPE_DB_PATH")
DB_PATH = Path(_db_override) if _db_override else (INSTANCE_DIR / "mailscope.sqlite3")

SECRET_KEY = os.environ.get("MAILSCOPE_SECRET_KEY", "dev-secret-change-me")
