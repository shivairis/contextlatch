"""Shared backend utilities - avoids circular imports between main.py and api_v2.py."""

import os
from pathlib import Path

from backend.storage import connect_postgres, connect_sqlite, database_engine, database_error_types

ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", ROOT / "instance"))
DB_PATH = Path(os.environ.get("CONTEXTLATCH_DATABASE", INSTANCE / "contextlatch.sqlite3"))
DATABASE_URL = os.environ.get("CONTEXTLATCH_DATABASE_URL", "").strip()
AGENT_DATABASE_URL = os.environ.get("CONTEXTLATCH_AGENT_DATABASE_URL", "").strip()
DATABASE_ENGINE = database_engine(DATABASE_URL)
DATABASE_ERRORS = database_error_types(DATABASE_URL) + (RuntimeError,)


def _connect():
    if DATABASE_URL:
        return connect_postgres(DATABASE_URL)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return connect_sqlite(DB_PATH)