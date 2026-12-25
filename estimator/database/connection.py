"""SQLite connection helpers for estimator.db."""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from estimator import config


def connect(path: str | Path) -> sqlite3.Connection:
    """Open a connection with the Estimator's standard settings."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)  # autocommit; we manage transactions
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    _use_wal(conn)
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def _use_wal(conn: sqlite3.Connection, wait_s: float = 30.0) -> None:
    """Readers don't block the writer (Server mode). The file keeps the setting, so it's only changed once. SQLite doesn't wait
    for this change: when several opened a new database at the same moment, some got "database is locked" (2026-12-24)."""
    until = time.monotonic() + wait_s
    while True:
        try:
            if conn.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
                conn.execute("PRAGMA journal_mode = WAL")
            return
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) and "busy" not in str(e) or time.monotonic() > until:
                raise
            time.sleep(0.02)


def open_database(path: str | Path | None = None) -> sqlite3.Connection:
    """Open estimator.db (default location from config), creating folders and applying migrations."""
    from estimator.database.migrations import migrate

    if path is None:
        config.ensure_data_dirs()
        path = config.db_path()
    conn = connect(path)
    migrate(conn)
    return conn
