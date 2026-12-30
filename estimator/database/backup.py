"""Backup and restore for estimator.db.

Uses SQLite's online backup API, so a backup is consistent even while the web
app or agents are writing. Backups land in <data folder>/backups as
estimator_YYYYMMDD_HHMMSS_micros.db. The automatic ones (auto_backup.py) end in
"-auto.db" and are thinned out there; prune_backups() here never counts them.
"""
from __future__ import annotations

import shutil
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from estimator import config

BACKUP_PREFIX = "estimator_"
DEFAULT_KEEP = 30
AUTO = "-auto"


def backup_database(src: str | Path | None = None, dest_dir: str | Path | None = None, suffix: str = "",
                    now: datetime | None = None) -> Path:
    src = Path(src) if src else config.db_path()
    dest_dir = Path(dest_dir) if dest_dir else config.backups_dir()
    if not src.exists():
        raise FileNotFoundError(f"database not found: {src}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    stamp = (now or datetime.now()).strftime("%Y%m%d_%H%M%S_%f")
    dest = dest_dir / f"{BACKUP_PREFIX}{stamp}{suffix}.db"
    try:
        with closing(sqlite3.connect(str(src))) as s, closing(sqlite3.connect(str(dest))) as d:
            s.backup(d)
    except Exception:                    # a full disk: no half copy is left behind
        dest.unlink(missing_ok=True)
        raise
    if not integrity_ok(dest):
        dest.unlink(missing_ok=True)
        raise RuntimeError("backup failed integrity check")
    return dest


def list_backups(dest_dir: str | Path | None = None) -> list[Path]:
    dest_dir = Path(dest_dir) if dest_dir else config.backups_dir()
    if not dest_dir.exists():
        return []
    return sorted(dest_dir.glob(f"{BACKUP_PREFIX}*.db"))


def prune_backups(keep: int = DEFAULT_KEEP, dest_dir: str | Path | None = None) -> list[Path]:
    """Delete the oldest backups people made beyond `keep` (never an automatic one). Returns the files removed."""
    if keep < 1:
        raise ValueError("keep must be at least 1")
    files = [f for f in list_backups(dest_dir) if not f.stem.endswith(AUTO)]
    removed = files[:-keep] if len(files) > keep else []
    for f in removed:
        f.unlink(missing_ok=True)
    return removed


def integrity_ok(path: str | Path) -> bool:
    try:
        with closing(sqlite3.connect(str(path))) as c:
            return c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    except sqlite3.DatabaseError:
        return False


def restore_database(backup: str | Path, target: str | Path | None = None) -> Path:
    """Restore a backup over the database. The current file is kept as <name>.before_restore."""
    backup, target = Path(backup), Path(target) if target else config.db_path()
    if not integrity_ok(backup):
        raise RuntimeError(f"backup is damaged and was not restored: {backup}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        before = target.with_suffix(target.suffix + ".before_restore")
        before.unlink(missing_ok=True)
        try:                             # SQLite's own copy: what is still in the -wal file is in it too
            with closing(sqlite3.connect(str(target))) as t, closing(sqlite3.connect(str(before))) as b:
                t.backup(b)
        except sqlite3.DatabaseError:    # the current file is damaged: keep it as it is and start clean
            shutil.copy2(target, before)
            for f in (target, target.with_name(target.name + "-wal"), target.with_name(target.name + "-shm")):
                f.unlink(missing_ok=True)
    with closing(sqlite3.connect(str(backup))) as s, closing(sqlite3.connect(str(target))) as d:
        s.backup(d)
    return target
