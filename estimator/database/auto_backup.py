"""The Estimator's automatic backups (2026-12-26): one copy of estimator.db a day, week or month, made while AI-Prowler runs.

On and daily unless it's changed on the 🏗 Estimator tab (💾 Data and backups). The Director's background thread calls run()
every minute; it does nothing until a copy is due. Automatic copies end in "-auto.db" and only those are thinned out here:
one a day for 14 days, one a week for 8 weeks, one a month for 12 months. Copies someone made themselves are never touched.
The settings are in backup_settings.json beside estimator.db, so the tab and the web app read the same ones.
"""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

from estimator import config
from estimator.database import backup

log = logging.getLogger(__name__)
SETTINGS_FILE = "backup_settings.json"
KEEP_DAILY, KEEP_WEEKLY, KEEP_MONTHLY = 14, 8, 12
RETRY_AFTER = timedelta(hours=1)
PERIODS = {"daily": lambda t: t.date(), "weekly": lambda t: t.isocalendar()[:2], "monthly": lambda t: (t.year, t.month)}
_NAME = re.compile(r"^estimator_(\d{8}_\d{6})_\d+-auto\.db$")


def settings() -> dict:
    out = {"enabled": True, "frequency": "daily", "last_try": "", "problem": ""}
    try:
        saved = json.loads((config.data_dir() / SETTINGS_FILE).read_text(encoding="utf-8"))
        out.update({k: saved[k] for k in out if k in saved})
    except (OSError, ValueError, TypeError):
        pass
    if out["frequency"] not in PERIODS:
        out["frequency"] = "daily"
    return out


def save(**changes) -> dict:
    out = {**settings(), **changes}
    if out["frequency"] not in PERIODS:
        raise ValueError("frequency must be daily, weekly or monthly")
    path = config.data_dir() / SETTINGS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(out, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return out


def made() -> list[tuple[datetime, Path]]:
    """The automatic copies, newest first."""
    out = []
    for p in backup.list_backups():
        m = _NAME.match(p.name)
        if m:
            try:
                out.append((datetime.strptime(m.group(1), "%Y%m%d_%H%M%S"), p))
            except ValueError:
                continue
    return sorted(out, reverse=True)


def due(now: datetime | None = None) -> bool:
    now, s = now or datetime.now(), settings()
    if not s["enabled"] or not config.db_path().exists():
        return False
    if s["problem"] and s["last_try"]:                   # it failed: tried again an hour later, not every minute
        try:
            if timedelta(0) <= now - datetime.fromisoformat(s["last_try"]) < RETRY_AFTER:
                return False
        except ValueError:
            pass
    done, period = made(), PERIODS[s["frequency"]]
    return not done or period(done[0][0]) != period(now)


def prune() -> list[Path]:
    """Delete the automatic copies that no rule keeps. The newest always stays."""
    items = made()
    keep = {items[0][1]} if items else set()
    for limit, period in ((KEEP_DAILY, PERIODS["daily"]), (KEEP_WEEKLY, PERIODS["weekly"]), (KEEP_MONTHLY, PERIODS["monthly"])):
        newest = {}
        for at, path in items:
            newest.setdefault(period(at), path)
        keep.update(list(newest.values())[:limit])
    gone = [p for _at, p in items if p not in keep]
    for p in gone:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            log.warning("couldn't delete the old Estimator backup %s", p.name)
    return gone


def run(now: datetime | None = None) -> bool | None:
    """Make a copy when one is due. True = made, None = not due, False = it didn't work. Never raises."""
    if os.environ.get("PYTEST_CURRENT_TEST") and not os.environ.get("ESTIMATOR_DATA_DIR"):
        return None                                      # a test never copies the real estimates
    try:
        now = now or datetime.now()
        if not due(now):
            return None
        try:
            path = backup.backup_database(suffix=backup.AUTO, now=now)
        except Exception as exc:  # noqa: BLE001 - said on the tab, tried again in an hour
            log.warning("Estimator automatic backup failed: %s", exc)
            save(last_try=now.isoformat(timespec="seconds"), problem=str(exc)[:200] or type(exc).__name__)
            return False
        if settings()["problem"]:
            save(problem="", last_try="")
        prune()
        log.info("Estimator automatic backup made: %s", path.name)
        return True
    except Exception:  # noqa: BLE001
        log.exception("Estimator automatic backup")
        return False


def status_line() -> str:
    """One line for the tab and the web app: when the last one was made, how many are kept."""
    s, items = settings(), made()
    last = f"Last automatic backup: {items[0][0]:%a %b %d, %I:%M %p}. {len(items)} kept." if items else ""
    if not s["enabled"]:
        return "Automatic backups are off." + (" " + last if last else "")
    if s["problem"]:
        return f"⚠️ The last automatic backup didn't work. It is tried again every hour. {s['problem']}"
    return last or "No automatic backup yet. The first is made within a few minutes, while AI-Prowler is open."
