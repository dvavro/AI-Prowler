"""compliance/scheduler.py - runs the License Research and Change Watch agents on their own (2026-12-09).

A daemon thread inside AI-Prowler's process wakes every hour and, at most once a
day each, works the research list (agents:research_per_day places) and re-reads
due pages (agents:watch_per_day). Both only spend AI when the agents' API key is
saved and the shared monthly budget has room. Owner settings agents:research /
agents:watch = off stop them; COMPLIANCE_AGENTS=off stops the thread.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import threading

from compliance import research, schema, service, watch

log = logging.getLogger("compliance.scheduler")
_thread = None
_stop = threading.Event()
EXTRA_JOBS: dict = {}       # name -> fn(db_path): other once-a-day agents (the CRM's Bid Scout registers here)


def register_daily(name: str, fn) -> None:
    EXTRA_JOBS[name] = fn


def _last(conn, key):
    r = conn.execute("SELECT value FROM compliance_meta WHERE key=?", ("last_run:" + key,)).fetchone()
    return r[0] if r else ""


def _mark(conn, key, day):
    conn.execute("INSERT INTO compliance_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET"
                 " value=excluded.value", ("last_run:" + key, day))


def run_due(db_path: str | None = None, now: dt.datetime | None = None) -> dict:
    """One pass: each agent runs if it is on and hasn't run today. Returns what ran."""
    day = (now or dt.datetime.now()).date().isoformat()
    out = {}
    conn = service.open_db(db_path)
    try:
        if schema.get_setting(conn, "agents:research") == "on" and _last(conn, "research") != day:
            _mark(conn, "research", day)
            out["research"] = research.run(conn, int(schema.get_setting(conn, "agents:research_per_day") or 5))
        if schema.get_setting(conn, "agents:watch") == "on" and _last(conn, "watch") != day:
            _mark(conn, "watch", day)
            out["watch"] = watch.run(conn, int(schema.get_setting(conn, "agents:watch_per_day") or 40), now=None)
        extra = []
        for name, fn in list(EXTRA_JOBS.items()):
            if _last(conn, name) != day:
                _mark(conn, name, day)
                extra.append((name, fn))
    finally:
        conn.close()
    for name, fn in extra:
        try:
            out[name] = fn(db_path or schema.default_db_path())
        except Exception as e:  # noqa: BLE001 - one agent failing never stops the others
            log.exception("daily job %s failed", name)
            out[name] = {"error": str(e)}
    return out


def disabled() -> bool:
    return (os.environ.get("COMPLIANCE_AGENTS", "on").strip().lower() in ("off", "0", "false", "no")
            or bool(os.environ.get("PYTEST_CURRENT_TEST")))


def _loop(poll_seconds: float) -> None:
    while not _stop.wait(poll_seconds):
        try:
            run_due()
        except Exception:  # noqa: BLE001
            log.exception("compliance agents: run failed")


def start_background(poll_seconds: float = 3600) -> bool:
    global _thread
    if disabled():
        return False
    if _thread and _thread.is_alive():
        return True
    _stop.clear()
    _thread = threading.Thread(target=_loop, args=(poll_seconds,), name="compliance-agents", daemon=True)
    _thread.start()
    return True


def stop_background(timeout: float = 5) -> None:
    global _thread
    _stop.set()
    if _thread:
        _thread.join(timeout)
    _thread = None


def is_running() -> bool:
    return bool(_thread and _thread.is_alive())
