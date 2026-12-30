"""
desk_agent_crm_store.py — the CRM agent's own database (CRM spec 9.15), so the CRM agent works whether or not
Service Desk or the Jobs app is on.

    ~/.ai-prowler/agent_database/crm_agent.db
        desk_settings     the CRM agent's settings (agent_crm_*), plus a copy of the shared runner and persona
                          settings (sync_shared)
        agent_queue, agent_proposals, agent_runs   the shared engine's tables (kind 'crm')

Same layout as the Jobs agent's store (desk_agent_store.py). The test runner's throwaway folder
(AIPROWLER_TEST_STATE_DIR) keeps tests away from the real file; tests may also set PATH_OVERRIDE.
"""
from __future__ import annotations

import json
from pathlib import Path

import desk_agent_settings as das
import desk_db
from db_access import get_connection, utcnow_iso

PATH_OVERRIDE = None          # tests: a temp path
FILE = "crm_agent.db"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS desk_settings (
    key            TEXT PRIMARY KEY,
    value          TEXT NOT NULL,
    last_edited_at TEXT NOT NULL,
    last_edited_by TEXT NOT NULL
);
"""
SHARED_KEYS = ("agent_provider", "agent_name", "agent_label", "agent_hours", "agent_monthly_budget_usd", "agent_budget_on",
               "agent_budget_alert_pct", "agent_batch_seconds", "agent_max_items", "agent_reply_signoff")


def path() -> str:
    if PATH_OVERRIDE:
        return str(PATH_OVERRIDE)
    import os
    sandbox = os.environ.get("AIPROWLER_TEST_STATE_DIR")
    if sandbox:
        return str(Path(sandbox) / "agent_database" / FILE)
    return str(Path.home() / ".ai-prowler" / "agent_database" / FILE)


def init(db: str | None = None) -> str:
    db = db or path()
    Path(db).parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(db)
    try:
        conn.executescript(_SCHEMA)
    finally:
        conn.close()
    import desk_agent
    desk_agent.ensure_schema(db)
    return db


def all_settings(db: str | None = None) -> dict:
    """Every setting in the CRM agent database (its own + the shared copy), defaults filled in."""
    return desk_db.get_settings(init(db))


def settings(db: str | None = None) -> dict:
    """The CRM agent's own settings (agent_crm_*), defaults filled in."""
    s = all_settings(db)
    return {k: s[k] for k in das.CRM_KEYS}


def set_setting(key: str, value, *, actor=None, edition: str = "solo", db: str | None = None) -> dict:
    if key not in das.CRM_KEYS:
        raise desk_db.DeskError(f"{key} isn't a CRM agent setting")
    desk_db.set_setting(init(db), key, value, actor=actor, edition=edition)
    return settings(db)


def set_settings(values: dict, *, actor=None, edition: str = "solo", db: str | None = None) -> dict:
    """Several at once, all or nothing."""
    bad = [k for k in values if k not in das.CRM_KEYS]
    if bad:
        raise desk_db.DeskError(f"{bad[0]} isn't a CRM agent setting")
    desk_db.set_settings(init(db), dict(values), actor=actor, edition=edition)
    return settings(db)


def sync_shared(tickets_db: str | None, db: str | None = None) -> dict:
    """Copy the shared runner / persona settings from the Service Desk database (as the Jobs and HR agents do).
    Returns the CRM agent database's full settings."""
    db = init(db)
    if tickets_db and Path(tickets_db).exists():
        try:
            src = desk_db.get_settings(tickets_db)
            conn = get_connection(db)
            try:
                vals = {**{k: src.get(k) for k in SHARED_KEYS},
                        "agent_shared_with": str(Path(tickets_db).resolve())}     # one budget for all agents
                for k in vals:                                                    # only when it changed
                    conn.execute("INSERT INTO desk_settings (key, value, last_edited_at, last_edited_by) VALUES "
                                 "(?, ?, ?, 'sync') ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                                 "last_edited_at = excluded.last_edited_at, last_edited_by = 'sync' "
                                 "WHERE desk_settings.value IS NOT excluded.value",
                                 (k, json.dumps(vals[k]), utcnow_iso()))
            finally:
                conn.close()
        except Exception:  # noqa: BLE001 — best effort; the last good copy stays
            pass
    return desk_db.get_settings(db)


def flow(edition: str | None = None, db: str | None = None, overrides: dict | None = None) -> dict:
    """The CRM diagram for the saved settings, or for unsaved choices (overrides)."""
    s = settings(db)
    if overrides:
        s.update({k: v for k, v in overrides.items() if k in das.CRM_KEYS})
    return das.crm_flow(s, edition)
