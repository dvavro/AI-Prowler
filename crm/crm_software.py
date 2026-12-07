"""
crm_software.py - AI Prowler CRM, Software sales extras.

For the "Software sales" setup (the AI Prowler team selling AI Prowler, or
any business that sells a subscription): each deal can carry its demo,
trial, go-live and renewal dates. Saving dates makes follow-up reminders
on their own (after a demo, before a trial ends, before a renewal, two
weeks after going live). A won deal gets an onboarding checklist.

Same rules as the rest of the CRM: only crm_ tables are written, nothing is
sent (reminders are to-dos for a person), nothing is deleted (a reminder
whose date is cleared is marked 'skipped').
"""

import datetime
from typing import Optional

from crm_db import CRMError, reading, transaction
from crm_marketing import _day
from crm_schema import utcnow_iso

DATE_FIELDS = ("demo_date", "trial_start", "trial_end", "live_date", "renewal_date")
DATE_LABELS = {"demo_date": "Demo", "trial_start": "Trial starts", "trial_end": "Trial ends",
               "live_date": "Went live", "renewal_date": "Renews"}
TRIAL_DAYS = 14          # trial_end when only trial_start is given
TEXT_FIELDS = ("plan", "seats", "notes")

# kind: (date field, days after (+) or before (-) that date, what to do)
FOLLOW_UPS = {
    "after_demo": ("demo_date", 2, "Check in after the demo: any questions? Offer a free trial."),
    "trial_ending": ("trial_end", -3, "Trial ends soon: ask if they want to keep it and pick a plan."),
    "after_live": ("live_date", 14, "Two weeks live: ask how it's going and offer a quick training call."),
    "renewal": ("renewal_date", -30, "Renewal in a month: make sure they're happy and confirm the plan."),
}
TASK_STATUSES = ("open", "done", "skipped")

ONBOARDING_ITEMS = (
    "Installer done on their computer",
    "Jobs app on their phones",
    "Customers and services entered",
    "First jobs entered",
    "Training call done",
)
ITEM_STATUSES = ("open", "done", "skipped")


def _deal_row(conn, deal_id):
    row = conn.execute("SELECT deal_id, title FROM crm_deals WHERE deal_id = ?", (deal_id,)).fetchone()
    if row is None:
        raise CRMError(f"No deal #{deal_id}.")
    return row


def _plus(day: str, days: int) -> str:
    return (datetime.date.fromisoformat(day) + datetime.timedelta(days=days)).isoformat()


# -- account dates and follow-ups -----------------------------------------------------------

def get_account(db_path: str, deal_id: int) -> dict:
    """A deal's software details: dates, plan, follow-ups and onboarding."""
    with reading(db_path) as conn:
        deal = _deal_row(conn, deal_id)
        row = conn.execute("SELECT * FROM crm_accounts WHERE deal_id = ?", (deal_id,)).fetchone()
        acc = dict(row) if row else {"deal_id": deal_id, **{k: None for k in DATE_FIELDS + TEXT_FIELDS}}
        acc["title"] = deal["title"]
        acc["follow_ups"] = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_account_tasks WHERE deal_id = ? ORDER BY due_date, task_id", (deal_id,))]
        acc["onboarding"] = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_onboarding WHERE deal_id = ? ORDER BY position, item_id", (deal_id,))]
    acc["onboarding_done"] = sum(1 for i in acc["onboarding"] if i["status"] != "open")
    return acc


def save_account(db_path: str, deal_id: int, actor: str = "assistant", **fields) -> dict:
    """Set dates (YYYY-MM-DD or words like 'in 2 weeks'; '' clears one) and
    plan / seats / notes. Fields left out keep their value. Follow-ups are
    made or moved to match the dates."""
    bad = set(fields) - set(DATE_FIELDS) - set(TEXT_FIELDS)
    if bad:
        raise CRMError(f"Cannot set {', '.join(sorted(bad))}. Use: {', '.join(DATE_FIELDS + TEXT_FIELDS)}.")
    clean = {}
    for k, v in fields.items():
        if v is None:
            continue
        clean[k] = _day(v, required=False) if k in DATE_FIELDS else (str(v).strip() or None)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        _deal_row(conn, deal_id)
        row = conn.execute("SELECT * FROM crm_accounts WHERE deal_id = ?", (deal_id,)).fetchone()
        cur = dict(row) if row else {}
        merged = {k: cur.get(k) for k in DATE_FIELDS + TEXT_FIELDS}
        merged.update(clean)
        # An empty trial end / renewal date is filled in (the screens send every date, empty ones as '').
        if merged["trial_start"] and not merged["trial_end"]:
            merged["trial_end"] = _plus(merged["trial_start"], TRIAL_DAYS)
        if merged["live_date"] and not merged["renewal_date"]:
            merged["renewal_date"] = _plus(merged["live_date"], 365)
        if merged["trial_start"] and merged["trial_end"] and merged["trial_end"] < merged["trial_start"]:
            raise CRMError("The trial can't end before it starts.")
        cols = DATE_FIELDS + TEXT_FIELDS
        if row is None:
            conn.execute(f"INSERT INTO crm_accounts (deal_id, {', '.join(cols)}, created_at, last_edited_by, "
                         f"last_edited_at) VALUES (?, {', '.join('?' * len(cols))}, ?, ?, ?)",
                         (deal_id, *[merged[k] for k in cols], now, actor, now))
        else:
            conn.execute(f"UPDATE crm_accounts SET {', '.join(f'{k} = ?' for k in cols)}, last_edited_by = ?, "
                         "last_edited_at = ? WHERE deal_id = ?", (*[merged[k] for k in cols], actor, now, deal_id))
        _sync_tasks(conn, deal_id, merged, actor, now)
    return get_account(db_path, deal_id)


def _sync_tasks(conn, deal_id, dates, actor, now):
    for kind, (field, offset, title) in FOLLOW_UPS.items():
        task = conn.execute("SELECT * FROM crm_account_tasks WHERE deal_id = ? AND kind = ?",
                            (deal_id, kind)).fetchone()
        day = dates.get(field)
        if day:
            due = _plus(day, offset)
            if task is None:
                conn.execute("INSERT INTO crm_account_tasks (deal_id, kind, title, due_date, status, created_at, "
                             "last_edited_by, last_edited_at) VALUES (?,?,?,?, 'open', ?,?,?)",
                             (deal_id, kind, title, due, now, actor, now))
            elif task["due_date"] != due:
                # A new date means a new reminder, even if the old one was done.
                conn.execute("UPDATE crm_account_tasks SET due_date = ?, status = 'open', done_at = NULL, "
                             "done_by = NULL, last_edited_by = ?, last_edited_at = ? WHERE task_id = ?",
                             (due, actor, now, task["task_id"]))
        elif task is not None and task["status"] == "open":
            conn.execute("UPDATE crm_account_tasks SET status = 'skipped', last_edited_by = ?, last_edited_at = ? "
                         "WHERE task_id = ?", (actor, now, task["task_id"]))


def follow_ups_due(db_path: str, today: Optional[datetime.date] = None, days_ahead: int = 0) -> list:
    """Open follow-ups due by today (+ days_ahead), with the deal's name.
    Deals that are lost or put away are left out."""
    limit = ((today or datetime.date.today()) + datetime.timedelta(days=days_ahead)).isoformat()
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT t.*, d.title AS deal_title, d.status AS deal_status FROM crm_account_tasks t "
            "JOIN crm_deals d ON d.deal_id = t.deal_id WHERE t.status = 'open' AND t.due_date <= ? "
            "AND d.status IN ('open','won') ORDER BY t.due_date, t.task_id", (limit,))]


def finish_follow_up(db_path: str, task_id: int, status: str = "done", actor: str = "assistant") -> dict:
    if status not in TASK_STATUSES:
        raise CRMError(f"Status must be one of: {', '.join(TASK_STATUSES)}.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_account_tasks WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            raise CRMError(f"No follow-up #{task_id}.")
        done = status != "open"
        conn.execute("UPDATE crm_account_tasks SET status = ?, done_at = ?, done_by = ?, last_edited_by = ?, "
                     "last_edited_at = ? WHERE task_id = ?",
                     (status, now if done else None, actor if done else None, actor, now, task_id))
        conn.execute("INSERT INTO crm_sales_events (deal_id, kind, summary, user_id, occurred_at) VALUES (?,?,?,?,?)",
                     (row["deal_id"], "note", f"Follow-up {status}: {row['title']}", actor, now))
    with reading(db_path) as conn:
        return dict(conn.execute("SELECT * FROM crm_account_tasks WHERE task_id = ?", (task_id,)).fetchone())


# -- onboarding -----------------------------------------------------------------------------

def start_onboarding(db_path: str, deal_id: int, actor: str = "assistant") -> list:
    """Add the standard onboarding checklist to a deal (only items it doesn't have yet)."""
    now = utcnow_iso()
    with transaction(db_path) as conn:
        _deal_row(conn, deal_id)
        have = {r[0] for r in conn.execute("SELECT title FROM crm_onboarding WHERE deal_id = ?", (deal_id,))}
        pos = conn.execute("SELECT COALESCE(MAX(position), 0) FROM crm_onboarding WHERE deal_id = ?",
                           (deal_id,)).fetchone()[0]
        for title in ONBOARDING_ITEMS:
            if title not in have:
                pos += 1
                conn.execute("INSERT INTO crm_onboarding (deal_id, position, title, status, created_at, "
                             "last_edited_by, last_edited_at) VALUES (?,?,?, 'open', ?,?,?)",
                             (deal_id, pos, title, now, actor, now))
    return get_account(db_path, deal_id)["onboarding"]


def add_onboarding_item(db_path: str, deal_id: int, title: str, actor: str = "assistant") -> list:
    title = (title or "").strip()
    if not title:
        raise CRMError("Say what needs doing.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        _deal_row(conn, deal_id)
        if conn.execute("SELECT 1 FROM crm_onboarding WHERE deal_id = ? AND title = ?", (deal_id, title)).fetchone():
            raise CRMError("That step is already on the list.")
        pos = conn.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM crm_onboarding WHERE deal_id = ?",
                           (deal_id,)).fetchone()[0]
        conn.execute("INSERT INTO crm_onboarding (deal_id, position, title, status, created_at, last_edited_by, "
                     "last_edited_at) VALUES (?,?,?, 'open', ?,?,?)", (deal_id, pos, title, now, actor, now))
    return get_account(db_path, deal_id)["onboarding"]


def mark_onboarding_item(db_path: str, item_id: int, status: str = "done", actor: str = "assistant") -> list:
    if status not in ITEM_STATUSES:
        raise CRMError(f"Status must be one of: {', '.join(ITEM_STATUSES)}.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        row = conn.execute("SELECT deal_id FROM crm_onboarding WHERE item_id = ?", (item_id,)).fetchone()
        if row is None:
            raise CRMError(f"No onboarding step #{item_id}.")
        done = status != "open"
        conn.execute("UPDATE crm_onboarding SET status = ?, done_at = ?, done_by = ?, last_edited_by = ?, "
                     "last_edited_at = ? WHERE item_id = ?",
                     (status, now if done else None, actor if done else None, actor, now, item_id))
    return get_account(db_path, row["deal_id"])["onboarding"]


def onboarding_open(db_path: str) -> list:
    """Won deals whose onboarding isn't finished: [{deal_id, title, done, total}]."""
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT d.deal_id, d.title, SUM(o.status <> 'open') AS done, COUNT(*) AS total FROM crm_onboarding o "
            "JOIN crm_deals d ON d.deal_id = o.deal_id WHERE d.status = 'won' GROUP BY d.deal_id "
            "HAVING SUM(o.status = 'open') > 0 ORDER BY d.won_at")]


def on_deal_won(db_path: str, deal_id: int, actor: str = "assistant") -> None:
    """Called by crm_sales.update_deal when a deal is won: in the Software
    sales setup, start the onboarding checklist and set the go-live date to
    today if it's empty (renewal follows a year later)."""
    import crm_sales
    if crm_sales.get_setup(db_path) != "software":
        return
    start_onboarding(db_path, deal_id, actor=actor)
    acc = get_account(db_path, deal_id)
    if not acc.get("live_date"):
        save_account(db_path, deal_id, actor=actor, live_date=datetime.date.today().isoformat())
