"""
crm_reminders.py - simple reminders on the CRM calendar (2026-12-06, Jamie: "add in more tab called reminders").

A reminder is a note on a day (and an optional time), for example "Order more flyers" or "Call the bank". It
can be about a customer, but doesn't have to be. Reminders show on the calendar and in the Reminders list, and
past-due ones show under "Past due". Done marks it done; "Put away" hides it. Nothing is ever deleted and
nothing is sent.
"""
from __future__ import annotations

import datetime
import re

from crm_db import CRMError, customer_display_name, reading, transaction
from crm_schema import utcnow_iso

STATUSES = ("open", "done", "archived")


def _ensure(conn) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS crm_reminders ("
        " reminder_id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " due_date TEXT NOT NULL, due_time TEXT NOT NULL DEFAULT '', note TEXT NOT NULL,"
        " customer_id TEXT, status TEXT NOT NULL DEFAULT 'open',"
        " created_by TEXT, created_at TEXT, last_edited_by TEXT, last_edited_at TEXT)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_crm_reminders_due ON crm_reminders(status, due_date)")


def _has(conn) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='crm_reminders'").fetchone() is not None


def add(db: str, when: str, note: str, time: str = "", customer_id: str = "", actor: str = "crm") -> dict:
    when, time, note = (when or "").strip()[:10], (time or "").strip(), (note or "").strip()
    try:
        datetime.date.fromisoformat(when)
    except ValueError:
        raise CRMError("Pick a day for the reminder.")
    if not note:
        raise CRMError("Type what to remind you about.")
    if time:
        if not re.fullmatch(r"\d{1,2}:\d{2}", time):
            raise CRMError("Time must look like 14:30.")
        time = time.zfill(5)
    cid = (customer_id or "").strip() or None
    with transaction(db) as conn:
        _ensure(conn)
        if cid and conn.execute("SELECT 1 FROM customers WHERE customer_id = ?", (cid,)).fetchone() is None:
            raise CRMError("That customer was not found.")
        now = utcnow_iso()
        cur = conn.execute("INSERT INTO crm_reminders (due_date, due_time, note, customer_id, status, created_by, "
                           "created_at, last_edited_by, last_edited_at) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?)",
                           (when, time, note[:300], cid, actor, now, actor, now))
        rid = cur.lastrowid
    return {"reminder_id": rid, "message": "Reminder saved."}


def set_status(db: str, reminder_id: int, status: str, actor: str = "crm") -> dict:
    if status not in STATUSES:
        raise CRMError("Unknown reminder status.")
    with transaction(db) as conn:
        _ensure(conn)
        n = conn.execute("UPDATE crm_reminders SET status = ?, last_edited_by = ?, last_edited_at = ? "
                         "WHERE reminder_id = ?", (status, actor, utcnow_iso(), int(reminder_id))).rowcount
    if not n:
        raise CRMError("That reminder was not found.")
    return {"message": {"done": "Marked done.", "open": "Reminder is back on.", "archived": "Reminder put away."}[status]}


def _rows(conn, where: str, args: tuple) -> list:
    out = []
    for r in conn.execute(
            "SELECT r.*, c.first_name, c.last_name, c.company_name FROM crm_reminders r "
            "LEFT JOIN customers c ON c.customer_id = r.customer_id WHERE " + where +
            " ORDER BY r.due_date, CASE WHEN r.due_time = '' THEN '99' ELSE r.due_time END, r.reminder_id", args):
        d = dict(r)
        d["who"] = customer_display_name(r) if r["customer_id"] else ""
        for k in ("first_name", "last_name", "company_name"):
            d.pop(k, None)
        out.append(d)
    return out


def between(db: str, first: str, last: str) -> list:
    """Open and done reminders from first to last (YYYY-MM-DD), plus every open one before first."""
    with reading(db) as conn:
        if not _has(conn):
            return []
        return _rows(conn, "r.status IN ('open','done') AND ((r.due_date >= ? AND r.due_date <= ?) "
                           "OR (r.status = 'open' AND r.due_date < ?))", (first, last, first))


def list_reminders(db: str, show: str = "open") -> dict:
    today = datetime.date.today().isoformat()
    with reading(db) as conn:
        if not _has(conn):
            return {"reminders": [], "past_due": 0, "today": today}
        if show == "done":
            rows = _rows(conn, "r.status = 'done' AND r.due_date >= ?",
                         ((datetime.date.today() - datetime.timedelta(days=60)).isoformat(),))
            rows.reverse()
        else:
            rows = _rows(conn, "r.status = 'open'", ())
    for r in rows:
        r["past_due"] = r["status"] == "open" and r["due_date"] < today
    return {"reminders": rows[:200], "past_due": sum(1 for r in rows if r["past_due"]), "today": today}


# -- crm_app actions --------------------------------------------------------------------------

def a_reminders(db: str, show="open", **_) -> dict:
    return list_reminders(db, str(show or "open"))


def a_reminder_add(db: str, when="", time="", note="", customer_id="", user="", **_) -> dict:
    return add(db, str(when or ""), str(note or ""), str(time or ""), str(customer_id or ""), actor=user or "crm")


def a_reminder_set(db: str, reminder_id=0, status="done", user="", **_) -> dict:
    return set_status(db, int(reminder_id or 0), str(status or ""), actor=user or "crm")


ACTIONS = {"reminders": a_reminders, "reminder_add": a_reminder_add, "reminder_set": a_reminder_set}
