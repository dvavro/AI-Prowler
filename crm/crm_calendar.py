"""
crm_calendar.py - the CRM's Calendar and the Sales pipeline board (2026-12-06, Jamie).

Calendar: everything with a date, by day - meetings and calls (follow-ups), demos, a deal's next step, trial
and renewal reminders, and booked jobs from AI Prowler's Jobs app (read only). Each item opens the customer or
the sale it belongs to, and can be saved to the person's own calendar as an .ics file ("Add to my calendar").
Meetings are added as follow-ups (customers) or as a deal's next step (sales), so they also show in Today and
Sales. Nothing is sent and nothing is deleted.

Board: the open sales by step, plus a "Won" and a "Lost" drop zone; moving a card is crm_sales.update_deal.
"""
from __future__ import annotations

import datetime
import re

import crm_sales
from crm_db import CRMError, customer_display_name, reading

KIND_LABELS = {"meeting": "Meeting", "call_back": "Call back", "send_quote": "Send quote", "check_in": "Check in",
               "demo": "Demo", "next_step": "Next step", "trial_ending": "Trial ends", "renewal": "Renewal",
               "after_demo": "After demo", "after_live": "Check in", "job": "Job", "reminder": "Reminder",
               "campaign": "Group message", "plan_step": "Marketing step"}
MAX_DAYS = 62


def _local(iso: str):
    """(YYYY-MM-DD, HH:MM or '') in this PC's time zone, from a stored date or UTC time."""
    s = str(iso or "").strip()
    if not s:
        return "", ""
    if len(s) <= 10:
        return s[:10], ""
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return s[:10], ""
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    t = dt.strftime("%H:%M")
    return dt.date().isoformat(), ("" if t in ("23:59", "00:00") else t)


# -- holidays (US, worked out here: nothing is looked up online) -------------------------------

def _nth(year, month, weekday, n):
    """The nth weekday (Mon=0) of a month; n=-1 is the last one."""
    if n > 0:
        d = datetime.date(year, month, 1)
        d += datetime.timedelta(days=(weekday - d.weekday()) % 7)
        return d + datetime.timedelta(weeks=n - 1)
    nxt = datetime.date(year + (month == 12), month % 12 + 1, 1)
    d = nxt - datetime.timedelta(days=1)
    return d - datetime.timedelta(days=(d.weekday() - weekday) % 7)


def _easter(year):
    a, b, c = year % 19, year // 100, year % 100
    d, e = b // 4, b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = c // 4, c % 4
    l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451
    month = (h + l - 7 * m + 114) // 31
    return datetime.date(year, month, (h + l - 7 * m + 114) % 31 + 1)


def holidays(year: int) -> list:
    """[(date, name, federal)] for one year, in date order."""
    D = datetime.date
    h = [(D(year, 1, 1), "New Year's Day", True), (_nth(year, 1, 0, 3), "Martin Luther King Jr. Day", True),
         (D(year, 2, 14), "Valentine's Day", False), (_nth(year, 2, 0, 3), "Presidents' Day", True),
         (D(year, 3, 17), "St. Patrick's Day", False), (_easter(year), "Easter", False),
         (_nth(year, 5, 6, 2), "Mother's Day", False), (_nth(year, 5, 0, -1), "Memorial Day", True),
         (_nth(year, 6, 6, 3), "Father's Day", False), (D(year, 6, 19), "Juneteenth", True),
         (D(year, 7, 4), "Independence Day", True), (_nth(year, 9, 0, 1), "Labor Day", True),
         (_nth(year, 10, 0, 2), "Columbus Day / Indigenous Peoples' Day", True), (D(year, 10, 31), "Halloween", False),
         (D(year, 11, 11), "Veterans Day", True), (_nth(year, 11, 3, 4), "Thanksgiving", True),
         (_nth(year, 11, 3, 4) + datetime.timedelta(days=1), "Black Friday", False),
         (D(year, 12, 24), "Christmas Eve", False), (D(year, 12, 25), "Christmas Day", True),
         (D(year, 12, 31), "New Year's Eve", False)]
    return sorted(h)


def holidays_between(first: datetime.date, last: datetime.date) -> list:
    out = []
    for y in range(first.year, last.year + 1):
        out += [{"date": d.isoformat(), "name": n, "federal": f} for d, n, f in holidays(y) if first <= d <= last]
    return out


def upcoming_holidays(today: datetime.date | None = None, count: int = 6) -> list:
    today = today or datetime.date.today()
    out = holidays_between(today, today + datetime.timedelta(days=400))
    for h in out:
        h["in_days"] = (datetime.date.fromisoformat(h["date"]) - today).days
    return out[:count]


def _has(conn, table) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def events(db: str, start: str = "", days: int = 7) -> dict:
    today = datetime.date.today()
    try:
        first = datetime.date.fromisoformat(start[:10]) if start else today
    except ValueError:
        raise CRMError("Start must be a date like 2026-12-08.")
    days = max(1, min(int(days or 7), MAX_DAYS))
    last = first + datetime.timedelta(days=days - 1)
    lo, hi = (first - datetime.timedelta(days=1)).isoformat(), (last + datetime.timedelta(days=2)).isoformat()
    items, overdue = [], []

    def add(date, time, kind, title, who, open_type, open_id, done=False, ref=""):
        it = {"date": date, "time": time, "kind": kind, "label": KIND_LABELS.get(kind, kind.replace("_", " ").title()),
              "title": title or "", "who": who or "", "open": {"type": open_type, "id": open_id}, "done": done, "ref": ref}
        if date and first.isoformat() <= date <= last.isoformat():
            items.append(it)
        elif date and date < today.isoformat() and not done and first <= today <= last:
            overdue.append(it)

    with reading(db) as conn:
        for r in conn.execute(
                "SELECT f.followup_id, f.kind, f.due_at, f.note, f.status, f.customer_id, c.first_name, c.last_name, "
                "c.company_name FROM crm_followups f JOIN customers c ON c.customer_id = f.customer_id "
                "WHERE f.status IN ('open', 'done') AND (f.due_at >= ? OR f.status = 'open') AND f.due_at <= ?",
                (lo, hi)):
            d, t = _local(r["due_at"])
            add(d, t, r["kind"], r["note"] or "", customer_display_name(r), "customer", r["customer_id"],
                r["status"] == "done", f"followup:{r['followup_id']}")
        deals = {d["deal_id"]: d for d in crm_sales.list_deals(db, status="", limit=2000)
                 if d["status"] in ("open", "won")} if _has(conn, "crm_deals") else {}
        for d in deals.values():
            if d["status"] == "open" and d.get("next_step_at"):
                day, t = _local(d["next_step_at"])
                add(day, t, "next_step", d.get("next_step") or d["title"], d["who"], "deal", d["deal_id"],
                    ref=f"deal:{d['deal_id']}")
        if _has(conn, "crm_accounts"):
            for a in conn.execute("SELECT deal_id, demo_date FROM crm_accounts WHERE demo_date >= ? AND demo_date <= ?",
                                  (lo, hi)):
                d = deals.get(a["deal_id"])
                if d:
                    add(a["demo_date"][:10], "", "demo", d["title"], d["who"], "deal", d["deal_id"],
                        ref=f"demo:{d['deal_id']}")
        if _has(conn, "crm_account_tasks"):
            for t in conn.execute("SELECT * FROM crm_account_tasks WHERE status IN ('open','done') "
                                  "AND (due_date >= ? OR status = 'open') AND due_date <= ?", (lo, hi)):
                d = deals.get(t["deal_id"])
                if d:
                    add(t["due_date"][:10], "", t["kind"], t["title"], d["who"], "deal", d["deal_id"],
                        t["status"] == "done", f"task:{t['task_id']}")
        if _has(conn, "jobs"):
            for j in conn.execute(
                    "SELECT j.job_id, j.customer_id, j.service_date, j.service_type, j.job_status, c.first_name, "
                    "c.last_name, c.company_name FROM jobs j LEFT JOIN customers c ON c.customer_id = j.customer_id "
                    "WHERE j.service_date >= ? AND j.service_date <= ?", (first.isoformat(), last.isoformat() + "T99")):
                if (j["job_status"] or "").lower() in ("cancelled", "canceled"):
                    continue
                d, t = _local(j["service_date"])
                # 2026-12-08: no "Job: Job" when the job has no service type - the label already says Job.
                add(d, t, "job", j["service_type"] or "", customer_display_name(j) if j["customer_id"] else "",
                    "customer" if j["customer_id"] else "", j["customer_id"] or "",
                    (j["job_status"] or "").lower() in ("completed", "done"), f"job:{j['job_id']}")
    # 2026-12-08: group messages and marketing plan steps (plans waiting for approval too, marked so).
    try:
        import crm_marketing
        for m in crm_marketing.calendar(db, first.isoformat(), last.isoformat()):
            waiting = m.get("plan_status") == "draft"
            who = (m.get("plan") or "") + (" (plan waiting for approval)" if waiting else "")
            if m["type"] == "campaign" or m.get("kind") == "campaign":
                add(m["date"], "", "campaign", m["title"], who, "campaign" if m.get("campaign_id") else "plan",
                    m.get("campaign_id") or m.get("plan_id"), m.get("status") in ("done", "skipped"),
                    f"campaign:{m.get('campaign_id') or m['id']}")
            else:
                add(m["date"], "", "plan_step", m["title"], who, "plan", m.get("plan_id"),
                    m.get("status") in ("done", "skipped"), f"step:{m['id']}")
    except Exception:
        pass
    import crm_reminders
    for r in crm_reminders.between(db, first.isoformat(), last.isoformat()):
        add(r["due_date"], r["due_time"], "reminder", r["note"], r["who"], "customer" if r["customer_id"] else "",
            r["customer_id"] or "", r["status"] == "done", f"reminder:{r['reminder_id']}")
    items.sort(key=lambda i: (i["date"], i["time"] or "99", i["label"]))
    overdue.sort(key=lambda i: (i["date"], i["time"] or "99"))
    hols = holidays_between(first, last)
    by_day = []
    for n in range(days):
        day = (first + datetime.timedelta(days=n)).isoformat()
        by_day.append({"date": day, "items": [i for i in items if i["date"] == day],
                       "holidays": [h["name"] for h in hols if h["date"] == day]})
    return {"start": first.isoformat(), "end": last.isoformat(), "days": by_day, "overdue": overdue[:30],
            "count": len(items), "today": today.isoformat(), "upcoming_holidays": upcoming_holidays(today)}


def add_meeting(db: str, when: str, customer_id: str = "", deal_id: int = 0, note: str = "", time: str = "",
                actor: str = "crm") -> dict:
    """A meeting or call on a day (and time): a follow-up for a customer, or a deal's next step."""
    import crm_service
    when = (when or "").strip()
    time = (time or "").strip()
    if time and not re.fullmatch(r"\d{1,2}:\d{2}", time):
        raise CRMError("Time must look like 14:30.")
    due = f"{when}T{time.zfill(5)}" if time and re.fullmatch(r"\d{4}-\d{2}-\d{2}", when) else when
    if deal_id:
        d = crm_sales.update_deal(db, int(deal_id), actor=actor, next_step=(note or "Meeting").strip()[:200],
                                  next_step_at=due)
        return {"message": f"Meeting saved on {d['title']}.", "deal_id": d["deal_id"]}
    if customer_id:
        f = crm_service.schedule_followup(db, customer_id, due, kind="meeting", note=(note or "").strip() or None,
                                          actor=actor)
        return {"message": "Meeting saved.", "followup_id": f["followup_id"]}
    raise CRMError("Pick a customer or a sale for the meeting.")


def _ics_text(s: str) -> str:
    return re.sub(r"([,;\\])", r"\\\1", str(s or "")).replace("\n", "\\n")[:500]


def ics(title: str, date: str, time: str = "", details: str = "", minutes: int = 30) -> str:
    """A one-event calendar file any calendar app can open (Google, Outlook, Apple)."""
    try:
        day = datetime.date.fromisoformat(date[:10])
    except ValueError:
        raise CRMError("That item has no date.")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if time and re.fullmatch(r"\d{1,2}:\d{2}", time):
        h, m = map(int, time.split(":"))
        start = datetime.datetime.combine(day, datetime.time(h, m)).astimezone().astimezone(datetime.timezone.utc)
        end = start + datetime.timedelta(minutes=minutes)
        when = f"DTSTART:{start:%Y%m%dT%H%M%SZ}\r\nDTEND:{end:%Y%m%dT%H%M%SZ}"
    else:
        when = f"DTSTART;VALUE=DATE:{day:%Y%m%d}\r\nDTEND;VALUE=DATE:{day + datetime.timedelta(days=1):%Y%m%d}"
    uid = re.sub(r"[^A-Za-z0-9]", "", f"{date}{time}{title}")[:60] + "@ai-prowler-crm"
    return ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//AI Prowler//CRM//EN\r\nBEGIN:VEVENT\r\n"
            f"UID:{uid}\r\nDTSTAMP:{stamp}\r\n{when}\r\nSUMMARY:{_ics_text(title)}\r\n"
            f"DESCRIPTION:{_ics_text(details)}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")


# -- the pipeline board -----------------------------------------------------------------------

def board(db: str) -> dict:
    stages = crm_sales.list_stages(db)
    open_st = [s for s in stages if s["kind"] == "open"]
    deals = crm_sales.list_deals(db, status="open", limit=1000)
    month = datetime.date.today().replace(day=1).isoformat()
    won = [d for d in crm_sales.list_deals(db, status="won", limit=500) if (d.get("won_at") or "")[:10] >= month]

    def card(d):
        return {k: d.get(k) for k in ("deal_id", "title", "who", "value", "next_step", "next_step_at", "product")}

    cols = []
    for s in open_st:
        ds = [card(d) for d in deals if d["stage_id"] == s["stage_id"]]
        cols.append({"stage_id": s["stage_id"], "name": s["name"], "kind": "open", "deals": ds,
                     "count": len(ds), "total": round(sum(d["value"] or 0 for d in ds), 2)})
    won_st = next((s for s in stages if s["kind"] == "won"), None)
    lost_st = next((s for s in stages if s["kind"] == "lost"), None)
    if won_st:
        cols.append({"stage_id": won_st["stage_id"], "name": won_st["name"], "kind": "won",
                     "deals": [card(d) for d in won][:20], "count": len(won),
                     "total": round(sum(d["value"] or 0 for d in won), 2)})
    return {"columns": cols, "lost_stage_id": lost_st["stage_id"] if lost_st else 0,
            "lost_name": lost_st["name"] if lost_st else "Lost"}


def move(db: str, deal_id: int, stage_id: int, lost_reason: str = "", actor: str = "crm") -> dict:
    d = crm_sales.get_deal(db, int(deal_id))
    if d["status"] not in ("open", "won"):
        raise CRMError("That sale is closed. Open it to change it.")
    if int(stage_id) == d["stage_id"]:
        return {"message": "No change.", "status": d["status"]}
    d = crm_sales.update_deal(db, int(deal_id), actor=actor, stage=int(stage_id), lost_reason=lost_reason)
    msg = {"won": "Marked won. Nice work!", "lost": "Marked lost."}.get(d["status"], f"Moved to {d['stage']}.")
    return {"message": msg, "status": d["status"], "stage": d["stage"]}


# -- crm_app actions --------------------------------------------------------------------------

def a_calendar(db: str, start="", days=7, **_) -> dict:
    return events(db, str(start or ""), int(days or 7))


def a_meeting_add(db: str, when="", time="", customer_id="", deal_id=0, note="", user="", **_) -> dict:
    return add_meeting(db, str(when or ""), str(customer_id or ""), int(deal_id or 0), str(note or ""),
                       str(time or ""), actor=user or "crm")


def a_board(db: str, **_) -> dict:
    return board(db)


def a_board_move(db: str, deal_id=0, stage_id=0, lost_reason="", user="", **_) -> dict:
    return move(db, int(deal_id or 0), int(stage_id or 0), str(lost_reason or ""), actor=user or "crm")


ACTIONS = {"calendar": a_calendar, "meeting_add": a_meeting_add, "board": a_board, "board_move": a_board_move}
