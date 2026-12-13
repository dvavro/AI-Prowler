"""
crm_helpers.py - four small helpers that make the CRM easier to start with (2026-12-06, Jamie).

1. Morning summary: one short list of what needs you today - messages waiting
   for a reply, follow-ups, late requests, sales steps, trial and renewal
   reminders - each line opens the right screen. Plain text can be copied.
2. Import leads: bring in a spreadsheet saved as CSV (from Excel, Google
   Sheets, a trade show list...). Column names are matched loosely; people
   already here (same email or phone) are not added twice.
3. Demo mode: add a few sample leads and deals (marked "(sample)") so a new
   owner can see how Sales works, and put them away again with one tap. They
   are archived, never deleted, like everything else in the CRM.
4. Income card: money coming in every month from won deals with a monthly or
   yearly product, renewals in the next 60 days, and sales won this month.
"""
from __future__ import annotations

import csv
import datetime
import io
import json
import os
import re

import crm_sales
from crm_db import CRMError, reading

# -- 1. morning summary -----------------------------------------------------------------------

def _n(word: str, n: int) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def morning(db: str, today: datetime.date | None = None) -> dict:
    import crm_inbox
    import crm_service
    today = today or datetime.date.today()
    lines = []

    def add(icon, text, go):
        lines.append({"icon": icon, "text": text, "go": go})

    box = crm_inbox.inbox(db, only="reply")
    if box["counts"]["needs_reply"]:
        add("msg", f"{_n('customer', box['counts']['needs_reply'])} waiting for a reply", "messages")
    if box["counts"]["unknown"]:
        add("inbox", f"{_n('message', box['counts']['unknown'])} from new people", "messages")
    c = crm_service.today(db)["counts"]
    if c["overdue_followups"]:
        add("clock", f"{_n('follow-up', c['overdue_followups'])} overdue", "today")
    if c["followups_due_today"]:
        add("cal", f"{_n('follow-up', c['followups_due_today'])} due today", "today")
    late = c["requests_past_target"] + c["requests_unanswered"]
    if late:
        add("tool", f"{_n('service request', late)} waiting on an answer", "requests")
    # 2026-12-08: group messages due, marketing steps and plans waiting - same list as the Today tab.
    try:
        import crm_today
        for icon, text, go in crm_today.marketing_lines(db):
            add(icon, text, go)
    except Exception:
        pass
    with reading(db) as conn:          # only look at Sales once it is in use (looking would set it up)
        in_use = crm_sales.get_setup(db) or conn.execute("SELECT 1 FROM crm_leads LIMIT 1").fetchone()
    if in_use:
        s = crm_sales.sales_today(db)
        if s["next_steps_due"]:
            add("money", f"{_n('sale', len(s['next_steps_due']))} with a next step due", "sales")
        if s["leads_new"]:
            add("user", f"{_n('new lead', len(s['leads_new']))} not contacted yet", "sales")
        try:
            import crm_software
            due = crm_software.follow_ups_due(db, today=today)
        except Exception:
            due = []
        if due:
            add("bell", f"{_n('trial or renewal reminder', len(due))} due", "sales")
    inc = income(db, today=today)
    if inc["renewals"]:
        r = inc["renewals"][0]
        add("star", f"Next renewal: {r['who']} on {r['renewal_date']}", "sales")
    day = today.strftime("%A, %B ") + str(today.day)
    text = f"Your CRM for {day}:\n" + ("\n".join("- " + l["text"] for l in lines) if lines
                                        else "- All caught up. Nothing needs you right now.")
    return {"day": day, "lines": lines, "all_clear": not lines, "text": text}


# -- 2. import leads --------------------------------------------------------------------------

MAX_ROWS = 2000
HEADERS = {
    "name": ("name", "full name", "contact", "contact name", "your name", "customer", "lead"),
    "first": ("first name", "first", "firstname", "given name"),
    "last": ("last name", "last", "lastname", "surname", "family name"),
    "email": ("email", "e-mail", "email address", "e-mail address", "mail"),
    "phone": ("phone", "phone number", "mobile", "cell", "cell phone", "telephone", "tel"),
    "company": ("company", "business", "business name", "company name", "organization", "organisation"),
    "source": ("source", "lead source", "how did you hear", "where from", "referred by", "channel"),
    "interest": ("interest", "interested in", "service", "product", "looking for", "need"),
    "notes": ("notes", "note", "message", "comments", "comment", "details"),
}


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def read_lead_rows(text: str) -> list:
    text = (text or "").lstrip("﻿")
    if not text.strip():
        raise CRMError("The file is empty.")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    cols = {}
    for col in reader.fieldnames or []:
        key = re.sub(r"[\s_]+", " ", _s(col).lower()).strip(" ?:")
        for field, names in HEADERS.items():
            if key in names and field not in cols:
                cols[field] = col
    if "email" not in cols and "phone" not in cols:
        raise CRMError("The file needs an Email or a Phone column. Columns found: "
                       + ", ".join(_s(c) for c in (reader.fieldnames or [])) + ".")
    rows = []
    for raw in reader:
        r = {f: _s(raw.get(c)) for f, c in cols.items()}
        if not r.get("name"):
            r["name"] = " ".join(x for x in (r.get("first", ""), r.get("last", "")) if x)
        rows.append(r)
        if len(rows) > MAX_ROWS:
            raise CRMError(f"That file has more than {MAX_ROWS} rows. Split it into smaller files.")
    return rows


def import_leads(db: str, text: str = "", path: str = "", source: str = "", actor: str = "assistant") -> dict:
    """Leads from CSV text (or a file path). source fills in rows without a Source column."""
    import crm_trials
    if path and not text:
        if not os.path.isfile(path):
            raise CRMError(f"No file at {path}.")
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read()
    rows = read_lead_rows(text)
    added = already = 0
    problems = []
    for n, r in enumerate(rows, start=2):                       # row 1 is the header
        if not any(r.values()):
            continue
        email, phone = r.get("email", ""), r.get("phone", "")
        who = r.get("name") or r.get("company") or email or phone
        if not (email or phone):
            problems.append({"row": n, "who": who, "why": "No email or phone."})
            continue
        if crm_trials.find_lead(db, email, phone):
            already += 1
            continue
        try:
            crm_sales.add_lead(db, name=r.get("name") or r.get("company") or (email.split("@")[0] if email else phone),
                               company=r.get("company", ""), phone=phone, email=email,
                               source=r.get("source") or _s(source) or "import", interest=r.get("interest", ""),
                               notes=r.get("notes", ""), actor=actor)
            added += 1
        except (CRMError, ValueError) as e:
            problems.append({"row": n, "who": who, "why": str(e)})
    parts = [f"{_n('new lead', added)} added"]
    if already:
        parts.append(f"{already} already here")
    if problems:
        parts.append(f"{_n('row', len(problems))} could not be used")
    return {"added": added, "already": already, "problems": problems[:50], "message": ", ".join(parts) + "."}


# -- 3. demo mode -----------------------------------------------------------------------------

DEMO_KEY = "demo_data"
SAMPLE_TAG = " (sample)"
SAMPLE_LEADS = (
    # name, company, phone, email, source, interest, deal title, value, stage step (0 = first open stage, -1 = won)
    ("Sam Patel", "Desert Bloom Cafe", "555-0141", "sam@example.com", "website form", "Window cleaning, monthly",
     "Monthly window cleaning", 180, 0),
    ("Lena Ortiz", "Ortiz Dental", "555-0142", "lena@example.com", "referral", "Office cleaning",
     "Office cleaning quote", 950, 1),
    ("Mark Chen", "", "555-0143", "mark@example.com", "google", "Pressure washing", "Driveway pressure wash", 320, 2),
    ("Priya Shah", "Shah Properties", "555-0144", "priya@example.com", "event", "Gutter cleaning, 6 houses",
     "Gutters for 6 rentals", 1400, -1),
    ("Tom Wright", "", "555-0145", "tom@example.com", "facebook", "Just asking prices", "", 0, None),
)


def _demo(db: str) -> dict:
    import crm_marketing
    try:
        return json.loads(crm_marketing._meta(db, DEMO_KEY, "{}")) or {}
    except ValueError:
        return {}


def demo_status(db: str) -> dict:
    d = _demo(db)
    return {"on": bool(d.get("on")), "leads": len(d.get("leads", [])), "deals": len(d.get("deals", []))}


def demo_on(db: str, actor: str = "assistant") -> dict:
    import crm_marketing
    if _demo(db).get("on"):
        return {**demo_status(db), "message": "Sample data is already in. Look in Sales."}
    if not crm_sales.get_setup(db):
        crm_sales.apply_setup(db, "home_services")
    stages = crm_sales.list_stages(db)
    open_st = [s for s in stages if s["kind"] == "open"]
    won_st = [s for s in stages if s["kind"] == "won"]
    leads, deals = [], []
    for name, company, phone, email, source, interest, title, value, step in SAMPLE_LEADS:
        lead = crm_sales.add_lead(db, name=name + SAMPLE_TAG, company=company, phone=phone, email=email, source=source,
                                  interest=interest, notes="Sample lead for trying the CRM. Remove it in Settings.",
                                  extra={"sample": True}, actor=actor)
        leads.append(lead["lead_id"])
        if step is None or not open_st:
            continue
        st = open_st[min(step, len(open_st) - 1)] if step >= 0 else open_st[0]
        deal = crm_sales.add_deal(db, title + SAMPLE_TAG, lead_id=lead["lead_id"], value=value, stage=st["stage_id"],
                                  extra={"sample": True}, actor=actor)
        deals.append(deal["deal_id"])
        if step == -1 and won_st:
            crm_sales.update_deal(db, deal["deal_id"], actor=actor, stage=won_st[0]["stage_id"])
    crm_marketing._set_meta(db, DEMO_KEY, json.dumps({"on": True, "leads": leads, "deals": deals}))
    return {**demo_status(db), "message": f"Added {len(leads)} sample leads and {len(deals)} sample sales. "
                                          "Look in Sales. Remove them any time in Settings."}


def demo_off(db: str, actor: str = "assistant") -> dict:
    import crm_marketing
    d = _demo(db)
    if not d.get("on"):
        return {**demo_status(db), "message": "There is no sample data to remove."}
    for deal_id in d.get("deals", []):
        try:
            if crm_sales.get_deal(db, deal_id)["status"] != "archived":
                crm_sales.update_deal(db, deal_id, actor=actor, status="archived")
        except CRMError:
            pass
    for lead_id in d.get("leads", []):
        try:
            if crm_sales.get_lead(db, lead_id)["status"] == "open":
                crm_sales.update_lead(db, lead_id, actor=actor, status="archived")
        except CRMError:
            pass
    crm_marketing._set_meta(db, DEMO_KEY, json.dumps({"on": False, "leads": [], "deals": []}))
    return {**demo_status(db), "message": "Sample data put away. Your own leads and sales are untouched."}


# -- 4. income and renewals -------------------------------------------------------------------

RENEWAL_DAYS = 60


def income(db: str, today: datetime.date | None = None) -> dict:
    today = today or datetime.date.today()
    month_start = today.replace(day=1).isoformat()
    until = (today + datetime.timedelta(days=RENEWAL_DAYS)).isoformat()
    with reading(db) as conn:
        won = [dict(r) for r in conn.execute(
            "SELECT d.deal_id, d.title, d.value, d.won_at, COALESCE(p.billing, 'one_time') AS billing, "
            "COALESCE(d.extra, '') AS extra FROM crm_deals d LEFT JOIN crm_products p ON p.product_id = d.product_id "
            "WHERE d.status = 'won'")]
        has_acc = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='crm_accounts'").fetchone()
        renew = [dict(r) for r in conn.execute(
            "SELECT a.deal_id, a.renewal_date, a.plan, d.title, d.value, "
            "COALESCE(l.name, TRIM(COALESCE(c.first_name,'') || ' ' || COALESCE(c.last_name,'')), c.company_name) AS who "
            "FROM crm_accounts a JOIN crm_deals d ON d.deal_id = a.deal_id "
            "LEFT JOIN crm_leads l ON l.lead_id = d.lead_id LEFT JOIN customers c ON c.customer_id = d.customer_id "
            "WHERE d.status = 'won' AND a.renewal_date >= ? AND a.renewal_date <= ? ORDER BY a.renewal_date",
            (today.isoformat(), until))] if has_acc else []
    monthly = sum(d["value"] or 0 for d in won if d["billing"] == "monthly") + \
        sum((d["value"] or 0) / 12 for d in won if d["billing"] == "yearly")
    paying = sum(1 for d in won if d["billing"] in ("monthly", "yearly"))
    this_month = [d for d in won if (d["won_at"] or "") >= month_start]
    for r in renew:
        r["who"] = (r["who"] or r["title"] or "").strip() or r["title"]
    return {"monthly": round(monthly, 2), "yearly": round(monthly * 12, 2), "paying": paying,
            "won_this_month": round(sum(d["value"] or 0 for d in this_month), 2),
            "won_this_month_count": len(this_month), "renewals": renew[:10], "renewal_days": RENEWAL_DAYS,
            "show": bool(won or renew)}


# -- crm_app actions --------------------------------------------------------------------------

def a_morning(db: str, **_) -> dict:
    return morning(db)


def a_lead_import(db: str, text="", source="", user="", **_) -> dict:
    if len(str(text or "")) > 2_000_000:
        raise CRMError("That file is too big. Split it into smaller files.")
    return import_leads(db, text=str(text or ""), source=str(source or ""), actor=user or "crm")


def a_demo(db: str, **_) -> dict:
    return demo_status(db)


def a_demo_set(db: str, on=False, user="", **_) -> dict:
    return demo_on(db, actor=user or "crm") if on in (True, 1, "1", "true", "on") else demo_off(db, actor=user or "crm")


def a_income(db: str, **_) -> dict:
    return income(db)


ACTIONS = {"morning": a_morning, "lead_import": a_lead_import, "demo": a_demo, "demo_set": a_demo_set,
           "income": a_income}
MANAGER_ACTIONS = {"lead_import", "demo_set"}
