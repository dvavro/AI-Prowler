"""
crm_trials.py - Free-trial sign-ups become Sales leads.

One person signing up for a free trial becomes:
  * a lead (found you by: "trial"), and
  * an open deal in the "Trial" step with the trial dates filled in, so the
    "trial ends in 3 days" reminder shows on Sales (crm_software).

Someone who signs up twice is matched by email or phone and is not added
again. A whole list of sign-ups (a CSV file saved from a website form or a
spreadsheet) can be brought in at once. Where the sign-ups come from is still
open with David, so any CSV with name / email / phone columns works.

Same rules as the rest of the CRM: writes only to crm_ tables, nothing is
sent, nothing is deleted.
"""

import csv
import datetime
import io
import os
import re

import crm_sales
import crm_software
from crm_db import CRMError, reading

SOURCE = "trial"
DEAL_TITLE = "Free trial"
MAX_ROWS = 2000

# Column names people use in sign-up sheets -> our field.
HEADERS = {
    "name": ("name", "full name", "contact", "contact name", "your name", "customer"),
    "first": ("first name", "first", "firstname", "given name"),
    "last": ("last name", "last", "lastname", "surname", "family name"),
    "email": ("email", "e-mail", "email address", "e-mail address", "mail"),
    "phone": ("phone", "phone number", "mobile", "cell", "cell phone", "telephone"),
    "company": ("company", "business", "business name", "company name", "organization"),
    "start": ("start", "trial start", "start date", "signed up", "sign up date", "signup date", "sign-up date",
              "date", "created", "timestamp"),
    "plan": ("plan", "product", "package", "edition"),
    "notes": ("notes", "note", "message", "comments", "comment"),
}


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _digits(phone) -> str:
    return re.sub(r"\D", "", phone or "")[-10:]


def find_lead(db_path: str, email: str = "", phone: str = "") -> dict:
    """The lead with this email or phone (any status), or {}."""
    email, ph = _s(email).lower(), _digits(phone)
    with reading(db_path) as conn:
        for r in conn.execute("SELECT * FROM crm_leads ORDER BY lead_id"):
            if email and _s(r["email"]).lower() == email:
                return dict(r)
            if len(ph) >= 7 and _digits(r["phone"]) == ph:
                return dict(r)
    return {}


def _open_deal(db_path: str, lead: dict) -> int:
    with reading(db_path) as conn:
        r = conn.execute("SELECT deal_id FROM crm_deals WHERE (lead_id = ? OR (customer_id IS NOT NULL AND customer_id = ?)) "
                         "AND status IN ('open', 'won') ORDER BY deal_id DESC LIMIT 1",
                         (lead["lead_id"], lead.get("customer_id"))).fetchone()
    return r["deal_id"] if r else 0


def _trial_stage(db_path: str):
    for s in crm_sales.list_stages(db_path):
        if s["name"].lower() == "trial" and s["kind"] == "open":
            return s["stage_id"]
    return None


def _product(db_path: str, plan: str) -> int:
    plan = _s(plan).lower()
    if not plan:
        return 0
    for p in crm_sales.list_products(db_path):
        if p["name"].lower() == plan:
            return p["product_id"]
    return 0


def _start_day(start) -> str:
    """A sign-up date or time from a form ('2026-12-05 14:03', '12/5/2026', '') as YYYY-MM-DD."""
    s = _s(start)
    if not s:
        return datetime.date.today().isoformat()
    m = re.match(r"(\d{4})-(\d{1,2})-(\d{1,2})", s)
    if m:
        return datetime.date(*map(int, m.groups())).isoformat()
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{2,4})", s)
    if m:
        mo, d, y = map(int, m.groups())
        return datetime.date(y + 2000 if y < 100 else y, mo, d).isoformat()
    return s      # words like "today" or "last monday": crm_software understands those


def add_trial(db_path: str, name: str = "", email: str = "", phone: str = "", company: str = "", start: str = "",
              plan: str = "", notes: str = "", actor: str = "assistant") -> dict:
    """Add one trial sign-up. Returns {lead_id, deal_id, new_lead, new_deal, message}."""
    name, email, phone, company = _s(name), _s(email), _s(phone), _s(company)
    if not (email or phone):
        raise CRMError("Give an email or a phone number so someone can reach them.")
    if not (name or company):
        name = email.split("@")[0] if email else phone
    if not crm_sales.get_setup(db_path):
        crm_sales.apply_setup(db_path, "software")
    day = _start_day(start)

    lead = find_lead(db_path, email, phone)
    new_lead = not lead
    if new_lead:
        lead = crm_sales.add_lead(db_path, name=name, company=company, phone=phone, email=email, source=SOURCE,
                                  interest=f"Free trial{': ' + plan if plan else ''}", notes=notes, actor=actor)
    else:
        if lead["status"] in ("lost", "archived"):          # came back: open the lead again
            crm_sales.update_lead(db_path, lead["lead_id"], actor=actor, status="open")
        crm_sales.log_lead_contact(db_path, lead["lead_id"], "note", f"Signed up for a free trial ({day})", actor=actor)

    deal_id = _open_deal(db_path, lead)
    new_deal = not deal_id
    if new_deal:
        who = {"customer_id": lead["customer_id"]} if lead.get("status") == "converted" and lead.get("customer_id") \
            else {"lead_id": lead["lead_id"]}
        deal = crm_sales.add_deal(db_path, DEAL_TITLE + (f": {plan}" if plan else ""), product_id=_product(db_path, plan),
                                  stage=_trial_stage(db_path), actor=actor, **who)
        deal_id = deal["deal_id"]

    acc = crm_software.get_account(db_path, deal_id)
    fields = {}
    if not acc.get("trial_start"):
        fields["trial_start"] = day
    if plan and not acc.get("plan"):
        fields["plan"] = plan
    if fields:
        crm_software.save_account(db_path, deal_id, actor=actor, **fields)
    acc = crm_software.get_account(db_path, deal_id)

    who = name or company or email or phone
    if new_lead:
        msg = f"Added {who}. Trial ends {acc.get('trial_end') or 'in 14 days'}; a reminder is set."
    elif new_deal:
        msg = f"{who} was already a lead. Started their trial deal."
    else:
        msg = f"{who} is already here with a trial. Nothing new added."
    return {"lead_id": lead["lead_id"], "deal_id": deal_id, "new_lead": new_lead, "new_deal": new_deal,
            "trial_end": acc.get("trial_end"), "message": msg}


# -- a list of sign-ups (CSV) -----------------------------------------------------------------

def _columns(fieldnames) -> dict:
    out = {}
    for col in fieldnames or []:
        key = re.sub(r"[\s_]+", " ", _s(col).lower())
        for field, names in HEADERS.items():
            if key in names and field not in out:
                out[field] = col
    return out


def read_rows(text: str) -> list:
    """Sign-up rows from CSV text, as dicts with our field names."""
    text = (text or "").lstrip("﻿")
    if not text.strip():
        raise CRMError("The file is empty.")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    cols = _columns(reader.fieldnames)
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


def import_trials(db_path: str, text: str = "", path: str = "", actor: str = "assistant") -> dict:
    """Bring in a CSV of trial sign-ups (text, or a file path). Returns counts and the problems."""
    if path and not text:
        if not os.path.isfile(path):
            raise CRMError(f"No file at {path}.")
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read()
    rows = read_rows(text)
    added = started = already = 0
    problems = []
    for n, r in enumerate(rows, start=2):          # row 1 is the header
        if not any(r.values()):
            continue
        try:
            out = add_trial(db_path, name=r.get("name", ""), email=r.get("email", ""), phone=r.get("phone", ""),
                            company=r.get("company", ""), start=r.get("start", ""), plan=r.get("plan", ""),
                            notes=r.get("notes", ""), actor=actor)
        except (CRMError, ValueError) as e:
            problems.append({"row": n, "who": r.get("name") or r.get("email") or r.get("phone") or "", "why": str(e)})
            continue
        if out["new_lead"]:
            added += 1
        elif out["new_deal"]:
            started += 1
        else:
            already += 1
    parts = [f"{added} new sign-up{'s' if added != 1 else ''} added"]
    if started:
        parts.append(f"{started} trial{'s' if started != 1 else ''} started for people already here")
    if already:
        parts.append(f"{already} already here")
    if problems:
        parts.append(f"{len(problems)} row{'s' if len(problems) != 1 else ''} could not be used")
    return {"added": added, "started": started, "already": already, "problems": problems,
            "message": ", ".join(parts) + "."}


# -- the sign-up folder: CSV files saved there come in by themselves -------------------------

FOLDER_NAME = "AI Prowler trial sign-ups"


def trial_folder(db_path: str) -> str:
    """Where sign-up files are picked up (crm_meta 'trial_folder', else Documents\\AI Prowler trial sign-ups)."""
    import crm_marketing
    return crm_marketing._meta(db_path, "trial_folder") or os.path.join(os.path.expanduser("~"), "Documents", FOLDER_NAME)


def set_trial_folder(db_path: str, path: str) -> str:
    import crm_marketing
    crm_marketing._set_meta(db_path, "trial_folder", _s(path))
    return trial_folder(db_path)


def make_folder(db_path: str) -> str:
    path = trial_folder(db_path)
    os.makedirs(path, exist_ok=True)
    return path


def scan_folder(db_path: str, actor: str = "trial sign-up folder") -> dict:
    """Bring in each new or changed .csv in the sign-up folder once. Files are only read:
    never moved, changed or deleted. Returns {} when there is nothing to do."""
    import json
    import crm_marketing
    if crm_sales.get_setup(db_path) != "software":
        return {}
    folder = trial_folder(db_path)
    if not os.path.isdir(folder):
        return {}
    seen = set(json.loads(crm_marketing._meta(db_path, "trial_files_seen", "[]")))
    out = {"files": [], "added": 0, "started": 0, "already": 0, "problems": []}
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if not name.lower().endswith(".csv") or not os.path.isfile(path):
            continue
        st = os.stat(path)
        key = f"{name}|{st.st_size}|{int(st.st_mtime)}"
        if key in seen:
            continue
        try:
            r = import_trials(db_path, path=path, actor=actor)
        except CRMError as e:
            r = {"added": 0, "started": 0, "already": 0, "problems": [{"row": 0, "who": name, "why": str(e)}]}
        seen.add(key)
        out["files"].append(name)
        for k in ("added", "started", "already"):
            out[k] += r[k]
        out["problems"] += [dict(p, file=name) for p in r["problems"]]
    if not out["files"]:
        return {}
    crm_marketing._set_meta(db_path, "trial_files_seen", json.dumps(sorted(seen)))
    n = out["added"]
    out["message"] = (f"Trial sign-up folder: {n} new sign-up{'s' if n != 1 else ''} from "
                      f"{len(out['files'])} file{'s' if len(out['files']) != 1 else ''}"
                      + (f", {len(out['problems'])} row(s) could not be used" if out["problems"] else "") + ".")
    return out
