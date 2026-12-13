"""
crm_customers.py - add and edit customers from the CRM (2026-12-08, David).

There is ONE customer list: the Jobs app's customers table. The CRM never
keeps a copy. A customer added here goes through AI Prowler's own
create_customer (the same one the Jobs app's Sheet tab and Claude use), so
it gets the next CUST number and shows up in the Jobs app at once, on the PC
and on the server. Name, phone, email and address edits go through the Jobs
app's own update (update_job_spreadsheet on the Customers sheet) with its
edit-conflict check, so both apps edit the same record the same way.

AI Prowler hands both in at startup (crm_mcp_tools.register):
  CREATE(updates: dict) -> str            # create_customer
  UPDATE(customer_id, updates, version) -> str   # update_job_spreadsheet, Customers sheet
Without them (tests, the CRM on its own) adding and editing say so plainly.

Before anything is added, find_duplicates looks for the same phone (last 10
digits), the same email, or the same name / company, so one person doesn't
end up as two customers (which also sends their messages to the Unmatched
inbox, because a number that matches two customers can't be linked).

Nothing is deleted here; retiring a customer is still "Inactive" in Jobs.
"""
from __future__ import annotations

import re
from typing import Optional

import crm_db
from crm_db import CRMConflict, CRMError, customer_display_name, reading

CREATE = None      # AI Prowler's create_customer(updates) -> str
UPDATE = None      # lambda customer_id, updates, expected_version -> str

NOT_AVAILABLE = ("Adding customers isn't available here. Add them in the Jobs app "
                 "(Sheet tab, Customers), or ask Claude.")
EDIT_NOT_AVAILABLE = "Editing contact details isn't available here. Change them in the Jobs app."

# CRM form field -> the Jobs app's Customers column header (db_write_ops.CUSTOMERS_HEADER_MAP).
JOBS_COLUMNS = {
    "first_name": "First Name", "last_name": "Last Name", "company_name": "Company Name",
    "phone": "Phone", "email": "Email", "street_address": "Street Address", "city": "City",
    "state": "State", "zip": "ZIP", "customer_type": "Customer Type Comm/Res",
    "gate_code_notes": "Gate Code / Access Notes",
}
CUSTOMER_TYPES = {"": "", "residential": "Residential", "res": "Residential",
                  "commercial": "Commercial", "comm": "Commercial"}
SOURCES = ("referral", "google", "website", "facebook", "flyer", "yard sign", "repeat", "other")


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _digits(v) -> str:
    return "".join(ch for ch in _s(v) if ch.isdigit())[-10:]


def _name_key(v) -> str:
    """Lower case, letters and digits only: 'Ford's Garage, LLC' -> 'fordsgaragellc'."""
    return re.sub(r"[^a-z0-9]", "", _s(v).lower())


def parse_customer_id(text) -> Optional[str]:
    """The customer ID in AI Prowler's answer. Handles CUST-0035 and also
    longer IDs like CUST-2026-25 (older imports), which a plain CUST-\\d+
    would cut short."""
    m = re.search(r"\bCUST-\d+(?:-\d+)*\b", _s(text))
    return m.group(0) if m else None


def _clean(fields: dict, only=None) -> dict:
    """Trim, check and tidy the form. Raises CRMError with a plain message.
    only: the fields the person actually changed (an edit); the phone,
    email and type checks run only on those, so an odd value already in the
    Jobs app (say a customer type "Comm/Res") never blocks an unrelated edit."""
    f = {k: _s(fields.get(k)) for k in JOBS_COLUMNS}
    chk = (lambda k: True) if only is None else (lambda k: k in only)
    if not (f["first_name"] or f["last_name"] or f["company_name"]):
        raise CRMError("Add a name or a company name.")
    if f["phone"] and chk("phone"):
        d = "".join(ch for ch in f["phone"] if ch.isdigit())
        if len(d) == 11 and d.startswith("1"):
            d = d[1:]
        if len(d) != 10:
            raise CRMError("The phone number should have 10 digits, like 386-555-0101.")
    if f["email"] and chk("email") and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", f["email"]):
        raise CRMError("That email address doesn't look right.")
    if chk("customer_type"):
        ct = f["customer_type"].lower()
        if ct not in CUSTOMER_TYPES:
            raise CRMError("Customer type is Residential or Commercial.")
        f["customer_type"] = CUSTOMER_TYPES[ct]
    if f["state"] and chk("state"):
        f["state"] = f["state"].upper() if len(f["state"]) == 2 else f["state"]
    for k, limit in (("first_name", 60), ("last_name", 60), ("company_name", 120), ("street_address", 160),
                     ("city", 80), ("zip", 12), ("gate_code_notes", 500)):
        if chk(k) and len(f[k]) > limit:
            raise CRMError("Something in the form is too long.")
    return f


def find_duplicates(db: str, first_name: str = "", last_name: str = "", company_name: str = "",
                    phone: str = "", email: str = "", exclude: str = "") -> list:
    """Customers that look like the same person: same phone (last 10 digits,
    also an extra contact's phone), same email, or the same full name or
    company. Returns [{customer_id, name, phone, email, why}], strongest first."""
    hits = {}

    def add(cid, why):
        if cid and cid != exclude and cid not in hits:
            hits[cid] = why

    if _digits(phone) and len(_digits(phone)) == 10 or _s(email):
        for m in crm_db.find_customer_by_contact(db, phone=_s(phone) or None, email=_s(email) or None):
            why = {"customer phone": "Same phone number", "contact phone": "Same phone number (an extra contact)",
                   "customer email": "Same email", "contact email": "Same email (an extra contact)"}.get(
                m["matched_on"], "Same phone or email")
            add(m["customer_id"], why)
    person = _name_key(_s(first_name) + _s(last_name))
    company = _name_key(company_name)
    if person or company:
        with reading(db) as conn:
            for r in conn.execute("SELECT customer_id, first_name, last_name, company_name FROM customers"):
                if person and len(person) >= 4 and _name_key((r["first_name"] or "") + (r["last_name"] or "")) == person:
                    add(r["customer_id"], "Same name")
                elif company and len(company) >= 4 and _name_key(r["company_name"]) == company:
                    add(r["customer_id"], "Same company name")
    out = []
    if hits:
        with reading(db) as conn:
            for cid, why in hits.items():
                r = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (cid,)).fetchone()
                if r is not None:
                    out.append({"customer_id": cid, "name": customer_display_name(r), "phone": r["phone"] or "",
                                "email": r["email"] or "", "city": r["city"] if "city" in r.keys() else "",
                                "why": why})
    order = {"Same phone number": 0, "Same email": 1}
    out.sort(key=lambda d: order.get(d["why"], 2))
    return out


def add_customer(db: str, fields: dict, tags: str = "", preferred_contact: str = "", source: str = "",
                 notes: str = "", force: bool = False, actor: str = "crm") -> dict:
    """Add a customer to the Jobs app's list, then save the CRM extras.

    Returns {"customer_id", "message"} when added, or {"duplicates": [...],
    "message"} when someone similar is already there and force is False
    (nothing is added; the app asks "Open them" or "Add anyway")."""
    f = _clean(fields)
    pref = _s(preferred_contact).lower()
    if pref not in ("", "sms", "email", "call"):
        raise CRMError("Preferred contact must be text, email or call.")
    src = _s(source).lower()
    if not force:
        dups = find_duplicates(db, f["first_name"], f["last_name"], f["company_name"], f["phone"], f["email"])
        if dups:
            d = dups[0]
            return {"duplicates": dups, "added": False,
                    "message": f"{d['name']} is already a customer ({d['why'].lower()}). Open them, or add anyway."}
    if CREATE is None:
        raise CRMError(NOT_AVAILABLE)
    updates = {JOBS_COLUMNS[k]: v for k, v in f.items() if v}
    updates["Status Active/Inactive"] = "Active"
    out = CREATE(updates)
    cid = parse_customer_id(out)
    if not cid or str(out).lstrip().startswith("❌"):
        raise CRMError(f"The Jobs app didn't add the customer: {_s(out).splitlines()[0] if _s(out) else 'no answer'}")
    with reading(db) as conn:
        if conn.execute("SELECT 1 FROM customers WHERE customer_id = ?", (cid,)).fetchone() is None:
            raise CRMError(f"The Jobs app said it added {cid}, but it isn't in the customer list.")
    extras = {}
    tag_list = [t for t in _s(tags).split(",") if t.strip()]
    if src:
        tag_list.append(f"source:{src}")
    if tag_list:
        extras["tags"] = tag_list
    if pref:
        extras["preferred_contact"] = pref
    if _s(notes):
        extras["notes"] = _s(notes)[:4000]
    crm_db.update_profile(db, cid, actor=actor, **extras)          # also makes the CRM profile row
    name = customer_display_name({**f, "customer_id": cid})
    return {"customer_id": cid, "added": True, "message": f"Added {name} as {cid}. They're in the Jobs app too."}


def edit_contact(db: str, customer_id: str, fields: dict, version: int = 0, force: bool = False,
                 actor: str = "crm") -> dict:
    """Change name, phone, email, address, type or gate code through the Jobs
    app's own update. version is the customer's version when the form opened
    (the Jobs app's edit-conflict check). Only fields that changed are sent.
    A new phone or email that another customer already has asks first."""
    cid = _s(customer_id)
    cur = crm_db.get_profile(db, cid)
    merged = {k: (_s(fields.get(k)) if k in fields else _s(cur.get(k))) for k in JOBS_COLUMNS}
    f = _clean(merged, only=set(fields))
    changed = {k: v for k, v in f.items() if k in fields and v != _s(cur.get(k))}
    if not changed:
        return {"changed": False, "message": "Nothing changed."}
    if not force and ("phone" in changed or "email" in changed):
        dups = find_duplicates(db, phone=changed.get("phone", ""), email=changed.get("email", ""), exclude=cid)
        if dups:
            d = dups[0]
            return {"duplicates": dups, "changed": False,
                    "message": f"{d['name']} already has that {'phone number' if 'Same phone' in d['why'] else 'email'}. "
                               "Save anyway?"}
    if UPDATE is None:
        raise CRMError(EDIT_NOT_AVAILABLE)
    updates = {JOBS_COLUMNS[k]: v for k, v in changed.items()}
    out = _s(UPDATE(cid, updates, int(version or 0) or None))
    if out.startswith("❌"):
        if "Conflict" in out:
            raise CRMConflict(crm_db.CONFLICT_MSG)
        raise CRMError(out.lstrip("❌ ").splitlines()[0])
    return {"changed": True, "fields": sorted(changed), "message": "Saved. The Jobs app has the new details too."}


# -- crm_app actions (phone app and /crm/) ------------------------------------------------------

def _fields(params: dict) -> dict:
    return {k: params[k] for k in JOBS_COLUMNS if k in params}


def a_customer_new(db: str, tags="", preferred_contact="", source="", notes="", force=False, user="", **params) -> dict:
    return add_customer(db, _fields(params), tags=_s(tags), preferred_contact=_s(preferred_contact),
                        source=_s(source), notes=_s(notes), force=str(force).lower() in ("1", "true", "yes"),
                        actor=user or "phone app")


def a_customer_edit(db: str, customer_id="", version=0, force=False, user="", **params) -> dict:
    try:
        v = int(version or 0)
    except (TypeError, ValueError):
        v = 0
    return edit_contact(db, _s(customer_id), _fields(params), version=v,
                        force=str(force).lower() in ("1", "true", "yes"), actor=user or "phone app")


def a_customer_dups(db: str, first_name="", last_name="", company_name="", phone="", email="", exclude="", **_) -> dict:
    return {"duplicates": find_duplicates(db, first_name, last_name, company_name, phone, email, exclude=_s(exclude)),
            "can_add": CREATE is not None, "can_edit": UPDATE is not None}


ACTIONS = {"customer_new": a_customer_new, "customer_edit": a_customer_edit, "customer_dups": a_customer_dups}
# Same as the Jobs app: owners, managers and staff may add customers (field crew can't open the CRM).
MANAGER_ACTIONS = frozenset()
