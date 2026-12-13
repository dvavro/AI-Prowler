"""
crm_sales.py - AI Prowler CRM, Sales: leads, pipeline stages, products and deals.

Works for any business on AI Prowler and for the AI Prowler team selling AI
Prowler itself (the "software" setup). Rules, as in the rest of the CRM:
writes go only to crm_ tables, nothing is deleted (leads and deals are
archived), and a lead becomes a customer only through AI Prowler's own
create_customer step (passed in as `create_customer`).
"""

import datetime
import json
import re
from typing import Callable, Optional

import crm_db
from crm_db import CRMError, customer_display_name, reading, transaction
from crm_schema import utcnow_iso
from crm_service import _iso, _now, parse_when

LEAD_STATUSES = ("open", "converted", "lost", "archived")
DEAL_STATUSES = ("open", "won", "lost", "archived")
BILLING = ("one_time", "monthly", "yearly")
LEAD_SOURCES = ("website", "referral", "call", "text", "email", "ad", "event", "walk-in", "other")
LEAD_STALE_DAYS = 3      # an open lead with no contact this long shows on Today
DEAL_STALE_DAYS = 7      # an open deal with no activity this long shows on Today

# Ready-made setups. (name, kind, probability %)
SETUPS = {
    "home_services": {
        "label": "Home services",
        "stages": [("New lead", "open", 10), ("Contacted", "open", 25), ("Site visit", "open", 40),
                   ("Quote sent", "open", 60), ("Won", "won", 100), ("Lost", "lost", 0)],
        "products": [],
    },
    "software": {
        "label": "Software sales",
        "stages": [("New lead", "open", 10), ("Demo booked", "open", 30), ("Trial", "open", 50),
                   ("Proposal", "open", 70), ("Won", "won", 100), ("Lost", "lost", 0)],
        # Plan names and prices are placeholders until David confirms them.
        "products": [],
    },
    "blank": {
        "label": "Blank",
        "stages": [("Open", "open", 20), ("Won", "won", 100), ("Lost", "lost", 0)],
        "products": [],
    },
}


def _money(v) -> float:
    try:
        return round(float(v or 0), 2)
    except (TypeError, ValueError):
        raise CRMError(f"{v!r} is not an amount of money.")


def _json(v) -> Optional[str]:
    if v in (None, "", {}):
        return None
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            raise CRMError("Extra fields must be JSON, for example {\"trade\": \"plumbing\"}.")
    if not isinstance(v, dict):
        raise CRMError("Extra fields must be a set of name: value pairs.")
    return json.dumps(v, sort_keys=True)


def _date(v) -> Optional[str]:
    """A due date the user typed (date, date-time or words) as UTC ISO."""
    return _iso(parse_when(v)) if v not in (None, "") else None


def _event(conn, kind, summary, actor, deal_id=None, lead_id=None):
    conn.execute("INSERT INTO crm_sales_events (deal_id, lead_id, kind, summary, user_id, occurred_at) "
                 "VALUES (?,?,?,?,?,?)", (deal_id, lead_id, kind, summary, actor, utcnow_iso()))


# -- setup and stages ----------------------------------------------------------------------

def get_setup(db_path: str) -> str:
    with reading(db_path) as conn:
        row = conn.execute("SELECT value FROM crm_meta WHERE key = 'sales_setup'").fetchone()
    return row["value"] if row else ""


def apply_setup(db_path: str, setup: str = "home_services") -> dict:
    """Seed stages (and products) the first time Sales is used. Never touches
    a business that already has stages."""
    if setup not in SETUPS:
        raise CRMError(f"Setup must be one of: {', '.join(SETUPS)}.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        has = conn.execute("SELECT COUNT(*) FROM crm_stages").fetchone()[0]
        if not has:
            for pos, (name, kind, prob) in enumerate(SETUPS[setup]["stages"], start=1):
                conn.execute("INSERT INTO crm_stages (name, position, kind, probability, created_at, last_edited_at) "
                             "VALUES (?,?,?,?,?,?)", (name, pos, kind, prob, now, now))
            for name, price, billing in SETUPS[setup]["products"]:
                conn.execute("INSERT INTO crm_products (name, price, billing, created_at, last_edited_at) "
                             "VALUES (?,?,?,?,?)", (name, price, billing, now, now))
            conn.execute("INSERT INTO crm_meta (key, value) VALUES ('sales_setup', ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (setup,))
    return {"setup": get_setup(db_path), "stages": list_stages(db_path)}


def _ensure_setup(db_path: str):
    with reading(db_path) as conn:
        has = conn.execute("SELECT COUNT(*) FROM crm_stages").fetchone()[0]
    if not has:
        apply_setup(db_path, "home_services")


def list_stages(db_path: str, include_inactive: bool = False) -> list:
    with reading(db_path) as conn:
        sql = "SELECT * FROM crm_stages" + ("" if include_inactive else " WHERE is_active = 1") + " ORDER BY position, stage_id"
        return [dict(r) for r in conn.execute(sql)]


def save_stage(db_path: str, name: str, stage_id: int = 0, position: Optional[int] = None,
               kind: str = "", probability: Optional[int] = None, active: Optional[bool] = None) -> dict:
    """Add a stage (stage_id 0) or rename / move / retire one. Empty
    kind / probability keep the current value (new stages: open, 10%)."""
    name = (name or "").strip()
    if kind and kind not in ("open", "won", "lost"):
        raise CRMError("Stage kind must be open, won or lost.")
    if probability is not None and not 0 <= int(probability) <= 100:
        raise CRMError("Probability must be 0 to 100.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if not stage_id:
            if not name:
                raise CRMError("A stage needs a name.")
            pos = position or (conn.execute("SELECT COALESCE(MAX(position), 0) + 1 FROM crm_stages").fetchone()[0])
            cur = conn.execute("INSERT INTO crm_stages (name, position, kind, probability, created_at, last_edited_at) "
                               "VALUES (?,?,?,?,?,?)", (name, pos, kind or "open", 10 if probability is None else int(probability), now, now))
            stage_id = cur.lastrowid
        else:
            row = conn.execute("SELECT * FROM crm_stages WHERE stage_id = ?", (stage_id,)).fetchone()
            if row is None:
                raise CRMError(f"No stage #{stage_id}.")
            if active is False and conn.execute("SELECT COUNT(*) FROM crm_deals WHERE stage_id = ? AND status = 'open'",
                                                (stage_id,)).fetchone()[0]:
                raise CRMError("Move the open deals out of this stage before turning it off.")
            conn.execute("UPDATE crm_stages SET name = ?, position = ?, kind = ?, probability = ?, is_active = ?, "
                         "last_edited_at = ? WHERE stage_id = ?",
                         (name or row["name"], position or row["position"], kind if kind else row["kind"],
                          row["probability"] if probability is None else int(probability),
                          row["is_active"] if active is None else int(bool(active)), now, stage_id))
    return [s for s in list_stages(db_path, True) if s["stage_id"] == stage_id][0]


def _stage(conn, stage) -> dict:
    """Find a stage by id or name (case does not matter)."""
    if isinstance(stage, int) or str(stage).isdigit():
        row = conn.execute("SELECT * FROM crm_stages WHERE stage_id = ? AND is_active = 1", (int(stage),)).fetchone()
    else:
        row = conn.execute("SELECT * FROM crm_stages WHERE lower(name) = lower(?) AND is_active = 1",
                           (str(stage).strip(),)).fetchone()
    if row is None:
        names = ", ".join(r["name"] for r in conn.execute("SELECT name FROM crm_stages WHERE is_active = 1 ORDER BY position"))
        raise CRMError(f"No stage {stage!r}. Stages: {names}.")
    return dict(row)


# -- products --------------------------------------------------------------------------------

def list_products(db_path: str, include_inactive: bool = False) -> list:
    with reading(db_path) as conn:
        sql = "SELECT * FROM crm_products" + ("" if include_inactive else " WHERE is_active = 1") + " ORDER BY name"
        return [dict(r) for r in conn.execute(sql)]


def save_product(db_path: str, name: str, price=0, billing: str = "", product_id: int = 0,
                 active: Optional[bool] = None) -> dict:
    """Add a product (product_id 0) or change one. Empty price / billing keep
    the current value (new products: one_time)."""
    if billing and billing not in BILLING:
        raise CRMError(f"Billing must be one of: {', '.join(BILLING)}.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if not product_id:
            if not (name or "").strip():
                raise CRMError("A product needs a name.")
            product_id = conn.execute("INSERT INTO crm_products (name, price, billing, created_at, last_edited_at) "
                                      "VALUES (?,?,?,?,?)", (name.strip(), _money(price or 0), billing or "one_time", now, now)).lastrowid
        else:
            row = conn.execute("SELECT * FROM crm_products WHERE product_id = ?", (product_id,)).fetchone()
            if row is None:
                raise CRMError(f"No product #{product_id}.")
            conn.execute("UPDATE crm_products SET name = ?, price = ?, billing = ?, is_active = ?, last_edited_at = ? "
                         "WHERE product_id = ?", ((name or row["name"]).strip(), _money(price) if price not in ("", None) else row["price"],
                                                  billing or row["billing"], row["is_active"] if active is None else int(bool(active)),
                                                  now, product_id))
    return [p for p in list_products(db_path, True) if p["product_id"] == product_id][0]


# -- leads -----------------------------------------------------------------------------------

def add_lead(db_path: str, name: str, company: str = "", phone: str = "", email: str = "", source: str = "",
             interest: str = "", owner: str = "", notes: str = "", extra=None, actor: str = "assistant") -> dict:
    name = (name or "").strip()
    if not name and not (company or "").strip():
        raise CRMError("A lead needs a name or a company.")
    if not (phone or email):
        raise CRMError("Give a phone number or an email so someone can reach this lead.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        lead_id = conn.execute(
            "INSERT INTO crm_leads (name, company, phone, email, source, interest, owner, notes, extra, "
            "last_contact_at, created_by, created_at, last_edited_by, last_edited_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name or company.strip(), company or None, phone or None, email or None, (source or "").strip().lower() or None,
             interest or None, owner or None, notes or None, _json(extra), None, actor, now, actor, now)).lastrowid
        _event(conn, "created", f"Lead added{' from ' + source if source else ''}", actor, lead_id=lead_id)
    return get_lead(db_path, lead_id)


def get_lead(db_path: str, lead_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_leads WHERE lead_id = ?", (lead_id,)).fetchone()
        if row is None:
            raise CRMError(f"No lead #{lead_id}.")
        lead = dict(row)
        lead["extra"] = json.loads(lead["extra"]) if lead["extra"] else {}
        lead["events"] = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_sales_events WHERE lead_id = ? ORDER BY occurred_at DESC, event_id DESC LIMIT 50", (lead_id,))]
        lead["deals"] = [dict(r) for r in conn.execute(
            "SELECT deal_id, title, value, status FROM crm_deals WHERE lead_id = ? ORDER BY deal_id", (lead_id,))]
    return lead


def list_leads(db_path: str, status: str = "open", search: str = "", source: str = "", owner: str = "",
               limit: int = 100) -> list:
    sql, args = "SELECT * FROM crm_leads WHERE 1 = 1", []
    if status:
        sql += " AND status = ?"
        args.append(status)
    if search:
        like = f"%{search.strip().lower()}%"
        digits = re.sub(r"\D", "", search)
        sql += " AND (lower(name) LIKE ? OR lower(COALESCE(company,'')) LIKE ? OR lower(COALESCE(email,'')) LIKE ?"
        args += [like, like, like]
        if len(digits) >= 4:
            sql += " OR replace(replace(replace(replace(COALESCE(phone,''),'-',''),' ',''),'(',''),')','') LIKE ?"
            args.append(f"%{digits}%")
        sql += ")"
    if source:
        sql += " AND source = ?"
        args.append(source.strip().lower())
    if owner:
        sql += " AND owner = ?"
        args.append(owner)
    sql += " ORDER BY COALESCE(last_contact_at, created_at) DESC LIMIT ?"
    args.append(int(limit))
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute(sql, args)]


def update_lead(db_path: str, lead_id: int, actor: str = "assistant", **fields) -> dict:
    allowed = {"name", "company", "phone", "email", "source", "interest", "owner", "notes", "status",
               "lost_reason", "extra"}
    bad = set(fields) - allowed
    if bad:
        raise CRMError(f"Cannot change {', '.join(sorted(bad))} on a lead.")
    if "status" in fields and fields["status"] not in LEAD_STATUSES:
        raise CRMError(f"Lead status must be one of: {', '.join(LEAD_STATUSES)}.")
    if fields.get("status") == "converted":
        raise CRMError("Use convert_lead to turn a lead into a customer.")
    if "extra" in fields:
        old = get_lead(db_path, lead_id)["extra"]
        new = json.loads(_json(fields["extra"]) or "{}")
        fields["extra"] = json.dumps({**old, **new}, sort_keys=True)
    if not fields:
        raise CRMError("Nothing to change.")
    with transaction(db_path) as conn:
        if conn.execute("SELECT 1 FROM crm_leads WHERE lead_id = ?", (lead_id,)).fetchone() is None:
            raise CRMError(f"No lead #{lead_id}.")
        sets = ", ".join(f"{k} = ?" for k in fields)
        conn.execute(f"UPDATE crm_leads SET {sets}, last_edited_by = ?, last_edited_at = ?, version = version + 1 "
                     "WHERE lead_id = ?", (*fields.values(), actor, utcnow_iso(), lead_id))
        if "status" in fields:
            _event(conn, fields["status"], f"Lead marked {fields['status']}"
                   + (f": {fields.get('lost_reason')}" if fields.get("lost_reason") else ""), actor, lead_id=lead_id)
    return get_lead(db_path, lead_id)


def log_lead_contact(db_path: str, lead_id: int, channel: str, summary: str, actor: str = "assistant") -> dict:
    if not (summary or "").strip():
        raise CRMError("Say what happened.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if conn.execute("SELECT 1 FROM crm_leads WHERE lead_id = ?", (lead_id,)).fetchone() is None:
            raise CRMError(f"No lead #{lead_id}.")
        _event(conn, channel or "note", summary.strip(), actor, lead_id=lead_id)
        if channel in ("call", "sms", "email", "visit", "text"):
            conn.execute("UPDATE crm_leads SET last_contact_at = ? WHERE lead_id = ?", (now, lead_id))
    return get_lead(db_path, lead_id)


def _parse_customer_id(text: str) -> Optional[str]:
    # 2026-12-08: also longer IDs like CUST-2026-25 (older imports); \d{3,} alone
    # cut those to CUST-2026 and linked the lead to the wrong customer or none.
    m = re.search(r"\bCUST-\d+(?:-\d+)*\b", str(text or ""))
    return m.group(0) if m else None


def convert_lead(db_path: str, lead_id: int, create_customer: Optional[Callable[[dict], str]] = None,
                 customer_id: str = "", actor: str = "assistant") -> dict:
    """Turn a lead into a customer. Either links an existing customer_id or
    calls AI Prowler's create_customer (which assigns CUST-####). Open deals
    for the lead move to the new customer."""
    lead = get_lead(db_path, lead_id)
    if lead["status"] == "converted":
        raise CRMError(f"Lead #{lead_id} is already customer {lead['customer_id']}.")
    if not customer_id:
        if create_customer is None:
            raise CRMError("Adding customers is not available here. Add the customer in AI Prowler, then link it.")
        first, _, last = (lead["name"] or "").partition(" ")
        fields = {"First Name": first, "Last Name": last, "Company Name": lead.get("company") or "",
                  "Phone": lead.get("phone") or "", "Email": lead.get("email") or "",
                  "Status Active/Inactive": "Active"}
        out = create_customer({k: v for k, v in fields.items() if v})
        customer_id = _parse_customer_id(out)
        if not customer_id:
            raise CRMError(f"AI Prowler did not add the customer: {out}")
    with transaction(db_path) as conn:
        if conn.execute("SELECT 1 FROM customers WHERE customer_id = ?", (customer_id,)).fetchone() is None:
            raise CRMError(f"No customer with id {customer_id!r}.")
        now = utcnow_iso()
        conn.execute("UPDATE crm_leads SET status = 'converted', customer_id = ?, last_edited_by = ?, last_edited_at = ?, "
                     "version = version + 1 WHERE lead_id = ?", (customer_id, actor, now, lead_id))
        conn.execute("UPDATE crm_deals SET customer_id = ?, last_edited_by = ?, last_edited_at = ? "
                     "WHERE lead_id = ? AND customer_id IS NULL", (customer_id, actor, now, lead_id))
        _event(conn, "converted", f"Became customer {customer_id}", actor, lead_id=lead_id)
    # Keep the lead's source as a tag so marketing results can use it.
    if lead.get("source"):
        crm_db.add_tags(db_path, customer_id, [f"source:{lead['source']}"], actor=actor)
    return {"lead_id": lead_id, "customer_id": customer_id}


# -- deals -----------------------------------------------------------------------------------

def _who(conn, customer_id, lead_id) -> str:
    if customer_id:
        row = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (customer_id,)).fetchone()
        if row is None:
            raise CRMError(f"No customer with id {customer_id!r}.")
        return customer_display_name(row)
    row = conn.execute("SELECT name, company FROM crm_leads WHERE lead_id = ?", (lead_id,)).fetchone()
    if row is None:
        raise CRMError(f"No lead #{lead_id}.")
    return row["name"] + (f" ({row['company']})" if row["company"] and row["company"] != row["name"] else "")


def add_deal(db_path: str, title: str, customer_id: str = "", lead_id: int = 0, value=None, product_id: int = 0,
             stage=None, expected_close: str = "", owner: str = "", next_step: str = "", next_step_at: str = "",
             quote_id: str = "", extra=None, actor: str = "assistant") -> dict:
    if not (title or "").strip():
        raise CRMError("A deal needs a title, for example \"Spring window cleaning\".")
    if bool(customer_id) == bool(lead_id):
        raise CRMError("A deal is for one customer or one lead.")
    _ensure_setup(db_path)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        who = _who(conn, customer_id or None, lead_id or None)
        st = _stage(conn, stage) if stage not in (None, "", 0) else dict(conn.execute(
            "SELECT * FROM crm_stages WHERE is_active = 1 AND kind = 'open' ORDER BY position LIMIT 1").fetchone())
        price = None
        if product_id:
            p = conn.execute("SELECT * FROM crm_products WHERE product_id = ? AND is_active = 1", (product_id,)).fetchone()
            if p is None:
                raise CRMError(f"No product #{product_id}.")
            price = p["price"]
        val = _money(value if value not in (None, "") else (price or 0))
        status = "open" if st["kind"] == "open" else st["kind"]
        deal_id = conn.execute(
            "INSERT INTO crm_deals (customer_id, lead_id, title, value, product_id, stage_id, status, expected_close, owner, "
            "next_step, next_step_at, quote_id, extra, won_at, lost_at, last_activity_at, created_by, created_at, "
            "last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (customer_id or None, lead_id or None, title.strip(), val, product_id or None, st["stage_id"], status,
             expected_close[:10] if expected_close else None, owner or None, next_step or None, _date(next_step_at),
             quote_id or None, _json(extra), now if status == "won" else None, now if status == "lost" else None,
             now, actor, now, actor, now)).lastrowid
        _event(conn, "created", f"Deal opened for {who}: {title.strip()} (${val:,.2f}, {st['name']})", actor, deal_id=deal_id)
    return get_deal(db_path, deal_id)


def get_deal(db_path: str, deal_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT d.*, s.name AS stage, s.kind AS stage_kind, s.probability, p.name AS product "
                           "FROM crm_deals d JOIN crm_stages s ON s.stage_id = d.stage_id "
                           "LEFT JOIN crm_products p ON p.product_id = d.product_id WHERE d.deal_id = ?",
                           (deal_id,)).fetchone()
        if row is None:
            raise CRMError(f"No deal #{deal_id}.")
        d = dict(row)
        d["who"] = _who(conn, d["customer_id"], d["lead_id"])
        d["extra"] = json.loads(d["extra"]) if d["extra"] else {}
        d["events"] = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_sales_events WHERE deal_id = ? ORDER BY occurred_at DESC, event_id DESC LIMIT 50", (deal_id,))]
    return d


def list_deals(db_path: str, status: str = "open", stage=None, customer_id: str = "", lead_id: int = 0,
               owner: str = "", closing_by: str = "", limit: int = 200) -> list:
    _ensure_setup(db_path)
    sql = ("SELECT d.*, s.name AS stage, s.position, s.probability, p.name AS product, "
           "TRIM(COALESCE(c.first_name,'') || ' ' || COALESCE(c.last_name,'')) AS cust_person, c.company_name, "
           "l.name AS lead_name, l.company AS lead_company "
           "FROM crm_deals d JOIN crm_stages s ON s.stage_id = d.stage_id "
           "LEFT JOIN crm_products p ON p.product_id = d.product_id "
           "LEFT JOIN customers c ON c.customer_id = d.customer_id "
           "LEFT JOIN crm_leads l ON l.lead_id = d.lead_id WHERE 1 = 1")
    args = []
    if status:
        sql += " AND d.status = ?"
        args.append(status)
    if stage not in (None, "", 0):
        with reading(db_path) as conn:
            sql += " AND d.stage_id = ?"
            args.append(_stage(conn, stage)["stage_id"])
    if customer_id:
        sql += " AND d.customer_id = ?"
        args.append(customer_id)
    if lead_id:
        sql += " AND d.lead_id = ?"
        args.append(lead_id)
    if owner:
        sql += " AND d.owner = ?"
        args.append(owner)
    if closing_by:
        sql += " AND d.expected_close IS NOT NULL AND d.expected_close <= ?"
        args.append(closing_by[:10])
    sql += " ORDER BY s.position, COALESCE(d.expected_close, '9999'), d.value DESC LIMIT ?"
    args.append(int(limit))
    out = []
    with reading(db_path) as conn:
        for r in conn.execute(sql, args):
            d = dict(r)
            if d["customer_id"]:
                person, company = d.pop("cust_person") or "", d.pop("company_name") or ""
                d["who"] = f"{person} ({company})" if person and company else (company or person or d["customer_id"])
            else:
                d.pop("cust_person"), d.pop("company_name")
                d["who"] = d["lead_name"] or ""
            out.append(d)
    return out


def update_deal(db_path: str, deal_id: int, actor: str = "assistant", stage=None, lost_reason: str = "",
                expected_version=None, **fields) -> dict:
    """Change a deal. stage moves it (a won/lost stage closes it); status
    'archived' hides it; other fields: title, value, product_id,
    expected_close, owner, next_step, next_step_at, quote_id, extra.
    expected_version: see crm_db.check_version."""
    allowed = {"title", "value", "product_id", "expected_close", "owner", "next_step", "next_step_at",
               "quote_id", "extra", "status"}
    bad = set(fields) - allowed
    if bad:
        raise CRMError(f"Cannot change {', '.join(sorted(bad))} on a deal.")
    if "status" in fields and fields["status"] not in ("open", "archived"):
        raise CRMError("Move a deal to a Won or Lost stage to close it; status can only be open or archived here.")
    old = get_deal(db_path, deal_id)
    if "value" in fields:
        fields["value"] = _money(fields["value"])
    if "next_step_at" in fields:
        fields["next_step_at"] = _date(fields["next_step_at"])
    if "expected_close" in fields:
        fields["expected_close"] = (fields["expected_close"] or "")[:10] or None
    if "extra" in fields:
        fields["extra"] = json.dumps({**old["extra"], **json.loads(_json(fields["extra"]) or "{}")}, sort_keys=True)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        from crm_db import check_version
        check_version(conn, "crm_deals", "deal_id", deal_id, expected_version)
        notes = []
        if stage not in (None, "", 0):
            st = _stage(conn, stage)
            if st["stage_id"] != old["stage_id"]:
                fields["stage_id"] = st["stage_id"]
                fields["status"] = "open" if st["kind"] == "open" else st["kind"]
                fields["won_at"] = now if st["kind"] == "won" else None
                fields["lost_at"] = now if st["kind"] == "lost" else None
                if st["kind"] == "lost":
                    fields["lost_reason"] = lost_reason or None
                notes.append(("won" if st["kind"] == "won" else "lost" if st["kind"] == "lost" else "stage",
                              f"{old['stage']} -> {st['name']}" + (f" ({lost_reason})" if lost_reason else "")))
        if not fields:
            raise CRMError("Nothing to change.")
        for k in ("value", "next_step", "expected_close", "owner"):
            if k in fields and fields[k] != old.get(k):
                notes.append(("note", f"{k.replace('_', ' ')}: {old.get(k) or '-'} -> {fields[k] or '-'}"))
        sets = ", ".join(f"{k} = ?" for k in fields)
        conn.execute(f"UPDATE crm_deals SET {sets}, last_activity_at = ?, last_edited_by = ?, last_edited_at = ?, "
                     "version = version + 1 WHERE deal_id = ?", (*fields.values(), now, actor, now, deal_id))
        for kind, text in notes:
            _event(conn, kind, text, actor, deal_id=deal_id)
    if fields.get("status") == "won" and old["status"] != "won":
        try:                       # Software sales: start onboarding (the deal is won either way)
            import crm_software
            crm_software.on_deal_won(db_path, deal_id, actor=actor)
        except Exception as e:
            print(f"CRM: onboarding not started for deal #{deal_id}: {e}")
    return get_deal(db_path, deal_id)


def log_deal_activity(db_path: str, deal_id: int, channel: str, summary: str, actor: str = "assistant") -> dict:
    if not (summary or "").strip():
        raise CRMError("Say what happened.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        row = conn.execute("SELECT lead_id FROM crm_deals WHERE deal_id = ?", (deal_id,)).fetchone()
        if row is None:
            raise CRMError(f"No deal #{deal_id}.")
        _event(conn, channel or "note", summary.strip(), actor, deal_id=deal_id)
        conn.execute("UPDATE crm_deals SET last_activity_at = ? WHERE deal_id = ?", (now, deal_id))
        if row["lead_id"] and channel in ("call", "sms", "email", "visit", "text"):
            conn.execute("UPDATE crm_leads SET last_contact_at = ? WHERE lead_id = ?", (now, row["lead_id"]))
    return get_deal(db_path, deal_id)


def sync_quotes(db_path: str, actor: str = "quote sync") -> int:
    """A deal linked to a quote follows it: Approved -> first Won stage,
    Declined -> first Lost stage. Returns how many deals moved."""
    moved = 0
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT d.deal_id, q.status AS q_status FROM crm_deals d JOIN quotes q ON q.quote_id = d.quote_id "
            "WHERE d.status = 'open'")]
        won = conn.execute("SELECT stage_id FROM crm_stages WHERE kind = 'won' AND is_active = 1 ORDER BY position LIMIT 1").fetchone()
        lost = conn.execute("SELECT stage_id FROM crm_stages WHERE kind = 'lost' AND is_active = 1 ORDER BY position LIMIT 1").fetchone()
    for r in rows:
        s = (r["q_status"] or "").strip().lower()
        target = won if s in ("approved", "accepted", "won") else lost if s in ("declined", "rejected", "lost") else None
        if target:
            update_deal(db_path, r["deal_id"], actor=actor, stage=target["stage_id"],
                        lost_reason="Quote declined" if target is lost else "")
            moved += 1
    return moved


# -- Today, pipeline and reports -------------------------------------------------------------

def sales_today(db_path: str, owner: str = "", now: Optional[datetime.datetime] = None) -> dict:
    """Deals whose next step is due, deals and leads gone quiet, new leads not yet contacted."""
    now = _now(now)
    now_s = _iso(now)
    deal_quiet = _iso(now - datetime.timedelta(days=DEAL_STALE_DAYS))
    lead_quiet = _iso(now - datetime.timedelta(days=LEAD_STALE_DAYS))
    own = " AND (owner = ? OR owner IS NULL)" if owner else ""
    oa = [owner] if owner else []
    deals = [d for d in list_deals(db_path, status="open") if not owner or d["owner"] in (owner, None)]
    with reading(db_path) as conn:
        leads_new = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_leads WHERE status = 'open' AND last_contact_at IS NULL" + own +
            " ORDER BY created_at", oa)]
        leads_quiet = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_leads WHERE status = 'open' AND last_contact_at IS NOT NULL AND last_contact_at < ?" + own +
            " ORDER BY last_contact_at", [lead_quiet] + oa)]
    return {
        "next_steps_due": [d for d in deals if d["next_step_at"] and d["next_step_at"] <= now_s],
        "deals_quiet": [d for d in deals if not (d["next_step_at"] and d["next_step_at"] > now_s)
                        and (d["last_activity_at"] or d["created_at"]) < deal_quiet
                        and not (d["next_step_at"] and d["next_step_at"] <= now_s)],
        "leads_new": leads_new,
        "leads_quiet": leads_quiet,
    }


def pipeline(db_path: str) -> list:
    """Open deals grouped by stage, with totals, in stage order."""
    _ensure_setup(db_path)
    deals = list_deals(db_path, status="open")
    out = []
    for s in list_stages(db_path):
        if s["kind"] != "open":
            continue
        ds = [d for d in deals if d["stage_id"] == s["stage_id"]]
        out.append({**s, "deals": ds, "count": len(ds), "total": round(sum(d["value"] for d in ds), 2),
                    "weighted": round(sum(d["value"] for d in ds) * s["probability"] / 100, 2)})
    return out


def sales_report(db_path: str, kind: str = "pipeline", start: str = "", end: str = "") -> dict:
    """kind: pipeline / forecast / win_rate / sources. start/end YYYY-MM-DD,
    default the last 90 days (forecast: the next 6 months)."""
    today = datetime.date.today()
    start = start or (today - datetime.timedelta(days=90)).isoformat()
    end = end or (today + datetime.timedelta(days=1)).isoformat()   # stamps are UTC, a day ahead at night
    if kind == "pipeline":
        rows = [[s["name"], s["count"], s["total"], s["probability"], s["weighted"]] for s in pipeline(db_path)]
        return {"title": "Open deals by stage", "columns": ["Stage", "Deals", "Value ($)", "Chance (%)", "Weighted ($)"],
                "rows": rows, "note": f"Total open ${sum(r[2] for r in rows):,.2f}, weighted ${sum(r[4] for r in rows):,.2f}."}
    if kind == "forecast":
        by = {}
        for d in list_deals(db_path, status="open"):
            month = (d["expected_close"] or "")[:7] or "No date"
            b = by.setdefault(month, [0, 0.0, 0.0])
            b[0] += 1
            b[1] += d["value"]
            b[2] += d["value"] * d["probability"] / 100
        rows = [[m, v[0], round(v[1], 2), round(v[2], 2)] for m, v in sorted(by.items())]
        return {"title": "Forecast by expected close month", "columns": ["Month", "Deals", "Value ($)", "Weighted ($)"],
                "rows": rows, "note": "Weighted = value x the stage's chance of winning."}
    with reading(db_path) as conn:
        closed = [dict(r) for r in conn.execute(
            "SELECT d.*, l.source AS lead_source FROM crm_deals d LEFT JOIN crm_leads l ON l.lead_id = d.lead_id "
            "WHERE d.status IN ('won','lost') AND substr(COALESCE(d.won_at, d.lost_at), 1, 10) BETWEEN ? AND ?",
            (start, end))]
        leads = [dict(r) for r in conn.execute(
            "SELECT source, status FROM crm_leads WHERE substr(created_at, 1, 10) BETWEEN ? AND ?", (start, end))]
    if kind == "win_rate":
        won = [d for d in closed if d["status"] == "won"]
        days = [(datetime.date.fromisoformat(d["won_at"][:10]) - datetime.date.fromisoformat(d["created_at"][:10])).days
                for d in won]
        lost_reasons = {}
        for d in closed:
            if d["status"] == "lost":
                lost_reasons[d["lost_reason"] or "No reason given"] = lost_reasons.get(d["lost_reason"] or "No reason given", 0) + 1
        rows = [["Won", len(won), round(sum(d["value"] for d in won), 2)],
                ["Lost", len(closed) - len(won), round(sum(d["value"] for d in closed if d["status"] == "lost"), 2)]]
        rows += [[f"Lost: {k}", v, ""] for k, v in sorted(lost_reasons.items(), key=lambda x: -x[1])]
        rate = f"{100 * len(won) / len(closed):.0f}%" if closed else "-"
        avg = f"{sum(days) / len(days):.0f} days" if days else "-"
        return {"title": f"Won and lost deals {start} to {end}", "columns": ["Result", "Deals", "Value ($)"],
                "rows": rows, "note": f"Win rate {rate}. Average time to win {avg}."}
    if kind == "sources":
        by = {}
        for l in leads:
            b = by.setdefault(l["source"] or "unknown", [0, 0, 0, 0.0])
            b[0] += 1
            b[1] += l["status"] == "converted"
        for d in closed:
            if d["status"] == "won":
                b = by.setdefault(d["lead_source"] or "existing customer", [0, 0, 0, 0.0])
                b[2] += 1
                b[3] += d["value"]
        rows = [[k, v[0], v[1], v[2], round(v[3], 2)] for k, v in sorted(by.items(), key=lambda x: -x[1][3])]
        return {"title": f"Results by lead source {start} to {end}",
                "columns": ["Source", "New leads", "Became customers", "Deals won", "Won value ($)"], "rows": rows, "note": ""}
    raise CRMError("Report kind must be pipeline, forecast, win_rate or sources.")
