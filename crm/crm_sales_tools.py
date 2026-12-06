"""
crm_sales_tools.py - the CRM Sales tools for Claude, Muse or Grok.

Leads, deals, the sales pipeline and sales reports. crm_mcp_tools adds
these to its TOOLS, so they are registered and role-checked (owner, manager
and staff on the AI Prowler server) together with the other crm_ tools.

CREATE_CUSTOMER is set by crm_mcp_tools.register() to AI Prowler's own
create_customer, so that turning a lead into a customer uses the normal
CUST-#### numbering. When it is not set, a lead can still be linked to a
customer that already exists.
"""

import crm_db
import crm_insights
import crm_sales as sales

CREATE_CUSTOMER = None


def _db():
    import crm_mcp_tools
    return crm_mcp_tools._db()


def _safe(fn):
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except crm_db.CRMError as e:
            return f"Could not do that: {e}"
        except RuntimeError as e:
            return f"CRM is not ready: {e}"
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    return wrapper


def _create_customer(fields: dict) -> str:
    return CREATE_CUSTOMER(fields)


def _money(v) -> str:
    return f"${float(v or 0):,.2f}"


def _deal_line(d) -> str:
    bits = [f"#{d['deal_id']} {d['title']}", d.get("who") or "", _money(d["value"]), d["stage"]]
    if d.get("expected_close"):
        bits.append(f"close {d['expected_close']}")
    if d.get("next_step"):
        bits.append(f"next: {d['next_step']}" + (f" ({d['next_step_at'][:16]})" if d.get("next_step_at") else ""))
    return "- " + ", ".join(b for b in bits if b)


def _lead_line(l) -> str:
    bits = [f"#{l['lead_id']} {l['name']}"]
    if l.get("company") and l["company"] != l["name"]:
        bits[0] += f" ({l['company']})"
    bits += [l.get("phone") or "", l.get("email") or "", f"from {l['source']}" if l.get("source") else "",
             l.get("interest") or "", f"status {l['status']}",
             f"last contact {(l.get('last_contact_at') or 'never')[:10]}"]
    return "- " + ", ".join(b for b in bits if b)


def _events(items, limit=8):
    return [f"  {(e['occurred_at'] or '')[:16]}  {e['kind']}: {e['summary']}" for e in items[:limit]]


def crm_sales_today(owner: str = "") -> str:
    """CRM Sales - What needs doing in sales today: deals whose next step is
    due, deals gone quiet (no activity for a week), new leads nobody has
    contacted yet, and leads gone quiet. Also moves deals whose AI Prowler
    quote was approved or declined. owner: only that person's work.

    Voice examples: "What sales calls do I need to make?", "Any new leads?"."""
    db = _db()
    moved = sales.sync_quotes(db)
    t = sales.sales_today(db, owner=owner)
    lines = []
    if moved:
        lines.append(f"{moved} deal(s) moved because their quote was approved or declined.")
    for key, title in (("next_steps_due", "Next step due"), ("deals_quiet", "Deals gone quiet")):
        if t[key]:
            lines.append(f"{title} ({len(t[key])}):")
            lines += [_deal_line(d) for d in t[key]]
    for key, title in (("leads_new", "New leads, not contacted yet"), ("leads_quiet", "Leads gone quiet")):
        if t[key]:
            lines.append(f"{title} ({len(t[key])}):")
            lines += [_lead_line(l) for l in t[key]]
    return "\n".join(lines) or "Nothing due in sales today."


def crm_add_lead(name: str, phone: str = "", email: str = "", company: str = "", source: str = "",
                 interest: str = "", owner: str = "", notes: str = "") -> str:
    """CRM Sales - Add a lead: someone who might buy but is not a customer
    yet. Needs a name (or company) and a phone or email. source: where they
    came from (website, referral, call, text, email, ad, event, walk-in,
    other). interest: what they want, for example "Window cleaning" or
    "AI Prowler server plan".

    Voice example: "New lead, Sam Patel at Desert Bloom Cafe, 623-555-0404,
    from the home show, wants window cleaning"."""
    l = sales.add_lead(_db(), name, company=company, phone=phone, email=email, source=source,
                       interest=interest, owner=owner, notes=notes)
    return f"Added lead #{l['lead_id']} {l['name']}." + (f" Source: {l['source']}." if l.get("source") else "")


def crm_leads(lead_id: int = 0, search: str = "", status: str = "open", source: str = "", limit: int = 25) -> str:
    """CRM Sales - List or search leads, or show one lead (lead_id) with its
    history and deals. status: open (default), converted, lost, archived, or
    all. search matches name, company, email or phone."""
    db = _db()
    if lead_id:
        l = sales.get_lead(db, lead_id)
        lines = [_lead_line(l)[2:]]
        if l.get("customer_id"):
            lines.append(f"Customer: {l['customer_id']}")
        if l.get("notes"):
            lines.append(f"Notes: {l['notes']}")
        if l.get("lost_reason"):
            lines.append(f"Lost because: {l['lost_reason']}")
        if l["deals"]:
            lines.append("Deals: " + "; ".join(f"#{d['deal_id']} {d['title']} {_money(d['value'])} {d['status']}"
                                               for d in l["deals"]))
        if l["events"]:
            lines.append("History:")
            lines += _events(l["events"])
        return "\n".join(lines)
    rows = sales.list_leads(db, status="" if status == "all" else status, search=search, source=source, limit=limit)
    if not rows:
        return "No leads match."
    return "\n".join([f"{len(rows)} lead(s):"] + [_lead_line(l) for l in rows])


def crm_update_lead(lead_id: int, log_channel: str = "", log_note: str = "", status: str = "",
                    lost_reason: str = "", make_customer: bool = False, customer_id: str = "",
                    name: str = "", company: str = "", phone: str = "", email: str = "", source: str = "",
                    interest: str = "", owner: str = "", notes: str = "") -> str:
    """CRM Sales - Change a lead, log contact with it, or turn it into a
    customer.
    - log_note (+ log_channel call, text, email, visit or note): record what
      happened, e.g. "Left a voicemail".
    - status: lost (give lost_reason), archived, or open.
    - make_customer=True: adds them as an AI Prowler customer (CUST-####)
      and moves their open deals over. Or give customer_id to link a
      customer that already exists.
    Other fields change the lead's details."""
    db = _db()
    out = []
    fields = {k: v for k, v in (("name", name), ("company", company), ("phone", phone), ("email", email),
                                ("source", source), ("interest", interest), ("owner", owner), ("notes", notes),
                                ("status", status), ("lost_reason", lost_reason)) if v}
    if fields:
        sales.update_lead(db, lead_id, **fields)
        out.append("Lead updated.")
    if log_note:
        sales.log_lead_contact(db, lead_id, log_channel or "note", log_note)
        out.append("Contact logged.")
    if make_customer or customer_id:
        r = sales.convert_lead(db, lead_id, create_customer=_create_customer if CREATE_CUSTOMER else None,
                               customer_id=customer_id)
        out.append(f"Lead #{lead_id} is now customer {r['customer_id']}.")
    if not out:
        return "Nothing to change. Give a field, a log_note, or make_customer=True."
    return " ".join(out)


def crm_add_deal(title: str, customer_id: str = "", lead_id: int = 0, value: float = 0, product_id: int = 0,
                 stage: str = "", expected_close: str = "", owner: str = "", next_step: str = "",
                 next_step_at: str = "", quote_id: str = "") -> str:
    """CRM Sales - Open a deal (a sale you are working on) for a customer
    (customer_id) or a lead (lead_id). value in dollars; or product_id to
    use that product's price. stage: a stage name (default the first one).
    expected_close: YYYY-MM-DD. next_step + next_step_at ("tomorrow",
    "2026-12-10 9:00") put it on the sales Today list. quote_id links an AI
    Prowler quote so the deal wins or loses with it."""
    d = sales.add_deal(_db(), title, customer_id=customer_id, lead_id=lead_id, value=value or None,
                       product_id=product_id, stage=stage or None, expected_close=expected_close, owner=owner,
                       next_step=next_step, next_step_at=next_step_at, quote_id=quote_id)
    return f"Opened deal #{d['deal_id']}: {d['title']} for {d['who']}, {_money(d['value'])}, stage {d['stage']}."


def crm_deals(deal_id: int = 0, status: str = "open", stage: str = "", customer_id: str = "",
              closing_by: str = "", limit: int = 50) -> str:
    """CRM Sales - Show the sales pipeline (open deals by stage with totals),
    list deals with filters (status open, won, lost, archived or all;
    stage; customer_id; closing_by YYYY-MM-DD), or show one deal (deal_id)
    with its history."""
    db = _db()
    if deal_id:
        d = sales.get_deal(db, deal_id)
        lines = [_deal_line(d)[2:], f"Status: {d['status']}, chance {d['probability']}%"]
        if d.get("product"):
            lines.append(f"Product: {d['product']}")
        if d.get("quote_id"):
            lines.append(f"Quote: {d['quote_id']}")
        if d.get("lost_reason"):
            lines.append(f"Lost because: {d['lost_reason']}")
        if d["events"]:
            lines.append("History:")
            lines += _events(d["events"])
        return "\n".join(lines)
    if status == "open" and not (stage or customer_id or closing_by):
        lines = []
        for s in sales.pipeline(db):
            lines.append(f"{s['name']} ({s['count']}, {_money(s['total'])}, weighted {_money(s['weighted'])}):")
            lines += [_deal_line(d) for d in s["deals"][:limit]]
        return "\n".join(lines) or "No open deals."
    rows = sales.list_deals(db, status="" if status == "all" else status, stage=stage or None,
                            customer_id=customer_id, closing_by=closing_by, limit=limit)
    if not rows:
        return "No deals match."
    return "\n".join([f"{len(rows)} deal(s), {_money(sum(d['value'] for d in rows))}:"] + [_deal_line(d) for d in rows])


def crm_update_deal(deal_id: int, stage: str = "", lost_reason: str = "", value: float = -1, title: str = "",
                    expected_close: str = "", owner: str = "", next_step: str = "", next_step_at: str = "",
                    quote_id: str = "", archive: bool = False, log_channel: str = "", log_note: str = "") -> str:
    """CRM Sales - Move or change a deal. stage: move it (a Won or Lost stage
    closes it; give lost_reason when lost). value (dollars), title,
    expected_close, owner, next_step, next_step_at, quote_id change details.
    log_note (+ log_channel call, text, email, visit or note) records what
    happened. archive=True hides it without deleting."""
    db = _db()
    fields = {k: v for k, v in (("title", title), ("expected_close", expected_close), ("owner", owner),
                                ("next_step", next_step), ("next_step_at", next_step_at),
                                ("quote_id", quote_id)) if v}
    if value >= 0:
        fields["value"] = value
    if archive:
        fields["status"] = "archived"
    out = []
    if fields or stage:
        d = sales.update_deal(db, deal_id, stage=stage or None, lost_reason=lost_reason, **fields)
        out.append(f"Deal #{deal_id} is now {d['stage']} ({d['status']}), {_money(d['value'])}.")
    if log_note:
        sales.log_deal_activity(db, deal_id, log_channel or "note", log_note)
        out.append("Activity logged.")
    return " ".join(out) or "Nothing to change."


def crm_sales_settings(setup: str = "", stage_name: str = "", stage_id: int = 0, stage_kind: str = "",
                       stage_chance: int = -1, stage_position: int = 0, stage_active: str = "",
                       product_name: str = "", product_id: int = 0, product_price: float = -1,
                       product_billing: str = "", product_active: str = "") -> str:
    """CRM Sales - Show or change the sales setup: pipeline stages and
    products/plans.
    - setup: home_services or software (AI Prowler's own "Software sales"
      stages: New lead, Demo booked, Trial, Proposal, Won, Lost) or blank.
      Only fills in stages when there are none yet.
    - stage_name/stage_id: add or rename a stage; stage_kind open, won or
      lost; stage_chance 0-100 (% chance of winning); stage_position;
      stage_active "no" hides it (only when no open deal uses it).
    - product_name/product_id: add or change a product; product_price;
      product_billing one_time, monthly or yearly; product_active "no".
    With nothing given, shows the current setup."""
    db = _db()
    out = []
    if setup:
        sales.apply_setup(db, setup)
        out.append(f"Setup: {setup}.")
    if stage_name or stage_id:
        s = sales.save_stage(db, stage_name, stage_id=stage_id, position=stage_position or None, kind=stage_kind,
                             probability=None if stage_chance < 0 else stage_chance,
                             active=None if not stage_active else stage_active.lower() in ("yes", "true", "1"))
        out.append(f"Stage #{s['stage_id']} {s['name']} saved.")
    if product_name or product_id:
        p = sales.save_product(db, product_name, price=None if product_price < 0 else product_price,
                               billing=product_billing, product_id=product_id,
                               active=None if not product_active else product_active.lower() in ("yes", "true", "1"))
        out.append(f"Product #{p['product_id']} {p['name']} saved.")
    out.append(f"Sales setup: {sales.get_setup(db) or 'not chosen (home_services is used)'}")
    out.append("Stages: " + ", ".join(f"#{s['stage_id']} {s['name']} ({s['kind']}, {s['probability']}%)"
                                      for s in sales.list_stages(db)))
    prods = sales.list_products(db)
    out.append("Products: " + (", ".join(f"#{p['product_id']} {p['name']} {_money(p['price'])} {p['billing']}"
                                         for p in prods) or "none yet"))
    return "\n".join(out)


def crm_sales_report(kind: str = "pipeline", start: str = "", end: str = "", save_csv: bool = False) -> str:
    """CRM Sales - Sales reports. kind: pipeline (open deals by stage),
    forecast (by expected close month, weighted by chance), win_rate (won
    vs lost and why), sources (which lead sources turn into sales).
    start/end YYYY-MM-DD, default the last 90 days. save_csv writes a CSV
    file you can open in Excel."""
    rep = sales.sales_report(_db(), kind, start=start, end=end)
    lines = [rep["title"], " | ".join(rep["columns"])]
    lines += [" | ".join(str(x) for x in row) for row in rep["rows"]] or ["(no rows)"]
    if rep.get("note"):
        lines.append(rep["note"])
    if save_csv:
        lines.append(f"Saved: {crm_insights.export_csv(rep, 'sales_' + kind)}")
    return "\n".join(lines)


_RAW = (crm_sales_today, crm_add_lead, crm_leads, crm_update_lead, crm_add_deal, crm_deals,
        crm_update_deal, crm_sales_settings, crm_sales_report)

TOOLS = tuple(_safe(fn) for fn in _RAW)
