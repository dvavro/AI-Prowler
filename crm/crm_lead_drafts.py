"""
crm_lead_drafts.py - ready-made messages for LEADS (2026-12-06).

Customers already get drafts from crm_messages. Leads (people who are not
customers yet - for AI Prowler's own sales, every free trial) did not, so the
ready-made AI Prowler messages (trial welcome, trial ending, check-in, renewal,
new feature, we miss you) could not be used on them. This drafts one message
for one lead from a template. The draft is shown with "Open in Email /
Messages" (one-tap send in the person's own app); the CRM itself never sends.

Every draft carries the same opt-out line as group messages. A lead marked
"do_not_contact" in its extra data gets no draft.
"""
from __future__ import annotations

import crm_marketing as mk
import crm_messages
import crm_sales
from crm_db import CRMError


def templates(db: str) -> list:
    """Template list for leads, AI Prowler sales messages first when set up for Software sales."""
    mk.seed_templates(db)
    rows = [{"name": t["name"], "channel": t["channel"], "subject": t.get("subject") or "", "body": t["body"]}
            for t in crm_messages.list_templates(db)]
    if crm_sales.get_setup(db) == "software":
        first = [n for n in mk.SOFTWARE_TEMPLATES]
        rows.sort(key=lambda r: (first.index(r["name"]) if r["name"] in first else len(first), r["name"]))
    return rows


def draft(db: str, lead_id: int, template: str = "", text: str = "", channel: str = "") -> dict:
    lead = crm_sales.get_lead(db, int(lead_id))
    tpl = None
    if template:
        tpl = next((t for t in templates(db) if t["name"] == template), None)
        if tpl is None:
            raise CRMError(f"No message called {template!r}.")
    body = (text or "").strip() or (tpl["body"] if tpl else "")
    if not body:
        raise CRMError("Pick a ready-made message or write your own.")
    business = crm_messages.get_business_name(db) or ""
    first = (lead.get("name") or "").split()[0] if (lead.get("name") or "").strip() else "there"
    values = mk._Blank(first_name=first, name=lead.get("name") or "", company=lead.get("company") or "",
                       business_name=business or "us", review_link=mk.get_review_link(db) or "")
    want = (channel or "").lower()
    if want not in ("email", "sms"):
        want = "email" if (tpl and tpl["channel"] == "email") or lead.get("email") else "sms"
    if want == "email" and not lead.get("email") and lead.get("phone") and not (tpl and tpl["channel"] == "email"):
        want = "sms"
    to = lead.get("email") if want == "email" else lead.get("phone")
    subject = (tpl["subject"] if tpl else "").format_map(values) if want == "email" else ""
    msg = body.format_map(values)
    msg += mk.EMAIL_OPT_OUT.format_map(values) if want == "email" else mk.SMS_OPT_OUT
    blocked = ""
    if (lead.get("extra") or {}).get("do_not_contact"):
        blocked = "This person asked not to be contacted."
    elif not to:
        blocked = f"No {'email' if want == 'email' else 'phone number'} for this person."
    return {"draft": {"channel": want, "to": to or "", "subject": subject, "body": msg,
                      "can_send": not blocked, "blocked_reason": blocked, "lead_id": lead["lead_id"]}}


def mailto_url(to: str, subject: str = "", body: str = "") -> str:
    """mailto: link that opens the computer's own email program with the draft filled in."""
    from urllib.parse import quote
    return f"mailto:{quote(to or '', safe='@,')}?subject={quote(subject or '')}&body={quote(body or '')}"


def open_in_email(to: str, subject: str = "", body: str = "") -> bool:
    """Desktop one-tap send: open the default email program with the draft (the CRM still sends nothing)."""
    import webbrowser
    return bool(to) and webbrowser.open(mailto_url(to, subject, body))


# -- crm_app actions --------------------------------------------------------------------------

def a_templates(db: str, **_) -> dict:
    return {"templates": [{"name": t["name"], "channel": t["channel"]} for t in templates(db)]}


def a_draft(db: str, lead_id=0, template="", text="", channel="", **_) -> dict:
    return draft(db, int(lead_id or 0), str(template or ""), str(text or ""), str(channel or ""))


ACTIONS = {"lead_templates": a_templates, "lead_draft": a_draft}
