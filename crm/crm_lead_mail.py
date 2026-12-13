"""
crm_lead_mail.py - AI Prowler CRM: lead emails from Thumbtack, Angi /
HomeAdvisor, Yelp, Nextdoor and Google Local Services become leads
(2026-12-09, spec 9.6).

Runs inside the existing message sync (crm_comm_sync) - no new mailbox
access: the Service Desk already turns incoming email into tickets, and the
sync reads those. An email whose sender is one of the lead sites is read
here instead of going to the Unmatched inbox as an unknown sender:

  * understood (a name and a phone, email or the site's lead link) -> a lead
    through crm_lead_intake.ingest (repeats ignored);
  * not understood -> the Unmatched inbox with "lead email not understood",
    so nothing is lost.

The parsers read the "Label: value" lines and links these emails carry. They
were written without real sample emails; put real ones (personal details
replaced) in crm\\tests\\fixtures\\lead_mail\\ and tighten them as the sites'
layouts are seen.
"""

from __future__ import annotations

import re

from crm_db import transaction
from crm_schema import utcnow_iso

SENDERS = {
    "thumbtack.com": "thumbtack",
    "angi.com": "angi", "angieslist.com": "angi", "homeadvisor.com": "angi",
    "yelp.com": "yelp", "messaging.yelp.com": "yelp",
    "nextdoor.com": "nextdoor",
    # 2026-12-10 (Lead sources tab, spec 9.14.6): more lead sites. ServiceChannel / Fixxbook work-order emails come
    # in the same way (a known customer gets a service request, anyone else a lead).
    "bark.com": "bark", "porch.com": "porch", "networx.com": "networx", "homeguide.com": "homeguide",
    "houzz.com": "houzz", "servicechannel.com": "servicechannel", "fixxbook.com": "servicechannel",
}
GOOGLE_LSA_WORDS = ("local services", "lsa", "new lead", "guaranteed")

LABELS = {
    "name": ("name", "customer", "customer name", "from", "contact", "client", "homeowner", "requested by"),
    "phone": ("phone", "phone number", "mobile", "cell", "telephone"),
    "email": ("email", "e-mail", "email address"),
    "service": ("service", "service requested", "job", "job type", "project", "category", "task", "request type"),
    "city": ("city", "location", "where", "zip", "zip code", "area", "address"),
    "message": ("message", "details", "description", "project details", "notes", "comments", "additional details"),
}
PHONE_RE = re.compile(r"(?:\+?1[\s.-]?)?\(?\b(\d{3})\)?[\s.-]?(\d{3})[\s.-]?(\d{4})\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ID_RES = (re.compile(r"(?:lead|request|job|project|quote)s?\s*(?:id|#|number)\s*[:#]?\s*([A-Za-z0-9-]{4,})", re.I),
          re.compile(r"/(?:leads?|requests?|jobs?|messages?|conversations?)/([A-Za-z0-9_-]{5,})", re.I))


def source_for(sender: str, text: str = "") -> str | None:
    """The lead source key for an email sender, or None."""
    s = (sender or "").lower().strip()
    dom = s.split("@")[-1]
    for d, key in SENDERS.items():
        if dom == d or dom.endswith("." + d):
            return key
    if dom.endswith("google.com") and any(w in (text or "").lower() for w in GOOGLE_LSA_WORDS):
        return "google_lsa"
    return None


def parse(text: str, sender: str = "") -> dict:
    """{name, phone, email, service, city, message, external_id} - whatever the email carries."""
    out: dict = {}
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    for i, ln in enumerate(lines):
        m = re.match(r"^([A-Za-z][A-Za-z /'-]{1,30})\s*[:\-–]\s*(.*)$", ln)
        if not m:
            continue
        label, value = m.group(1).strip().lower(), m.group(2).strip()
        if not value and i + 1 < len(lines):
            value = lines[i + 1]                       # "Name:" on one line, the value on the next
        for field, names in LABELS.items():
            if label in names and field not in out and value:
                out[field] = value[:500]
    if "phone" not in out:
        m = PHONE_RE.search(text or "")
        if m:
            out["phone"] = "".join(m.groups())
    elif PHONE_RE.search(out["phone"]):
        out["phone"] = "".join(PHONE_RE.search(out["phone"]).groups())
    site = (sender or "").split("@")[-1].lower()
    if "email" not in out:
        for e in EMAIL_RE.findall(text or ""):
            if site and site.split(".")[-2:] == e.lower().split("@")[-1].split(".")[-2:]:
                continue                                  # the site's own addresses
            if any(w in e.lower() for w in ("noreply", "no-reply", "donotreply", "notifications")):
                continue
            out["email"] = e
            break
    for rx in ID_RES:
        m = rx.search(text or "")
        if m:
            out["external_id"] = m.group(1)
            break
    return out


def understood(fields: dict) -> bool:
    return bool(fields.get("name") and (fields.get("phone") or fields.get("email") or fields.get("external_id")))


def handle(db: str, item: dict) -> dict | None:
    """Called by the message sync for each new item. Returns None when the item isn't a lead email (the sync carries
    on as usual), else {status, ...} - the item is then recorded so it's never read twice."""
    if item.get("direction") not in ("in", "internal") or item.get("channel") not in ("note", "email", "portal"):
        return None
    sender = (item.get("email") or "").strip()
    text = item.get("body") or item.get("summary") or ""
    key = source_for(sender, text)
    if not key:
        return None
    import crm_lead_intake
    fields = parse(text, sender)
    if understood(fields):
        try:
            res = crm_lead_intake.ingest(db, key, fields.pop("external_id", "") or item["source_ref"], fields,
                                         raw=text[:20000], received_at=item.get("occurred_at"), actor="lead_mail")
            reason, status = f"lead email - {res.get('message', res['status'])}", "ignored"
        except Exception as e:  # noqa: BLE001 - never lose it
            reason, status, res = f"lead email not understood ({e})", "open", {"status": "error"}
    else:
        reason, status, res = "lead email not understood", "open", {"status": "not_understood"}
    with transaction(db) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO crm_unmatched (source_ref, channel, direction, address, sender_name, summary, body,"
            " occurred_at, reason, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (item["source_ref"], item["channel"], item["direction"], sender, item.get("name"), item["summary"],
             text[:4000], item["occurred_at"], reason[:300], status, utcnow_iso()))
    return {"source_key": key, **res}
