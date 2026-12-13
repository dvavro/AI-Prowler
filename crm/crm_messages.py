"""
crm_messages.py - AI Prowler CRM, Phase 3: message templates, reply drafts
and the satisfaction check.

The CRM never sends anything itself. It drafts the message, picks the right
channel and number or address, and checks the customer may be contacted.
Sending is done with AI Prowler's existing send_sms / send_email tools, which
keep their review-before-send setting; the sent message then comes back onto
the timeline through crm_comm_sync.
"""

import datetime
import re
from typing import Optional

from crm_db import CRMError, get_profile, reading, transaction
from crm_schema import utcnow_iso

DEFAULT_TEMPLATES = {
    "satisfaction_check": ("sms", None,
        "Hi {first_name}, thanks for letting {business_name} help with \"{request_title}\". "
        "How did we do? Reply with a number from 1 (poor) to 5 (great)."),
    "check_in": ("any", "Checking in",
        "Hi {first_name}, just checking that everything is still good after our visit. "
        "Let us know if anything needs another look. - {business_name}"),
    "follow_up_quote": ("any", "Your quote",
        "Hi {first_name}, following up on the quote we sent. Happy to answer any questions "
        "or get you on the schedule. - {business_name}"),
    "running_late": ("sms", None,
        "Hi {first_name}, this is {business_name}. Our crew is running a little late today. "
        "Sorry about that, we'll be there as soon as we can."),
    "thank_you": ("any", "Thank you",
        "Hi {first_name}, thank you for choosing {business_name}. We appreciate your business!"),
    "win_back": ("any", "We'd love to help again",
        "Hi {first_name}, it's been a while! {business_name} has openings coming up. "
        "Reply if you'd like us to put you on the schedule."),
}

RATING_WINDOW_DAYS = 7      # a 1-5 reply counts for a request resolved in the last 7 days
LOW_RATING = 2              # 1 or 2 creates a call-back follow-up


class _Blank(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def seed_templates(db_path: str) -> None:
    now = utcnow_iso()
    with transaction(db_path) as conn:
        for name, (channel, subject, body) in DEFAULT_TEMPLATES.items():
            conn.execute(
                "INSERT OR IGNORE INTO crm_templates (name, channel, subject, body, created_at, "
                "last_edited_by, last_edited_at) VALUES (?,?,?,?,?, 'crm', ?)",
                (name, channel, subject, body, now, now))


def list_templates(db_path: str) -> list:
    seed_templates(db_path)
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM crm_templates WHERE is_active = 1 ORDER BY name")]


def save_template(db_path: str, name: str, body: str, channel: str = "any",
                  subject: Optional[str] = None, actor: str = "crm") -> dict:
    name = re.sub(r"[^a-z0-9_]+", "_", (name or "").strip().lower()).strip("_")
    if not name:
        raise CRMError("A template needs a name.")
    if not body or not body.strip():
        raise CRMError("A template needs some text.")
    if channel not in ("sms", "email", "any"):
        raise CRMError("Template channel must be sms, email or any.")
    seed_templates(db_path)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        conn.execute(
            "INSERT INTO crm_templates (name, channel, subject, body, created_at, last_edited_by, last_edited_at) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET channel = excluded.channel, "
            "subject = excluded.subject, body = excluded.body, is_active = 1, "
            "last_edited_by = excluded.last_edited_by, last_edited_at = excluded.last_edited_at",
            (name, channel, subject, body.strip(), now, actor, now))
        row = conn.execute("SELECT * FROM crm_templates WHERE name = ?", (name,)).fetchone()
    return dict(row)


def get_business_name(db_path: str) -> str:
    """The name that goes into messages; "us" until one is saved ("Thanks from us")."""
    return saved_business_name(db_path) or "us"


def saved_business_name(db_path: str) -> str:
    """The business name the owner actually saved, or "" (2026-12-08). Screens that
    ask "is it set?" use this one: Get Started used get_business_name, saw "us",
    and ticked the step done while Settings said "Not set"."""
    with reading(db_path) as conn:
        row = conn.execute("SELECT value FROM crm_meta WHERE key = 'business_name'").fetchone()
    return (row["value"] or "").strip() if row else ""


def set_business_name(db_path: str, name: str) -> None:
    with transaction(db_path) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES ('business_name', ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", ((name or "").strip(),))


def _request(db_path, request_id):
    if not request_id:
        return {}
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_service_requests WHERE request_id = ?", (request_id,)).fetchone()
    if row is None:
        raise CRMError(f"No service request #{request_id}.")
    return dict(row)


def draft_message(db_path: str, customer_id: str, text: Optional[str] = None,
                  template: Optional[str] = None, channel: Optional[str] = None,
                  request_id: Optional[int] = None, extra: Optional[dict] = None) -> dict:
    """Build a message ready to send. Returns
    {channel, to, subject, body, can_send, blocked_reason}."""
    if not text and not template:
        raise CRMError("Give either the message text or a template name.")
    p = get_profile(db_path, customer_id)
    req = _request(db_path, request_id)
    if req and req["customer_id"] != customer_id:
        raise CRMError("That service request belongs to a different customer.")
    subject = None
    if template:
        tmap = {t["name"]: t for t in list_templates(db_path)}
        t = tmap.get(template.strip().lower())
        if not t:
            raise CRMError(f"No template named {template!r}. Templates: {', '.join(sorted(tmap))}.")
        text, subject = t["body"], t["subject"]
        if not channel and t["channel"] != "any":
            channel = t["channel"]
    values = _Blank(
        first_name=p.get("first_name") or p["display_name"], last_name=p.get("last_name") or "",
        name=p["display_name"], company=p.get("company_name") or "",
        business_name=get_business_name(db_path),
        request_title=req.get("title", ""), request_id=req.get("request_id", ""),
    )
    values.update(extra or {})
    body = text.format_map(values)
    if subject:
        subject = subject.format_map(values)

    crm = p["crm"]
    channel = (channel or crm.get("preferred_contact") or ("sms" if p.get("phone") else "email")).lower()
    if channel == "call":
        channel = "sms"
    if channel not in ("sms", "email", "whatsapp"):
        raise CRMError("Channel must be sms, whatsapp or email.")
    to = p.get("email") if channel == "email" else p.get("phone")
    blocked = None
    if crm.get("crm_status") == "Do not contact":
        blocked = "This customer is marked Do not contact."
    elif channel in ("sms", "whatsapp") and str(p.get("sms_messages") or "On").lower() == "off":
        blocked = "Text messages are turned off for this customer."
    elif channel == "email" and str(p.get("email_messages") or "On").lower() == "off":
        blocked = "Email is turned off for this customer."
    elif not to:
        blocked = f"This customer has no {'email address' if channel == 'email' else 'phone number'}."
    elif "{" in body and re.search(r"\{[a-z_]+\}", body):
        blocked = "Some placeholders could not be filled in: " + ", ".join(sorted(set(re.findall(r"\{[a-z_]+\}", body))))
    return {"customer_id": customer_id, "channel": channel, "to": to, "subject": subject, "body": body,
            "can_send": blocked is None, "blocked_reason": blocked}


def satisfaction_check(db_path: str, request_id: int) -> dict:
    """Draft the 1-5 satisfaction text for a resolved request."""
    req = _request(db_path, request_id)
    if req.get("status") not in ("Resolved", "Closed"):
        raise CRMError("Send the satisfaction check after the request is resolved.")
    if req.get("satisfaction_score"):
        raise CRMError(f"Request #{request_id} already has a satisfaction score of {req['satisfaction_score']}.")
    return draft_message(db_path, req["customer_id"], template="satisfaction_check", request_id=request_id)


_RATING_RE = re.compile(r"^\s*([1-5])\s*(?:/\s*5|stars?|out of 5)?\s*[!.]*\s*$", re.IGNORECASE)


def handle_possible_rating(db_path: str, customer_id: str, item: dict) -> Optional[int]:
    """Called by the sync for each newly logged message. If an incoming text
    is just a 1-5 rating and the customer had a request resolved in the last
    7 days with no score yet, record it. A low score (1-2) schedules a call
    back for today. Returns the request id that was scored, or None."""
    if item.get("direction") != "in" or item.get("channel") not in ("sms", "whatsapp"):
        return None
    m = _RATING_RE.match(item.get("body") or "")
    if not m:
        return None
    score = int(m.group(1))
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=RATING_WINDOW_DAYS)
             ).isoformat(timespec="milliseconds")
    with reading(db_path) as conn:
        row = conn.execute(
            "SELECT request_id, title FROM crm_service_requests WHERE customer_id = ? AND satisfaction_score IS NULL "
            "AND resolved_at IS NOT NULL AND resolved_at >= ? ORDER BY resolved_at DESC LIMIT 1",
            (customer_id, since)).fetchone()
    if row is None:
        return None
    import crm_service
    crm_service.set_satisfaction(db_path, row["request_id"], score, "Reply by text", actor="sync")
    if score <= LOW_RATING:
        today = datetime.datetime.now().astimezone().date().isoformat()
        crm_service.schedule_followup(db_path, customer_id, today, kind="low_rating",
                                      note=f"Rated {score}/5 for \"{row['title']}\". Call to make it right.",
                                      request_id=row["request_id"], actor="sync")
    return row["request_id"]
