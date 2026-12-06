"""
crm_inbox.py - the CRM's Messages inbox and Connections page (2026-12-06, Jamie).

Messages inbox: every customer conversation in one list - texts, WhatsApp,
emails and web-portal replies on Service Desk tickets, phone calls and
voicemails - newest first, one row per customer, marked "Needs a reply" when
the last message came from the customer. Messages from unknown senders are
listed on top with three choices: link to a customer, make them a lead, or
ignore. Everything comes from what AI Prowler already collects
(crm_comm_sync reads it read-only); nothing is sent - replies are drafted and
opened in the person's own email or text app.

Connections: one tile per way customers reach the business, showing whether
it is working (messages seen in the last 90 days, or its AI Prowler data is
there) and where to set it up if not. Tiles for services AI Prowler does not
connect to yet say "Coming later".
"""
from __future__ import annotations

import datetime

import crm_comm_sync
import crm_sales
from crm_db import CRMError, customer_display_name, reading, transaction
from crm_schema import utcnow_iso

LABELS = {"email": "Email", "sms": "Text", "whatsapp": "WhatsApp", "call": "Phone call", "voicemail": "Voicemail",
          "portal": "Web portal"}
INBOX_CHANNELS = tuple(LABELS)
WINDOW_DAYS = 90


def _since(days: int) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()


# -- the inbox --------------------------------------------------------------------------------

def inbox(db: str, only: str = "", limit: int = 60) -> dict:
    """{"conversations": [...], "unknown": [...], "counts": {...}}. only="reply" keeps the ones waiting on us."""
    marks = ",".join("?" for _ in INBOX_CHANNELS)
    with reading(db) as conn:
        rows = conn.execute(
            f"""SELECT i.customer_id, i.channel, i.direction, i.summary, i.occurred_at, i.interaction_id,
                       c.first_name, c.last_name, c.company_name, c.phone, c.email,
                       (SELECT COUNT(*) FROM crm_interactions j WHERE j.customer_id = i.customer_id
                          AND j.is_active = 1 AND j.channel IN ({marks}) AND j.occurred_at >= ?) AS recent
                  FROM crm_interactions i
                  JOIN customers c ON c.customer_id = i.customer_id
                 WHERE i.is_active = 1 AND i.channel IN ({marks}) AND i.direction IN ('in', 'out')
                   AND i.interaction_id = (SELECT j.interaction_id FROM crm_interactions j
                                            WHERE j.customer_id = i.customer_id AND j.is_active = 1
                                              AND j.channel IN ({marks}) AND j.direction IN ('in', 'out')
                                            ORDER BY j.occurred_at DESC, j.interaction_id DESC LIMIT 1)
                 ORDER BY i.occurred_at DESC LIMIT ?""",
            (*INBOX_CHANNELS, _since(30), *INBOX_CHANNELS, *INBOX_CHANNELS, int(limit) * 2)).fetchall()
    convs = []
    for r in rows:
        r = dict(r)
        needs = r["direction"] == "in"
        if only == "reply" and not needs:
            continue
        convs.append({"customer_id": r["customer_id"], "name": customer_display_name(r),
                      "channel": r["channel"], "channel_label": LABELS.get(r["channel"], r["channel"]),
                      "direction": r["direction"], "summary": r["summary"], "at": r["occurred_at"],
                      "needs_reply": needs, "recent": r["recent"],
                      "phone": r["phone"] or "", "email": r["email"] or ""})
        if len(convs) >= int(limit):
            break
    unknown = [{"unmatched_id": u["unmatched_id"], "channel": u["channel"],
                "channel_label": LABELS.get(u["channel"], u["channel"]), "address": u["address"] or "",
                "name": u["sender_name"] or "", "summary": u["summary"], "at": u["occurred_at"],
                "reason": u["reason"] or ""}
               for u in crm_comm_sync.list_unmatched(db, limit=30)]
    return {"conversations": convs, "unknown": unknown,
            "counts": {"needs_reply": sum(1 for c in convs if c["needs_reply"]), "unknown": len(unknown)}}


def unknown_to_lead(db: str, unmatched_id: int, name: str = "", actor: str = "crm") -> dict:
    """An unknown sender becomes a lead (or a note on the lead they already are). The message is kept."""
    import crm_trials
    row = crm_comm_sync._get_unmatched(db, int(unmatched_id))
    if row["status"] != "open":
        raise CRMError(f"That message is already {row['status']}.")
    addr = row["address"] or ""
    email, phone = (addr, "") if "@" in addr else ("", addr)
    if not (email or phone):
        raise CRMError("This message has no phone number or email, so it can't become a lead.")
    label = LABELS.get(row["channel"], row["channel"])
    note = f"{label}: {row['summary']}"
    lead = crm_trials.find_lead(db, email, phone)
    if lead:
        crm_sales.log_lead_contact(db, lead["lead_id"], "note", note[:1000], actor=actor)
        new = False
    else:
        lead = crm_sales.add_lead(db, name=(name or row["sender_name"] or addr).strip(), phone=phone, email=email,
                                  source=label.lower(), notes=(row["body"] or row["summary"])[:2000], actor=actor)
        new = True
    with transaction(db) as conn:
        conn.execute("UPDATE crm_unmatched SET status = 'lead', last_edited_by = ?, last_edited_at = ? "
                     "WHERE status = 'open' AND (unmatched_id = ? OR (address = ? AND address != ''))",
                     (actor, utcnow_iso(), row["unmatched_id"], addr))
    who = lead.get("name") or addr
    return {"lead_id": lead["lead_id"], "new": new,
            "message": f"Added {who} as a new lead." if new else f"{who} is already a lead. Added this message to them."}


# -- connections ------------------------------------------------------------------------------

def _seen(db: str, channels: tuple, days: int = WINDOW_DAYS) -> int:
    marks = ",".join("?" for _ in channels)
    with reading(db) as conn:
        a = conn.execute(f"SELECT COUNT(*) FROM crm_interactions WHERE channel IN ({marks}) AND occurred_at >= ?",
                         (*channels, _since(days))).fetchone()[0]
        b = conn.execute(f"SELECT COUNT(*) FROM crm_unmatched WHERE channel IN ({marks}) AND occurred_at >= ?",
                         (*channels, _since(days))).fetchone()[0]
    return int(a) + int(b)


def _tickets_has(table: str) -> bool:
    conn = crm_comm_sync._open_readonly(crm_comm_sync.tickets_db_path())
    if conn is None:
        return False
    try:
        return crm_comm_sync._has_table(conn, table)
    finally:
        conn.close()


# Plain step-by-step directions shown when a Connections tile is tapped (2026-12-06).
# Passwords and account keys are only ever typed on the computer, never in the app.
SETUP_STEPS = {
    "email": [
        "On your computer, open AI-Prowler and go to the ⚙️ Settings tab.",
        "Find \"📧 Email Configuration\" and type your business email address.",
        "Tick \"SMTP / App Password\", then press \"🔑 Get App Password\". Make an app password on that "
        "page and paste it into \"App password\".",
        "Press Save, then \"Send Test Email\" to check it works.",
        "Go to the 🏢 Small Business tab, open \"🤖 Service Desk Agent & settings\", then ⚙ General.",
        "Tick \"Read our email account for ticket replies\" and save. Customer emails then show up here "
        "within a few minutes.",
        "Note: Outlook alone can send email but can't be read here. Use the app password.",
    ],
    "sms": [
        "Make a Twilio account at twilio.com and get a phone number (Twilio gives trial credit).",
        "On your computer, open AI-Prowler, go to ⚙️ Settings, then \"MCP Tool Configuration\", and turn on "
        "\"SMS & WhatsApp\".",
        "In the same tab find \"📱 SMS / Text Messaging\". Tick \"Enable SMS Messaging\" and pick Twilio.",
        "Copy your Account SID, Auth Token and Twilio phone number from twilio.com into the boxes.",
        "Press \"📱 Send Test SMS\" to check it works.",
        "So customer replies show up here: copy the reply (webhook) address shown in that section into your "
        "Twilio number's \"A message comes in\" box on twilio.com.",
    ],
    "whatsapp": [
        "Set up text messages first (the Text messages tile).",
        "In AI-Prowler on your computer: ⚙️ Settings, \"📱 SMS / Text Messaging\", tick \"Enable WhatsApp\".",
        "On twilio.com, turn on WhatsApp for your number. Twilio walks you through WhatsApp's approval.",
        "Send yourself a WhatsApp message to check it works.",
    ],
    "phone": [
        "On your computer, open AI-Prowler and go to the 🏢 Small Business tab.",
        "Open \"🤖 Service Desk Agent & settings\", then the \"📞 AI Phone\" tab.",
        "Follow the steps there and press \"Save phone settings\".",
        "Calls and voicemails show up here after the first call comes in.",
    ],
    "portal": [
        "On your computer, open AI-Prowler and go to the 🏢 Small Business tab.",
        "Open \"🤖 Service Desk Agent & settings\". If it says not enabled, turn Service Desk on first "
        "(⚙️ Settings, \"MCP Tool Configuration\").",
        "In ⚙ General, tick \"Customers can request service online\" and save.",
        "Share the link from \"🎫 Service Desk — Mobile URL for Tickets\" on your website or in emails.",
    ],
    "signup": [
        "Owners and managers: tap \"Turn it on\" below.",
        "To put it on your website, use the Copy or Website code buttons in AI-Prowler's 🏢 Small Business "
        "tab, CRM section.",
    ],
    "reviews": [
        "Find your Google review link: search your business on Google, press \"Ask for reviews\" or "
        "\"Share review form\", and copy the link.",
        "Owners and managers: paste it below and press Save.",
    ],
}
FIX_HERE = {"signup": "signup", "reviews": "review"}


def connections(db: str) -> dict:
    import crm_marketing
    import crm_signup
    sd = crm_comm_sync.state_dir()
    sms_files = (sd / "sms_inbox.json").exists() or (sd / "sms_threads.json").exists()
    desk = crm_comm_sync.tickets_db_path().exists()
    phone = _tickets_has("voice_calls")

    def tile(key, name, what, channels, ready, where):
        n = _seen(db, channels) if channels else 0
        on = bool(n) or ready
        return {"key": key, "name": name, "what": what, "status": "connected" if on else "not_set_up",
                "detail": (f"{n} message(s) in the last {WINDOW_DAYS} days" if n else
                           ("Connected. No messages yet." if on else f"Not set up. {where}"))}

    tiles = [
        tile("email", "Email", "Customer emails to your Service Desk inbox", ("email",), False,
             "Set up the Service Desk email inbox in the AI-Prowler window (Business tab)."),
        tile("sms", "Text messages", "Texts to and from your business number (Twilio)", ("sms",), sms_files,
             "Set up texting (Twilio) in the AI-Prowler window."),
        tile("whatsapp", "WhatsApp", "WhatsApp messages (Twilio)", ("whatsapp",), False,
             "Turn on WhatsApp in AI-Prowler's texting (Twilio) settings."),
        tile("phone", "Phone calls and voicemail", "The AI phone assistant answers and takes voicemails",
             ("call", "voicemail"), phone, "Set up the AI Phone in the Service Desk settings."),
        tile("portal", "Service Desk web portal", "Customers send requests from your support page",
             ("portal",), desk, "Turn on the Service Desk in the AI-Prowler window (Business tab)."),
    ]
    form_on = crm_signup.is_on(db)
    tiles.append({"key": "signup", "name": "Website sign-up form", "what": "People sign up from your web pages",
                  "status": "connected" if form_on else "not_set_up",
                  "detail": "On. New sign-ups show up in Sales." if form_on else
                            "Off. Tap to turn it on."})
    review = crm_marketing.get_review_link(db)
    tiles.append({"key": "reviews", "name": "Review page", "what": "Your Google (or other) review link",
                  "status": "connected" if review else "not_set_up",
                  "detail": review or "Not set. Tap to add it."})
    later = [{"key": k, "name": n, "what": w, "status": "later", "detail": "Coming later"} for k, n, w in (
        ("stripe", "Stripe", "Card payments"), ("google_forms", "Google Forms", "Sign-up forms"),
        ("typeform", "Typeform", "Sign-up forms"), ("calendly", "Calendly", "Booking links"))]
    for t in tiles:
        t["steps"] = SETUP_STEPS.get(t["key"], [])
        t["fix"] = FIX_HERE.get(t["key"], "")
    return {"tiles": tiles, "later": later,
            "connected": sum(1 for t in tiles if t["status"] == "connected"), "total": len(tiles)}


# -- crm_app actions --------------------------------------------------------------------------

def a_inbox(db: str, only="", **_) -> dict:
    import crm_mcp_tools
    crm_mcp_tools._sync(db)                      # pick up anything new first
    return inbox(db, only=str(only or ""))


def a_unknown_lead(db: str, unmatched_id=0, name="", user="", **_) -> dict:
    return unknown_to_lead(db, int(unmatched_id or 0), str(name or ""), actor=user or "crm")


def a_connections(db: str, **_) -> dict:
    return connections(db)


ACTIONS = {"inbox": a_inbox, "unknown_lead": a_unknown_lead, "connections": a_connections}
