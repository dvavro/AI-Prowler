"""
crm_bulk.py - Sending a group message to many people at once.

  * send_ready (2026-12-08): send the "Ready to send" messages now, through
    AI Prowler's own send_sms / send_email (handed in at startup, see
    SENDERS). Owners and managers only, and only when they tap Send. A batch
    is at most BATCH messages so the phone app doesn't time out; tapping
    again sends the next batch.
  * save_messages_file: the "Ready to send" messages of a group message as a
    CSV file (Name, Send by, To, Subject, Message). Owners can load it into
    their email program's mail merge or a texting service.
  * mark_all_sent: after they sent them, tick every message in that file as
    sent in one step (instead of one by one).

Opt-outs always win: each person is checked again right before sending or
making the file, and anyone who asked not to be contacted since the messages
were made is left out and marked "Left out".
"""

import csv
import io

import crm_marketing
from crm_db import CRMError, get_profile, reading, transaction

# AI Prowler hands in its own senders at startup (crm_mcp_tools.register):
#   SENDERS["sms"]   = (send(to, text) -> str, ready() -> bool)
#   SENDERS["email"] = (send(to, subject, body) -> str, ready() -> bool)
# A send result starting with "✅" means it went out. Empty in tests and when
# the CRM runs on its own: then nothing can be sent and the app says so.
SENDERS = {}
BATCH = 25                 # messages per tap (each one is a call to Twilio / the mail server)
STOP_AFTER_FAILS = 3       # this many failures in a row on one channel = a setup problem; stop trying it


def _still_ok(db_path: str, d: dict):
    """None if this message may still go out, else the reason it can't."""
    try:
        if d["lead_id"]:
            import crm_sales
            lead = crm_sales.get_lead(db_path, d["lead_id"])
            if lead["status"] != "open":
                return f"This lead is {lead['status']}."
            if lead["extra"].get("do_not_contact"):
                return "This lead asked not to be contacted."
            return None
        p = get_profile(db_path, d["customer_id"])
    except CRMError as e:
        return str(e)
    crm = p.get("crm") or {}
    if crm.get("crm_status") == "Do not contact":
        return "This customer is marked Do not contact."
    if d["channel"] in ("sms", "whatsapp") and str(p.get("sms_messages") or "On").lower() == "off":
        return "Text messages are turned off for this customer."
    if d["channel"] == "email" and str(p.get("email_messages") or "On").lower() == "off":
        return "Email is turned off for this customer."
    return None


def _block(db_path: str, draft_id: int, why: str):
    with transaction(db_path) as conn:
        conn.execute("UPDATE crm_campaign_drafts SET status = 'blocked', blocked_reason = ? "
                     "WHERE draft_id = ? AND status = 'ready'", (why, draft_id))


def ready_messages(db_path: str, campaign_id: int) -> list:
    """The ready messages, after checking opt-outs again (newly opted-out people are left out)."""
    out = []
    for d in crm_marketing.list_drafts(db_path, campaign_id, status="ready", limit=100000):
        why = _still_ok(db_path, d)
        if why:
            _block(db_path, d["draft_id"], why)
        else:
            out.append(d)
    return out


def save_messages_file(db_path: str, campaign_id: int) -> dict:
    """CSV text of the ready messages. Returns {csv, count, draft_ids, file_name, message}."""
    camp = crm_marketing.get_campaign(db_path, campaign_id)
    rows = ready_messages(db_path, campaign_id)
    if not rows:
        raise CRMError("There are no messages ready to send in this group message.")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Name", "Send by", "To", "Subject", "Message"])
    for d in rows:
        w.writerow([d["who"], "Email" if d["channel"] == "email" else "Text", d.get("to_addr") or "",
                    d.get("subject") or "", d.get("body") or ""])
    safe = "".join(ch if ch.isalnum() or ch in " -_" else "_" for ch in camp["name"]).strip() or "messages"
    n = len(rows)
    return {"csv": buf.getvalue(), "count": n, "draft_ids": [d["draft_id"] for d in rows],
            "file_name": f"{safe} - messages.csv",
            "message": f"{n} message{'s' if n != 1 else ''} saved. Nothing was sent. "
                       "After you send them, tap \"I sent them all\"."}


def mark_all_sent(db_path: str, campaign_id: int, draft_ids=None, actor: str = "assistant") -> dict:
    """Mark the ready messages (or just draft_ids, e.g. the ones in the saved file) as sent.
    Each one is logged on the person's history like a single 'Mark sent'."""
    crm_marketing.get_campaign(db_path, campaign_id)
    with reading(db_path) as conn:
        ready = {r["draft_id"] for r in conn.execute(
            "SELECT draft_id FROM crm_campaign_drafts WHERE campaign_id = ? AND status = 'ready'", (campaign_id,))}
    ids = ready if not draft_ids else ready & {int(i) for i in draft_ids}
    done = 0
    for draft_id in sorted(ids):
        crm_marketing.mark_draft(db_path, draft_id, "sent", actor=actor)
        done += 1
    return {"marked": done, "message": f"Marked {done} message{'s' if done != 1 else ''} as sent." if done
            else "Nothing left to mark."}


# -- sending for real (2026-12-08) -----------------------------------------------------------

def _channel(d: dict) -> str:
    return "email" if d.get("channel") == "email" else "sms"


def can_send() -> dict:
    """Which channels AI Prowler can send right now: {"sms": bool, "email": bool}."""
    out = {}
    for ch in ("sms", "email"):
        pair = SENDERS.get(ch)
        try:
            out[ch] = bool(pair and pair[1]())
        except Exception:
            out[ch] = False
    return out


def _first_line(text) -> str:
    s = str(text or "").strip().splitlines()
    return (s[0] if s else "no answer").lstrip("❌ ").strip()[:140]


def send_ready(db_path: str, campaign_id: int, draft_ids=None, actor: str = "assistant",
               limit: int = BATCH) -> dict:
    """Send up to `limit` ready messages of a group message now.

    Each person's opt-outs are checked again first. A message that goes out
    is marked sent (and logged on the person's history, like 'Mark sent'). A
    message that fails stays ready, so it can be tried again or sent by hand.
    Returns {sent, failed, left, errors, setup, message}."""
    camp = crm_marketing.get_campaign(db_path, campaign_id)
    ok_channels = can_send()
    rows = ready_messages(db_path, campaign_id)
    if draft_ids:
        want = {int(i) for i in draft_ids}
        rows = [d for d in rows if d["draft_id"] in want]
    if not rows:
        raise CRMError("There are no messages ready to send in this group message.")
    needed = {_channel(d) for d in rows}
    if not any(ok_channels.get(ch) for ch in needed):
        names = " and ".join("texting" if ch == "sms" else "email" for ch in sorted(needed))
        raise CRMError(f"AI Prowler can't send these yet: {names} is not set up. Set it up in AI Prowler's "
                       "Settings, or use Open on each message to send it from your phone.")
    sent = failed = 0
    errors, fails_in_row, skipped_channels = [], {}, set()
    for d in rows:
        if sent + failed >= max(1, int(limit)):
            break
        ch = _channel(d)
        if not ok_channels.get(ch) or ch in skipped_channels:
            continue
        to = (d.get("to_addr") or "").strip()
        if not to:
            _block(db_path, d["draft_id"], "No phone number or email address.")
            continue
        try:
            send = SENDERS[ch][0]
            result = (send(to, d.get("body") or "") if ch == "sms"
                      else send(to, d.get("subject") or camp["name"], d.get("body") or ""))
        except Exception as e:                 # a sender bug must not stop the batch half-way silently
            result = f"❌ {e}"
        if str(result).lstrip().startswith("✅"):
            crm_marketing.mark_draft(db_path, d["draft_id"], "sent", actor=actor)
            sent += 1
            fails_in_row[ch] = 0
        else:
            failed += 1
            errors.append(f"{d.get('who') or to}: {_first_line(result)}")
            fails_in_row[ch] = fails_in_row.get(ch, 0) + 1
            if fails_in_row[ch] >= STOP_AFTER_FAILS:
                skipped_channels.add(ch)
    with reading(db_path) as conn:
        left = conn.execute("SELECT COUNT(*) FROM crm_campaign_drafts WHERE campaign_id = ? AND status = 'ready'",
                            (campaign_id,)).fetchone()[0]
    parts = [f"Sent {sent} message{'s' if sent != 1 else ''}."]
    if failed:
        parts.append(f"{failed} didn't go out and {'are' if failed != 1 else 'is'} still ready to try again.")
    if skipped_channels:
        parts.append("Stopped " + " and ".join("texts" if c == "sms" else "emails" for c in sorted(skipped_channels)) +
                     " after several failures in a row: check the setup in AI Prowler's Settings.")
    if left and not skipped_channels:
        parts.append(f"{left} left: tap Send again for the next batch." if sent else f"{left} left.")
    return {"sent": sent, "failed": failed, "left": left, "errors": errors[:5],
            "setup": ok_channels, "message": " ".join(parts)}
