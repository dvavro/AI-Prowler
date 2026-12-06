"""
crm_bulk.py - Help with sending a group message to many people at once,
while the CRM itself still never sends anything.

  * save_messages_file: the "Ready to send" messages of a group message as a
    CSV file (Name, Send by, To, Subject, Message). Owners can load it into
    their email program's mail merge or a texting service.
  * mark_all_sent: after they sent them, tick every message in that file as
    sent in one step (instead of one by one).

Opt-outs always win: each person is checked again right before the file is
made, and anyone who asked not to be contacted since the messages were made
is left out and marked "Left out".
"""

import csv
import io

import crm_marketing
from crm_db import CRMError, get_profile, reading, transaction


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
