"""
crm_today.py - one list of what needs you today (2026-12-08, David).

The browser review found Home saying "1 customer waiting for a reply" while
the Today tab said "Nothing needs attention today", and a group message
planned for today showing up nowhere. Today now holds everything:

  * follow-ups and service requests (crm_service.today, as before)
  * customers waiting for a reply (crm_inbox), with "No reply needed"
  * group messages whose send date has come (crm_marketing.marketing_today)
  * marketing plan steps that are due
  * marketing plans still waiting for approval that start within a week

Home's "To do today" count, the bell and the Today tab all use this list, so
they always agree.

It also holds send_one: send a single message (a reply) through AI Prowler's
own texting / email, after the person taps Send and then Yes.
"""
from __future__ import annotations

import datetime

import crm_db
from crm_db import CRMError

PLAN_HEADS_UP_DAYS = 7


def _today() -> datetime.date:
    return datetime.date.today()


def extra_items(db: str) -> list:
    """Today items beyond follow-ups and requests, in the same card shape."""
    import crm_inbox
    import crm_marketing as mk
    items = []
    # 2026-12-09: new leads counting down to their reply time (crm_lead_intake), and public bids (crm_bids)
    # 2026-12-10: lead source trials ending (crm_pwa_leadsources)
    for mod, fn in (("crm_lead_intake", "today_items"), ("crm_bids", "today_items"),
                    ("crm_pwa_leadsources", "today_items")):
        try:
            items.extend(getattr(__import__(mod), fn)(db))
        except Exception:  # noqa: BLE001 - never let one part stop Today
            pass
    for c in crm_inbox.inbox(db, only="reply")["conversations"]:
        items.append({"type": "reply", "id": c["customer_id"], "label": "Needs a reply",
                      "customer_id": c["customer_id"], "name": c["name"], "phone": c["phone"],
                      "title": f"{c['channel_label']}: {c['summary']}", "due": c["at"], "overdue": False})
    mt = mk.marketing_today(db)
    for camp in mt["campaigns_due"]:
        counts = camp.get("counts") or {}
        ready = int(counts.get("ready", 0) or 0)
        made = sum(int(v or 0) for v in counts.values())
        items.append({"type": "campaign", "id": camp["campaign_id"], "label": "Group message",
                      "title": camp["name"], "due": camp.get("send_on"), "overdue": (camp.get("send_on") or "") < _today().isoformat(),
                      "note": (f"{ready} ready to send" if made and ready else
                               "Messages not made yet" if not made else "All sent")})
    for s in mt["steps_due"]:
        items.append({"type": "step", "id": s["step_id"], "plan_id": s["plan_id"], "label": "Marketing step",
                      "title": s["title"], "note": s.get("plan") or "", "due": s["due_date"],
                      "overdue": (s["due_date"] or "") < _today().isoformat()})
    soon = (_today() + datetime.timedelta(days=PLAN_HEADS_UP_DAYS)).isoformat()
    for p in mk.list_plans(db, status="draft"):
        if (p.get("start_date") or "9999") <= soon:
            items.append({"type": "plan", "id": p["plan_id"], "label": "Waiting for approval",
                          "title": p["name"], "note": f"Starts {p.get('start_date')}", "due": p.get("start_date"),
                          "overdue": (p.get("start_date") or "") < _today().isoformat()})
    return items


def marketing_lines(db: str) -> list:
    """Short lines for the morning summary: group messages due and plans waiting."""
    lines = []
    ex = [i for i in extra_items(db) if i["type"] in ("campaign", "step", "plan")]
    n_camp = sum(1 for i in ex if i["type"] == "campaign")
    n_step = sum(1 for i in ex if i["type"] == "step")
    n_plan = sum(1 for i in ex if i["type"] == "plan")
    if n_camp:
        lines.append(("msg", f"{n_camp} group message{'s' if n_camp != 1 else ''} to send", "marketing"))
    if n_step:
        lines.append(("cal", f"{n_step} marketing step{'s' if n_step != 1 else ''} due", "marketing"))
    if n_plan:
        lines.append(("bell", f"{n_plan} marketing plan{'s' if n_plan != 1 else ''} waiting for approval", "marketing"))
    return lines


# -- send one message (a reply) -----------------------------------------------------------------

def send_one(db: str, customer_id: str, body: str, channel: str = "", subject: str = "",
             actor: str = "crm") -> dict:
    """Send one message to a customer now, through AI Prowler's own texting /
    email (crm_bulk.SENDERS). The address always comes from the customer's
    record, never from the phone. Do not contact and the customer's text /
    email switches are checked first. Marks their waiting message answered."""
    import crm_bulk
    import crm_inbox
    import crm_messages
    text = (body or "").strip()
    if not text:
        raise CRMError("Write the message first.")
    # The draft is already written; draft_message here only answers "to which address, and may we?"
    # (a stand-in text, so braces the person typed are sent exactly as typed).
    d = crm_messages.draft_message(db, customer_id, text="(reply)",
                                   channel=(channel or "").strip().lower() or None)
    if not d["can_send"]:
        raise CRMError(d["blocked_reason"] or "This customer should not be messaged.")
    ch = "email" if d["channel"] == "email" else "sms"
    if d["channel"] == "whatsapp":
        raise CRMError("WhatsApp replies are sent from your phone for now. Pick Text or Email.")
    if not crm_bulk.can_send().get(ch):
        raise CRMError(f"AI Prowler can't send {'email' if ch == 'email' else 'texts'} yet: set it up in "
                       "AI Prowler's Settings, or use Open to send it from your phone.")
    send = crm_bulk.SENDERS[ch][0]
    try:
        out = send(d["to"], text) if ch == "sms" else send(d["to"], (subject or "").strip() or
                                                            f"Message from {crm_messages.get_business_name(db)}", text)
    except Exception as e:
        out = f"❌ {e}"
    if not str(out).lstrip().startswith("✅"):
        raise CRMError("It didn't go out: " + crm_bulk._first_line(out))
    if ch == "email":
        # Sent texts come back on the timeline through the SMS log (crm_comm_sync); emails sent this
        # way are not in any log the CRM reads, so they are written here.
        crm_db.add_interaction(db, customer_id, "email", (subject or "Email").strip()[:120], direction="out",
                               body=text, actor=actor)
    try:
        crm_inbox.mark_handled(db, customer_id, actor=actor)
    except CRMError:
        pass
    return {"message": f"Sent to {d['to']}.", "channel": ch, "to": d["to"]}


# -- crm_app actions --------------------------------------------------------------------------

def a_send_one(db: str, customer_id="", body="", channel="", subject="", confirm="", user="", **_) -> dict:
    if str(confirm).lower() != "yes":
        raise CRMError("Tap Send, then Yes, to send this message.")
    return send_one(db, str(customer_id or ""), str(body or ""), str(channel or ""), str(subject or ""),
                    actor=user or "phone app")


def a_can_send(db: str, **_) -> dict:
    import crm_bulk
    return crm_bulk.can_send()


ACTIONS = {"send_one": a_send_one, "can_send": a_can_send}
MANAGER_ACTIONS = frozenset()       # staff may answer customers, same as texting from the Jobs app
