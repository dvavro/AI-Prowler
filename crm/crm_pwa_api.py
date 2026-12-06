"""
crm_pwa_api.py - the CRM screens in the Jobs phone app call this.

One entry point, crm_app(action, params), returns JSON text:
    {"ok": true, "data": ...}   or   {"ok": false, "error": "..."}

ai_prowler_mcp.py (CRM add-on block) wraps it with the same owner / manager /
staff role check as the crm_ tools and adds it to the Jobs app's /pwa-api
allow list. It is not one of Claude's tools; Claude keeps using the crm_ tools.

Like the rest of the CRM: messages are only drafted, never sent, and nothing
is deleted.
"""

import json
from typing import Optional

import crm_comm_sync
import crm_db
import crm_insights
import crm_messages
import crm_mcp_tools
import crm_service
import crm_timeline


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _sync(db):
    crm_mcp_tools._sync(db)


# -- screens -----------------------------------------------------------------------------

def _today_items(t: dict) -> list:
    """The Today list as one ordered list of cards."""
    items = []
    for key, label in (("overdue_followups", "Overdue"), ("followups_due_today", "Today")):
        for f in t.get(key) or []:
            items.append({"type": "followup", "id": f.get("followup_id"), "label": label,
                          "customer_id": f.get("customer_id"), "name": f.get("customer_name"),
                          "phone": f.get("phone"), "kind": f.get("kind"), "note": f.get("note"),
                          "due": f.get("due_at"), "overdue": key == "overdue_followups"})
    for key, label in (("requests_past_target", "Past target"),
                       ("requests_due_soon", "Due soon"),
                       ("requests_unanswered", "Not answered")):
        for r in t.get(key) or []:
            items.append({"type": "request", "id": r.get("request_id"), "label": label,
                          "customer_id": r.get("customer_id"), "name": r.get("customer_name"),
                          "title": r.get("title"), "priority": r.get("priority"),
                          "status": r.get("status"), "respond_by": r.get("respond_by"),
                          "overdue": key == "requests_past_target"})
    return items


def dashboard(db: str, **_) -> dict:
    _sync(db)
    try:
        crm_insights.run_rules(db)
    except Exception:  # a rules problem must not hide the dashboard
        pass
    t = crm_service.today(db)
    attention = crm_insights.needs_attention(db, limit=12)
    open_requests = crm_service.list_requests(db, open_only=True, limit=500)
    return {
        "counts": {
            "today": len(_today_items(t)),
            "open_requests": len(open_requests),
            "at_risk": sum(1 for a in attention if a.get("health") == "At risk"),
            "unmatched": (t.get("counts") or {}).get("unmatched_messages", 0),
        },
        "needs_attention": attention,
        "today": _today_items(t)[:6],
    }


def today(db: str, **_) -> dict:
    _sync(db)
    try:
        crm_insights.run_rules(db)
    except Exception:
        pass
    t = crm_service.today(db)
    return {"items": _today_items(t),
            "unmatched": crm_comm_sync.list_unmatched(db, limit=50)}


def customers(db: str, search="", status="", tag="", **_) -> dict:
    rows = crm_db.list_customers(db, search=_s(search) or None, crm_status=_s(status) or None,
                                 tag=_s(tag) or None, limit=100)
    return {"customers": rows}


def customer(db: str, customer_id="", **_) -> dict:
    cid = _s(customer_id)
    _sync(db)
    profile = crm_db.get_profile(db, cid)
    t = crm_timeline.get_timeline(db, cid, limit=40)
    reqs = crm_service.list_requests(db, customer_id=cid, open_only=True, limit=20)
    return {"profile": profile, "summary": t["summary"], "events": t["events"], "requests": reqs}


def requests(db: str, status="", include_closed=False, **_) -> dict:
    rows = crm_service.list_requests(db, status=_s(status) or None,
                                     open_only=not include_closed and not _s(status), limit=100)
    return {"requests": rows}


def settings(db: str, **_) -> dict:
    import crm_marketing
    crm_marketing.seed_templates(db)          # so the ready-made marketing / AI Prowler messages are listed
    return {
        "response_targets": crm_service.get_response_targets(db),
        "health": crm_insights.get_settings(db),
        "business_name": crm_messages.get_business_name(db),
        "rules": crm_insights.list_rules(db),
        "templates": [{"name": t["name"], "channel": t["channel"]} for t in crm_messages.list_templates(db)],
    }


# -- actions -----------------------------------------------------------------------------

def log(db: str, customer_id="", channel="note", summary="", direction="internal", user="", **_) -> dict:
    r = crm_db.add_interaction(db, _s(customer_id), _s(channel) or "note", _s(summary),
                               direction=_s(direction) or "internal", actor=user)
    return {"message": f"Saved to {_s(customer_id)}'s timeline.", "interaction_id": r["interaction_id"]}


def followup(db: str, customer_id="", due="", kind="call_back", note="", user="", **_) -> dict:
    f = crm_service.schedule_followup(db, _s(customer_id), _s(due) or "tomorrow", kind=_s(kind) or "call_back",
                                      note=_s(note) or None, actor=user)
    return {"message": "Follow-up scheduled.", "followup_id": f["followup_id"], "due": f["due_at"]}


def followup_update(db: str, followup_id=0, status="", new_due="", user="", **_) -> dict:
    fid = _int(followup_id)
    if _s(new_due):
        crm_service.reschedule_followup(db, fid, _s(new_due), actor=user)
    if _s(status):
        crm_service.set_followup_status(db, fid, _s(status), actor=user)
    if not _s(new_due) and not _s(status):
        raise crm_db.CRMError("Nothing to change.")
    return {"message": "Follow-up moved." if _s(new_due) else f"Follow-up marked {_s(status)}."}


def request_create(db: str, customer_id="", title="", priority="Normal", user="", **_) -> dict:
    r = crm_service.create_request(db, _s(customer_id), _s(title), priority=_s(priority) or "Normal",
                                   actor=user)
    return {"message": f"Service request #{r['request_id']} opened.", "request_id": r["request_id"]}


def request_update(db: str, request_id=0, status="", priority="", responded=False, user="", **_) -> dict:
    rid = _int(request_id)
    fields = {k: _s(v) for k, v in (("status", status), ("priority", priority)) if _s(v)}
    if fields:
        crm_service.update_request(db, rid, actor=user, **fields)
    if responded:
        crm_service.record_response(db, rid, actor=user)
    if not fields and not responded:
        raise crm_db.CRMError("Nothing to change.")
    return {"message": "Request updated.", "request": crm_service.get_request(db, rid)}


def profile_update(db: str, customer_id="", status="", add_tags="", preferred_contact="", user="", **_) -> dict:
    cid = _s(customer_id)
    fields = {}
    if _s(status):
        fields["crm_status"] = _s(status)
    if _s(preferred_contact):
        fields["preferred_contact"] = _s(preferred_contact).lower()
    if fields:
        crm_db.update_profile(db, cid, actor=user, **fields)
    if _s(add_tags):
        crm_db.add_tags(db, cid, _s(add_tags).split(","), actor=user)
    return {"message": "Customer updated."}


def draft(db: str, customer_id="", text="", template="", channel="", request_id=0, **_) -> dict:
    """Builds the message only. The phone shows it with Copy; nothing is sent."""
    d = crm_messages.draft_message(db, _s(customer_id), text=_s(text) or None, template=_s(template) or None,
                                   channel=_s(channel) or None, request_id=_int(request_id) or None)
    return {"draft": d}


def satisfaction(db: str, request_id=0, **_) -> dict:
    return {"draft": crm_messages.satisfaction_check(db, _int(request_id))}


def unmatched_resolve(db: str, unmatched_id=0, customer_id="", ignore=False, user="", **_) -> dict:
    uid = _int(unmatched_id)
    if ignore:
        crm_comm_sync.ignore_unmatched(db, uid, actor=user)
        return {"message": "Message ignored."}
    crm_db.get_profile(db, _s(customer_id))
    n = crm_comm_sync.link_unmatched(db, uid, _s(customer_id), same_sender=True, actor=user)
    return {"message": f"Linked {n} message(s)."}


ACTIONS = {
    "dashboard": dashboard, "today": today, "customers": customers, "customer": customer,
    "requests": requests, "settings": settings, "log": log, "followup": followup,
    "followup_update": followup_update, "request_create": request_create,
    "request_update": request_update, "profile_update": profile_update, "draft": draft,
    "satisfaction": satisfaction, "unmatched_resolve": unmatched_resolve,
}


# Sales and Marketing screens (crm_pwa_growth.py).
import crm_pwa_growth  # noqa: E402
ACTIONS.update(crm_pwa_growth.ACTIONS)

# "Get started" guide on Home (2026-12-06).
import crm_getstarted  # noqa: E402
ACTIONS.update(crm_getstarted.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_getstarted.MANAGER_ACTIONS
# Ready-made messages for leads, e.g. free trials (2026-12-06).
import crm_lead_drafts  # noqa: E402
ACTIONS.update(crm_lead_drafts.ACTIONS)
# Messages inbox + Connections page (2026-12-06).
import crm_inbox  # noqa: E402
ACTIONS.update(crm_inbox.ACTIONS)
# Morning summary, lead import, demo mode, income card (2026-12-06).
import crm_helpers  # noqa: E402
ACTIONS.update(crm_helpers.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_helpers.MANAGER_ACTIONS
# Calendar (with holidays) and the drag-and-drop pipeline board (2026-12-06).
import crm_calendar  # noqa: E402
ACTIONS.update(crm_calendar.ACTIONS)
# Reminders on the calendar (2026-12-06).
import crm_reminders  # noqa: E402
ACTIONS.update(crm_reminders.ACTIONS)
# Change settings from the app; owners and managers only (2026-12-06).
import crm_settings_phone  # noqa: E402
ACTIONS.update(crm_settings_phone.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_settings_phone.MANAGER_ACTIONS


def crm_app(action: str = "dashboard", params: Optional[dict] = None, user: str = "", role: str = "") -> str:
    """CRM screens in the Jobs phone app. Returns JSON text. role is filled
    in by crm_mcp_tools._role_guard from the logged-in account (never from
    the phone); empty in personal mode."""
    fn = ACTIONS.get(_s(action))
    if fn is None:
        return json.dumps({"ok": False, "error": f"Unknown CRM action: {action}"})
    if _s(role).lower() == "staff" and _s(action) in crm_pwa_growth.MANAGER_ACTIONS:
        return json.dumps({"ok": False, "error": crm_mcp_tools.MANAGERS_ONLY_MSG})
    if isinstance(params, str):
        try:
            params = json.loads(params or "{}")
        except ValueError:
            params = {}
    params = dict(params or {})
    params.pop("db", None)
    params["user"] = (_s(user) or "phone app")[:60]
    try:
        data = fn(crm_mcp_tools._db(), **params)
        return json.dumps({"ok": True, "data": data}, default=str)
    except crm_db.CRMError as e:
        return json.dumps({"ok": False, "error": f"Could not do that: {e}"})
    except RuntimeError as e:
        return json.dumps({"ok": False, "error": f"CRM is not ready: {e}"})
    except TypeError as e:
        return json.dumps({"ok": False, "error": f"Bad request: {e}"})
