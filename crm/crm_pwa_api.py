"""
crm_pwa_api.py - the CRM screens in the Jobs phone app call this.

One entry point, crm_app(action, params), returns JSON text:
    {"ok": true, "data": ...}   or   {"ok": false, "error": "..."}

ai_prowler_mcp.py (CRM add-on block) wraps it with the same owner / manager /
staff role check as the crm_ tools and adds it to the Jobs app's /pwa-api
allow list. It is not one of Claude's tools; Claude keeps using the crm_ tools.

Nothing is deleted. Messages are drafted; they go out only when someone taps
Send and then Yes (a group message: crm_bulk.send_ready, owners and managers;
one reply: crm_today.send_one), through AI Prowler's own texting and email.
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


def _all_today(db, t: dict) -> list:
    """Follow-ups and requests, then replies waiting, group messages, marketing
    steps and plans waiting for approval (crm_today). Home, the bell and the
    Today tab all count this one list (2026-12-08)."""
    items = _today_items(t)
    try:
        import crm_today
        items += crm_today.extra_items(db)
    except Exception:          # a marketing / inbox problem must not hide the follow-ups
        pass
    return items


def dashboard(db: str, **_) -> dict:
    _sync(db)
    try:
        crm_insights.run_rules(db)
    except Exception:  # a rules problem must not hide the dashboard
        pass
    t = crm_service.today(db)
    items = _all_today(db, t)
    attention = crm_insights.needs_attention(db, limit=12)
    open_requests = crm_service.list_requests(db, open_only=True, limit=500)
    return {
        "counts": {
            "today": len(items),
            "open_requests": len(open_requests),
            "at_risk": sum(1 for a in attention if a.get("health") == "At risk"),
            "unmatched": (t.get("counts") or {}).get("unmatched_messages", 0),
        },
        "needs_attention": attention,
        "today": items[:6],
    }


def today(db: str, **_) -> dict:
    _sync(db)
    try:
        crm_insights.run_rules(db)
    except Exception:
        pass
    t = crm_service.today(db)
    return {"items": _all_today(db, t),
            "unmatched": crm_comm_sync.list_unmatched(db, limit=50)}


def customers(db: str, search="", status="", tag="", include_inactive=False, **_) -> dict:
    rows = crm_db.list_customers(db, search=_s(search) or None, crm_status=_s(status) or None,
                                 tag=_s(tag) or None, include_inactive=bool(include_inactive), limit=100)
    return {"customers": rows}


def customer(db: str, customer_id="", **_) -> dict:
    cid = _s(customer_id)
    _sync(db)
    profile = crm_db.get_profile(db, cid)
    t = crm_timeline.get_timeline(db, cid, limit=40)
    reqs = crm_service.list_requests(db, customer_id=cid, open_only=True, limit=20)
    return {"profile": profile, "summary": t["summary"], "events": t["events"], "requests": reqs}


def requests(db: str, status="", include_closed=False, assigned_to="", **_) -> dict:
    rows = crm_service.list_requests(db, status=_s(status) or None,
                                     assigned_to=_s(assigned_to) or None,
                                     open_only=not include_closed and not _s(status), limit=100)
    people = sorted({r.get("assigned_to") for r in
                     crm_service.list_requests(db, open_only=False, limit=500)
                     if r.get("assigned_to")})
    return {"requests": rows, "people": people}


def settings(db: str, **_) -> dict:
    import crm_marketing
    crm_marketing.seed_templates(db)          # so the ready-made marketing / AI Prowler messages are listed
    return {
        "response_targets": crm_service.get_response_targets(db),
        "health": crm_insights.get_settings(db),
        "business_name": crm_messages.saved_business_name(db),     # "" = not set (2026-12-08)
        "rules": crm_insights.list_rules(db),
        "templates": [{"name": t["name"], "channel": t["channel"]} for t in crm_messages.list_templates(db)],
    }


REPORT_KINDS = (
    ("requests", "Open requests"),
    ("response_times", "Response times by week"),
    ("satisfaction", "Satisfaction"),
    ("customers", "New and active customers"),
    ("growth:pipeline", "Sales: open deals by step"),
    ("growth:forecast", "Sales: forecast by month"),
    ("growth:win_rate", "Sales: won and lost"),
    ("growth:sources", "Sales: results by lead source"),
    ("growth:campaigns", "Marketing: what each group message brought in"),
)


def report(db: str, kind="requests", start="", end="", **_) -> dict:
    """One of the nine reports the old desktop Reports page offered.

    The PWA renders the table and makes the CSV download in the browser, so
    no report file is written on the server.
    """
    key = _s(kind) or "requests"
    labels = dict(REPORT_KINDS)
    if key not in labels:
        raise crm_db.CRMError("Report must be one of: " + ", ".join(labels) + ".")
    if key.startswith("growth:"):
        import crm_pwa_growth
        rep = crm_pwa_growth.results(db, kind=key[7:], start=_s(start), end=_s(end))
    else:
        rep = crm_insights.report(db, key, start=_s(start) or None, end=_s(end) or None)
    return {"kind": key, "label": labels[key], "report": rep,
            "kinds": [{"key": k, "label": label} for k, label in REPORT_KINDS]}


# -- actions -----------------------------------------------------------------------------

def log(db: str, customer_id="", channel="note", summary="", direction="internal", user="", **_) -> dict:
    r = crm_db.add_interaction(db, _s(customer_id), _s(channel) or "note", _s(summary),
                               direction=_s(direction) or "internal", actor=user)
    return {"message": f"Saved to {_s(customer_id)}'s timeline.", "interaction_id": r["interaction_id"]}


def followup(db: str, customer_id="", due="", kind="call_back", note="", assigned_to="",
             user="", **_) -> dict:
    f = crm_service.schedule_followup(db, _s(customer_id), _s(due) or "tomorrow", kind=_s(kind) or "call_back",
                                      note=_s(note) or None, assigned_to=_s(assigned_to) or None,
                                      actor=user)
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


def request_create(db: str, customer_id="", title="", priority="Normal", request_type="",
                   assigned_to="", user="", **_) -> dict:
    r = crm_service.create_request(db, _s(customer_id), _s(title), priority=_s(priority) or "Normal",
                                   request_type=_s(request_type) or None,
                                   assigned_to=_s(assigned_to) or None, actor=user)
    return {"message": f"Service request #{r['request_id']} opened.", "request_id": r["request_id"]}


def request_update(db: str, request_id=0, status="", priority="", assigned_to=None,
                   responded=False, version=0, user="", **_) -> dict:
    """version: the request's version when the app showed it (edit-conflict
    check, crm_db.check_version). 0 = not sent, no check."""
    rid = _int(request_id)
    fields = {k: _s(v) for k, v in (("status", status), ("priority", priority)) if _s(v)}
    if assigned_to is not None:
        fields["assigned_to"] = _s(assigned_to) or None
    if fields:
        crm_service.update_request(db, rid, actor=user, expected_version=_int(version) or None, **fields)
    if responded:
        crm_service.record_response(db, rid, actor=user)
    if not fields and not responded:
        raise crm_db.CRMError("Nothing to change.")
    return {"message": "Request updated.", "request": crm_service.get_request(db, rid)}


def profile_update(db: str, customer_id="", status="", tags=None, add_tags="",
                   preferred_contact=None, best_time=None, notes=None, version=0, user="", **_) -> dict:
    """Edit the CRM-only customer details.

    ``tags`` replaces the tag list (the desktop Edit form's behaviour);
    ``add_tags`` is kept for older callers that only append tags. Fields left
    as None are unchanged, while an empty string clears that field.
    ``version`` is the profile's version when the edit form opened; a newer
    save by someone else refuses this one (crm_db.check_version).
    """
    cid = _s(customer_id)
    fields = {}
    if _s(status):
        fields["crm_status"] = _s(status)
    if tags is not None:
        fields["tags"] = tags
    if preferred_contact is not None:
        fields["preferred_contact"] = _s(preferred_contact).lower() or None
    if best_time is not None:
        fields["best_time"] = _s(best_time) or None
    if notes is not None:
        fields["notes"] = _s(notes) or None
    if fields:
        crm_db.update_profile(db, cid, actor=user, expected_version=_int(version) or None, **fields)
    if _s(add_tags):
        crm_db.add_tags(db, cid, _s(add_tags).split(","), actor=user)
    return {"message": "Customer updated.", "profile": crm_db.get_profile(db, cid)}


def contact_add(db: str, customer_id="", name="", role="", phone="", email="",
                is_primary=False, user="", **_) -> dict:
    contact = crm_db.add_contact(db, _s(customer_id), _s(name), role=_s(role) or None,
                                 phone=_s(phone) or None, email=_s(email) or None,
                                 is_primary=bool(is_primary), actor=user)
    return {"message": "Contact added.", "contact": contact}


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
    "requests": requests, "settings": settings, "report": report, "log": log, "followup": followup,
    "followup_update": followup_update, "request_create": request_create,
    "request_update": request_update, "profile_update": profile_update,
    "contact_add": contact_add, "draft": draft,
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
# Add and edit customers (they go into the Jobs app's own list) (2026-12-08).
import crm_customers  # noqa: E402
ACTIONS.update(crm_customers.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_customers.MANAGER_ACTIONS
# One Today list (replies, group messages, plans) and sending a single reply (2026-12-08).
import crm_today  # noqa: E402
ACTIONS.update(crm_today.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_today.MANAGER_ACTIONS
# Public bids and the hand-off to the Estimator's bid package (2026-12-09).
import crm_pwa_bids  # noqa: E402
ACTIONS.update(crm_pwa_bids.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_pwa_bids.MANAGER_ACTIONS
# Lead sources tab and the Request-a-bid page settings (2026-12-10, spec 9.14).
import crm_pwa_leadsources  # noqa: E402
ACTIONS.update(crm_pwa_leadsources.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_pwa_leadsources.MANAGER_ACTIONS
# The 🤖 Agent tab: the CRM agent's suggestions, settings and diagram (2026-12-10, spec 9.15).
import crm_pwa_agent  # noqa: E402
ACTIONS.update(crm_pwa_agent.ACTIONS)
crm_pwa_growth.MANAGER_ACTIONS = crm_pwa_growth.MANAGER_ACTIONS | crm_pwa_agent.MANAGER_ACTIONS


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
    if _s(action).startswith("agent_"):          # the 🤖 Agent tab: the account's role, never the phone's
        params["role"] = _s(role)
    try:
        data = fn(crm_mcp_tools._db(), **params)
        return json.dumps({"ok": True, "data": data}, default=str)
    except crm_db.CRMConflict as e:
        # Someone else saved first: the app shows this and reloads the screen.
        return json.dumps({"ok": False, "conflict": True, "error": str(e)})
    except crm_db.CRMError as e:
        return json.dumps({"ok": False, "error": f"Could not do that: {e}"})
    except RuntimeError as e:
        return json.dumps({"ok": False, "error": f"CRM is not ready: {e}"})
    except TypeError as e:
        return json.dumps({"ok": False, "error": f"Bad request: {e}"})
