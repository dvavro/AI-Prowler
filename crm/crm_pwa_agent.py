"""
crm_pwa_agent.py - the CRM app's 🤖 Agent tab (CRM spec 9.15.6).

Everything is decided in desk_tools.crm_agent (the same function the crm_agent MCP tool uses); these actions only
hand it the person and the role that crm_app got from the logged-in account (never from the phone). Owners and
managers review; the owner changes settings and starts a run (on a server, settings are changed at the server PC).

    agent_status   the status card and stage chips
    agent_list     suggestions waiting for a person (pending) or practice results (practice=1)
    agent_review   approve / edit / reject / up / down one suggestion (proposal_id C<n>)
    agent_settings the settings card, the step options and the diagram
    agent_set      save settings (all or nothing)
    agent_flow     redraw the diagram for unsaved choices
    agent_run      start a run now (owner)
"""
import json
import os
import sys

from crm_db import CRMError

_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP not in sys.path:                 # desk_tools, desk_crm_agent live in AI-Prowler itself, next to crm/
    sys.path.append(_APP)


def _s(v) -> str:
    return str(v or "").strip()


def _actor(user, role):
    """None = the owner of a personal install; on a server the logged-in account's role."""
    role = _s(role).lower()
    if not role:
        return None
    return {"id": _s(user) or role, "role": role, "name": _s(user) or role}


def _edition(role) -> str:
    return "business" if _s(role) else "solo"


def _tickets_db():
    try:
        import desk_db
        p = desk_db.default_db_path()
        return p if p and os.path.isfile(p) else None
    except Exception:
        return None


def _business(db) -> str:
    try:
        import crm_request
        return crm_request.business_name(db) or ""
    except Exception:
        return ""


def _call(db, user, role, **kw) -> dict:
    import desk_tools
    out = json.loads(desk_tools.crm_agent(_actor(user, role), _edition(role), tickets_db=_tickets_db(),
                                          business=_business(db), crm_db=db, **kw))
    if not out.pop("ok", False):
        raise CRMError(out.get("error") or "The CRM agent said no.")
    return out


def agent_status(db, user="", role="", **_) -> dict:
    return _call(db, user, role, action="status")


def agent_list(db, user="", role="", practice=False, **_) -> dict:
    return _call(db, user, role, action="practice" if practice in (True, 1, "1", "true") else "list")


def agent_review(db, user="", role="", proposal_id="", decision="", edits=None, **_) -> dict:
    d = _s(decision).lower()
    if d not in ("approve", "edit", "reject", "up", "down"):
        raise CRMError("decision must be approve, edit, reject, up or down.")
    if isinstance(edits, dict):
        edits = json.dumps(edits)
    return _call(db, user, role, action=d, proposal_id=_s(proposal_id), edits=edits or None)


def agent_settings(db, user="", role="", **_) -> dict:
    return _call(db, user, role, action="settings")


def agent_set(db, user="", role="", settings=None, **_) -> dict:
    vals = json.loads(settings) if isinstance(settings, str) else (settings or {})
    if not isinstance(vals, dict) or not vals:
        raise CRMError("Nothing to save.")
    return _call(db, user, role, action="set", settings=vals)


def agent_flow(db, user="", role="", settings=None, **_) -> dict:
    vals = json.loads(settings) if isinstance(settings, str) else (settings or {})
    return _call(db, user, role, action="flow", settings=vals)


def agent_run(db, user="", role="", **_) -> dict:
    return _call(db, user, role, action="run_now")


ACTIONS = {"agent_status": agent_status, "agent_list": agent_list, "agent_review": agent_review,
           "agent_settings": agent_settings, "agent_set": agent_set, "agent_flow": agent_flow, "agent_run": agent_run}
# Staff never see the agent; desk_tools.crm_agent also checks owner / manager (and owner for set / run).
MANAGER_ACTIONS = frozenset(ACTIONS)
