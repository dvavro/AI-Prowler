"""What Lexi may do on an AI-Prowler SERVER (2026-12-23, David: "Lexi needs to be server limited in what she can do").

One place for the rules; session.py, actions.py, setup_engine.py and summaries.py ask here. Everything is decided from
the signed-in person's identity on the server, never from what the page or the model says. A personal install is one
owner, so nothing here changes it.

  - Setup: the owner only. Everyone else is told who to ask, and gets no setup offers.
  - Tools: only tools a server has; settings, keys, backups and imports are for the owner or managers.
  - Pending work: field crew hear about their own jobs and tickets; private tickets stay private; HR is owner/manager;
    apps that are switched off aren't read.
  - Opening apps: no Remote app; HR Admin for owners and managers; not an app that's switched off.
"""
from __future__ import annotations

ROLE_RANK = {"field_crew": 0, "staff": 1, "manager": 2, "owner": 3}
ROLE_WORDS = {"field_crew": "field crew", "staff": "staff", "manager": "a manager", "owner": "the owner"}

# On a server these need more than the role that may use them on a personal install, because they change the whole
# company's AI-Prowler. (The tools also keep their own role checks.)
SERVER_ROLE_MIN = {
    # keys, budgets and agents
    "agent_config_update": "owner", "agent_budget_update": "owner", "agent_roles_update": "owner",
    "crm_credentials": "owner", "crm_software_account": "owner", "crm_license_rules": "owner",
    # whole-install settings
    "tickets_settings": "owner", "est_setup_step": "owner", "est_data_import": "owner", "import_tickets": "owner",
    "create_setting": "manager", "mileage_settings": "manager", "manage_vehicles": "manager",
    "crm_sales_settings": "manager", "crm_set_response_targets": "manager", "crm_bid_sources": "manager",
    "crm_message_templates": "manager", "est_server_compute": "manager",
    "pricebook_import": "manager", "pricebook_update": "manager",
    # company data in or out
    "backup_job_database": "manager", "backup_tickets_database": "manager", "tickets_backup_now": "manager",
    "list_tickets_backups": "manager", "export_tickets": "manager", "est_data_export": "manager",
    "cancel_indexing": "manager", "reindex_file": "manager",
    # other people's calls and texts
    "voice_calls": "manager", "get_call_transcript": "manager",
}
# In the catalog for both kinds of install, but there's nothing for Lexi to do with them on the server itself.
SERVER_NEVER = frozenset({"plan_publish_to_server"})

SETUP_OWNER_ONLY = (
    "Setting up this AI-Prowler Server is done by the owner, so I can't change its setup for you. I can help you use "
    "it: ask me how to put the Jobs or Service Desk app on your phone, or how to connect your own Claude, Grok or Muse "
    "with your AI-Prowler token.")
NO_SETUP = {"available": False, "complete": False, "done": 0, "total": 0, "modules": [], "next": None, "offer": False,
            "detail": "owner_only"}

_APP_GROUP = {"jobs": "job_tracker", "crm": "crm", "desk": "service_desk"}
_APP_NAME = {"jobs": "The Jobs app", "crm": "The CRM", "desk": "The Service Desk", "estimator": "The Estimator",
             "hr": "HR", "hr_admin": "HR Admin", "hr_portal": "The HR Portal"}


def on_server(identity) -> bool:
    return str((identity or {}).get("mode") or "") == "server"


def role_of(identity) -> str:
    """A personal install is its owner. On a server a missing or unknown role is the least one, never the owner."""
    role = str((identity or {}).get("role") or "").strip().lower().replace(" ", "_")
    if on_server(identity):
        return role if role in ROLE_RANK else "field_crew"
    return role or "owner"


def at_least(identity, role: str) -> bool:
    return ROLE_RANK.get(role_of(identity), -1) >= ROLE_RANK[role]


def can_setup(identity) -> bool:
    return not on_server(identity) or role_of(identity) == "owner"


def tool_role_min(name: str, base: str) -> str:
    """The least role for a tool on a server: the policy's, or the server's when that is higher."""
    mine = SERVER_ROLE_MIN.get(name, "field_crew")
    return mine if ROLE_RANK[mine] > ROLE_RANK.get(base, 99) else base


def app_on(app: str) -> bool:
    """Is this app switched on for this server? Can't tell counts as on (the app says so itself)."""
    try:
        import tool_config_store as tcs
        if app in _APP_GROUP:
            return bool(tcs.group_enabled("server", _APP_GROUP[app]))
        if app == "estimator":
            return bool(tcs.feature_on("estimator"))
        if app.startswith("hr"):
            return bool(tcs.hr_apps_enabled())
    except Exception:  # noqa: BLE001
        pass
    return True


def app_block(identity, app: str) -> str:
    """Why Lexi won't open this app for this person on a server, or ''."""
    if not on_server(identity):
        return ""
    if app == "remote":
        return ("The Remote app is only for a personal AI-Prowler; this server doesn't have it. Ask me to search your "
                "company documents instead.")
    if app == "hr_admin" and not at_least(identity, "manager"):
        return "HR Admin is for the owner and managers. Your own HR page is the HR Portal: say 'open HR portal'."
    if app in ("crm", "estimator") and not at_least(identity, "staff"):
        return f"{_APP_NAME[app]} isn't part of the field crew role. Ask the owner if you need it."
    if app in _APP_NAME and not app_on(app):
        return (f"{_APP_NAME[app]} is switched off on this server." + (
            " You can switch it on with Add a service, on the Server tab of the AI-Prowler window."
            if can_setup(identity) else " The owner can switch it on."))
    return ""


def persona_note(identity) -> str:
    """Added to Lexi's instructions on a server, so she doesn't offer what this person or this server hasn't got."""
    if not on_server(identity):
        return ""
    role = role_of(identity)
    note = (f"\nThis is a company AI-Prowler SERVER shared by a team. You are helping {identity.get('name') or 'a team member'}, "
            f"whose role is {role.replace('_', ' ')}. There is no Remote app, no coding, script or file-browsing tools, no Claude "
            "Desktop setup and no subscription to buy here: never suggest them. Use only the tools you were given; they "
            "are already limited to this role. ")
    if role == "owner":
        note += "Server settings are done in the AI-Prowler window on the server PC."
    elif role == "manager":
        note += "Server settings, AI keys and users belong to the owner: say so if asked."
    elif role == "staff":
        note += "HR, server settings, AI keys, users and backups belong to the owner or managers: say so if asked."
    else:
        note += ("Only their own jobs, route, time and tickets are theirs to see. Never talk about other crews' work, "
                 "prices, invoices, HR or settings; tell them to ask the office.")
    return note


def help_text(identity) -> str:
    role = role_of(identity)
    if role == "field_crew":
        return ("Here's what I can do for you. Ask 'what's pending' or 'what's on today' for your own jobs and tickets, "
                "'what's my route', 'what's the weather', or tell me to log your time. Ask me how to do something in "
                "AI-Prowler, or say 'open Jobs'. I show you an exact card before anything is changed.")
    bits = ["Here's how I can help. "]
    if role == "owner":
        bits.append("Setup: say 'help me set up' and I'll walk you through setting up this server, one step at a time. ")
    bits.append("Pending work: ask 'what's pending', 'what needs me', 'CRM pending', 'morning briefing' or 'end of day'. "
                "Get things done: ask me to look something up, create, schedule or send — I show an exact confirmation "
                "card before anything consequential runs. "
                "Bigger tasks: give me a goal with several steps, ask about a record, or say 'open CRM' or 'open job 42'. ")
    if role != "owner":
        bits.append("The server's settings, AI keys and users are the owner's" + (", and HR is for managers" if role == "staff"
                                                                              else "") + ". ")
    bits.append("On any page of the Estimator, ask 'what do I do next?' and I'll read you the Director's next steps for that page. ")
    bits.append("Also: 'where am I', 'undo', 'fix that' and 'what did you do today'.")
    return "".join(bits)


def help_spoken(identity) -> str:
    if role_of(identity) == "field_crew":
        return "I can tell you about your own jobs, route and tickets, log your time, and show you how to use the apps."
    return ("I can tell you what's pending, get things done in AI-Prowler with your approval, and answer how-to questions"
            + (", and walk you through setting up this server" if can_setup(identity) else "") + ".")


def provider_words(ready: bool) -> str:
    """'Which AI are you using?' from someone who doesn't manage the server's key."""
    return ("The AI I use here is set up by the owner, and it's ready." if ready else
            "The owner hasn't saved an AI key on this server yet, so I can only do summaries and how-to answers for now.")
