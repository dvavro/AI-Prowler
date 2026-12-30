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
    "create_setting": "manager", "mileage_settings": "manager",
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
# The other way round (2026-12-25): on a personal install these never mattered (one owner), and the catalog's cautious role
# kept staff from things the server itself lets them do from Claude, Grok or Muse. The tool still checks the person.
SERVER_ROLE_LOWER = {n: "staff" for n in (
    "send_sms", "send_whatsapp", "send_email", "get_sms_thread", "reply_to_customer", "create_invoice", "email_invoice", "text_invoice",
    "email_receipt", "text_receipt", "email_route_now", "suggest_route_schedule", "unapprove_route_schedule", "build_daily_route",
    "delete_route", "delete_route_stop", "manage_vehicles")}

# Field crew: only tools where the server itself keeps each person to their own jobs, route, time, trips, texts and tickets, or to the
# documents they may search (checked one by one in the code, 2026-12-25; tests/mcp_tests/test_lexi_crew_tools.py). NOT here on purpose:
# get_daily_mileage, check_sms_replies, check_whatsapp_replies and list_sms_contacts_with_replies can show other people's; create_job
# can book anyone; invoices, prices, the CRM and other people's HR records aren't the crew's.
CREW_TOOLS = frozenset({
    # their jobs
    "read_job_spreadsheet", "get_board_updates", "get_sheet_columns", "update_job_spreadsheet", "pause_job", "job_cancelled_on_arrival",
    "schedule_next_recurring_job", "log_time_entry", "get_working_days", "list_team_members", "get_weather", "geocode_address",
    # their route
    "get_approved_route_stops", "prescreen_route_jobs", "suggest_route_schedule", "approve_route_schedule", "unapprove_route_schedule",
    "apply_route_order", "reorder_route_stop", "pin_route_stop", "delete_route_stop", "replan_route_day", "email_route_now",
    "get_route_drive_matrix", "optimize_route", "build_maps_url",
    # their trips
    "add_mileage_trip", "update_mileage_trip", "get_mileage_log", "get_mileage_report", "build_mileage_log", "review_mileage_log",
    "fix_mileage_gap", "apply_mileage_review_fix", "manage_vehicles",
    # messages they send, and the answers to them
    "send_sms", "send_whatsapp", "send_email", "get_sms_thread", "check_sms_configured", "check_email_configured", "save_contact",
    # their tickets
    "my_tickets", "create_ticket", "get_ticket", "list_tickets", "search_tickets", "add_ticket_note", "update_ticket",
    "set_ticket_state", "assign_ticket", "reply_to_customer",
    # the documents and learnings they may search
    "search_documents", "multi_query_search", "search_within_directory", "expand_search_result", "read_document", "list_indexed_documents",
    "get_knowledge_base_overview", "search_learnings", "list_learnings", "get_learning", "check_ai_prowler_status",
    # estimates and plans to look at, never costs or margins (2026-12-27; est_tools.py FIELD_TOOLS says and keeps the same)
    "est_list_estimates", "est_get_estimate", "est_project_status", "est_jobs_board", "est_job_status", "est_list_change_orders",
    "est_get_change_order", "plan_status", "plan_get_sheets", "plan_get_schedules", "plan_get_legends", "symbol_detections_list",
    # their own time off, hours and papers
    "hr_my_clock", "hr_my_hours", "hr_my_info", "hr_my_message", "hr_my_time_off", "hr_my_time_off_request"})


def arg_refusal(identity, name: str, args: dict) -> str:
    """Why this person can't use the tool this way, or ''."""
    if on_server(identity) and role_of(identity) == "field_crew" and name == "send_email" and str((args or {}).get("attachment_path") or "").strip():
        return "Field crew can't email the server's files through Lexi. Send the message without the file, or ask the office to send it."
    return ""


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
    base = SERVER_ROLE_LOWER.get(name, base)
    mine = SERVER_ROLE_MIN.get(name, "field_crew")
    return mine if ROLE_RANK[mine] > ROLE_RANK.get(base, 99) else base


def app_on(app: str) -> bool:
    """Is this app switched on for this server? Can't tell counts as on (the app says so itself)."""
    return _on(app, "server")


def app_on_here(app: str) -> bool:
    """The same for a personal AI-Prowler."""
    return _on(app, "personal")


def _on(app: str, mode: str) -> bool:
    try:
        import tool_config_store as tcs
        if app in _APP_GROUP:
            return bool(tcs.group_enabled(mode, _APP_GROUP[app]))
        if app == "remote":                                   # it only works through Remote Access
            return bool(tcs.feature_on("phone"))
        if app == "estimator":
            return bool(tcs.feature_on("estimator"))
        if app.startswith("hr"):
            return bool(tcs.hr_apps_enabled())
    except Exception:  # noqa: BLE001
        pass
    return True


def app_name(app: str) -> str:
    return _APP_NAME.get(app, app)


def switched_off(identity, app: str) -> bool:
    """Is it only the switch that keeps this app away? (The HR apps are not on a personal AI-Prowler at all.)"""
    server = on_server(identity)
    return app in _APP_NAME and (server or not app.startswith("hr")) and not (app_on(app) if server else app_on_here(app))


def app_block(identity, app: str) -> str:
    """Why Lexi won't open this app for this person, or ''. Then nothing is opened: a page that isn't there helps nobody (2026-12-26)."""
    if not on_server(identity):
        if app.startswith("hr"):
            return ("The HR apps belong to AI-Prowler Server, for companies with a team. This personal AI-Prowler doesn't have them, "
                    "so I'll stay right here.")
        if (app in _APP_NAME or app == "remote") and not app_on_here(app):
            return (f"{_APP_NAME.get(app, 'The Remote app')} is switched off on this AI-Prowler, so I'll stay right here. "
                    "You can switch it on with Change my choices (or Add a service), on the Home tab of the AI-Prowler window.")
        return ""
    if app == "remote":
        return ("The Remote app is only for a personal AI-Prowler; this server doesn't have it. Ask me to search your "
                "company documents instead.")
    if app == "hr_admin" and not at_least(identity, "manager"):
        return "HR Admin is for the owner and managers. Your own HR page is the HR Portal: say 'open HR portal'."
    if app == "estimator" and str((identity.get("account") or {}).get("estimator_role") or "").strip().lower() == "none":
        return "You don't have access to the Estimator. Ask the owner if you need it."
    if app == "crm" and not at_least(identity, "staff"):                 # the Estimator they may look at, as in the app itself (2026-12-27)
        return f"{_APP_NAME[app]} isn't part of the field crew role. Ask the owner if you need it."
    if app in _APP_NAME and not app_on(app):
        return (f"{_APP_NAME[app]} is switched off on this server." + (
            " You can switch it on with Change my choices (or Add a service), on the Server tab of the AI-Prowler window."
            if can_setup(identity) else " The owner can switch it on."))
    return ""


def apps_not_here(identity) -> dict:
    """{app: why} of the apps a link of hers must not open for this person."""
    return {a: why for a in ("jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal", "remote") if (why := app_block(identity, a))}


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
        note += ("Only their own jobs, route, time, mileage, texts and tickets are theirs to see, and the documents they may search. "
                 "Estimates and plans they may look at: read them the scope, quantities and totals, never costs or margins, and change nothing "
                 "there. For HR they have only what is their own (the hr_my_ tools): time off, hours, clocking in, a message to HR. 'Clock me in' "
                 "for a job is log_time_entry; for the working day it is hr_my_clock; ask when it isn't clear. "
                 "Never talk about other crews' work, the price list, invoices, other people's HR or settings; tell them to ask the office. To see a customer's "
                 "answer to a text they sent, look up that conversation by the customer's name.")
    return note


def help_text(identity, setup=True) -> str:
    role = role_of(identity)
    if role == "field_crew":
        return ("Here's what I can do for you. Ask 'what's pending' or 'what's on today' for your own jobs and tickets, "
                "'what's my route', 'what's the weather', or tell me to log your time or a trip. I can add notes to your jobs, text "
                "or email a customer, file and update your tickets, and search the company's documents and manuals for you. I can look up an estimate "
                "or its plans, tell you your vacation days and hours, ask HR for time off, and clock you in. Attach a photo "
                "or a file and ask me about it. Ask me how to do something in AI-Prowler, or say 'open Jobs'. I show you an exact card "
                "before anything important is changed or sent.")
    bits = ["Here's how I can help. "]
    if role == "owner" and setup:                  # only in the AI-Prowler window, never in an app (2026-12-29)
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


def help_spoken(identity, setup=True) -> str:
    if role_of(identity) == "field_crew":
        return "I can tell you about your own jobs, route and tickets, log your time, and show you how to use the apps."
    return ("I can tell you what's pending, get things done in AI-Prowler with your approval, and answer how-to questions"
            + (", and walk you through setting up this server" if setup and can_setup(identity) else "") + ".")


def provider_words(ready: bool) -> str:
    """'Which AI are you using?' from someone who doesn't manage the server's key."""
    return ("The AI I use here is set up by the owner, and it's ready." if ready else
            "The owner hasn't saved an AI key on this server yet, so I can only do summaries and how-to answers for now.")
