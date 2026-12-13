"""
crm_mcp_tools.py - the CRM tools for Claude, Muse or Grok (Phases 1 to 4).

These are plain functions that return readable text, so they can be wired
into AI Prowler's MCP server with one call:

    import crm_mcp_tools
    crm_mcp_tools.register(mcp, current_user=_current_user)

ai_prowler_mcp.py does this near its end (CRM add-on block). On the AI
Prowler server only owner, manager and staff accounts can use these tools.

The database path defaults to AI Prowler's live job database and can be
overridden with the CRM_DB_PATH environment variable (used by the tests).
"""

import functools
import inspect
import os
from typing import Optional

import crm_comm_sync
import crm_db
import crm_insights
import crm_messages
import crm_schema
import crm_service
import crm_timeline


def _db() -> str:
    path = os.environ.get("CRM_DB_PATH") or crm_schema.default_db_path()
    crm_schema.apply_crm_schema(path)
    return path


def _sync(db: str) -> dict:
    """Pull new texts, emails, calls and voicemails onto timelines. Never
    lets a problem reading a message source stop the tool that called it."""
    try:
        return crm_comm_sync.sync_messages(db, on_interaction=lambda cid, item:
                                           crm_messages.handle_possible_rating(db, cid, item))
    except Exception as e:  # a bad message file must not break the CRM
        return {"logged": 0, "unmatched": 0, "relinked": 0, "errors": 1, "error": str(e)}


def _safe(fn):
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except crm_db.CRMError as e:
            return f"Could not do that: {e}"
        except RuntimeError as e:
            return f"CRM is not ready: {e}"
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    return wrapper


@_safe
def crm_list_customers(search: str = "", status: str = "", tag: str = "",
                       include_inactive: bool = False, limit: int = 25) -> str:
    """CRM - List or search customers (name, company, phone, email or id).
    Optional filters: status (Lead, Active, Inactive, At risk, Do not contact)
    and tag. Most recently contacted first.

    Voice examples: "Find the Torres family", "Show my VIP customers"."""
    rows = crm_db.list_customers(_db(), search=search or None, crm_status=status or None,
                                 tag=tag or None, include_inactive=include_inactive,
                                 limit=limit)
    if not rows:
        return "No customers match."
    lines = [f"{len(rows)} customer(s):"]
    for r in rows:
        tags = f" [{', '.join(r['tags'])}]" if r["tags"] else ""
        last = (r.get("last_contact_at") or "never")[:10]
        lines.append(f"- {r['customer_id']}  {r['display_name']}  {r.get('phone') or ''}  "
                     f"status {r['crm_status']}{tags}, last contact {last}")
    return "\n".join(lines)


@_safe
def crm_get_customer(customer_id: str) -> str:
    """CRM - Show one customer's CRM profile: contact details, status, tags,
    preferred contact method, notes and extra contacts."""
    p = crm_db.get_profile(_db(), customer_id)
    c = p["crm"]
    lines = [
        f"{p['display_name']} ({p['customer_id']})",
        f"Phone: {p.get('phone') or '-'}   Email: {p.get('email') or '-'}",
        f"Address: {', '.join(x for x in (p.get('street_address'), p.get('city'), p.get('state'), p.get('zip')) if x) or '-'}",
        f"CRM status: {c['crm_status']}   Tags: {', '.join(c['tags']) or '-'}",
        f"Preferred contact: {c.get('preferred_contact') or '-'}   Best time: {c.get('best_time') or '-'}",
        f"Last contact: {(c.get('last_contact_at') or 'never')[:16]}",
    ]
    if c.get("notes"):
        lines.append(f"Notes: {c['notes']}")
    if p["contacts"]:
        lines.append("Other contacts:")
        for k in p["contacts"]:
            star = " (primary)" if k["is_primary"] else ""
            lines.append(f"- #{k['contact_id']} {k['name']}{star}, {k.get('role') or ''} "
                         f"{k.get('phone') or ''} {k.get('email') or ''}".rstrip())
    return "\n".join(lines)


@_safe
def crm_update_customer_profile(customer_id: str, status: str = "", add_tags: str = "",
                                set_tags: Optional[str] = None, preferred_contact: str = "",
                                best_time: str = "", notes: Optional[str] = None,
                                user: str = "assistant") -> str:
    """CRM - Change a customer's CRM status, tags (add_tags adds, set_tags
    replaces; comma-separated), preferred contact (sms, email, call), best
    time to reach them, or notes. Does not change the customer's name,
    phone or address (those stay in the job tracker)."""
    db = _db()
    fields = {}
    if status:
        fields["crm_status"] = status
    if set_tags is not None:
        fields["tags"] = set_tags
    if preferred_contact:
        fields["preferred_contact"] = preferred_contact.lower()
    if best_time:
        fields["best_time"] = best_time
    if notes is not None:
        fields["notes"] = notes
    if fields:
        crm_db.update_profile(db, customer_id, actor=user, **fields)
    if add_tags:
        crm_db.add_tags(db, customer_id, add_tags.split(","), actor=user)
    if not fields and not add_tags:
        return "Nothing to change."
    return "Updated.\n" + crm_get_customer.__wrapped__(customer_id)


@_safe
def crm_add_contact(customer_id: str, name: str, role: str = "", phone: str = "",
                    email: str = "", is_primary: bool = False, user: str = "assistant") -> str:
    """CRM - Add another person at a customer, such as a property manager,
    tenant or spouse."""
    c = crm_db.add_contact(_db(), customer_id, name, role=role or None, phone=phone or None,
                           email=email or None, is_primary=is_primary, actor=user)
    return f"Added contact #{c['contact_id']} {c['name']} to {customer_id}."


@_safe
def crm_add_interaction(customer_id: str, channel: str, summary: str, direction: str = "internal",
                        details: str = "", occurred_at: str = "", user: str = "assistant") -> str:
    """CRM - Log a touchpoint on a customer's timeline. channel: sms, email,
    call, voicemail, whatsapp, note or visit. direction: in (from customer),
    out (to customer) or internal. occurred_at: ISO date/time, default now.

    Voice examples: "Log that I called Mike about the gate code",
    "Add a note to the Torres account"."""
    r = crm_db.add_interaction(_db(), customer_id, channel, summary, direction=direction,
                               body=details or None, occurred_at=occurred_at or None, actor=user)
    return f"Logged {r['channel']} #{r['interaction_id']} for {customer_id}: {r['summary']}"


@_safe
def crm_get_customer_timeline(customer_id: str, limit: int = 30, kinds: str = "") -> str:
    """CRM - Everything that has happened with a customer, newest first:
    calls, texts, emails and notes logged in the CRM, plus jobs, quotes and
    invoices and service requests. Optional kinds filter (comma-separated):
    interaction, job, quote, invoice, request.

    Voice examples: "Summarize everything with the Torres family",
    "When did we last talk to Mike?"."""
    kind_list = [k.strip() for k in kinds.split(",") if k.strip()] or None
    db = _db()
    _sync(db)
    t = crm_timeline.get_timeline(db, customer_id, limit=limit, kinds=kind_list)
    s = t["summary"]
    lines = [
        f"Timeline for {t['customer']['display_name']} ({customer_id})",
        f"Paid to date ${s['lifetime_value']:,.2f} | open balance ${s['open_balance']:,.2f} | "
        f"open quotes {s['open_quotes']} | next job {s['next_job_date'] or '-'} | "
        f"last contact {(s['last_contact_at'] or 'never')[:10]}",
    ]
    if not t["events"]:
        lines.append("No history yet.")
    for e in t["events"]:
        when = (e["when"] or "")[:16].replace("T", " ")
        detail = f" - {e['detail']}" if e["detail"] else ""
        lines.append(f"{when}  {e['title']}{detail}")
    return "\n".join(lines)


def _when(value):
    return (value or "")[:16].replace("T", " ")


def _request_line(r):
    who = f", assigned to {r['assigned_to']}" if r.get("assigned_to") else ""
    target = {"overdue": "PAST response target", "due_soon": "response due soon",
              "ok": f"respond by {_when(r.get('respond_by'))}", "responded": "answered",
              "closed": ""}.get(r.get("state"), "")
    name = r.get("customer_name") or r["customer_id"]
    return (f"- #{r['request_id']} {r['priority']} | {r['status']} | {name}: {r['title']}{who}"
            + (f" ({target})" if target else ""))


@_safe
def crm_create_service_request(customer_id: str, title: str, priority: str = "Normal",
                               request_type: str = "", assigned_to: str = "", due: str = "",
                               ticket_id: str = "", join_open_request: bool = False,
                               user: str = "assistant") -> str:
    """CRM - Open a customer service request (complaint, question, warranty
    callback, change request). priority: Low, Normal, High, Urgent. due:
    YYYY-MM-DD or YYYY-MM-DDTHH:MM. join_open_request=True adds to an open
    request for this customer from the last 7 days instead of opening a new one.

    Voice examples: "Open an urgent request for Mike, the gate is broken"."""
    r = crm_service.create_request(_db(), customer_id, title, priority=priority,
                                   request_type=request_type or None, assigned_to=assigned_to or None,
                                   due_at=due or None, ticket_id=ticket_id or None,
                                   merge_recent=join_open_request, actor=user)
    if r["merged"]:
        return f"{customer_id} already has open request #{r['request_id']} ({r['title']}); used that one."
    r = crm_service.get_request(_db(), r["request_id"])
    return f"Opened service request #{r['request_id']} ({r['priority']}). Respond by {_when(r['respond_by'])} UTC."


@_safe
def crm_update_service_request(request_id: int, status: str = "", priority: str = "",
                               assigned_to: str = "", due: str = "", title: str = "",
                               job_id: str = "", responded: bool = False,
                               satisfaction_score: int = 0, satisfaction_comment: str = "",
                               user: str = "assistant") -> str:
    """CRM - Update a service request. status: New, In progress, Waiting on
    customer, Resolved, Closed. responded=True records that the customer has
    been answered. Resolving a request schedules a check-in 3 days later.
    satisfaction_score: 1 to 5, from the customer."""
    db = _db()
    fields = {}
    for key, val in (("status", status), ("priority", priority), ("assigned_to", assigned_to),
                     ("due_at", due), ("title", title), ("job_id", job_id)):
        if val:
            fields[key] = val
    if fields:
        crm_service.update_request(db, request_id, actor=user, **fields)
    if responded:
        crm_service.record_response(db, request_id, actor=user)
    if satisfaction_score:
        crm_service.set_satisfaction(db, request_id, satisfaction_score,
                                     satisfaction_comment or None, actor=user)
    if not fields and not responded and not satisfaction_score:
        return "Nothing to change."
    return "Updated.\n" + _request_line(crm_service.get_request(db, request_id))


@_safe
def crm_list_service_requests(status: str = "", customer_id: str = "", assigned_to: str = "",
                              priority: str = "", include_closed: bool = False,
                              limit: int = 30) -> str:
    """CRM - List service requests, most urgent first (past their response
    target, then by priority). Open requests only unless include_closed or a
    status is given."""
    rows = crm_service.list_requests(_db(), status=status or None, customer_id=customer_id or None,
                                     assigned_to=assigned_to or None, priority=priority or None,
                                     open_only=not include_closed, limit=limit)
    if not rows:
        return "No service requests match."
    return "\n".join([f"{len(rows)} request(s):"] + [_request_line(r) for r in rows])


@_safe
def crm_schedule_followup(customer_id: str, due: str, kind: str = "call_back", note: str = "",
                          assigned_to: str = "", request_id: int = 0, user: str = "assistant") -> str:
    """CRM - Schedule a follow-up for a customer. due: YYYY-MM-DD (end of
    that day) or YYYY-MM-DDTHH:MM. kind examples: call_back, send_quote,
    check_in, annual_service.

    Voice examples: "Remind me to call Maria back Tuesday"."""
    f = crm_service.schedule_followup(_db(), customer_id, due, kind=kind, note=note or None,
                                      assigned_to=assigned_to or None,
                                      request_id=request_id or None, actor=user)
    return f"Scheduled follow-up #{f['followup_id']} ({f['kind']}) for {customer_id}, due {_when(f['due_at'])} UTC."


@_safe
def crm_update_followup(followup_id: int, status: str = "", new_due: str = "", note: str = "",
                        user: str = "assistant") -> str:
    """CRM - Mark a follow-up done or skipped, or move it to a new date
    (new_due: YYYY-MM-DD or YYYY-MM-DDTHH:MM)."""
    db = _db()
    if new_due:
        crm_service.reschedule_followup(db, followup_id, new_due, actor=user)
    if status:
        crm_service.set_followup_status(db, followup_id, status, note=note or None, actor=user)
    if not new_due and not status:
        return "Nothing to change."
    return f"Follow-up #{followup_id} updated."


@_safe
def crm_today(assigned_to: str = "") -> str:
    """CRM - The Today list: overdue follow-ups, follow-ups due today, service
    requests past or close to their response target, and requests nobody has
    answered yet. Optionally only one person's work (plus unassigned items).

    Voice examples: "Who do I need to call back today?", "What's on my CRM list?"."""
    db = _db()
    _sync(db)
    try:
        crm_insights.run_rules(db)
        at_risk = sum(1 for r in crm_insights.needs_attention(db, limit=1000) if r["health"] == "At risk")
    except Exception:  # a scoring problem must not hide the Today list
        at_risk = 0
    t = crm_service.today(db, assigned_to=assigned_to or None)
    c = t["counts"]
    if not any(c.values()) and not at_risk:
        return "Nothing needs attention today."
    lines = []
    if at_risk:
        lines.append(f"{at_risk} customer(s) are At risk (see crm_needs_attention).")
    if c.get("unmatched_messages"):
        lines.append(f"{c['unmatched_messages']} message(s) from unknown senders are waiting in the "
                     "Unmatched inbox (crm_unmatched_inbox).")
    if t["overdue_followups"]:
        lines.append(f"OVERDUE follow-ups ({c['overdue_followups']}):")
        lines += [f"- #{f['followup_id']} {f['customer_name']} {f.get('phone') or ''}: {f['kind']}"
                  f" (was due {_when(f['due_at'])}) {f.get('note') or ''}".rstrip()
                  for f in t["overdue_followups"]]
    if t["followups_due_today"]:
        lines.append(f"Follow-ups due today ({c['followups_due_today']}):")
        lines += [f"- #{f['followup_id']} {f['customer_name']} {f.get('phone') or ''}: {f['kind']}"
                  f" {f.get('note') or ''}".rstrip() for f in t["followups_due_today"]]
    for key, label in (("requests_past_target", "Requests PAST their response target"),
                       ("requests_due_soon", "Requests close to their response target"),
                       ("requests_unanswered", "Other requests not yet answered")):
        if t[key]:
            lines.append(f"{label} ({c[key]}):")
            lines += [_request_line(r) for r in t[key]]
    return "\n".join(lines)


@_safe
def crm_set_response_targets(urgent_hours: float = 0, high_hours: float = 0,
                             normal_hours: float = 0, low_hours: float = 0) -> str:
    """CRM - Show or change how many hours the business has to first respond
    to a service request, by priority. Leave all at 0 to just show them."""
    db = _db()
    changes = {k: v for k, v in (("Urgent", urgent_hours), ("High", high_hours),
                                 ("Normal", normal_hours), ("Low", low_hours)) if v}
    targets = crm_service.set_response_targets(db, **changes) if changes else crm_service.get_response_targets(db)
    return "Response targets: " + ", ".join(f"{k} {v:g}h" for k, v in targets.items())


@_safe
def crm_sync_messages() -> str:
    """CRM - Pull new texts, WhatsApp messages, emails, portal messages,
    calls and voicemails from AI Prowler onto each customer's timeline.
    Messages from unknown senders go to the Unmatched inbox. Runs on its own
    whenever the Today list or a timeline is opened."""
    r = _sync(_db())
    if r.get("error"):
        return f"Sync had a problem: {r['error']}"
    return (f"Logged {r['logged']} new message(s) on customer timelines, "
            f"{r['unmatched']} went to the Unmatched inbox, {r['relinked']} earlier unknown message(s) "
            f"now matched a customer." + (" Some sources could not be read." if r["errors"] else ""))


@_safe
def crm_unmatched_inbox(include_closed: bool = False, limit: int = 30) -> str:
    """CRM - Messages from phone numbers or emails that match no customer
    (or match several). Link each to a customer with crm_resolve_unmatched,
    or add the customer first with AI Prowler's create_customer tool."""
    db = _db()
    _sync(db)
    rows = crm_comm_sync.list_unmatched(db, include_closed=include_closed, limit=limit)
    if not rows:
        return "The Unmatched inbox is empty."
    lines = [f"{len(rows)} unmatched message(s):"]
    for r in rows:
        who = " ".join(x for x in (r.get("sender_name"), r.get("address")) if x) or "unknown sender"
        state = "" if r["status"] == "open" else f" [{r['status']}]"
        lines.append(f"- #{r['unmatched_id']} {_when(r['occurred_at'])} {r['channel']} {r['direction']} "
                     f"{who}: {r['summary']} ({r['reason']}){state}")
    return "\n".join(lines)


@_safe
def crm_resolve_unmatched(unmatched_id: int, customer_id: str = "", ignore: bool = False,
                          same_sender: bool = True, user: str = "assistant") -> str:
    """CRM - Link an unmatched message to a customer (and, with same_sender,
    every other open message from that phone or email), or ignore it (spam,
    wrong number)."""
    db = _db()
    if ignore:
        crm_comm_sync.ignore_unmatched(db, unmatched_id, actor=user)
        return f"Ignored unmatched message #{unmatched_id}."
    if not customer_id:
        return "Give a customer_id to link to, or ignore=True."
    crm_db.get_profile(db, customer_id)
    n = crm_comm_sync.link_unmatched(db, unmatched_id, customer_id, same_sender=same_sender, actor=user)
    return f"Linked {n} message(s) to {customer_id}."


def _draft_text(d):
    head = f"Draft {d['channel'].upper()} to {d['to'] or '(no address)'}"
    lines = [head]
    if d.get("subject"):
        lines.append(f"Subject: {d['subject']}")
    lines.append(d["body"])
    if d["can_send"]:
        tool = "send_email" if d["channel"] == "email" else ("send_whatsapp" if d["channel"] == "whatsapp" else "send_sms")
        lines.append(f"(Not sent. Show it to the user, then send with {tool} once they approve.)")
    else:
        lines.append(f"CANNOT SEND: {d['blocked_reason']}")
    return "\n".join(lines)


@_safe
def crm_draft_message(customer_id: str, text: str = "", template: str = "", channel: str = "",
                      request_id: int = 0) -> str:
    """CRM - Draft a text or email to a customer from your own words or a
    saved template (see crm_message_templates). Fills in their name and picks
    their preferred channel. Checks Do not contact and their text/email
    opt-outs. It does NOT send: send with send_sms / send_email after the
    user approves, and the sent message will appear on the timeline."""
    d = crm_messages.draft_message(_db(), customer_id, text=text or None, template=template or None,
                                   channel=channel or None, request_id=request_id or None)
    return _draft_text(d)


@_safe
def crm_satisfaction_check(request_id: int) -> str:
    """CRM - Draft the "How did we do? Reply 1 to 5" text for a resolved
    service request. When the customer replies with just a number, the score
    is recorded automatically; a 1 or 2 puts a call back on today's list."""
    return _draft_text(crm_messages.satisfaction_check(_db(), request_id))


@_safe
def crm_message_templates(save_name: str = "", body: str = "", channel: str = "any", subject: str = "",
                          business_name: str = "", user: str = "assistant") -> str:
    """CRM - List message templates, or save one (save_name + body).
    Placeholders: {first_name} {last_name} {name} {company} {business_name}
    {request_title} {request_id}. business_name sets the name used in
    templates."""
    db = _db()
    if business_name:
        crm_messages.set_business_name(db, business_name)
    if save_name:
        t = crm_messages.save_template(db, save_name, body, channel=channel, subject=subject or None, actor=user)
        return f"Saved template {t['name']}."
    lines = [f"Business name in templates: {crm_messages.get_business_name(db)}", "Templates:"]
    for t in crm_messages.list_templates(db):
        lines.append(f"- {t['name']} ({t['channel']}): {t['body']}")
    return "\n".join(lines)


@_safe
def crm_needs_attention(limit: int = 30) -> str:
    """CRM - Customers who need attention, At risk first, then Watch, with
    the reason: requests past their response target, a 1 or 2 rating,
    overdue invoices, several open requests, or no contact in a long time.

    Voice examples: "Which customers are unhappy?", "Who's at risk?"."""
    db = _db()
    _sync(db)
    rows = crm_insights.needs_attention(db, limit=limit)
    if not rows:
        return "No customers need attention right now."
    return "\n".join([f"{len(rows)} customer(s) need attention:"] +
                     [f"- {r['health']}: {r['name']} ({r['customer_id']}) {r['phone'] or ''} - {r['reason']}"
                      for r in rows])


@_safe
def crm_winback_list(months: int = 0, limit: int = 25) -> str:
    """CRM - Good past customers with no job in the last `months` months
    (default 12) and nothing scheduled, best customers first. Draft a
    message for each with crm_draft_message(template="win_back").

    Voice examples: "Who hasn't booked in a year?"."""
    rows = crm_insights.winback_list(_db(), months=months or None, limit=limit)
    if not rows:
        return "Nobody is on the win-back list."
    return "\n".join([f"{len(rows)} past customer(s) to win back:"] +
                     [f"- {r['name']} ({r['customer_id']}) {r['phone'] or ''}: last job {r['last_job']}, "
                      f"{r['jobs_done']} job(s), ${r['paid']:,.2f} paid" for r in rows])


@_safe
def crm_followup_rules(rule_id: int = 0, enabled: str = "", delay_days: int = -1, run_now: bool = False) -> str:
    """CRM - Automatic follow-up rules. With no arguments, lists them. Change
    one with rule_id plus enabled ("yes"/"no") and/or delay_days. run_now
    creates any follow-ups that are due. Rules also run whenever the Today
    list is opened. Defaults: check in 3 days after a completed job; follow up
    7 days after a quote with no answer."""
    db = _db()
    if rule_id:
        on = None if not enabled else enabled.strip().lower() in ("yes", "true", "on", "1")
        crm_insights.update_rule(db, rule_id, enabled=on, delay_days=None if delay_days < 0 else delay_days)
    made = crm_insights.run_rules(db) if run_now else None
    lines = ["Follow-up rules:"]
    for r in crm_insights.list_rules(db):
        lines.append(f"- #{r['rule_id']} {r['name']}: {r['delay_days']} day(s), "
                     f"{'on' if r['enabled'] else 'off'}")
    if made is not None:
        lines.append(f"Created {made} follow-up(s).")
    return "\n".join(lines)


@_safe
def crm_report(kind: str = "requests", start: str = "", end: str = "", save_csv: bool = False) -> str:
    """CRM - Reports. kind: requests (open requests by status, priority and
    person), response_times (by week), satisfaction (average and low
    scores), customers (new and active by month). start/end: YYYY-MM-DD,
    default the last 90 days. save_csv writes a CSV file you can open in Excel."""
    rep = crm_insights.report(_db(), kind, start=start or None, end=end or None)
    lines = [rep["title"], " | ".join(rep["columns"])]
    lines += [" | ".join(str(x) for x in row) for row in rep["rows"]] or ["(no rows)"]
    if rep["note"]:
        lines.append(rep["note"])
    if save_csv:
        lines.append(f"Saved: {crm_insights.export_csv(rep, kind)}")
    return "\n".join(lines)


@_safe
def crm_health_settings(no_contact_days: int = 0, overdue_invoice_days: int = 0,
                        low_rating_days: int = 0, winback_months: int = 0) -> str:
    """CRM - Show or change the limits behind customer health and win-back:
    days without contact before Watch (180), days an invoice is overdue
    before At risk (30), how long a 1-2 rating counts (90 days), and months
    without a job before win-back (12). Leave all at 0 to just show them."""
    db = _db()
    changes = {k: v for k, v in (("no_contact_days", no_contact_days),
                                 ("overdue_invoice_days", overdue_invoice_days),
                                 ("low_rating_days", low_rating_days),
                                 ("winback_months", winback_months)) if v}
    s = crm_insights.set_settings(db, **changes) if changes else crm_insights.get_settings(db)
    return "Health settings: " + ", ".join(f"{k} {v}" for k, v in s.items())


TOOLS = (
    crm_list_customers,
    crm_get_customer,
    crm_update_customer_profile,
    crm_add_contact,
    crm_add_interaction,
    crm_get_customer_timeline,
    crm_today,
    crm_create_service_request,
    crm_update_service_request,
    crm_list_service_requests,
    crm_schedule_followup,
    crm_update_followup,
    crm_set_response_targets,
    crm_sync_messages,
    crm_unmatched_inbox,
    crm_resolve_unmatched,
    crm_draft_message,
    crm_satisfaction_check,
    crm_message_templates,
    crm_needs_attention,
    crm_winback_list,
    crm_followup_rules,
    crm_report,
    crm_health_settings,
)

# Sales (leads, deals, pipeline, sales reports) - see crm_sales_tools.py.
import crm_sales_tools  # noqa: E402
TOOLS = TOOLS + crm_sales_tools.TOOLS

# Marketing (lists, campaigns, reviews, referrals, plans) - see crm_marketing_tools.py.
import crm_marketing_tools  # noqa: E402
TOOLS = TOOLS + crm_marketing_tools.TOOLS
MANAGER_ONLY = crm_marketing_tools.MANAGER_ONLY

# Software sales extras + seasonal reminders - see crm_extras_tools.py.
import crm_extras_tools  # noqa: E402
TOOLS = TOOLS + crm_extras_tools.TOOLS
MANAGER_ONLY = MANAGER_ONLY | crm_extras_tools.MANAGER_ONLY

# Licenses, insurance, bonds + license / permit rules and checks - see crm_compliance_tools.py.
import crm_compliance_tools  # noqa: E402
TOOLS = TOOLS + crm_compliance_tools.TOOLS
MANAGER_ONLY = MANAGER_ONLY | crm_compliance_tools.MANAGER_ONLY

# Lead sources, reply timer, lead webhooks + public bids (Bid Scout) - see crm_leads_bids_tools.py.
import crm_leads_bids_tools  # noqa: E402
TOOLS = TOOLS + crm_leads_bids_tools.TOOLS
MANAGER_ONLY = MANAGER_ONLY | crm_leads_bids_tools.MANAGER_ONLY


# Server mode: roles that may use the CRM. Same tiers AI Prowler already
# treats as unrestricted for customers, jobs, quotes and invoices; field crew
# only see their own jobs there, so they get no CRM access here.
CRM_ROLES = ("owner", "manager", "staff")
NO_ACCESS = "The CRM is only available to owner, manager and staff accounts."
MANAGERS_ONLY_MSG = "Only owner and manager accounts can start campaigns or change marketing plans."


def _role_guard(fn, current_user, context_cls):
    """Wrap a tool so that, on the AI Prowler server, only CRM_ROLES may run
    it. Adds a hidden `ctx` parameter that FastMCP fills in with the request
    context; current_user(ctx) returns None in personal mode (no login), and
    then the tool runs as before."""
    sig = inspect.signature(fn)
    ctx_param = inspect.Parameter("ctx", inspect.Parameter.KEYWORD_ONLY,
                                  default=None, annotation=context_cls)

    wants_role = "role" in sig.parameters    # crm_app: the phone screens check roles per action

    @functools.wraps(fn)
    def guarded(*args, ctx=None, **kwargs):
        try:
            user = current_user(ctx)
        except Exception:
            return NO_ACCESS          # can't tell who is asking: refuse
        if wants_role:                # always from the login, never from the caller
            kwargs["role"] = str((user or {}).get("role") or "").strip().lower() if user is not None else ""
        if user is not None:
            role = str(user.get("role") or "").strip().lower()
            if role not in CRM_ROLES:
                return NO_ACCESS
            if role == "staff" and fn.__name__ in MANAGER_ONLY:
                return MANAGERS_ONLY_MSG
        return fn(*args, **kwargs)

    guarded.__signature__ = sig.replace(parameters=list(sig.parameters.values()) + [ctx_param])
    guarded.__annotations__ = {**getattr(inspect.unwrap(fn), "__annotations__", {}), "ctx": context_cls}
    return guarded


def register(mcp, current_user=None, context_cls=None, create_customer=None, senders=None,
             update_customer=None) -> list:
    """Register every CRM tool on a FastMCP-style server. Returns the names.

    current_user: AI Prowler's _current_user(ctx). When given, each tool
    checks the caller's role on the server (see CRM_ROLES).
    create_customer: AI Prowler's create_customer(updates) - lets Sales turn
    a lead into a customer with the normal CUST-#### numbering, and lets the
    CRM app add customers to the Jobs app's list (crm_customers).
    update_customer: (customer_id, updates, expected_version) -> str, the Jobs
    app's own Customers update - name, phone, email and address edits from the
    CRM app go through it (crm_customers.edit_contact).
    senders: {"sms": (send, ready), "email": (send, ready)} - AI Prowler's own
    send_sms / send_email and their is-it-set-up checks, so an owner or
    manager can send a group message's ready drafts (crm_bulk.send_ready)."""
    import crm_customers
    if create_customer is not None:
        crm_sales_tools.CREATE_CUSTOMER = create_customer
        crm_customers.CREATE = create_customer
    if update_customer is not None:
        crm_customers.UPDATE = update_customer
    if senders:
        import crm_bulk
        crm_bulk.SENDERS.update(senders)
    names = []
    if current_user is not None and context_cls is None:
        from mcp.server.fastmcp import Context as context_cls
    for fn in TOOLS:
        tool = _role_guard(fn, current_user, context_cls) if current_user is not None else fn
        mcp.tool()(tool)
        names.append(fn.__name__)
    try:                    # License Research + Change Watch run on their own (COMPLIANCE_AGENTS=off stops them)
        from compliance import scheduler as compliance_scheduler
        import crm_bid_scout
        compliance_scheduler.register_daily("bid_scout", lambda _path: crm_bid_scout.daily(_db()))
        compliance_scheduler.start_background()
    except Exception:  # noqa: BLE001 - the agents must never stop the CRM loading
        pass
    return names
