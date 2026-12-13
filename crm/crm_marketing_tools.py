"""
crm_marketing_tools.py - the CRM Marketing tools for Claude, Muse or Grok.

Lists, campaigns (one reviewed draft per person, never sent by the CRM),
review requests, referrals, marketing plans and results. crm_mcp_tools adds
these to its TOOLS. On the AI Prowler server, crm_campaign,
crm_marketing_plan and crm_plan_step are for owners and managers only
(see crm_mcp_tools.MANAGER_ONLY).
"""

import json

import crm_insights
import crm_marketing as mk
from crm_sales_tools import _db, _safe


def _money(v) -> str:
    return f"${float(v or 0):,.2f}"


def _member_line(m) -> str:
    bits = [m["name"], m.get("phone") or "", m.get("email") or ""]
    if m.get("last_job"):
        bits.append(f"last job {m['last_job']}")
    ref = m["customer_id"] or f"lead #{m['lead_id']}"
    return f"- {ref}  " + ", ".join(b for b in bits if b)


def _list_line(l) -> str:
    f = ", ".join(f"{k} {v}" for k, v in l["filters"].items()) or "no filters"
    return f"- #{l['list_id']} {l['name']} ({l['kind']}, {l.get('count', '?')} people): {f}"


def _campaign_line(c) -> str:
    counts = ", ".join(f"{n} {s}" for s, n in sorted(c["counts"].items())) or "no drafts yet"
    when = f", send {c['send_on']}" if c.get("send_on") else ""
    return (f"- #{c['campaign_id']} {c['name']} [{c['status']}] list: {c.get('list_name') or '-'}, "
            f"{c['channel']}{when}; {counts}")


def _draft_text(d) -> str:
    head = f"Draft #{d.get('draft_id', '')} to {d.get('who') or ''} by {d['channel']} ({d.get('to_addr') or d.get('to') or 'no address'})"
    if d.get("subject"):
        head += f"\nSubject: {d['subject']}"
    status = d.get("status") or ("ready" if d.get("can_send") else "blocked")
    reason = d.get("blocked_reason")
    tail = f"\nBLOCKED: {reason}" if reason else f"\n[{status}]"
    return f"{head}\n{d['body']}{tail}"


def crm_marketing_lists(list_id: int = 0, name: str = "", kind: str = "customers", preset: str = "",
                        tags: str = "", status: str = "", health: str = "", city: str = "", service_type: str = "",
                        source: str = "", interest: str = "", min_months_since_job: int = 0,
                        max_months_since_job: int = 0, min_jobs: int = 0, has_email: bool = False,
                        has_phone: bool = False, save: bool = False, archive: bool = False) -> str:
    """CRM Marketing - Show, preview or save marketing lists (groups of
    customers or leads that refresh themselves).
    - No arguments: all lists with how many people are in each.
    - list_id: who is in that list now. archive=True hides it.
    - Filters (customers): tags, status, health (Good/Watch/At risk), city,
      service_type (any past job), source, min_months_since_job,
      max_months_since_job, min_jobs, has_email, has_phone. Leads (kind
      leads): status, source, interest. Inactive and Do not contact
      customers are left out unless status asks for them.
    - Give filters to preview who matches; add name + save=True to keep it.
    - preset: win_back, recent_customers, open_leads or trial_leads makes a
      ready-made list.

    Voice examples: "Who had pressure washing more than a year ago?",
    "Make a list of my Mesa customers"."""
    db = _db()
    if preset:
        l = mk.preset_list(db, preset)
        l = mk.get_list(db, l["list_id"])
        return f"List #{l['list_id']} {l['name']}: {l['count']} people."
    if list_id:
        if archive or name:
            mk.save_list(db, name, list_id=list_id, active=False if archive else None)
            if archive:
                return f"List #{list_id} archived."
        l = mk.get_list(db, list_id)
        lines = [_list_line(l)[2:]] + [_member_line(m) for m in l["members"][:100]]
        if l["count"] > 100:
            lines.append(f"... and {l['count'] - 100} more.")
        return "\n".join(lines)
    filters = {k: v for k, v in (("tags", tags), ("status", status), ("health", health), ("city", city),
                                 ("service_type", service_type), ("source", source), ("interest", interest),
                                 ("min_months_since_job", min_months_since_job),
                                 ("max_months_since_job", max_months_since_job), ("min_jobs", min_jobs),
                                 ("has_email", has_email), ("has_phone", has_phone)) if v}
    if kind == "customers":
        filters.pop("interest", None)
    if save:
        l = mk.save_list(db, name, kind, filters)
        return f"Saved list #{l['list_id']} {l['name']}: {l['count']} people."
    if filters or kind == "leads":
        members = mk.preview_members(db, kind, filters)
        lines = [f"{len(members)} {kind} match (not saved; add name and save=True to keep it):"]
        return "\n".join(lines + [_member_line(m) for m in members[:100]])
    rows = mk.list_lists(db)
    if not rows:
        return "No lists yet. Ready-made: " + ", ".join(mk.LIST_PRESETS) + "."
    return "\n".join([f"{len(rows)} list(s):"] + [_list_line(l) for l in rows])


def crm_campaign(campaign_id: int = 0, name: str = "", list_id: int = 0, text: str = "", template: str = "",
                 channel: str = "", subject: str = "", send_on: str = "", cost: float = -1, plan_id: int = 0,
                 make_drafts: bool = False, archive: bool = False, send_now: bool = False) -> str:
    """CRM Marketing - Create or change a campaign: a message, a list and a
    date. Owners and managers only.
    - New: name, list_id, and text or template (win_back, check_in,
      seasonal_reminder, review_request, trial_check_in, or your own).
      Placeholders: {first_name}, {name}, {company}, {business_name},
      {service_type}, {review_link}. channel sms, email or any (each
      person's preferred way). send_on YYYY-MM-DD. cost in dollars.
    - make_drafts=True: writes one personal draft per person on the list.
      Do not contact and text/email opt-outs are left out and counted, and
      every message gets an opt-out line. Nothing is sent by this: review
      the drafts with crm_campaign_drafts.
    - send_now=True (with campaign_id): SENDS the next batch (up to 25) of
      ready drafts through AI Prowler's texting / email, re-checking opt-outs
      first. Only after the user has said yes to sending to that many
      people. Call again for the next batch. Failed ones stay ready.
    - campaign_id alone shows it; archive=True hides it.
    With nothing given, lists the campaigns."""
    db = _db()
    if not campaign_id and not name:
        rows = mk.list_campaigns(db)
        return "\n".join([f"{len(rows)} campaign(s):"] + [_campaign_line(c) for c in rows]) if rows else "No campaigns yet."
    changes = any((name and campaign_id, list_id, text, template, channel, subject, send_on, cost >= 0, plan_id, archive))
    if not campaign_id or changes:
        c = mk.save_campaign(db, name=name, list_id=list_id, text=text, template=template, channel=channel,
                             subject=subject, send_on=send_on, cost=cost if cost >= 0 else None, plan_id=plan_id,
                             campaign_id=campaign_id, status="archived" if archive else "")
        campaign_id = c["campaign_id"]
    out = []
    if make_drafts:
        r = mk.build_drafts(db, campaign_id)
        out.append(f"Made {r['added_ready']} draft(s) ready to review; {r['added_blocked']} left out "
                   f"(opted out, Do not contact or no address). {r['list_size']} on the list. Nothing was sent.")
    if send_now:
        import crm_bulk
        r = crm_bulk.send_ready(db, campaign_id)
        out.append(r["message"])
        if r["errors"]:
            out.append("Didn't go out: " + "; ".join(r["errors"]))
    c = mk.get_campaign(db, campaign_id)
    out.insert(0, _campaign_line(c)[2:])
    out.append(f"Message: {c['body']}")
    return "\n".join(out)


def crm_campaign_drafts(campaign_id: int, status: str = "ready", draft_id: int = 0, mark: str = "",
                        limit: int = 20) -> str:
    """CRM Marketing - Review a campaign's drafts, one personal message per
    person. status: ready (default), blocked, sent, skipped or all.
    After you send a draft yourself (send_sms / send_email or your phone),
    mark it: draft_id + mark=sent. mark=skipped leaves someone out. The CRM
    never sends on its own."""
    db = _db()
    if draft_id and mark:
        d = mk.mark_draft(db, draft_id, mark)
        c = mk.get_campaign(db, d["campaign_id"])
        return f"Draft #{draft_id} marked {d['status']}. {c.get('counts', {}).get('ready', 0)} still ready to send."
    rows = mk.list_drafts(db, campaign_id, status="" if status == "all" else status, limit=limit)
    if not rows:
        return f"No {status} drafts for campaign #{campaign_id}."
    return "\n\n".join(_draft_text(d) for d in rows)


def crm_review_requests(customer_id: str = "", ref: str = "", review_link: str = "", review_request_id: int = 0,
                        mark: str = "", days: int = 14) -> str:
    """CRM Marketing - Ask happy customers for online reviews.
    - No arguments: customers to ask now (a job completed in the last
      `days` days, or a request rated 4-5), leaving out anyone asked in the
      last 90 days, anyone unhappy lately and Do not contact.
    - customer_id: draft the review request (not sent).
    - review_link: save your review page link (needed once).
    - review_request_id + mark=sent or skipped after you send it."""
    db = _db()
    if review_link:
        mk.set_review_link(db, review_link)
        if not customer_id:
            return f"Review link saved: {review_link}"
    if review_request_id and mark:
        mk.mark_review_request(db, review_request_id, mark)
        return f"Review request #{review_request_id} marked {mark}."
    if customer_id:
        d = mk.draft_review_request(db, customer_id, ref=ref)
        out = _draft_text(d)
        if d.get("review_request_id"):
            out += f"\nReview request #{d['review_request_id']}. Mark it sent once you send it."
        return out
    rows = mk.review_candidates(db, days=days)
    link = mk.get_review_link(db)
    head = "" if link else "Add your review link first (review_link=...).\n"
    if not rows:
        return head + "No one to ask for a review right now."
    return head + "\n".join([f"{len(rows)} customer(s) to ask for a review:"] +
                            [f"- {r['customer_id']} {r['name']}: {r['why']}" for r in rows])


def crm_referral(referrer_id: str = "", referred_customer_id: str = "", referred_lead_id: int = 0, note: str = "",
                 customer_id: str = "") -> str:
    """CRM Marketing - Record a referral (who sent you a new customer or
    lead) and draft a thank-you to the person who referred them (not sent).
    customer_id alone shows that customer's referrals; no arguments shows
    them all."""
    db = _db()
    if referrer_id:
        r = mk.add_referral(db, referrer_id, referred_customer_id=referred_customer_id,
                            referred_lead_id=referred_lead_id, note=note)
        return f"Referral #{r['referral_id']}: {r['referrer']} referred {r['referred']}.\nThank-you draft:\n" + \
            _draft_text(r["thank_you"])
    rows = mk.list_referrals(db, customer_id)
    if not rows:
        return "No referrals recorded yet."
    return "\n".join(f"- #{r['referral_id']} {r['referrer']} -> {r['referred']} ({(r['created_at'] or '')[:10]})"
                     + (f": {r['note']}" if r["note"] else "") for r in rows)


def _plan_text(p) -> str:
    goal = f"{p['goal'] or ''}"
    if p.get("goal_metric"):
        goal += f" (target {p['goal_target']:g} {p['goal_metric']})" if p.get("goal_target") is not None \
            else f" ({p['goal_metric']})"
    lines = [f"Plan #{p['plan_id']} {p['name']} [{p['status']}] {p['start_date']} to {p['end_date']}, "
             f"budget {_money(p['budget'])}", f"Goal: {goal or '-'}"]
    for s in p["steps"]:
        bits = [f"  step #{s['step_id']} {s['due_date']} {s['kind']}: {s['title']}", s["status"]]
        if s.get("owner"):
            bits.append(f"owner {s['owner']}")
        if s.get("campaign_id"):
            bits.append(f"campaign #{s['campaign_id']}")
        if s.get("cost"):
            bits.append(_money(s["cost"]))
        lines.append(", ".join(bits))
    if p["status"] == "draft":
        lines.append("This plan is a draft. Nothing is scheduled until the owner approves it (status=approved).")
    return "\n".join(lines)


def crm_marketing_plan(plan_id: int = 0, template: str = "", name: str = "", goal: str = "", metric: str = "",
                       target: float = -1, start: str = "", end: str = "", budget: float = -1, notes: str = "",
                       status: str = "") -> str:
    """CRM Marketing - Marketing plans: a goal, dates, a budget and dated
    steps (campaigns, review requests, flyers, ads, events, tasks). Owners
    and managers only.
    - New plan: template (spring_kickoff, win_back, ask_for_reviews,
      trial_to_paid) fills in steps, lists and messages; or give name, goal,
      metric (jobs, revenue, leads, deals_won, reviews), target, start, end,
      budget. New plans are drafts.
    - plan_id: show it; change fields; status approved (the owner's
      go-ahead, due steps then show on Today), done, archived or draft.
    - To draft a plan from the business's own numbers, first read
      crm_marketing_results(kind="facts"), then create the plan and add
      steps with crm_plan_step. Show it to the owner before approving.
    No arguments: all current plans."""
    db = _db()
    if not plan_id and not (template or name):
        rows = mk.list_plans(db)
        if not rows:
            return "No marketing plans yet. Templates: " + ", ".join(
                f"{k} ({v['label']})" for k, v in mk.PLAN_TEMPLATES.items()) + "."
        return "\n\n".join(_plan_text(p) for p in rows)
    if not plan_id:
        p = mk.create_plan(db, name=name, goal=goal, metric=metric, target=None if target < 0 else target,
                           start=start, end=end, budget=0 if budget < 0 else budget, template=template, notes=notes)
        return "Created.\n" + _plan_text(p)
    fields = {k: v for k, v in (("name", name), ("goal", goal), ("goal_metric", metric), ("start_date", start),
                                ("end_date", end), ("notes", notes), ("status", status)) if v}
    if target >= 0:
        fields["goal_target"] = target
    if budget >= 0:
        fields["budget"] = budget
    p = mk.update_plan(db, plan_id, **fields) if fields else mk.get_plan(db, plan_id)
    return _plan_text(p)


def crm_plan_step(plan_id: int = 0, step_id: int = 0, due: str = "", title: str = "", kind: str = "",
                  owner: str = "", cost: float = -1, status: str = "", notes: str = "", campaign_id: int = 0) -> str:
    """CRM Marketing - Add or change a step in a marketing plan. Owners and
    managers only.
    - Add: plan_id, due (YYYY-MM-DD or 'in 2 weeks'), title, kind (campaign,
      review_requests, flyer, ad, event, task), owner, cost, campaign_id.
    - Change: step_id with any field; status done, skipped or open. Record
      money spent (flyers, ads) in cost so results show it."""
    db = _db()
    if step_id:
        fields = {k: v for k, v in (("due_date", due), ("title", title), ("kind", kind), ("owner", owner),
                                    ("status", status), ("notes", notes), ("campaign_id", campaign_id)) if v}
        if cost >= 0:
            fields["cost"] = cost
        s = mk.update_step(db, step_id, **fields)
    else:
        if not plan_id:
            return "Give plan_id to add a step, or step_id to change one."
        s = mk.add_step(db, plan_id, due, title, kind=kind or "task", owner=owner, cost=0 if cost < 0 else cost,
                        campaign_id=campaign_id, notes=notes)
    return (f"Step #{s['step_id']} in {s['plan']}: {s['due_date']} {s['kind']} {s['title']} [{s['status']}]"
            + (f", {_money(s['cost'])}" if s["cost"] else ""))


def crm_marketing_today(calendar_days: int = 0) -> str:
    """CRM Marketing - What marketing needs doing today: due steps of
    approved plans, campaigns whose send date has come, and happy customers
    to ask for a review. calendar_days > 0 also shows the marketing calendar
    for the next that many days."""
    db = _db()
    t = mk.marketing_today(db)
    lines = []
    if t["steps_due"]:
        lines.append(f"Plan steps due ({len(t['steps_due'])}):")
        lines += [f"- step #{s['step_id']} {s['due_date']} {s['title']} ({s['plan']})"
                  + (f", {s['owner']}" if s.get("owner") else "") for s in t["steps_due"]]
    if t["campaigns_due"]:
        lines.append(f"Campaigns to send ({len(t['campaigns_due'])}):")
        lines += [_campaign_line(c) for c in t["campaigns_due"]]
    if t["review_candidates"]:
        lines.append(f"Ask for a review ({len(t['review_candidates'])}):")
        lines += [f"- {r['customer_id']} {r['name']}: {r['why']}" for r in t["review_candidates"]]
    if calendar_days > 0:
        import datetime
        end = (datetime.date.today() + datetime.timedelta(days=int(calendar_days))).isoformat()
        cal = mk.calendar(db, start=datetime.date.today().isoformat(), end=end)
        lines.append(f"Calendar, next {calendar_days} days:")
        lines += [f"- {i['date']} {i['kind']}: {i['title']}" + (f" ({i['plan']}, {i['plan_status']})" if i["plan"] else "")
                  + f" [{i['status']}]" for i in cal] or ["- nothing scheduled"]
    return "\n".join(lines) or "Nothing due in marketing today."


def crm_marketing_results(kind: str = "campaigns", plan_id: int = 0, campaign_id: int = 0, start: str = "",
                          end: str = "", save_csv: bool = False) -> str:
    """CRM Marketing - Results. kind:
    - campaigns: per campaign, drafts, sent, replies, jobs on the calendar
      within 60 days after the message and their value, leads converted,
      cost.
    - sources: per lead source, leads, became customers, deals won.
    - jobs_by_source: "Where my jobs come from" - per source: leads, replied
      in time, median reply minutes, booked jobs, revenue, spend, cost per
      booked job and return (start / end dates; default the last 90 days).
    - plan (plan_id): progress toward the goal, spent against budget.
    - facts: the business's own numbers for drafting a marketing plan
      (slow and busy months, top services, win-back size, sources, past
      campaigns).
    save_csv writes a CSV you can open in Excel (campaigns and sources)."""
    db = _db()
    if kind == "facts":
        return json.dumps(mk.plan_builder_facts(db), indent=1, default=str)
    if kind == "plan":
        if not plan_id:
            return "Give plan_id."
        r = mk.plan_results(db, plan_id)
        p = r["plan"]
        lines = [f"Plan #{p['plan_id']} {p['name']} [{p['status']}] {p['start_date']} to {p['end_date']}",
                 f"Goal: {p['goal'] or '-'}; {r['goal_metric'] or 'no measure'}: {r['actual']} of "
                 f"{r['goal_target'] if r['goal_target'] is not None else '-'}",
                 f"Spent {_money(r['spent'])} of {_money(r['budget'])} budget. Steps done {r['steps_done']} of "
                 f"{r['steps_total']}."]
        lines += [f"- {c['name']}: sent {c['sent']}, replies {c['replies']}, jobs {c['jobs']} "
                  f"({_money(c['revenue'])}), cost {_money(c['cost'])}" for c in r["campaigns"]]
        if r["note"]:
            lines.append(r["note"])
        return "\n".join(lines)
    if kind == "campaigns":
        rows = mk.campaign_results(db, campaign_id=campaign_id, plan_id=plan_id)
        rep = {"title": "Campaign results", "columns": ["Campaign", "Status", "Drafts", "Sent", "Left out", "Replies",
                                                        "Jobs", "Job value ($)", "Leads converted", "Cost ($)"],
               "rows": [[c["name"], c["status"], c["drafted"], c["sent"], c["blocked"], c["replies"], c["jobs"],
                         c["revenue"], c["leads_converted"], c["cost"]] for c in rows],
               "note": f"Jobs = jobs on the calendar within {mk.RESULT_WINDOW_DAYS} days after a message was sent."}
    elif kind == "sources":
        rows = mk.source_results(db, start=start, end=end)
        rep = {"title": "Results by lead source", "columns": ["Source", "Leads", "Became customers", "Deals won",
                                                              "Won value ($)"],
               "rows": [[r["source"], r["leads"], r["customers"], r["deals_won"], r["won_value"]] for r in rows],
               "note": "Leads added in the last 12 months unless start/end are given."}
    elif kind == "jobs_by_source":
        import crm_lead_intake
        r = crm_lead_intake.sources_report(db, start=start, end=end)
        rep = {"title": f"Where my jobs come from ({r['start']} to {r['end']})",
               "columns": ["Source", "Leads", "Replied in time", "Median reply (min)", "Booked jobs", "Revenue ($)",
                           "Spend ($)", "Cost per booked job ($)", "Return (x)"],
               "rows": [[s["source"], s["leads"], s["replied_in_time"], s["median_reply_minutes"] if
                         s["median_reply_minutes"] is not None else "-", s["booked_jobs"], s["revenue"], s["spend"],
                         s["cost_per_booked_job"] if s["cost_per_booked_job"] is not None else "-",
                         s["return"] if s["return"] is not None else "-"] for s in r["sources"]],
               "note": f"Booked jobs: jobs for the lead's customer within {crm_lead_intake.BOOKED_WINDOW_DAYS} days; "
                       "revenue: paid on their invoices in that time; spend: monthly spend you entered plus lead costs."}
    else:
        return "kind must be campaigns, sources, jobs_by_source, plan or facts."
    lines = [rep["title"], " | ".join(rep["columns"])]
    lines += [" | ".join(str(x) for x in row) for row in rep["rows"]] or ["(no rows)"]
    lines.append(rep["note"])
    if save_csv:
        lines.append(f"Saved: {crm_insights.export_csv(rep, 'marketing_' + kind)}")
    return "\n".join(lines)


_RAW = (crm_marketing_lists, crm_campaign, crm_campaign_drafts, crm_review_requests, crm_referral,
        crm_marketing_plan, crm_plan_step, crm_marketing_today, crm_marketing_results)

TOOLS = tuple(_safe(fn) for fn in _RAW)

# Server mode: staff can work drafts, reviews and referrals, but only owners
# and managers start campaigns or change plans (crm_mcp_tools._role_guard).
MANAGER_ONLY = frozenset({"crm_campaign", "crm_marketing_plan", "crm_plan_step"})
