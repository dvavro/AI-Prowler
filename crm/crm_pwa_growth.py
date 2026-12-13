"""
crm_pwa_growth.py - Sales and Marketing actions for the CRM phone screens.

crm_pwa_api.crm_app adds these ACTIONS to its own. Same rules: JSON in and
out, messages only drafted (never sent), nothing deleted. Actions in
MANAGER_ACTIONS are refused for staff accounts on the AI Prowler server
(starting campaigns, changing plans, the sales setup and the review link).
"""

import datetime

import crm_marketing as mk
import crm_pwa_extras
import crm_sales
import crm_sales_tools
import crm_software
from crm_db import CRMError


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _num(v):
    if v in (None, ""):
        return None
    try:
        return float(str(v).replace("$", "").replace(",", ""))
    except ValueError:
        raise CRMError(f"{v!r} is not a number.")


# -- Sales ------------------------------------------------------------------------------------

def _deal_card(d) -> dict:
    return {k: d.get(k) for k in ("deal_id", "title", "who", "value", "stage", "stage_id", "status", "probability",
                                  "next_step", "next_step_at", "expected_close", "customer_id", "lead_id",
                                  "quote_id", "product", "owner", "last_activity_at", "version")}


def _lead_card(l) -> dict:
    return {k: l.get(k) for k in ("lead_id", "name", "company", "phone", "email", "source", "interest", "status",
                                  "owner", "last_contact_at", "created_at", "customer_id", "notes")}


def _trial_folder(db: str) -> str:
    try:
        import crm_trials
        return crm_trials.trial_folder(db)
    except Exception:
        return ""


def sales_home(db: str, **_) -> dict:
    """Everything the Sales screen shows first."""
    setup = crm_sales.get_setup(db)
    picked_up = {}
    if setup == "software":                # trial sign-up files saved in the folder come in by themselves
        try:
            import crm_trials
            picked_up = crm_trials.scan_folder(db)
        except Exception as e:             # never let the folder stop the Sales screen
            print(f"CRM trial folder: {e}")
    moved = crm_sales.sync_quotes(db, actor="quote sync")
    t = crm_sales.sales_today(db)
    pipe = crm_sales.pipeline(db)
    month = datetime.date.today().replace(day=1).isoformat()
    won = [d for d in crm_sales.list_deals(db, status="won", limit=500) if (d.get("won_at") or "")[:10] >= month]
    todo = []
    for d in t["next_steps_due"]:
        todo.append({"type": "deal", "why": "Next step due", **_deal_card(d)})
    for l in t["leads_new"]:
        todo.append({"type": "lead", "why": "New lead: get in touch", **_lead_card(l)})
    for l in t["leads_quiet"]:
        todo.append({"type": "lead", "why": "No contact in a few days", **_lead_card(l)})
    for d in t["deals_quiet"]:
        todo.append({"type": "deal", "why": "Gone quiet for a week", **_deal_card(d)})
    todo = crm_pwa_extras.follow_up_todo(db) + todo      # demo / trial / renewal reminders first
    return {
        "software": setup == "software",
        "trial_folder": _trial_folder(db) if setup == "software" else "",
        "trial_import": picked_up.get("message", ""),
        "onboarding": crm_software.onboarding_open(db),
        "setup": setup, "setups": {k: v["label"] for k, v in crm_sales.SETUPS.items()}, "quotes_moved": moved,
        "todo": todo,
        "stages": [{"stage_id": s["stage_id"], "name": s["name"], "count": s["count"], "total": s["total"],
                    "probability": s["probability"], "deals": [_deal_card(d) for d in s["deals"]]} for s in pipe],
        "all_stages": [{"stage_id": s["stage_id"], "name": s["name"], "kind": s["kind"]}
                       for s in crm_sales.list_stages(db)],
        "counts": {"open_value": round(sum(s["total"] for s in pipe), 2),
                   "open_deals": sum(s["count"] for s in pipe),
                   "new_leads": len(t["leads_new"]),
                   "open_leads": len(crm_sales.list_leads(db, status="open", limit=1000)),
                   "won_month": round(sum(d["value"] for d in won), 2), "won_month_count": len(won)},
        "products": crm_sales.list_products(db),
        "sources": list(crm_sales.LEAD_SOURCES),
    }


def sales_setup(db: str, setup="", **_) -> dict:
    crm_sales.apply_setup(db, _s(setup))
    return {"message": "Sales is set up."}


def leads(db: str, search="", status="open", **_) -> dict:
    return {"leads": [_lead_card(l) for l in crm_sales.list_leads(db, status=_s(status), search=_s(search), limit=200)]}


def lead(db: str, lead_id=0, **_) -> dict:
    l = crm_sales.get_lead(db, _int(lead_id))
    out = _lead_card(l)
    out["events"] = l["events"][:20]
    out["deals"] = l["deals"]
    out["lost_reason"] = l.get("lost_reason")
    return {"lead": out}


def lead_create(db: str, name="", phone="", email="", company="", source="", interest="", notes="",
                referrer_id="", user="", **_) -> dict:
    l = crm_sales.add_lead(db, _s(name), company=_s(company), phone=_s(phone), email=_s(email),
                           source=_s(source) or ("referral" if _s(referrer_id) else ""), interest=_s(interest),
                           notes=_s(notes), actor=user)
    msg = f"Added {l['name']} as a lead."
    out = {"message": msg, "lead_id": l["lead_id"]}
    if _s(referrer_id):
        r = mk.add_referral(db, _s(referrer_id), referred_lead_id=l["lead_id"], actor=user)
        out["thank_you"] = r["thank_you"]
        out["message"] = msg + f" Thank-you for {r['referrer']} is ready."
    return out


def lead_update(db: str, lead_id=0, status="", lost_reason="", log_channel="", log_note="", user="", **_) -> dict:
    lid = _int(lead_id)
    fields = {k: v for k, v in (("status", _s(status)), ("lost_reason", _s(lost_reason))) if v}
    if fields:
        crm_sales.update_lead(db, lid, actor=user, **fields)
    if _s(log_note):
        crm_sales.log_lead_contact(db, lid, _s(log_channel) or "note", _s(log_note), actor=user)
    if not fields and not _s(log_note):
        raise CRMError("Nothing to change.")
    return {"message": "Saved."}


def lead_convert(db: str, lead_id=0, customer_id="", user="", **_) -> dict:
    creator = crm_sales_tools.CREATE_CUSTOMER
    r = crm_sales.convert_lead(db, _int(lead_id), create_customer=creator, customer_id=_s(customer_id), actor=user)
    return {"message": f"Now a customer ({r['customer_id']}).", "customer_id": r["customer_id"]}


def deal(db: str, deal_id=0, **_) -> dict:
    d = crm_sales.get_deal(db, _int(deal_id))
    out = _deal_card(d)
    out["events"] = d["events"][:20]
    out["lost_reason"] = d.get("lost_reason")
    if crm_pwa_extras.is_software(db):
        out["account"] = crm_pwa_extras.account(db, deal_id=d["deal_id"])["account"]
    return {"deal": out, "stages": [{"stage_id": s["stage_id"], "name": s["name"], "kind": s["kind"]}
                                    for s in crm_sales.list_stages(db)]}


def deal_create(db: str, title="", customer_id="", lead_id=0, value="", product_id=0, stage="", next_step="",
                next_step_at="", expected_close="", user="", **_) -> dict:
    d = crm_sales.add_deal(db, _s(title), customer_id=_s(customer_id), lead_id=_int(lead_id), value=_num(value),
                           product_id=_int(product_id), stage=_s(stage) or None, next_step=_s(next_step),
                           next_step_at=_s(next_step_at), expected_close=_s(expected_close), actor=user)
    return {"message": f"Deal added: {d['title']}.", "deal_id": d["deal_id"]}


def deal_update(db: str, deal_id=0, stage="", lost_reason="", value="", next_step="", next_step_at="",
                log_channel="", log_note="", version=0, user="", **_) -> dict:
    """version: the deal's version when the app showed it (crm_db.check_version)."""
    did = _int(deal_id)
    fields = {k: v for k, v in (("next_step", _s(next_step)), ("next_step_at", _s(next_step_at))) if v}
    if _s(value):
        fields["value"] = _num(value)
    msg = "Saved."
    if fields or _s(stage):
        d = crm_sales.update_deal(db, did, actor=user, stage=_s(stage) or None, lost_reason=_s(lost_reason),
                                  expected_version=_int(version) or None, **fields)
        msg = {"won": "Marked won. Nice work!", "lost": "Marked lost."}.get(d["status"], f"Now in {d['stage']}.")
    if _s(log_note):
        crm_sales.log_deal_activity(db, did, _s(log_channel) or "note", _s(log_note), actor=user)
    if not fields and not _s(stage) and not _s(log_note):
        raise CRMError("Nothing to change.")
    return {"message": msg}


# -- Marketing --------------------------------------------------------------------------------

def _camp_card(c) -> dict:
    n = c.get("counts") or {}
    total = sum(n.values())
    return {"campaign_id": c["campaign_id"], "name": c["name"], "status": c["status"], "send_on": c.get("send_on"),
            "list_name": c.get("list_name"), "channel": c["channel"], "plan_id": c.get("plan_id"),
            "ready": n.get("ready", 0), "sent": n.get("sent", 0), "blocked": n.get("blocked", 0),
            "skipped": n.get("skipped", 0), "total": total}


def _plan_card(db, p) -> dict:
    r = mk.plan_results(db, p["plan_id"])
    return {"plan_id": p["plan_id"], "name": p["name"], "goal": p["goal"], "status": p["status"],
            "start_date": p["start_date"], "end_date": p["end_date"], "budget": p["budget"],
            "goal_metric": p["goal_metric"], "goal_target": p["goal_target"], "actual": r["actual"],
            "spent": r["spent"], "steps_done": r["steps_done"], "steps_total": r["steps_total"]}


def marketing_home(db: str, **_) -> dict:
    """Everything the Marketing screen shows first."""
    t = mk.marketing_today(db)
    lists = mk.list_lists(db)
    return {
        "steps_due": t["steps_due"], "campaigns_due": [_camp_card(c) for c in t["campaigns_due"]],
        "reviews": t["review_candidates"], "review_link": mk.get_review_link(db),
        "campaigns": [_camp_card(c) for c in mk.list_campaigns(db)],
        "plans": [_plan_card(db, p) for p in mk.list_plans(db)],
        "lists": [{"list_id": l["list_id"], "name": l["name"], "kind": l["kind"], "count": l["count"]} for l in lists],
        "presets": {k: {"name": v[0], "kind": v[1], "count": len(mk.preview_members(db, v[1], v[2]))}
                    for k, v in mk.LIST_PRESETS.items()},
        "everyone": len(mk.preview_members(db)),
        "plan_templates": {k: {"label": v["label"], "goal": v["goal"], "days": v["days"], "steps": len(v["steps"])}
                           for k, v in mk.PLAN_TEMPLATES.items()},
        "results": mk.campaign_results(db)[:10],
        "templates": _templates(db),
        "seasonal": crm_pwa_extras.seasonal(db)["seasonal"],
    }


def _templates(db) -> list:
    import crm_messages
    mk.seed_templates(db)
    return [{"name": t["name"], "channel": t["channel"], "subject": t["subject"], "body": t["body"]}
            for t in crm_messages.list_templates(db)]


def campaign(db: str, campaign_id=0, **_) -> dict:
    import crm_bulk
    c = mk.get_campaign(db, _int(campaign_id))
    drafts = mk.list_drafts(db, c["campaign_id"])
    return {"campaign": {**_camp_card(c), "body": c["body"], "subject": c.get("subject")},
            "can_send": crm_bulk.can_send(), "batch": crm_bulk.BATCH,     # the Send button (2026-12-08)
            "drafts": [{k: d.get(k) for k in ("draft_id", "who", "customer_id", "lead_id", "channel", "to_addr",
                                              "subject", "body", "status", "blocked_reason")} for d in drafts]}


def campaign_create(db: str, name="", list_id=0, preset="", text="", template="", channel="", send_on="",
                    make_drafts=False, user="", subject="", **_) -> dict:
    """The phone's 'Message a group' wizard. preset 'everyone' = all active customers."""
    lid = _int(list_id)
    if not lid and _s(preset):
        if _s(preset) == "everyone":
            existing = [l for l in mk.list_lists(db) if l["name"] == "All active customers"]
            lid = existing[0]["list_id"] if existing else mk.save_list(db, "All active customers", actor=user)["list_id"]
        else:
            lid = mk.preset_list(db, _s(preset), actor=user)["list_id"]
    c = mk.save_campaign(db, name=_s(name), list_id=lid, text=_s(text), template="" if _s(text) else _s(template),
                         subject=_s(subject), channel=_s(channel), send_on=_s(send_on), actor=user)
    out = {"campaign_id": c["campaign_id"], "message": "Campaign saved."}
    if make_drafts:
        r = mk.build_drafts(db, c["campaign_id"], actor=user)
        out["message"] = (f"{r['added_ready']} message(s) ready to send" +
                          (f", {r['added_blocked']} left out (opted out or no address)" if r["added_blocked"] else "") +
                          ". Nothing has been sent.")
    return out


def campaign_drafts(db: str, campaign_id=0, user="", **_) -> dict:
    r = mk.build_drafts(db, _int(campaign_id), actor=user)
    return {"message": f"{r['added_ready']} message(s) ready to send" +
                       (f", {r['added_blocked']} left out" if r["added_blocked"] else "") + ". Nothing has been sent."}


def campaign_archive(db: str, campaign_id=0, user="", **_) -> dict:
    mk.save_campaign(db, campaign_id=_int(campaign_id), status="archived", actor=user)
    return {"message": "Campaign put away."}


def draft_mark(db: str, draft_id=0, status="sent", user="", **_) -> dict:
    d = mk.mark_draft(db, _int(draft_id), _s(status), actor=user)
    return {"message": {"sent": "Marked sent.", "skipped": "Skipped.", "ready": "Back on the list."}[d["status"]]}


def review_draft(db: str, customer_id="", ref="", user="", **_) -> dict:
    return {"draft": mk.draft_review_request(db, _s(customer_id), ref=_s(ref), actor=user)}


def review_mark(db: str, review_request_id=0, status="sent", **_) -> dict:
    mk.mark_review_request(db, _int(review_request_id), _s(status))
    return {"message": "Marked sent." if _s(status) == "sent" else "Skipped."}


def review_link(db: str, link="", **_) -> dict:
    mk.set_review_link(db, _s(link))
    return {"message": "Review link saved."}


def referral_add(db: str, referrer_id="", referred_customer_id="", referred_lead_id=0, note="", user="", **_) -> dict:
    r = mk.add_referral(db, _s(referrer_id), referred_customer_id=_s(referred_customer_id),
                        referred_lead_id=_int(referred_lead_id), note=_s(note), actor=user)
    return {"message": f"Saved: {r['referrer']} sent you {r['referred']}.", "thank_you": r["thank_you"]}


def plan(db: str, plan_id=0, **_) -> dict:
    p = mk.get_plan(db, _int(plan_id))
    r = mk.plan_results(db, p["plan_id"])
    return {"plan": _plan_card(db, p), "steps": p["steps"], "campaigns": r["campaigns"], "note": r["note"]}


def plan_create(db: str, template="", name="", goal="", start="", budget="", user="", **_) -> dict:
    p = mk.create_plan(db, name=_s(name), goal=_s(goal), template=_s(template), start=_s(start),
                       budget=_num(budget) or 0, actor=user)
    return {"plan_id": p["plan_id"], "message": "Plan made. Look it over, then tap Approve."}


def plan_update(db: str, plan_id=0, status="", budget="", user="", **_) -> dict:
    fields = {}
    if _s(status):
        fields["status"] = _s(status)
    if _s(budget):
        fields["budget"] = _num(budget)
    mk.update_plan(db, _int(plan_id), actor=user, **fields)
    return {"message": {"approved": "Plan approved. Its steps will show up when they are due.",
                        "done": "Plan finished.", "archived": "Plan put away."}.get(_s(status), "Saved.")}


def step_update(db: str, step_id=0, status="", cost="", user="", **_) -> dict:
    fields = {}
    if _s(status):
        fields["status"] = _s(status)
    if _s(cost):
        fields["cost"] = _num(cost)
    mk.update_step(db, _int(step_id), actor=user, **fields)
    return {"message": "Saved."}


# -- Results (desktop Reports page and phone "How it's going") ------------------------------

RESULT_KINDS = (("pipeline", "Sales: open deals by step"), ("forecast", "Sales: forecast by month"),
                ("win_rate", "Sales: won and lost"), ("sources", "Sales: results by lead source"),
                ("campaigns", "Marketing: what each group message brought in"))


def results(db: str, kind="pipeline", start="", end="", **_) -> dict:
    """One results table: {title, columns, rows, note}, like the other CRM reports."""
    kind = _s(kind) or "pipeline"
    if kind == "campaigns":
        rows = [[c["name"], c["sent"], c["replies"], c["jobs"], c["revenue"], c["leads_converted"], c["cost"] or 0]
                for c in mk.campaign_results(db)]
        return {"title": "What each group message brought in",
                "columns": ["Group message", "Sent", "Replies", "Jobs booked", "Job value ($)", "Leads who bought",
                            "Cost ($)"], "rows": rows,
                "note": f"Replies: messages back within {mk.REPLY_WINDOW_DAYS} days. Jobs: jobs on the calendar "
                        f"within {mk.RESULT_WINDOW_DAYS} days after a message was sent."}
    return crm_sales.sales_report(db, kind=kind, start=_s(start), end=_s(end))


ACTIONS = {
    "results": results,
    "sales_home": sales_home, "sales_setup": sales_setup, "leads": leads, "lead": lead, "lead_create": lead_create,
    "lead_update": lead_update, "lead_convert": lead_convert, "deal": deal, "deal_create": deal_create,
    "deal_update": deal_update,
    "marketing_home": marketing_home, "campaign": campaign, "campaign_create": campaign_create,
    "campaign_drafts": campaign_drafts, "campaign_archive": campaign_archive, "draft_mark": draft_mark,
    "review_draft": review_draft, "review_mark": review_mark, "review_link": review_link,
    "referral_add": referral_add, "plan": plan, "plan_create": plan_create, "plan_update": plan_update,
    "step_update": step_update,
}

# Refused for staff on the AI Prowler server (owners and managers only).
MANAGER_ACTIONS = frozenset({"sales_setup", "campaign_create", "campaign_drafts", "campaign_archive", "review_link",
                             "plan_create", "plan_update", "step_update"}) | crm_pwa_extras.MANAGER_ACTIONS
ACTIONS.update(crm_pwa_extras.ACTIONS)    # software sales extras + seasonal reminders
