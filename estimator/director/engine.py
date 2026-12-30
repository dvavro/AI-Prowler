"""The Director's step engine.

start() triages a request, creates the estimate and the job file, then runs the
job forward until it needs something: an answer, an approval, or a feature that
isn't built yet. next() takes what the user supplied (answers, an approval) and
runs it forward again. Every result says what happens next, who it's waiting
on, and what to say, phrased for the person's role.

The Director never does maths: prices come from the quick-estimate engine and
the pricing stack, and the approval threshold is a company setting.
"""
from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation

from estimator.context import RequestContext
from estimator.core.dates import local_date_text
from estimator.core.units.money import format_cents
from estimator.director import jobs as jobstore
from estimator.director import overrides
from estimator.director.playbooks import get_playbooks, playbook_for_lane
from estimator.director.settings import get_settings
from estimator.director.triage import _norm, _score, trades_mentioned, triage
from estimator.errors import ConfirmationRequired, EstimatorError, InvalidInput, NotEditable, NotFound, PermissionDenied
from estimator.bids import service as bids
from estimator.integrations import host
from estimator.estimating import quick, service, validate
from estimator.estimating import scenarios as _scenarios
from estimator.agent_manager import list_configs
from estimator.runner import runner

FULL_APPROVE_ROLES = ("owner", "manager", "staff")
REVIEW_ROLES = ("owner", "manager", "staff")
LANE_NAMES = {"quick_quote": "quick quote", "standard_estimate": "standard estimate",
              "full_takeoff": "Measure from plans", "project": "project"}
CUSTOMER_FACING_ROLES = ("manager", "staff", "field")
# Estimate-check findings that show a cost or the margin: shown only to roles that may see margins (2026-12-04)
# 2026-12-07 (David): every approval ask says the AI can make mistakes, so the person checks before approving.
AI_APPROVAL_WARNING = "AI can make mistakes \u2014 check the numbers before you approve."
AI_SEND_WARNING = "AI can make mistakes \u2014 check the quote before sending it."
AI_CONVERT_WARNING = "AI can make mistakes \u2014 check the details before making it a job."
COST_FINDINGS = ("low_margin", "zero_cost", "unit_cost_outlier")


def _registry(registry=None):
    from estimator.modules import get_registry
    return registry or get_registry()


def _off(conn, ctx) -> set[str]:
    """Trades switched off in AI-Prowler's 🏗 Estimator tab (Trades): not quoted (2026-11-17, David)."""
    from estimator.agent_manager.configs import trades_off
    return trades_off(conn, ctx.company_id)


def _refuse_off(conn, ctx, module_id, reg) -> None:
    if module_id and module_id in _off(conn, ctx):
        mod = reg.modules.get(module_id)
        raise InvalidInput(f"{mod.name if mod else module_id} is switched off - turn it on in AI-Prowler's 🏗 Estimator "
                           "tab (Trades) to quote it", module_id=module_id)


def _tx(conn, fn):
    with service.transaction(conn):
        return fn()


def _job_title(request: str, tri, reg, address: str | None) -> str:
    """The title the Projects list shows for a new job.

    The request text is the title when it names the service that was actually priced. But the
    request and the chosen service can disagree \u2014 a stale request ("window cleaning") with a
    service chosen after it ("house cleaning") \u2014 and then the title must come from the chosen
    module, or a house-cleaning quote shows up in Projects as "window cleaning". With no module
    at all, the request text is the title, as before.
    """
    mod = reg.modules.get(tri.module_id) if tri.module_id else None
    if mod is None:
        lines = (request or "").strip().splitlines()
        return lines[0][:80] if lines else "New job"
    if request and _score(_norm(request), list(mod.keywords) + [mod.name.lower(), mod.id.replace("_", " ")]) > 0:
        return (request or "").strip().splitlines()[0][:80]
    return f"{mod.name} \u2013 {address}" if address else mod.name


# ------------------------------------------------------------------ public API

def start(conn, ctx: RequestContext, request: str, *, customer_id: str | None = None, address: str | None = None,
          module_id: str | None = None, has_plans: bool = False, answers: dict | None = None,
          due_date: str | None = None, customer: dict | None = None, registry=None) -> dict:
    """Start a job from a plain-language request."""
    if not (request or "").strip() and not module_id:
        raise InvalidInput("tell the Director what the job is (or give a module_id)")
    reg = _registry(registry)
    cust = bids.clean_customer(customer)
    if customer_id:
        cust["customer_id"] = customer_id
    if address and not cust.get("address"):
        cust["address"] = address
    _refuse_off(conn, ctx, module_id, reg)
    tri = triage(request, reg, has_plans=has_plans, module_id=module_id or None, off=_off(conn, ctx))
    title = _job_title(request, tri, reg, address)
    est = service.create_estimate(conn, ctx, title, customer_id=customer_id, address=address, due_date=due_date)
    pb = playbook_for_lane(tri.lane) if tri.lane else None
    stage = pb.stages[0].id if pb else "triage"

    def make():
        jid = jobstore.create_job(conn, ctx, request_text=request or "", estimate_id=est["id"], lane=tri.lane,
                                  module_id=tri.module_id, playbook=pb, stage=stage, answers=answers or {},
                                  due_date=due_date, customer=cust)
        jobstore.log_step(conn, ctx, jid, "triage", "director", "done" if tri.lane else "blocked",
                          tri.reason, tri.as_dict())
        service._log(conn, ctx, est["id"], "director_job_started",
                     {"job_id": jid, "lane": tri.lane, "module_id": tri.module_id})
        return jid
    job_id = _tx(conn, make)
    out = _run(conn, ctx, job_id, reg, triage_info=tri.as_dict())
    # 2026-12-09 (License & permit review, intake): a fast rules-only check of the job address before any measuring
    if address and tri.module_id:
        try:
            from estimator.estimating import compliance_review
            lic = compliance_review.intake_check(conn, ctx, address, [tri.module_id])
            if lic["notes"]:
                out["notes"] = list(out.get("notes") or []) + lic["notes"]
            if lic["trades"]:
                out["license_check"] = lic["trades"]
        except Exception:  # noqa: BLE001 - never stops a job from starting
            pass
    return out


def next_step(conn, ctx: RequestContext, job_id: int, *, answers: dict | None = None, module_id: str | None = None,
              approve: bool = False, confirm_sample_prices: bool = False, rev: int | None = None,
              customer: dict | None = None, send: bool = False, send_to: str | None = None,
              outcome: str | None = None, convert: bool = False, service_date: str | None = None,
              revise: bool = False, change_summary: str | None = None, reprice: bool = False,
              change_order: bool = False,
              reviewed: bool = False, scenarios: bool = False, choose_scenario: str | None = None,
              scenario_module: str | None = None, checklist_done: bool = False, trades=None,
              confirm: bool = False, ready: bool = False, without_scope: bool = False, skip_audit: bool = False,
              replace_answers: bool = False, new_quote: bool = False, registry=None) -> dict:
    """Give the Director what it asked for (answers, a module choice, the trades in a plan takeoff, an approval, a
    send, the customer's answer) and get the next step. send=true and convert=true reach outside the Estimator
    (an email to the customer; a customer, quote and job in AI-Prowler), so they ask first: without confirm=true
    nothing changes and ConfirmationRequired carries the question to put to the user."""
    reg = _registry(registry)
    # 2026-12-18 (David): field crew only look at jobs - "if the field crew can make changes then that would be an
    # issue". The Jobs board and job pages are view-only for them; any step forward is the owner, a manager or staff.
    if ctx.role not in service.QUICK_ROLES:
        raise PermissionDenied(f"role '{ctx.role}' can look at jobs but not change them; the owner, a manager or a "
                               "staff member moves a job on", role=ctx.role)
    if outcome is not None and outcome not in ("won", "lost"):
        raise InvalidInput("outcome must be won or lost", field="outcome")
    job = jobstore.load_job(conn, ctx, int(job_id))
    if rev is not None and int(rev) != int(job["rev"]):
        jobstore.save_job(conn, ctx, job, expected_rev=rev)   # raises StaleRevision
    if change_order:
        # The customer wants more work after acceptance (2026-12-06, David: the Director must fully support
        # the Change Order Flow): a change order, priced and quoted on its own. Asks first, like the web
        # flow (change_orders.create raises ConfirmationRequired without confirm=true); the change order
        # gets its own Director job, and this job is done either way. Works on a finished job too: the
        # accepted quote is done, and more work hangs off it.
        from estimator.estimating import change_orders
        made = change_orders.create(conn, ctx, job["estimate_id"], change_summary or "", confirm=confirm)
        new_job = project_job_for(conn, ctx, made["id"])
        co = made.get("change_order") or {}
        out = _result(conn, ctx, new_job, reg) if new_job is not None else _result(conn, ctx, job, reg)
        out["change_order"] = co
        if new_job is None:
            out["change_order_estimate_id"] = made["id"]
        out["notes"] = [f"Change order {co.get('n')} made: {made['title']} (estimate {made['id']}). Price the "
                        f"extra work on it - its Director job (job {new_job['id'] if new_job else '?'}) runs the "
                        f"normal lanes - and when the customer accepts it, convert adds it to job "
                        f"{co.get('job_id')} instead of making a new one."]
        return out

    if job["state"] in ("done", "cancelled"):
        return _result(conn, ctx, job, reg)
    if (send or convert) and not confirm:
        _ask_before_sending(conn, ctx, job, send=send, send_to=send_to, customer=customer, convert=convert,
                            outcome=outcome, service_date=service_date)

    if customer:
        cust = bids.clean_customer(customer)
        job = jobstore.load_job(conn, ctx, job["id"])
        if cust.get("customer_id") or {"first_name", "last_name", "company", "customer_type"} & set(cust):
            # A customer picked from AI-Prowler, or a new one filled in the popup, replaces the old one whole
            # (2026-11-14): merging kept an old customer_id, or an old company, on a different customer.
            # Picked by ID alone, its name, email and address come from AI-Prowler (2026-11-15, Jamie).
            job["customer"] = bids.fill_from_prowler(cust)
        else:
            job["customer"].update(cust)
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))

    if trades is not None:
        if isinstance(trades, str):
            trades = [t.strip() for t in trades.split(",") if t.strip()]
        if job["lane"] != "full_takeoff":
            raise InvalidInput("trades=[...] is for measure-from-plans jobs; add a trade to this job with "
                               "est_director_add_trade", lane=job["lane"])
        if not isinstance(trades, (list, tuple)) or not trades:
            raise InvalidInput("trades is a list, e.g. [\"framing\", \"drywall\"]", field="trades")
        bad = [t for t in trades if t not in reg.modules or reg.modules[t].category != "construction"]
        if bad:
            raise InvalidInput(f"not construction trades: {bad}", field="trades",
                               available=sorted(m.id for m in reg.list() if m.category == "construction"))
        est = service.get_estimate(conn, ctx, job["estimate_id"])
        if est["status"] not in service.EDITABLE_STATUSES:
            raise NotEditable(f"the estimate is {est['status']}; make a revision (revise=true) first",
                              estimate_id=est["id"], status=est["status"])
        order = list(dict.fromkeys(trades))
        job = jobstore.load_job(conn, ctx, job["id"])
        job.update(module_id=order[0], trades={t: job["trades"].get(t, {}) for t in order[1:]},
                   stage=get_playbooks()[job["playbook_id"]].stages[0].id, state="active")
        _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "trades", "director", "done",
                                             "trades: " + ", ".join(order), {"trades": order}),
                           jobstore.save_job(conn, ctx, job)))

    if job["lane"] == "project" and (module_id or answers):
        raise InvalidInput("a project is built on the Estimates screen (add a trade, Edit answers…); tell me when it's "
                           "ready with ready=true", job_id=job["id"], estimate_id=job["estimate_id"])

    if (job["lane"] is None or job["module_id"] is None) and (module_id or answers):
        if not module_id:
            raise InvalidInput("which service is this? give module_id", candidates=[m.id for m in reg.list()])
        _refuse_off(conn, ctx, module_id, reg)
        tri = triage(job["request_text"], reg, module_id=module_id)
        if job["lane"] == "full_takeoff":
            tri.lane = "full_takeoff"
        pb = playbook_for_lane(tri.lane)
        job.update(lane=tri.lane, module_id=tri.module_id, playbook_id=pb.id, playbook_version=pb.version,
                   stage=pb.stages[0].id)
        _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "triage", "director", "done",
                                             f"module chosen: {tri.module_id}", tri.as_dict()),
                           jobstore.save_job(conn, ctx, job)))

    if revise:
        # The customer wants changes after the quote was approved or sent: new revision, back to the questions.
        new = service.create_revision(conn, ctx, job["estimate_id"],
                                      change_summary or "changes requested after the quote")
        job = jobstore.load_job(conn, ctx, job["id"])
        job.update(estimate_id=new["id"], stage=get_playbooks()[job["playbook_id"]].stages[0].id
                   if job["playbook_id"] else job["stage"], state="active")
        _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "revise", "director", "done",
                                             f"revision {new['revision']} (estimate {new['id']})",
                                             {"from": new["revision_of"], "voided_bids": new["voided_bids"]}),
                           jobstore.save_job(conn, ctx, job)))

    if reprice and not answers and not revise:
        job = jobstore.load_job(conn, ctx, job["id"])
        est = service.get_estimate(conn, ctx, job["estimate_id"])
        if est["status"] not in service.EDITABLE_STATUSES:
            raise NotEditable(f"the quote was {est['status']}; use revise=true to make a new version with new prices",
                              estimate_id=est["id"], status=est["status"])
        if job["lane"] in ("quick_quote", "standard_estimate"):
            job["stage"] = get_playbooks()[job["playbook_id"]].stages[0].id
            _tx(conn, lambda: jobstore.save_job(conn, ctx, job))

    if answers:
        if not isinstance(answers, dict):
            raise InvalidInput("answers must be an object of question id -> answer")
        est = service.get_estimate(conn, ctx, job["estimate_id"])
        if est["status"] not in service.EDITABLE_STATUSES:
            raise NotEditable(f"the quote was {est['status']}; to change it, call again with revise=true "
                              "(and a change_summary) to make a new version", estimate_id=est["id"],
                              status=est["status"])
        job = jobstore.load_job(conn, ctx, job["id"])
        if replace_answers:                        # the whole form again (Price it a second time): a cleared answer goes
            job["answers"] = dict(answers)
        else:
            job["answers"].update(answers)
        first = get_playbooks()[job["playbook_id"]].stages[0].id if job["playbook_id"] else job["stage"]
        if job["lane"] in ("quick_quote", "standard_estimate") and job["stage"] != first:
            job["stage"] = first                   # re-price (and re-check) with the new answers
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))

    if choose_scenario:
        job = jobstore.load_job(conn, ctx, job["id"])
        est = service.get_estimate(conn, ctx, job["estimate_id"])
        if est["status"] not in service.EDITABLE_STATUSES:
            raise NotEditable(f"the quote was {est['status']}; to switch options call again with revise=true "
                              "(and a change_summary) plus choose_scenario", estimate_id=est["id"], status=est["status"])
        picked = _scenarios.choose_option(conn, ctx, est["id"], choose_scenario, est["rev"], module_id=scenario_module,
                                          registry=reg)["chosen_option"]
        job = jobstore.load_job(conn, ctx, job["id"])
        if picked["module_id"] == job["module_id"]:
            job["answers"].update(picked["answers"])
        else:
            job["trades"].setdefault(picked["module_id"], {}).update(picked["answers"])
        job["stage"] = get_playbooks()[job["playbook_id"]].stages[0].id
        _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "choose_scenario", "pricer", "done",
                                             f"chose '{picked['label']}'", picked),
                           jobstore.save_job(conn, ctx, job)))

    inputs = {"approve": approve, "confirm_sample_prices": confirm_sample_prices, "send": send, "reviewed": reviewed,
              "checklist_done": checklist_done, "ready": ready, "without_scope": without_scope,
              "skip_audit": skip_audit, "new_quote": new_quote,
              "send_to": send_to, "outcome": outcome, "convert": convert, "service_date": service_date}
    priced = None
    if scenarios:
        # priced before the next step is worked out, so the step no longer offers them (UX review U1, 2026-12-04)
        est_id = jobstore.load_job(conn, ctx, job["id"])["estimate_id"]
        priced = _scenarios.price_options(conn, ctx, est_id, module_id=scenario_module, registry=reg)
    out = _run(conn, ctx, job["id"], reg, inputs=inputs)
    if priced is not None:
        out["scenarios"] = priced["options"]
        out.setdefault("notes", []).append(
            f"{priced['trade']} options: {priced['summary']}. Pick one with choose_scenario=<id>, or keep the quote as it "
            "is; the options are shown on the bid.")
    return out


def _ask_before_sending(conn, ctx, job, *, send, send_to, customer, convert, outcome, service_date) -> None:
    """Raise ConfirmationRequired before an email to the customer or new records in AI-Prowler (decision 2026-11-08,
    David: the Director asks first in chat too, the same as bid_send and bid_convert_to_job). Nothing has changed
    yet when this raises. A send with no email address anywhere asks nothing: nothing can be sent, and the Director
    then says it needs the address."""
    bid = bids.latest_for_estimate(conn, ctx, job["estimate_id"]) if job["estimate_id"] else None
    est = service.get_estimate(conn, ctx, job["estimate_id"]) if job["estimate_id"] else None
    money = format_cents(bid["total_cents"] if bid else ((est or {}).get("totals") or {}).get("total_cents", 0))
    cust = dict(job.get("customer") or {})
    if isinstance(customer, dict):
        cust.update({k: v for k, v in bids.clean_customer(customer).items() if v})
    if convert:
        if bid is not None and (bid["job_id"] or (bid["status"] != "won" and outcome != "won")):
            convert = False          # already a job, or not won: the step does nothing, so there's nothing to ask
    if convert:
        co = (bid["snapshot"].get("change_order") or {}) if bid else {}
        if co.get("job_id"):
            # A change order adds to the job the accepted quote already made (2026-12-06): no second job -
            # an approved quote for it, and the job's amount goes up by it.
            from estimator.estimating import change_orders
            total = ((change_orders.quote_info(conn, ctx, est, bid["total_cents"]) or {}).get("job_total_cents")
                     if est else None)
            if not total:
                total = int(co.get("of_total_cents") or 0) + int(bid["total_cents"])
            raise ConfirmationRequired(
                f"The customer accepted change order {co.get('n')} ({bid['number']}, "
                f"{format_cents(bid['total_cents'])})? This adds an approved quote in AI-Prowler and sets "
                f"job {co['job_id']} to {format_cents(total)}. Call again with confirm=true once the user "
                "says yes.",
                job_id=job["id"], action="convert", total_cents=bid["total_cents"] if bid else None,
                service_date=service_date)
        name = cust.get("name") or (bid["customer"].get("name") if bid else "")
        when = f" with service on {service_date}" if service_date else ""
        who = (f"existing customer {name} ({cust['customer_id']})" if isinstance(customer, dict) and customer.get("customer_id")
               else name)
        makes = ("an approved quote and a job" if isinstance(customer, dict) and customer.get("customer_id")
                 else "the customer (if new), an approved quote and a job")
        raise ConfirmationRequired(
            f"Turn the {money} quote into a job{' for ' + who if who else ''}{when}? This creates {makes} "
            "in AI-Prowler. Call again with confirm=true once the user says yes.",
            job_id=job["id"], action="convert", total_cents=bid["total_cents"] if bid else None,
            service_date=service_date)
    if send:
        to = (send_to or cust.get("email") or (bid["customer"].get("email") if bid else "") or "").strip()
        if bid is not None and bid["status"] != "draft":
            return                   # already sent: the step does nothing
        if to:
            from estimator.estimating import picture_prices
            differs = picture_prices.pending(conn, ctx, est) if est else None
            raise ConfirmationRequired(
                (f"Careful: {differs['say']} " if differs else "") + f"Email the {money} quote to {to}? Call again with confirm=true once the user says yes.",
                job_id=job["id"], action="send", to=to)


def status(conn, ctx: RequestContext, job_id: int, registry=None) -> dict:
    reg = _registry(registry)
    job = jobstore.load_job(conn, ctx, int(job_id))
    out = _result(conn, ctx, job, reg)
    out["steps"] = jobstore.steps(conn, job["id"])
    return out


def board(conn, ctx: RequestContext, mine: bool = False, include_done: bool = False) -> dict:
    rows = jobstore.list_jobs(conn, ctx, include_done=include_done, mine=mine)
    by_lane: dict[str, list] = {}
    for r in rows:
        by_lane.setdefault(r["lane"] or "needs_triage", []).append(r)
    return {"ok": True, "count": len(rows), "jobs": rows, "by_lane": by_lane}


def change_lane(conn, ctx: RequestContext, job_id: int, lane: str, *, module_id: str | None = None,
                reason: str | None = None, registry=None) -> dict:
    """Move a job to another lane (e.g. a quick quote that turns out bigger becomes a standard estimate with a
    second check). The estimate, the answers and the customer are kept."""
    reg = _registry(registry)
    pbs = {pb.lane: pb for pb in get_playbooks().values()}
    if lane not in pbs:
        raise InvalidInput(f"lane must be one of {sorted(pbs)}", field="lane")
    pb = pbs[lane]
    job = jobstore.load_job(conn, ctx, int(job_id))
    if job["state"] in ("done", "cancelled"):
        raise NotEditable(f"job {job['id']} is {job['state']}", job_id=job["id"])
    if job["lane"] == lane and not module_id:
        return _result(conn, ctx, job, reg)
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    if est["status"] not in service.EDITABLE_STATUSES:
        raise NotEditable(f"the estimate is {est['status']}; make a revision (revise=true) before changing lanes",
                          estimate_id=est["id"], status=est["status"])
    mid = module_id or job["module_id"]
    if mid:
        mod = reg.get(mid)
        if lane == "quick_quote" and (mod.category != "service" or mod.path not in ("quick_estimate", "both")):
            raise InvalidInput(f"{mod.name} can't be a quick quote; use standard_estimate", module_id=mid)
    elif lane == "quick_quote":
        raise InvalidInput("which service is this? give module_id", candidates=[m.id for m in reg.list()])
    old = job["lane"]
    job.update(lane=lane, module_id=mid, playbook_id=pb.id, playbook_version=pb.version, stage=pb.stages[0].id,
               state="active")
    _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "change_lane", "director", "done",
                                         f"{LANE_NAMES.get(old, old or 'none')} -> {LANE_NAMES[lane]}"
                                         + (f": {reason}" if reason else ""),
                                         {"from": old, "to": lane, "module_id": mid}),
                       jobstore.save_job(conn, ctx, job),
                       service._log(conn, ctx, est["id"], "director_lane_changed",
                                    {"job_id": job["id"], "from": old, "to": lane, "reason": reason})))
    return _run(conn, ctx, job["id"], reg)


def add_trade(conn, ctx: RequestContext, job_id: int, module_id: str, answers: dict | None = None,
              remove: bool = False, registry=None) -> dict:
    """Add another trade or service to a job's estimate (e.g. pressure washing plus window cleaning, or roofing plus
    flooring), change its answers, or take it off. Everything is priced and approved together."""
    reg = _registry(registry)
    job = jobstore.load_job(conn, ctx, int(job_id))
    if job["state"] in ("done", "cancelled"):
        raise NotEditable(f"job {job['id']} is {job['state']}", job_id=job["id"])
    if job["lane"] is None or job["module_id"] is None:
        raise InvalidInput("pick the job's main service or trade first (module_id)", job_id=job["id"])
    if module_id == job["module_id"]:
        raise InvalidInput("that's the job's main trade; change its answers with est_director_next(answers=...)",
                           module_id=module_id)
    mod = reg.get(module_id)
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    if est["status"] not in service.EDITABLE_STATUSES:
        raise NotEditable(f"the estimate is {est['status']}; make a revision (revise=true) first",
                          estimate_id=est["id"], status=est["status"])
    if answers is not None and not isinstance(answers, dict):
        raise InvalidInput("answers must be an object of question id -> answer")
    summary = ""
    if remove:
        if module_id not in job["trades"]:
            raise NotFound(f"'{module_id}' isn't on this job", module_id=module_id)
        job["trades"].pop(module_id)
        if any(s["module_id"] == module_id for s in est["sections"]):
            service.remove_trade(conn, ctx, est["id"], module_id, est["rev"])
        summary = f"removed {mod.name}"
    else:
        if mod.path not in ("quick_estimate", "both"):
            raise InvalidInput(f"{mod.name} can't be priced from answers yet", module_id=module_id)
        summary = f"updated {mod.name}" if module_id in job["trades"] else f"added {mod.name}"
        job["trades"][module_id] = {**job["trades"].get(module_id, {}), **(answers or {})}
        if job["lane"] == "quick_quote" and mod.category == "construction":
            pb = playbook_for_lane("standard_estimate")
            job.update(lane=pb.lane, playbook_id=pb.id, playbook_version=pb.version)
            summary += " (now a standard estimate, because construction work gets a second check)"
    job["stage"] = get_playbooks()[job["playbook_id"]].stages[0].id
    job["state"] = "active"
    _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "add_trade", "director", "done", summary,
                                         {"module_id": module_id, "answers": answers, "remove": remove}),
                       jobstore.save_job(conn, ctx, job)))
    out = _run(conn, ctx, job["id"], reg)
    out.setdefault("notes", []).insert(0, summary[0].upper() + summary[1:] + ".")
    return out


def book_site_visit(conn, ctx: RequestContext, job_id: int, date: str, *, start_time: str | None = None,
                    end_time: str | None = None, notes: str | None = None, customer: dict | None = None,
                    confirm: bool = False, registry=None) -> dict:
    """Book a site visit to measure, as a scheduled job in AI-Prowler (only when the owner turned this on)."""
    import re
    from datetime import date as _date
    reg = _registry(registry)
    if not get_settings(conn, ctx.company_id)["calendar_booking_enabled"]:
        raise InvalidInput("Site-visit booking is turned off. The owner can turn it on with "
                           "est_director_settings_update({\"calendar_booking_enabled\": true}).",
                           setting="calendar_booking_enabled")
    service._require_edit_role(ctx, service.QUICK_ROLES)
    job = jobstore.load_job(conn, ctx, int(job_id))
    if job["state"] in ("done", "cancelled"):
        raise NotEditable(f"job {job['id']} is {job['state']}", job_id=job["id"])
    try:
        day = _date.fromisoformat(str(date))
    except ValueError:
        raise InvalidInput("date must be YYYY-MM-DD", field="date") from None
    for name, t in (("start_time", start_time), ("end_time", end_time)):
        if t and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t.strip()):
            raise InvalidInput(f"{name} must be HH:MM (24-hour), e.g. 09:30", field=name)
    if customer:
        job["customer"].update(bids.clean_customer(customer))
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))
    cust = job["customer"]
    if not cust.get("customer_id") and not cust.get("name"):
        raise InvalidInput("who is the customer? give at least their name and the address to visit", field="customer")
    when = day.strftime("%A, %B %d").replace(" 0", " ") + (f" at {start_time}" if start_time else "")
    who = cust.get("name") or cust.get("customer_id")
    where = f" at {cust['address']}" if cust.get("address") else ""
    if not confirm:
        raise ConfirmationRequired(
            f"Book a site visit for {who}{where} on {when}? This creates "
            + ("" if cust.get("customer_id") else "a customer and ") + "a scheduled job in AI-Prowler. "
            "Call again with confirm=true once the user says yes.", job_id=job["id"], date=day.isoformat())
    customer_id, created = bids.ensure_customer(cust)
    mod = reg.modules.get(job["module_id"]) if job["module_id"] else None
    updates = {"CustomerID": customer_id, "Customer Name / Company": who, "Street Address": cust.get("address", ""),
               "City": cust.get("city", ""), "Service Type": f"Site visit (estimate{': ' + mod.name if mod else ''})",
               "Service Date": day.isoformat(), "Job Status": "Scheduled", "Quote Amount ($)": "0.00",
               "Service Details / Notes": (f"Measure for Estimator job {job['id']} (estimate {job['estimate_id']}): "
                                           f"{job['request_text']}" + (f" {notes}" if notes else ""))[:1000]}
    if start_time:
        updates["Start Time"] = start_time.strip()
    if end_time:
        updates["End Time"] = end_time.strip()
    text = host.call("create_job", updates=updates)
    visit_id = host.extract_id(text, "JOB")
    job = jobstore.load_job(conn, ctx, job["id"])
    job["customer"]["customer_id"] = customer_id
    _tx(conn, lambda: (jobstore.log_step(conn, ctx, job["id"], "site_visit", "intake", "done",
                                         f"site visit {visit_id} on {day.isoformat()}",
                                         {"visit_job_id": visit_id, "date": day.isoformat(), "start_time": start_time,
                                          **created}),
                       jobstore.save_job(conn, ctx, job),
                       service._log(conn, ctx, job["estimate_id"], "site_visit_booked",
                                    {"job_id": job["id"], "visit_job_id": visit_id, "date": day.isoformat()})))
    return {"ok": True, "job_id": job["id"], "visit_job_id": visit_id, "customer_id": customer_id,
            "date": day.isoformat(), "start_time": start_time, "created": created,
            "say": f"Booked: site visit for {who}{where} on {when} (AI-Prowler job {visit_id}). After the visit, give me "
                   "the measurements (est_director_next with answers) and I'll price it."}


# ------------------------------------------------------------------ engine

def _run(conn, ctx, job_id: int, reg, inputs: dict | None = None, triage_info: dict | None = None) -> dict:
    notes: list[str] = []
    inputs = dict(inputs or {})
    waiting = jobstore.load_job(conn, ctx, job_id)
    if waiting["stage"] == "follow_up" and waiting["state"] not in ("done", "cancelled") and waiting["estimate_id"] \
            and bids.voided_by_hand(conn, ctx, waiting["estimate_id"]):        # the quote the customer had was voided: there's none to follow up
        waiting.update(stage="write_bid", state="active")
        _tx(conn, lambda: jobstore.save_job(conn, ctx, waiting))
    for _ in range(20):   # a playbook has a handful of stages; this only guards against a loop
        job = jobstore.load_job(conn, ctx, job_id)
        if job["lane"] is None:
            _wait(conn, ctx, job, "waiting_on_user", "user", _triage_step(job, reg, _off(conn, ctx)))
            break
        # A job with a lane but no playbook (older jobs, or ones made outside start()) runs its lane's playbook
        # (2026-11-13: KeyError None on the project page's Director call).
        pb = get_playbooks()[job["playbook_id"]] if job["playbook_id"] else playbook_for_lane(job["lane"])
        if not pb.available:
            _wait(conn, ctx, job, "waiting_on_feature", "feature", {
                "stage": job["stage"], "agent": pb.stage(job["stage"]).agent,
                "say": f"This is a {LANE_NAMES[job['lane']]} job. The Director can run it start to finish from "
                       f"{pb.available_from}. The estimate is created; until then you can add line items by hand "
                       f"(est_add_line_item) and price them (est_calculate).",
                "tools": ["est_add_line_item", "est_calculate"]})
            break
        if job["module_id"] is None and job["lane"] == "standard_estimate":
            off = _off(conn, ctx)
            trade = triage(job["request_text"], reg, off=off).trade or "this"
            have = sorted(m.id for m in reg.list() if m.category == "construction" and m.id not in off)
            why = (f"{trade.replace('_', ' ').title()} is switched off in AI-Prowler's 🏗 Estimator tab (Trades) - turn "
                   "it on there to quote it" if trade in off else
                   f"The {trade.replace('_', ' ')} module comes later")
            _wait(conn, ctx, job, "waiting_on_feature", "feature", {
                "stage": job["stage"], "agent": "director",
                "say": f"This is a {trade.replace('_', ' ')} job. I can price these trades from measurements now: "
                       + ", ".join(have) + f". {why}; the estimate is "
                       "created, so you can add line items by hand (est_add_line_item) and price them (est_calculate), "
                       "or tell me which trade module to use (module_id).",
                "ask": have, "tools": ["est_director_next(job_id, module_id=...)", "est_add_line_item", "est_calculate"]})
            break
        stage = pb.stage(job["stage"])
        handler = _HANDLERS[stage.action]
        try:
            moved = handler(conn, ctx, job, reg, stage, notes=notes, inputs=inputs)
        except EstimatorError as exc:
            # Record what went wrong so the job never shows a stale next step, then report the error.
            failed = jobstore.load_job(conn, ctx, job_id)
            _wait(conn, ctx, failed, "waiting_on_user", "user", {
                "stage": stage.id, "agent": stage.agent, "error": exc.code,
                "say": f"{stage.label} didn't work: {exc.message} Fix that, then ask me to try again.",
                "tools": ["est_director_next(job_id, ...)"]})
            _tx(conn, lambda: jobstore.log_step(conn, ctx, job_id, stage.id, stage.agent, "failed", exc.message[:300]))
            raise
        if not moved:
            break
        nxt = pb.next_stage(stage.id)
        job = jobstore.load_job(conn, ctx, job_id)
        if nxt is None:
            job.update(state="done", waiting_on=None, open_questions=None,
                       next_step={"stage": "done", "say": "This job is finished."})
            _tx(conn, lambda: jobstore.save_job(conn, ctx, job))
            break
        job.update(stage=nxt.id, state="active")
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))
    job = jobstore.load_job(conn, ctx, job_id)
    out = _result(conn, ctx, job, reg)
    if triage_info:
        out["triage"] = triage_info
    if notes:
        out["notes"] = notes
    return out


_SAVED = ("lane", "module_id", "playbook_id", "playbook_version", "stage", "state", "waiting_on", "estimate_id", "answers",
          "open_questions", "next_step", "customer", "trades")


def _wait(conn, ctx, job, state, waiting_on, next_step, open_questions=None):
    job.update(state=state, waiting_on=waiting_on, next_step=next_step, open_questions=open_questions)
    # Nothing new to say: don't write. A project page asks the Director for its next step each time it opens, and an
    # unchanged step must not bump the job's rev or show as an update on other screens.
    fresh = jobstore.load_job(conn, ctx, job["id"])
    if all(fresh.get(k) == job.get(k) for k in _SAVED):
        job["rev"] = fresh["rev"]
        return
    _tx(conn, lambda: jobstore.save_job(conn, ctx, job))


def _voice(ctx) -> str:
    return "customer" if ctx.role in CUSTOMER_FACING_ROLES else "estimator"


def _triage_step(job, reg, off=frozenset()) -> dict:
    tri = triage(job["request_text"], reg, off=off)
    return {"stage": "triage", "agent": "director", "say": tri.question, "ask": tri.candidates,
            "tools": ["est_director_next(job_id, module_id=...)"],
            "why": tri.reason}


def _collect_answers(conn, ctx, job, reg, stage, notes, **_):
    mod = reg.get(job["module_id"])
    answers = job["answers"]
    valid = {q.id for q in mod.questions}
    unknown = sorted(set(answers) - valid)
    if unknown:
        for k in unknown:
            answers.pop(k)
        job["answers"] = answers
        notes.append(f"Ignored answers that aren't {mod.name} questions: {', '.join(unknown)}.")
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))
    missing = [q for q in mod.questions if q.required and q.id not in answers]
    if not missing and mod.required_any and not any(_nonzero(answers.get(q)) for q in mod.required_any):
        missing = [mod.question(q) for q in mod.required_any]
        say = ("Ask the customer what needs doing: " if _voice(ctx) == "customer" else "Give at least one of: ")
        _wait(conn, ctx, job, "waiting_on_user", "user", {
            "stage": stage.id, "agent": stage.agent,
            "say": say + ", ".join(q.label for q in missing) + ".",
            "ask": [q.as_dict() for q in missing], "at_least_one": True,
            "tools": ["est_director_next(job_id, answers={...})"],
            "why": "nothing to price yet"}, open_questions=list(mod.required_any))
        return False
    if not missing:
        try:
            quick.resolve_answers(mod, answers)
        except InvalidInput as exc:
            bad = exc.details.get("field")
            if bad and bad in answers:
                answers.pop(bad)
                job["answers"] = answers
            _wait(conn, ctx, job, "waiting_on_user", "user", {
                "stage": stage.id, "agent": stage.agent, "say": f"That answer didn't work: {exc.message}",
                "ask": [mod.question(bad).as_dict()] if bad and bad in {q.id for q in mod.questions} else [],
                "tools": ["est_director_next(job_id, answers={...})"]},
                open_questions=[bad] if bad else None)
            return False
        if not _check_trades(conn, ctx, job, reg, stage):
            return False
        _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                            "answers complete", {"answers": answers, "trades": job["trades"]}))
        return True
    optional = [q.as_dict() for q in mod.questions if not q.required and q.id not in answers]
    labels = ", ".join(q.label for q in missing)
    if _voice(ctx) == "customer":
        say = f"Ask the customer: {labels}." + (" Optional, if they know: " + ", ".join(
            o["label"] for o in optional) + "." if optional else "")
    else:
        kind = "estimate" if mod.category == "construction" else "quote"
        say = f"{mod.name} {kind} — I need: {labels}." + (
            " Optional (defaults used otherwise): " + ", ".join(o["id"] for o in optional) + "." if optional else "")
    _wait(conn, ctx, job, "waiting_on_user", "user", {
        "stage": stage.id, "agent": stage.agent, "say": say,
        "ask": [q.as_dict() for q in missing], "optional": optional,
        "tools": ["est_director_next(job_id, answers={...})"],
        "why": "these questions have no default"}, open_questions=[q.id for q in missing])
    return False


def _check_trades(conn, ctx, job, reg, stage) -> bool:
    """Every extra trade on the job needs its own answers before pricing."""
    for mid, ans in job["trades"].items():
        mod = reg.get(mid)
        missing = [q for q in mod.questions if q.required and q.id not in ans]
        if not missing and mod.required_any and not any(_nonzero(ans.get(q)) for q in mod.required_any):
            missing = [mod.question(q) for q in mod.required_any]
        problem = None
        if not missing:
            try:
                quick.resolve_answers(mod, ans)
            except InvalidInput as exc:
                problem = exc.message
        if missing or problem:
            say = f"For the {mod.name} part: " + (f"that answer didn't work: {problem}" if problem else
                                                  "I need " + ", ".join(q.label for q in missing) + ".")
            _wait(conn, ctx, job, "waiting_on_user", "user", {
                "stage": stage.id, "agent": stage.agent, "say": say, "module_id": mid,
                "ask": [q.as_dict() for q in missing],
                "tools": ["est_director_add_trade(job_id, module_id, answers={...})"]},
                open_questions=[f"{mid}.{q.id}" for q in missing] or None)
            return False
    return True


def _nonzero(value) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, (list, tuple)):          # a list question (windows table): answered when it has a row
        return len(value) > 0
    if str(value).strip().lower() in ("", "none", "no", "false"):   # a "none" choice counts as not answered
        return False
    try:
        return Decimal(str(value).replace(",", "").strip()) != 0
    except InvalidOperation:
        return bool(str(value).strip())


def _price_quick(conn, ctx, job, reg, stage, notes, **_):
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    result = quick.answer(conn, ctx, est["id"], job["module_id"], job["answers"], est["rev"], reg)
    notes.extend(result.get("warnings") or [])
    for mid, ans in job["trades"].items():
        result = quick.answer(conn, ctx, est["id"], mid, ans, result["rev"], reg)
        notes.extend(w for w in result.get("warnings") or [] if w not in notes)
    total = result["totals"]["total_cents"]
    _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                        f"priced at {format_cents(total)}",
                                        {"total_cents": total, "warnings": result.get("warnings")}))
    return True


def _uses_samples(est) -> list[str]:
    keys = []
    for sec in est["sections"]:
        for ln in sec["lines"]:
            if ln["calc"].get("sample_price"):
                keys.append(ln["price_key"])
    return keys


def _approve(conn, ctx, job, reg, stage, notes, inputs, **_):
    approve = inputs.pop("approve", False)          # an approval is used once
    confirm_sample_prices = inputs.get("confirm_sample_prices", False)
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    if est["status"] not in service.EDITABLE_STATUSES:
        return True    # already approved (or further along)
    total = (est["totals"] or {}).get("total_cents", 0)
    settings = overrides.effective_settings(conn, ctx.company_id, job["playbook_id"])
    limit = settings["quick_send_limit_cents"]
    one_tap = job["lane"] == "quick_quote" and limit > 0 and total <= limit
    mods = ([s["module_id"] for s in est["sections"] if s["module_id"] != service.CUSTOM_MODULE]
            if job["lane"] == "project" else [job["module_id"], *job["trades"]])
    checklist = overrides.checklist_for(conn, ctx.company_id, job["playbook_id"], mods)
    roles = service.QUICK_ROLES if one_tap else FULL_APPROVE_ROLES
    samples = _uses_samples(est)
    money = format_cents(total)

    if approve:
        if ctx.role not in roles:
            if one_tap:
                msg = f"role '{ctx.role}' can't approve quotes"
            elif job["lane"] == "quick_quote":
                msg = (f"this {money} quote is over the one-tap limit of {format_cents(limit)}; the owner, a manager or a staff member"
                       " must approve it")
            else:
                msg = f"the owner, a manager or a staff member must approve this {money} estimate"
            raise PermissionDenied(msg, role=ctx.role)
        qa = validate.validate(conn, ctx, est["id"], registry=reg) if job["lane"] == "project" else None
        if qa is not None and not qa["passed"]:
            # A project stays editable on the Estimates screen after its check, so check it again before approving.
            notes.append("Not approved: the estimate changed since it was checked and now has errors: "
                         + " ".join(f["message"] for f in qa["findings"] if f["level"] == "error"))
        elif checklist and not inputs.get("checklist_done"):
            notes.append("Not approved yet: confirm the checklist first (checklist_done=true): " + "; ".join(checklist) + ".")
        elif samples and not confirm_sample_prices:
            notes.append("Not approved: it still uses sample prices (" + ", ".join(sorted(set(samples)))
                         + "). Set your own prices, or approve again with confirm_sample_prices=true.")
        else:
            service.set_status(conn, ctx, est["id"], est["rev"], "approved", roles=roles)
            _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                                f"approved at {money}" + (" (one tap)" if one_tap else ""),
                                                {"total_cents": total, "one_tap": one_tap,
                                                 "sample_prices_confirmed": bool(samples),
                                                 "checklist_confirmed": checklist or None}))
            return True

    if one_tap:
        say = (f"The quote is {money}. Send this {money} quote? (one tap, once they say yes: approve=true, send=true, confirm=true) " + AI_APPROVAL_WARNING
               if _voice(ctx) == "estimator" else
               f"Tell the customer the price is {money}. If they're happy, approve it (approve=true). " + AI_APPROVAL_WARNING)
    elif job["lane"] == "quick_quote":
        say = (f"The estimate is {money}, over the one-tap limit of {format_cents(limit)}. "
               "The owner, a manager or a staff member needs to check and approve it. " + AI_APPROVAL_WARNING)
    else:
        say = f"The {money} estimate is checked and ready. The owner, a manager or a staff member approves it (approve=true). " + AI_APPROVAL_WARNING
    # Reopened after an approval: the approver only needs to check what changed since (2026-11-16, David).
    from estimator.estimating import reopen as _reopen
    since = _reopen.changes_since_approval(conn, ctx, est["id"], registry=reg)
    if since:
        items = ([f"{a['trade']}: {a['label']} {a['from'] if a['from'] is not None else 'none'} → {a['to']}"
                  for a in since["answers"]]
                 + [f"{ln['trade']}: {ln['description']} {ln['change']} ({ln['from'] or '—'} → {ln['to'] or '—'})"
                    for ln in since["lines"]])
        say += (" " + since["summary"] + "." + (" Check only these: " + "; ".join(items[:12])
                                                + ("; …" if len(items) > 12 else "") + "." if items else "")
                + (f" The other {since['unchanged_lines']} line(s) are as approved." if since["unchanged_lines"] else ""))
    if checklist:
        say += " Before approving, confirm: " + "; ".join(checklist) + " (checklist_done=true)."
    mods_with_options = [m for m in mods if m in reg.modules and reg.modules[m].scenarios]
    offer_options = mods_with_options if mods_with_options and not _scenarios.list_options(conn, ctx, est["id"]) else []
    if offer_options:
        say += " Want good/better/best options on the bid? (scenarios=true)"
    if samples:
        say += (" Warning: it uses sample prices, not yours (" + ", ".join(sorted(set(samples)))
                + "). Set your own in the price book, or approve with confirm_sample_prices=true.")
    # 2026-12-04 (David, UX review U2/U3/U5/U6): `say` above is for the AI (tool arguments). A person reads `show`:
    # one line naming the buttons, written for someone who can approve (`show_waiting` for someone who can't), and
    # the rest as separate notices. Sample prices are named by their line, not the price-book key.
    sample_items = sorted({ln["description"] for sec in est["sections"] for ln in sec["lines"]
                           if ln["calc"].get("sample_price")})
    ticks = (["tick Checked"] if checklist else []) + (["tick Use the sample prices anyway"] if samples else [])
    show = "Check the lines" + "".join(", " + t for t in ticks) + ", then press ✓ Approve. " + AI_APPROVAL_WARNING
    show_waiting = f"Waiting for {' or '.join(roles)} to approve this {money} " + ("quote." if one_tap else "estimate.")
    notices = []
    if job["lane"] == "quick_quote" and not one_tap:
        notices.append(f"{money} is over the one-tap limit of {format_cents(limit)}, so it needs an approval.")
    if since:
        notices.append(since["summary"] + "." + (" Check only these: " + "; ".join(items[:12])
                                                 + ("; …" if len(items) > 12 else "") + "." if items else ""))
    if checklist:
        notices.append("Before approving, confirm: " + "; ".join(checklist) + ".")
    if samples:
        notices.append("It uses sample prices, not yours: " + ", ".join(sample_items) + ".")
    _wait(conn, ctx, job, "waiting_on_user", "approver" if not one_tap else "user", {
        "stage": stage.id, "agent": stage.agent, "say": say, "total_cents": total,
        "show": show, "show_waiting": show_waiting, "notices": notices, "sample_items": sample_items,
        "offer_options": offer_options,          # U1: the page shows a "good / better / best" button for these
        "approval": "one_tap" if one_tap else "full", "approver_roles": list(roles),
        "sample_prices": sorted(set(samples)), "checklist": checklist, "since_approval": since,
        "tools": ["est_director_next(job_id, approve=true)", "est_get_estimate(estimate_id)"],
        "why": "money and anything sent to a customer need a person's OK"})
    return False


def _review(conn, ctx, job, reg, stage, notes, inputs, **_):
    """Second-check QA. Small jobs are checked automatically; over the review limit a manager or staff member signs off."""
    reviewed = inputs.pop("reviewed", False)
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    if est["status"] not in service.EDITABLE_STATUSES:
        return True
    try:    # 2026-12-09 (License & permit review): rules only, no AI; a missing license then blocks below
        from estimator.estimating import compliance_review
        compliance_review.auto_review(conn, ctx, est)
    except Exception:  # noqa: BLE001
        pass
    qa = validate.validate(conn, ctx, est["id"], registry=reg)
    total = qa["total_cents"]
    money = format_cents(total)
    limit = overrides.effective_settings(conn, ctx.company_id, job["playbook_id"])["review_required_over_cents"]
    problems = [f["message"] for f in qa["findings"] if f["level"] == "warning"]
    reminders = [f["message"] for f in qa["findings"] if f["level"] == "info"]
    if not qa["passed"]:
        _wait(conn, ctx, job, "waiting_on_user", "user", {
            "stage": stage.id, "agent": stage.agent, "error": "review_failed",
            "say": "This can't be approved yet: " + " ".join(f["message"] for f in qa["findings"]
                                                              if f["level"] == "error"),
            "findings": qa["findings"], "tools": ["est_director_next(job_id, answers={...})", "est_validate(estimate_id)"]})
        return False
    needs_person = total > limit
    # The owner, a manager or a staff member who approves also signs off the review in the same step.
    signed = reviewed or (needs_person and inputs.get("approve") and ctx.role in REVIEW_ROLES)
    if needs_person and not signed:
        if est["status"] == "draft":
            service.set_status(conn, ctx, est["id"], est["rev"], "in_review", roles=service.QUICK_ROLES)
        say = (f"The {money} estimate is over the review limit of {format_cents(limit)}, so a manager or staff member checks it. "
               + (f"Things to look at: {' '.join(problems)} " if problems else "No problems found. ")
               + (f"Reminders: {' '.join(reminders)} " if reminders else "")
               + "When it's checked, say reviewed=true (the owner, a manager or a staff member can review and approve together). " + AI_APPROVAL_WARNING)
        # 2026-12-04 (David approved UX review T1/T2/T4): what a person reads - one line with the button (the owner,
        # a manager or a staff member signs off and approves in one step), then the total, the things to look at and
        # each trade's reminders as separate notices. The sample prices go with it so the page can offer the tick box.
        samples = _uses_samples(est)
        sample_items = sorted({ln["description"] for sec in est["sections"] for ln in sec["lines"]
                               if ln["calc"].get("sample_price")})
        show = ("Check the lines and the notes below" + (", tick Use the sample prices anyway" if samples else "")
                + ", then press ✓ Sign off and approve. " + AI_APPROVAL_WARNING)
        notices = [f"{money} is over the review limit of {format_cents(limit)}, so it gets a second look before it goes out."]
        # 2026-12-04 (human-style test, field role): the margin and cost warnings go in their own key - its name has
        # "cost" in it, so the web API drops it for roles that may not see margins (router.redact, MARGIN_WORDS)
        cost_findings = [f["message"] for f in qa["findings"] if f["level"] == "warning" and f.get("code") in COST_FINDINGS]
        notices += [p for p in problems if p not in cost_findings]
        by_trade: dict[str, list[str]] = {}
        names = {m.name for m in reg.list()}
        for r in reminders:
            head, _, rest = r.partition(": ")
            key, text = (head, rest) if head in names and rest else ("", r)
            by_trade.setdefault(key, []).append(text)
        notices += [(f"Reminders for {k}: " if k else "Reminders: ") + " ".join(v) for k, v in by_trade.items()]
        # U1 at this step too: an owner can now send from here (T1), so the good / better / best button comes along
        mods = ([s["module_id"] for s in est["sections"] if s["module_id"] != service.CUSTOM_MODULE]
                if job["lane"] == "project" else [job["module_id"], *job["trades"]])
        offer = [m for m in mods if m in reg.modules and reg.modules[m].scenarios]
        offer = offer if offer and not _scenarios.list_options(conn, ctx, est["id"]) else []
        _wait(conn, ctx, job, "waiting_on_user", "review", {
            "stage": stage.id, "agent": stage.agent, "say": say, "total_cents": total, "findings": qa["findings"],
            "show": show, "show_waiting": f"Waiting for {' or '.join(REVIEW_ROLES)} to check this {money} estimate.",
            "notices": notices, "cost_notices": cost_findings,
            "sample_prices": sorted(set(samples)), "sample_items": sample_items,
            "offer_options": offer,
            "reviewer_roles": list(REVIEW_ROLES),
            "tools": ["est_director_next(job_id, reviewed=true)", "est_director_next(job_id, reviewed=true, approve=true)",
                      "est_validate(estimate_id)", "est_get_estimate(estimate_id)"],
            "why": "bigger estimates get a second look before a price goes out"})
        return False
    if needs_person and ctx.role not in REVIEW_ROLES:
        raise PermissionDenied(f"role '{ctx.role}' can't sign off a review; the owner, a manager or a staff member does", role=ctx.role)
    notes.extend(reminders)
    if problems and not needs_person:
        notes.extend(problems)
    _tx(conn, lambda: jobstore.log_step(
        conn, ctx, job["id"], stage.id, stage.agent, "done",
        (f"reviewed by {ctx.actor}" if needs_person else f"automatic check (under {format_cents(limit)})")
        + f": {qa['warnings']} warning(s)", {"findings": qa["findings"], "reviewer": ctx.actor if needs_person else None}))
    return True


# ------------------------------------------------------------------ full plan takeoff lane

def _job_trades(job) -> list[str]:
    return [m for m in [job["module_id"], *job["trades"]] if m]


def _collect_trades(conn, ctx, job, reg, stage, notes, **_):
    """Which trades are in the bid: the ones the request names, or ask."""
    if not job["module_id"]:
        found = trades_mentioned(job["request_text"], reg)
        enabled = set(list_configs(conn, ctx.company_id, reg)["enabled"])
        off = [t for t in found if t not in enabled]
        found = [t for t in found if t in enabled]
        if off:
            notes.append("Left out (switched off in AI-Prowler's 🏗 Estimator tab): " + ", ".join(off) + ".")
        if not found:
            have = sorted(enabled)
            _wait(conn, ctx, job, "waiting_on_user", "user", {
                "stage": stage.id, "agent": stage.agent,
                "say": "Which trades are in this bid? I can measure these trades from the plans: " + ", ".join(have) + ".",
                "ask": have, "tools": ["est_director_next(job_id, trades=[...])"],
                "why": "the Runner makes one measuring task per trade"}, open_questions=["trades"])
            return False
        job.update(module_id=found[0], trades={t: job["trades"].get(t, {}) for t in found[1:]})
        _tx(conn, lambda: jobstore.save_job(conn, ctx, job))
    _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                        "trades: " + ", ".join(_job_trades(job)), {"trades": _job_trades(job)}))
    return True


def _read_plans(conn, ctx, job, reg, stage, notes, **_):
    if job["estimate_id"]:
        from estimator.drawing_model import server_jobs
        waiting = [dict(r) for r in conn.execute(
            "SELECT * FROM plan_sets WHERE company_id = ? AND estimate_id = ? AND queue_state = 'waiting'",
            (ctx.company_id, job["estimate_id"]))]
        if waiting:
            info = server_jobs.describe(conn, ctx, waiting[0]) or {}
            _wait(conn, ctx, job, "waiting_on_user", "processing_pc", {
                "stage": stage.id, "agent": stage.agent, "plan_set_id": waiting[0]["id"],
                "say": info.get("say", "Waiting for plan processing on a processing PC.") +
                       " I'll move on as soon as the results are published.",
                "tools": ["plan_status(plan_set_id)", "plan_processing_queue()"]})
            return False
    if not any(s["stage"] == stage.id for s in jobstore.steps(conn, job["id"])):
        notes.append("The Plan Engine isn't installed yet, so each trade is measured from the plans by a person or "
                     "by your AI in chat and handed to the Runner (runner_submit_takeoff).")
        _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "skipped",
                                            "Plan Engine not installed; trades measured by hand or in chat"))
    return True


def _run_takeoff(conn, ctx, job, reg, stage, notes, **_):
    """Hand the trades to the Estimate Runner, wait for the takeoffs, then take the approved quantities back."""
    trades = _job_trades(job)
    if not trades:
        # A takeoff job with no trades yet (older jobs, or ones made outside start()) asks for them instead of
        # failing (2026-11-13: the project page's Director panel showed "give the trades to measure").
        if not _collect_trades(conn, ctx, job, reg, stage, notes):
            return False
        trades = _job_trades(job)
    run = runner.latest_run(conn, ctx, job_id=job["id"])
    if run is None or run["estimate_id"] != job["estimate_id"]:
        st = runner.start_run(conn, ctx, job["estimate_id"], trades, job_id=job["id"], registry=reg)
        notes.extend(st["warnings"])
        _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "running",
                                            f"run {st['run']['id']} started: " + ", ".join(trades),
                                            {"run_id": st["run"]["id"]}))
    else:
        have = {t["module_id"] for t in runner.run_status(conn, ctx, run_id=run["id"])["tasks"]}
        missing = [t for t in trades if t not in have]
        st = runner.add_trades(conn, ctx, run["id"], missing, registry=reg) if missing else \
            runner.run_status(conn, ctx, run_id=run["id"])
    tasks = st["tasks"]
    if st["run"]["state"] in runner.OPEN_RUN_STATES:
        measure = [t["module_id"] for t in tasks if t["state"] == "running"]
        check = [t["module_id"] for t in tasks if t["state"] == "needs_review"]
        later = [t["module_id"] for t in tasks if t["state"] == "queued"]
        stuck = [t["module_id"] for t in tasks if t["state"] in ("failed", "blocked")]
        parts = []
        if measure:
            parts.append("Measure and submit: " + ", ".join(measure) + ".")
        if check:
            parts.append("Check and approve the quantities for: " + ", ".join(check) + ".")
        if later:
            parts.append("Waiting on framing first: " + ", ".join(later) + ".")
        if stuck:
            parts.append("Couldn't be done (retry if you can): " + ", ".join(stuck) + ".")
        _wait(conn, ctx, job, "waiting_on_user", "takeoff" if measure else "review", {
            "stage": stage.id, "agent": stage.agent, "run_id": st["run"]["id"],
            "say": f"Measure run {st['run']['id']} ({st['run']['progress']}% done). " + " ".join(parts),
            "tasks": [{k: t[k] for k in ("task_id", "module_id", "state", "next")} for t in tasks],
            "tools": ["runner_submit_takeoff(task_id, answers={...})", "runner_review_task(task_id, approve=true)",
                      "runner_status(run_id)", "est_director_next(job_id)"],
            "why": "only quantities a person approved are priced"})
        return False
    done = [t for t in tasks if t["state"] == "completed"]
    left = [t["module_id"] for t in tasks if t["state"] != "completed"]
    if not done:
        _wait(conn, ctx, job, "waiting_on_user", "user", {
            "stage": stage.id, "agent": stage.agent, "run_id": st["run"]["id"], "error": "takeoff_failed",
            "say": "None of the trades could be measured: " + "; ".join(
                f"{t['module_id']}: {t['error']}" for t in tasks) + ". Retry a trade, or add line items by hand.",
            "tools": ["runner_retry_task(task_id)", "est_add_line_item"]})
        return False
    job.update(module_id=done[0]["module_id"], answers=done[0]["answers"],
               trades={t["module_id"]: t["answers"] for t in done[1:]})
    if left:
        notes.append("Not in this estimate (couldn't be measured): " + ", ".join(left) + ".")
    _tx(conn, lambda: (jobstore.save_job(conn, ctx, job),
                       jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                         f"run {st['run']['id']} {st['run']['state']}: "
                                         + ", ".join(t["module_id"] for t in done) + " approved",
                                         {"run_id": st["run"]["id"], "left_out": left})))
    return True


def _not_built(when: str):
    def handler(conn, ctx, job, reg, stage, notes, **_):
        est = service.get_estimate(conn, ctx, job["estimate_id"])
        total = (est["totals"] or {}).get("total_cents", 0)
        _wait(conn, ctx, job, "waiting_on_feature", "feature", {
            "stage": stage.id, "agent": stage.agent,
            "say": f"Approved at {format_cents(total)}. {stage.label} arrives in {when}; for now you can give the "
                   "customer the total and line items from est_get_estimate.",
            "tools": ["est_get_estimate(estimate_id)"]})
        return False
    return handler


def _write_bid(conn, ctx, job, reg, stage, notes, inputs, **_):
    bid = bids.latest_for_estimate(conn, ctx, job["estimate_id"])
    again = inputs.pop("new_quote", False)
    if ctx.role not in service.QUICK_ROLES:
        _wait(conn, ctx, job, "waiting_on_user", "staff", {
            "stage": stage.id, "agent": stage.agent,
            "say": "Approved. The owner, a manager or a staff member can now make and send the quote.",
            "tools": ["est_director_next(job_id, send=true, confirm=true)"]})
        return False
    voided = bids.voided_by_hand(conn, ctx, job["estimate_id"]) if bid is None else None
    if voided and again:
        _tx(conn, lambda: service._log(conn, ctx, job["estimate_id"], "quote_again", {"voided": voided}))
    elif voided:
        # 2026-12-29 (the owner voided it and "it still says send this quote"): it's the person's turn, not another copy of the same quote
        total = format_cents((service.get_estimate(conn, ctx, job["estimate_id"])["totals"] or {}).get("total_cents", 0))
        _wait(conn, ctx, job, "waiting_on_user", "user", {
            "stage": stage.id, "agent": stage.agent, "voided": voided,
            "say": f"Quote {voided} was voided, so there's no quote to send. Change the estimate and price it again (revise=true with a change_summary), "
                   f"or make a new quote at the same {total} (new_quote=true).",
            "show": f"Quote {voided} was voided, so there's nothing to send now. Change the job and price it again, or make a new quote at the same {total}.",
            "tools": ["est_director_next(job_id, revise=true, change_summary='...')", "est_director_next(job_id, new_quote=true)"],
            "why": "a quote is voided because something about it should be different"})
        return False
    if bid is None:
        from estimator.agents import queue as agent_queue
        # Ask the Bid Writer for the scope and the Included / Not included lists first (2026-11-17, David: the quote
        # was made a second after approval, before the Bid Writer was asked, so it went out with neither list).
        try:
            got = {} if inputs.get("without_scope") else agent_queue.draft_now(conn, ctx, job["estimate_id"], job["id"],
                                                                             registry=reg)
        except Exception as exc:                  # the AI couldn't be reached: make the quote, and say so
            got = {}
            notes.append(f"The Bid Writer couldn't write the scope ({str(exc)[:160]}); the quote lists the lines only.")
        if got.get("waiting"):
            _wait(conn, ctx, job, "waiting_on_user", "user", {
                "stage": stage.id, "agent": stage.agent,
                "say": f"Approved. The Bid Writer is writing the scope and the Included / Not included lists for the quote: "
                       f"{got['waiting']}. Or make the quote without them (without_scope=true).",
                "tools": ["est_agent_next()", "est_director_next(job_id, without_scope=true)"],
                "why": "the quote should say what's included and what isn't before it goes to the customer"})
            return False
        draft = got.get("draft")
        scope = {k: draft.get(k) for k in ("scope_text", "inclusions", "exclusions")} if draft else {}
        made = bids.generate(conn, ctx, job["estimate_id"], customer=job["customer"], registry=reg,
                             **{k: v for k, v in scope.items() if v})
        notes.extend(made.get("warnings") or [])
        if draft:
            _tx(conn, lambda: agent_queue.mark_applied(conn, draft["task_id"]))
            notes.append("The scope on this quote was written by the Bid Writer agent: check it in the preview "
                         "before sending.")
        _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                            f"bid {made['number']} made", {"bid_id": made["id"]}))
        bid = bids._load(conn, ctx, made["id"])
    if bid["status"] != "draft":
        return True                                   # already sent
    if inputs.get("outcome") in ("won", "lost") and not inputs.get("send"):
        # The quote was handed over in person or by phone, not emailed (2026-11-15, Jamie): outcome=won before
        # sending was silently ignored. Follow-up records the answer (and convert=true makes the job).
        notes.append(f"Quote {bid['number']} wasn't emailed from here; recording the customer's answer as given.")
        return True
    to = (inputs.get("send_to") or job["customer"].get("email") or "").strip()
    if inputs.pop("send", False):
        if not to:
            notes.append("Not sent yet: I need the customer's email address (send_to or customer.email).")
        else:
            sent = bids.send(conn, ctx, bid["id"], to=to, confirm=True)
            notes.extend(sent.get("warnings") or [])
            _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                                f"sent {bid['number']} to {to}", {"bid_id": bid["id"], "to": to}))
            return True
    money = format_cents(bid["total_cents"])
    files = "PDF and HTML" if bid["pdf_path"] else "HTML"
    if to:
        say = (f"Quote {bid['number']} ({money}) is ready as {files}. Send it to {to}? (send=true, confirm=true once they say yes) "
               + AI_SEND_WARNING)
    else:
        say = (f"Quote {bid['number']} ({money}) is ready as {files}. What's the customer's email so I can send "
               "it? (customer={email: ...}, then send=true, confirm=true) " + AI_SEND_WARNING)
    # 2026-12-04 (David, UX review U7): what a person reads - the buttons, no file formats or tool arguments
    show = ((f"Quote {bid['number']} ({money}) is ready. Check the email, then press 📨 Send the quote." if to else
            f"Quote {bid['number']} ({money}) is ready. Enter the customer's email and press 📨 Send the quote. ") + AI_SEND_WARNING)
    _wait(conn, ctx, job, "waiting_on_user", "user", {
        "stage": stage.id, "agent": stage.agent, "say": say, "show": show,
        "bid_id": bid["id"], "bid_number": bid["number"],
        "pdf_path": bid["pdf_path"], "html_path": bid["html_path"], "send_to": to or None,
        "tools": ["est_director_next(job_id, send=true, confirm=true)", "bid_preview(bid_id)"],
        "why": "sending reaches the customer, so a person says when"})
    return False


def _follow_up(conn, ctx, job, reg, stage, notes, inputs, **_):
    bid = bids.latest_for_estimate(conn, ctx, job["estimate_id"])
    if bid is None:
        return True
    outcome = inputs.pop("outcome", None)
    convert = inputs.pop("convert", False)
    if outcome == "lost":
        bids.set_status(conn, ctx, bid["id"], "lost")
        _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done", "customer said no"))
        return True
    if outcome == "won" and bid["status"] not in ("won",):
        bids.set_status(conn, ctx, bid["id"], "won")
        bid = bids._load(conn, ctx, bid["id"])
    if bid["status"] == "won":
        if bid["job_id"]:
            # The job is made and this job is done - but more work after acceptance is a change order, not a
            # revision (2026-12-06): say so, so the agent offers it instead of going quiet.
            notes.append(f"Job {bid['job_id']} is made. If the customer wants more work, make a change order "
                         "(est_director_next(job_id, change_order=true, change_summary='what they want added') - "
                         "it asks first, then prices the extra work on its own).")
            return True
        if convert:
            done = bids.convert_to_job(conn, ctx, bid["id"], confirm=True, customer=job["customer"],
                                       service_date=inputs.get("service_date"), registry=reg)
            _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                                f"converted to job {done['job_id']}", done.get("created")))
            notes.append(f"Created in AI-Prowler: {', '.join(f'{k} {v}' for k, v in done['created'].items() if v)}.")
            notes.extend(done.get("warnings") or [])
            return True
        co = bid["snapshot"].get("change_order") or {}
        _wait(conn, ctx, job, "waiting_on_user", "user", {
            "stage": stage.id, "agent": stage.agent,
            "say": (f"The customer accepted change order {co.get('n')} ({bid['number']}, "
                    f"{format_cents(bid['total_cents'])}). Add it to job {co['job_id']} in AI-Prowler? (convert=true, "
                    "confirm=true once they say yes)") if co.get("job_id") else
                   (f"The customer accepted {bid['number']} ({format_cents(bid['total_cents'])}). Make it a job in "
                    "AI-Prowler? (convert=true, confirm=true once they say yes, optionally service_date=YYYY-MM-DD)") + " " + AI_CONVERT_WARNING,
            "tools": ["est_director_next(job_id, convert=true, confirm=true, service_date=...)"],
            "why": "creating customers, quotes and jobs needs a person's OK"})
        return False
    settings = get_settings(conn, ctx.company_id)
    sent_on = local_date_text(bid["sent_at"])
    follow = ""
    if sent_on:
        from datetime import date, timedelta
        follow = (date.fromisoformat(sent_on) + timedelta(days=settings["follow_up_days"])).isoformat()
    _wait(conn, ctx, job, "waiting_on_customer", "customer", {
        "stage": stage.id, "agent": stage.agent,
        "say": f"Quote {bid['number']} was sent to {bid['sent_to']} on {sent_on}. "
               + (f"Follow up on {follow} if there's no answer. " if follow else "")
               # 2026-12-01 (David): the customer's third answer - "change it / add more" - was missing, and the
               # outcome=won wording was for the AI, not the person reading the card
               + "When the customer answers: Customer said yes (then make it a job), Customer wants changes (add, remove "
                 "or change items - the quote reopens and each trade gets a Change link), or Customer said no.",
        "follow_up_on": follow or None, "bid_id": bid["id"],
        "tools": ["est_director_next(job_id, outcome='won', convert=true, confirm=true)", "est_director_next(job_id, outcome='lost')",
                  "est_director_next(job_id, revise=true, change_summary='what the customer wants changed')"]})
    return False


# ------------------------------------------------------------------ project lane (2026-11-12, David)
# Every project made on the Projects screen gets a Director job. The person builds the estimate on the screens
# (plans, Blueprint Review, trades, hand lines); the Director looks at where the project stands, says what to do next
# and why, and when the person says it's ready, runs the checks, the approval, the quote and the follow-up.

ADOPT_STATUSES = ("draft", "in_review", "approved", "sent")


def project_job_for(conn, ctx: RequestContext, estimate_id: int) -> dict | None:
    """The Director job that runs this estimate, if any (the newest one)."""
    row = conn.execute("SELECT id FROM director_jobs WHERE company_id = ? AND estimate_id = ? ORDER BY id DESC LIMIT 1",
                       (ctx.company_id, int(estimate_id))).fetchone()
    return jobstore.load_job(conn, ctx, int(row["id"])) if row else None


def adopt(conn, ctx: RequestContext, estimate_id: int, registry=None) -> dict | None:
    """Give a project its Director job (made once, then reused) and return the Director's next step for it.

    A revision made outside the Director moves the earlier revision's job onto the new estimate. Practice projects
    and estimates already won, lost, expired or archived get no new job (None)."""
    reg = _registry(registry)
    est = service.get_estimate(conn, ctx, int(estimate_id))
    job = project_job_for(conn, ctx, est["id"])
    if job is None and est.get("parent_estimate_id"):
        parent = est["parent_estimate_id"]
        seen = set()
        while parent and parent not in seen and job is None:
            seen.add(parent)
            job = project_job_for(conn, ctx, parent)
            if job is None:
                row = conn.execute("SELECT parent_estimate_id FROM estimates WHERE id = ?", (parent,)).fetchone()
                parent = row["parent_estimate_id"] if row else None
        if job is not None and job["state"] not in ("done", "cancelled"):
            old = job["estimate_id"]
            first = get_playbooks()[job["playbook_id"]].stages[0].id if job["playbook_id"] else job["stage"]
            job.update(estimate_id=est["id"], stage=first, state="active")
            _tx(conn, lambda: (jobstore.save_job(conn, ctx, job),
                               jobstore.log_step(conn, ctx, job["id"], "revise", "director", "done",
                                                 f"moved to revision {est.get('revision')} (estimate {est['id']})",
                                                 {"from": old, "to": est["id"]})))
        else:
            job = None
    if job is not None:
        if job["state"] in ("done", "cancelled"):
            return _result(conn, ctx, job, reg)
        return _run(conn, ctx, job["id"], reg)
    if est.get("practice") or est["status"] not in ADOPT_STATUSES:
        return None
    pb = playbook_for_lane("project")
    cust = bids.clean_customer({"address": est.get("address") or ""})
    if est.get("customer_id"):
        cust["customer_id"] = est["customer_id"]

    def make():
        jid = jobstore.create_job(conn, ctx, request_text=est["title"] or f"Project {est['id']}", estimate_id=est["id"],
                                  lane=pb.lane, module_id=None, playbook=pb, stage=pb.stages[0].id,
                                  due_date=est.get("due_date"), customer=cust)
        jobstore.log_step(conn, ctx, jid, "start", "director", "done",
                          f"Director job for project '{est['title']}'", {"estimate_id": est["id"]})
        service._log(conn, ctx, est["id"], "director_job_started", {"job_id": jid, "lane": pb.lane})
        return jid
    job_id = _tx(conn, make)
    return _run(conn, ctx, job_id, reg)


def _ai_plans_job(estimate_id: int) -> dict:
    """The project's "plans from a description" AI design job (estimator/design/runs.py), or {} - read from its file, so
    the Director can say when the AI is busy and when its plans are waiting to be looked at (2026-11-25)."""
    try:
        from estimator.design import runs
        return runs.load(int(estimate_id), runs.PLANS) or {}
    except Exception:  # noqa: BLE001 - no design, or one that can't be read: nothing to say about it
        return {}


def project_trades(job: dict) -> list[str]:
    """The trades a project is quoting (picked when it was made, or on the project page), in order."""
    ans = job.get("answers") or {}
    want = list(ans.get("_trades") or [])
    if not want and ans.get("_trade"):
        want = [ans["_trade"]]
    return want


def service_trades(conn, ctx: RequestContext, estimate_id: int) -> list[dict]:
    """The services of a service job, [{id, name}]; [] as soon as one trade in it is a construction trade, or none is picked yet.
    A service job has pictures instead of plans (2026-12-28, the owner: "for service jobs there should be no plan upload to confuse the user")."""
    from estimator.modules import get_registry
    reg = get_registry()
    ids = [r[0] for r in conn.execute("SELECT t.module_id FROM trade_sections t JOIN estimates e ON e.id = t.estimate_id WHERE e.id = ?"
                                      " AND e.company_id = ? AND t.module_id <> 'custom' ORDER BY t.sort_order, t.id", (int(estimate_id), ctx.company_id))]
    ids = list(dict.fromkeys([*planned_trades(conn, ctx, int(estimate_id)), *ids]))
    mods = [reg.modules.get(t) for t in ids]
    if not mods or any(m is None or m.category != "service" for m in mods):
        return []
    return [{"id": m.id, "name": m.name} for m in mods]


def work_on(conn, ctx: RequestContext, estimate_id: int, registry=None) -> list[dict]:
    """Every trade and service of a project, picked or priced: [{id, name, category, priced}]."""
    mods = _registry(registry).modules
    est = service.get_estimate(conn, ctx, int(estimate_id))
    priced = [s["module_id"] for s in est["sections"] if s["module_id"] != service.CUSTOM_MODULE]
    job = project_job_for(conn, ctx, est["id"])
    picked = project_trades(job) if job else []
    if job and job["lane"] != "project" and job["module_id"]:
        picked = [job["module_id"], *job["trades"], *picked]
    return [{"id": t, "name": mods[t].name, "category": mods[t].category, "priced": t in priced}
            for t in dict.fromkeys([*picked, *priced]) if t in mods]


def change_work(conn, ctx: RequestContext, estimate_id: int, ids, confirm: bool = False, registry=None) -> dict:
    """Add services or trades to a project, or take some off, from its Edit box (2026-12-29, the owner: "what if the business does pressure washing and
    window cleaning, we should allow multiple services/trades"). It asks first when a price goes with it, or when the estimate is approved or sent
    and has to be reopened. Whatever was added is priced next: the Director says so."""
    from estimator.estimating import reopen
    reg = _registry(registry)
    if ctx.role not in service.EDIT_ROLES:
        raise PermissionDenied("only the owner, a manager or a staff member can change what a project is made of", role=ctx.role)
    order = list(dict.fromkeys(str(t).strip() for t in ids if str(t).strip()))
    if not order:
        raise InvalidInput("a project needs at least one trade or service", field="trades")
    bad = [t for t in order if t not in reg.modules or t == service.CUSTOM_MODULE]
    if bad:
        raise InvalidInput(f"unknown trades: {bad}", field="trades")
    est = service.get_estimate(conn, ctx, int(estimate_id))
    have = {w["id"]: w for w in work_on(conn, ctx, est["id"], reg)}
    added, gone = [t for t in order if t not in have], [t for t in have if t not in order]
    if not added and not gone:
        return {**(adopt(conn, ctx, est["id"], registry=reg) or {}), "added": [], "removed": []}
    from estimator.agent_manager.configs import trades_off
    off = [reg.modules[t].name for t in added if t in trades_off(conn, ctx.company_id)]
    if off:                                                    # before anything is reopened or taken off
        raise InvalidInput(f"{', '.join(off)} is switched off - turn it on in AI-Prowler's \U0001f3d7 Estimator tab (Trades) first", field="trades")
    locked = est["status"] not in service.EDITABLE_STATUSES
    if locked and not reopen.can_reopen(conn, est):
        raise NotEditable(f"this project is {est['status']}; for more or different work make a change order", estimate_id=est["id"], status=est["status"])
    cents = {s["module_id"]: s["subtotal_cents"] for s in est["sections"]}
    off_price = [t for t in gone if t in cents]
    if (locked or off_price) and not confirm:
        said = ([f"Add {', '.join(reg.modules[t].name for t in added)}?"] if added else []) + (
            [f"Take off {', '.join(have[t]['name'] + (f' ({format_cents(cents[t])})' if t in cents else '') for t in gone)}?"] if gone else [])
        if locked:
            said.append(f"The estimate is {est['status']}, so it goes back to draft first: a quote that wasn't sent yet is voided, one that was sent is "
                        "replaced by an updated one, and you approve it again.")
        raise ConfirmationRequired(" ".join(said), estimate_id=est["id"], added=added, removed=gone, reopens=locked)
    if locked:
        names = [f"add {reg.modules[t].name}" for t in added] + [f"take off {have[t]['name']}" for t in gone]
        reopen.reopen(conn, ctx, est["id"], est["rev"], reason=", ".join(names)[:480], confirm=True)
    for t in off_price:
        service.remove_trade(conn, ctx, est["id"], t, service.get_estimate(conn, ctx, est["id"])["rev"])
    return {**set_project_trades(conn, ctx, est["id"], order, registry=reg), "added": added, "removed": gone}


def planned_trades(conn, ctx: RequestContext, estimate_id: int) -> list[str]:
    """The trades picked for this project (its Director job's list), or [] when it has none. Read-only - it never
    makes a job (2026-11-15: Blueprint Review uses it, so a picked trade can be measured before it is priced)."""
    try:
        job = project_job_for(conn, ctx, estimate_id)
    except EstimatorError:
        return []
    return project_trades(job) if job else []


def trade_choices(registry=None) -> list[dict]:
    """Every trade or service a project can quote, construction trades first (for the "which trades?" pickers)."""
    reg = _registry(registry)
    mods = [m for m in reg.list() if m.id != service.CUSTOM_MODULE]
    mods.sort(key=lambda m: (m.category != "construction", m.name.lower()))
    return [{"module_id": m.id, "name": m.name, "category": m.category} for m in mods]


def resolve_trades(words, registry=None) -> tuple[list[str], list[str]]:
    """Trade names as a person says them ("concrete and framing", "Drywall", "paint") -> module ids, plus the words
    that matched no trade. Each piece is tried as an id, then a trade name, then the trade keywords (2026-11-14)."""
    reg = _registry(registry)
    if isinstance(words, str):
        words = re.split(r",|;|\band\b|\bplus\b|&|\n", words)
    found, unknown = [], []
    by_name = {_norm(m.name): m.id for m in reg.list() if m.id != service.CUSTOM_MODULE}
    for w in words or []:
        w = str(w).strip()
        if not w:
            continue
        key = w.lower().replace(" ", "_")
        if key in reg.modules and key != service.CUSTOM_MODULE:
            found.append(key)
            continue
        if _norm(w) in by_name:
            found.append(by_name[_norm(w)])
            continue
        hits = [t for t in trades_mentioned(w, reg) if t != service.CUSTOM_MODULE]
        if hits:
            found.extend(hits)
        else:
            unknown.append(w)
    return list(dict.fromkeys(found)), unknown


def set_project_trades(conn, ctx: RequestContext, estimate_id: int, trades, registry=None) -> dict:
    """Say which trades a project quotes (2026-11-14, David: a new project asks which trades it needs - one project can
    quote several trades, all in the one quote). Replaces the list; trades already priced stay priced either way.
    The Director then asks for each trade still to price."""
    reg = _registry(registry)
    if ctx.role not in service.QUICK_ROLES:
        raise PermissionDenied(f"only {', '.join(service.QUICK_ROLES)} can choose a project's trades", role=ctx.role)
    if isinstance(trades, str):
        trades = [t.strip() for t in trades.split(",") if t.strip()]
    if not isinstance(trades, (list, tuple)):
        raise InvalidInput("trades is a list of trade ids, e.g. [\"concrete\", \"framing\"]", field="trades")
    order = list(dict.fromkeys(str(t).strip() for t in trades if str(t).strip()))
    bad = [t for t in order if t not in reg.modules or t == service.CUSTOM_MODULE]
    if bad:
        raise InvalidInput(f"unknown trades: {bad}", field="trades", available=[c["module_id"] for c in trade_choices(reg)])
    est = service.get_estimate(conn, ctx, int(estimate_id))
    adopt(conn, ctx, est["id"], registry=reg)            # makes the project's Director job if it hasn't one yet
    job = project_job_for(conn, ctx, est["id"])
    if job is None:
        raise NotEditable(f"project {est['id']} has no Director job ({est['status']})", estimate_id=est["id"])
    job = jobstore.load_job(conn, ctx, job["id"])
    # A trade switched off in AI-Prowler's 🏗 Estimator tab can't be added; one the project already has can stay.
    from estimator.agent_manager.configs import trades_off
    have = set(project_trades(job)) | {s["module_id"] for s in est["sections"]}
    refused = [t for t in order if t in trades_off(conn, ctx.company_id) and t not in have]
    if refused:
        raise InvalidInput(f"{', '.join(reg.modules[t].name for t in refused)} is switched off - turn it on in "
                           "AI-Prowler's 🏗 Estimator tab (Trades) first", field="trades", trades_off=refused)
    if job["lane"] in ("quick_quote", "standard_estimate") and est["status"] in service.EDITABLE_STATUSES and order != [job["module_id"]]:
        # A quick quote knows one service. With more, it's a project: a step for each one that has no price yet (2026-12-29). What's priced stays.
        pb = playbook_for_lane("project")
        job.update(lane=pb.lane, playbook_id=pb.id, playbook_version=pb.version, stage=pb.stages[0].id, state="active", module_id=None, trades={}, answers={})
    elif job["lane"] in ("quick_quote", "standard_estimate"):
        return _run(conn, ctx, job["id"], reg)
    job["answers"]["_trades"] = order
    if order:
        job["answers"]["_trade"] = order[0]
    else:
        job["answers"].pop("_trade", None)
    names = [reg.modules[t].name for t in order]
    _tx(conn, lambda: (jobstore.save_job(conn, ctx, job),
                       jobstore.log_step(conn, ctx, job["id"], "trades", "director", "done",
                                         "trades: " + (", ".join(names) or "none"), {"trades": order}),
                       service._log(conn, ctx, est["id"], "project_trades_set", {"job_id": job["id"], "trades": order})))
    return _run(conn, ctx, job["id"], reg)


def intake(conn, ctx: RequestContext, request: str, *, has_plans: bool | None = None, customer: dict | None = None,
           address: str | None = None, due_date: str | None = None, module_id: str | None = None,
           preview: bool = False, assembly_key: str | None = None, registry=None) -> dict:
    """The Dashboard's "Start a new quote or estimate": the Director asks what the job is, who it's for and whether
    there are plans, then starts the right job and says which page to go to next (2026-11-12, David).

    2026-12-05 (A3): the preview also lists the company's own assemblies that fit the request (assembly_offers);
    assembly_key = one of them starts a project and goes to its estimate with that assembly open.

    preview=true only reads the request (what kind of job, whether to ask about plans) and changes nothing.
    A service with no plans is a quick quote (the job page asks its questions); anything else is a project with
    its own Director job: with plans it goes to the project page to upload them, without plans to the quick
    estimate form for the trade."""
    reg = _registry(registry)
    text = (request or "").strip()
    if not text and not module_id:
        raise InvalidInput("tell me what the job is, e.g. \"pour a 30 x 70 ft shed slab\" or \"wash a driveway\"",
                           field="request")
    _refuse_off(conn, ctx, module_id, reg)
    tri = triage(text, reg, module_id=module_id or None, off=_off(conn, ctx))
    mod = reg.modules.get(tri.module_id) if tri.module_id else None
    kind = "service" if tri.lane == "quick_quote" else "trade" if mod is not None else "unknown"
    name = mod.name if mod else None
    if preview:
        if kind == "service":
            say = f"That sounds like a {name} quote. I'll ask a few questions and price it."
        elif kind == "trade":
            say = f"That sounds like {name} work. Do you have plans or drawings for it?"
        else:
            say = "Do you have plans or drawings for this job? If not, I'll help you pick the trades and type the measurements."
        offers = []
        if ctx.role in service.EDIT_ROLES:
            from estimator.estimating import company_assemblies as ca
            offers = ca.matching(conn, ctx, text)
        if offers:
            say += (f" You also have your own assembly for this: {offers[0]['name']}." if len(offers) == 1 else
                    " You also have your own assemblies that fit: " + ", ".join(a["name"] for a in offers) + ".")
        return {"ok": True, "kind": kind, "module_id": tri.module_id, "name": name, "ask_plans": kind != "service",
                "say": say, "candidates": tri.candidates if kind == "unknown" else [], "assembly_offers": offers}
    cust = bids.clean_customer(customer) if customer else {}
    asm = None
    if assembly_key:
        from estimator.estimating import company_assemblies as ca
        if ctx.role not in service.EDIT_ROLES:
            raise PermissionDenied(f"role '{ctx.role}' can't add company assemblies", role=ctx.role)
        asm = ca._row_out(ca._latest(conn, ctx, str(assembly_key)), with_spec=False)     # NotFound if it isn't there
    if kind == "service" and not has_plans and asm is None:
        out = start(conn, ctx, text, module_id=tri.module_id, address=address, due_date=due_date, customer=cust,
                    registry=reg)
        return {**out, "route": f"#/jobs/{out['job']['id']}",
                "say": f"Started a {name} quote. Answer the questions and I'll price it."}
    title = text.splitlines()[0][:80] if text else (cust.get("name") or name or "New project")
    if cust.get("name") and cust["name"].lower() not in title.lower():
        title = f"{cust['name']} – {title}"[:120]
    est = service.create_estimate(conn, ctx, title, address=address or cust.get("address") or None,
                                  due_date=due_date or None)
    out = adopt(conn, ctx, est["id"], registry=reg)
    job = jobstore.load_job(conn, ctx, out["job"]["id"])
    job["customer"].update(cust)
    job["request_text"] = text or title
    if mod is not None and mod.category == "construction" and asm is None:    # an assembly is the job's scope (A3)
        job["answers"]["_trade"] = mod.id
        # Every construction trade the request names, e.g. "framing and drywall" (2026-11-14).
        named = [t for t in trades_mentioned(text, reg) if t in reg.modules and reg.modules[t].category == "construction"]
        job["answers"]["_trades"] = list(dict.fromkeys([mod.id, *named]))
    _tx(conn, lambda: (jobstore.save_job(conn, ctx, job),
                       conn.execute("UPDATE director_jobs SET request_text = ? WHERE id = ?", (job["request_text"], job["id"])),
                       jobstore.log_step(conn, ctx, job["id"], "intake", "intake", "done",
                                         "plans: " + ("yes" if has_plans else "no") + (f", trade: {mod.id}" if mod else ""),
                                         {"has_plans": bool(has_plans), "module_id": tri.module_id})))
    out = _run(conn, ctx, job["id"], reg)
    if asm is not None:
        route = f"#/estimates/{est['id']}?assembly={asm['key']}"
        say = (f"Project created with your {asm['name']} assembly open: check its answers and press Price it… "
               "Upload plans from the project page if a measured answer should come from them.")
    elif has_plans:
        route = f"#/projects/{est['id']}"
        say = "Project created. Upload the plans here (PDF, DWG or DXF); I'll tell you each next step."
    elif mod is not None and mod.category == "construction" and mod.path in ("quick_estimate", "both"):
        route = f"#/quick/{est['id']}?module={mod.id}"
        say = f"Project created. Type the {name} measurements and I'll price them; then I'll tell you the next step."
    else:
        route = f"#/projects/{est['id']}"
        say = "Project created. Add the trades from the project page (⚡ Add a quick estimate); I'll tell you each next step."
    return {**out, "route": route, "say": say}


def _project_state(conn, ctx, job, est) -> dict:
    from estimator.api import jobs_board
    prog = jobs_board.progress(conn, ctx, [{**job, "estimate_id": est["id"]}]).get(job["id"], {})
    priced = [s for s in est["sections"] if s["module_id"] != service.CUSTOM_MODULE and s["lines"]]
    hand = [ln for s in est["sections"] if s["module_id"] == service.CUSTOM_MODULE for ln in s["lines"]]
    return {"plans": prog.get("plans") or {}, "symbols": prog.get("symbols") or {}, "takeoff": prog.get("takeoff") or {},
            "priced": priced, "hand_lines": hand, "total": (est["totals"] or {}).get("total_cents", 0)}


def _guide_build(conn, ctx, job, reg, stage, notes, inputs, **_):
    """Say what to do next on the project, and why. Moves on only when the person says the estimate is ready."""
    ready = inputs.pop("ready", False)
    skip_audit = inputs.pop("skip_audit", False)
    audit_blocked = False
    est = service.get_estimate(conn, ctx, job["estimate_id"])
    if est["status"] not in service.EDITABLE_STATUSES:
        return True                                   # approved (or further) on the Estimates screen already
    st = _project_state(conn, ctx, job, est)
    eid, total = est["id"], st["total"]
    # A change order is priced like any project, but the person pricing it has to know what it adds to
    # (2026-12-06, David: the Director must fully support the Change Order Flow): which accepted quote,
    # and what the job comes to with it.
    from estimator.estimating import change_orders as _change_orders
    co = _change_orders.quote_info(conn, ctx, est, total)
    plans, sym, tk = st["plans"], st["symbols"], st["takeoff"]
    have_plans = bool(plans.get("plan_sets"))
    trades = [s["module_id"] for s in st["priced"]]
    todo = []

    def item(key, done, text, why, link=None, choices=None):
        todo.append({"key": key, "done": bool(done), "text": text, "why": why, "link": link,
                     **({"choices": choices} if choices else {})})

    # Which trades the project quotes comes first (2026-11-14, David): one project can quote several trades.
    want = project_trades(job)
    name = lambda t: reg.modules[t].name if t in reg.modules else t.replace("_", " ")   # noqa: E731
    from estimator.estimating import work_words as _words
    item("trades", want or trades,
         (f"{_words.heading(want or trades, reg)} in this quote: " + ", ".join(name(t) for t in (want or trades)) if (want or trades) else
          "Pick the trades or services this project needs (one or more)"),
         "each one is measured and priced on its own, then they go out together in one quote",
         f"#/projects/{eid}?go=trades")
    # Service-only projects (car detailing, pool, ...) have no plans to add (2026-11-15, Jamie).
    services_only = bool(want) and all(t in reg.modules and reg.modules[t].category == "service" for t in want)
    # 2026-11-24 (David: "the director asked me ... to download plans or price the trade from typed measurements, when I
    # click that it takes me no where. We need all the steps from the director to be a link to take me to the next
    # page"): every step links to the place it's done - "?go=" jumps to that part of the project page.
    design_job = _ai_plans_job(eid)                       # a "plans from a description" AI design, if there is one
    sized = services_only and any(q.unit in ("sqft", "lf") for t in want for q in reg.modules[t].questions)      # not car detailing
    if sized and not have_plans and not trades:
        # 2026-12-28: a service job is measured on a satellite picture or a photo, or its sizes are typed; never from plans
        item("measure", False, "Show the job: highlight it on the \U0001f6f0 satellite map, paste a picture, or type the sizes",
             "the highlighted area is measured for you, and the price comes from it", f"#/quick/{eid}?module={want[0]}")
    if not (services_only and not have_plans):
        # 2026-11-29 (David: "I don't know where to go to just enter by measurements ... make buttons ... for all 3
        # options (Add plans, Use AI Design, Price trade from typed measurements). This should be for all trades"):
        # with no plans yet the step offers one button per way in, each going straight to its page.
        choices = None
        if not have_plans and not trades:
            unpriced = [t for t in want if t not in trades]
            choices = [{"label": "📄 Upload plans (PDF, DWG or DXF)", "link": f"#/projects/{eid}?go=plans"},
                       {"label": "✨ AI design: describe the job, AI draws the plans", "link": f"#/projects/{eid}?go=design"}]
            choices += ([{"label": f"⚡ Type the {name(t)} measurements", "link": f"#/quick/{eid}?module={t}"}
                         for t in unpriced] or
                        [{"label": "⚡ Type the measurements (quick estimate)", "link": f"#/quick/{eid}"}])
        item("plans", have_plans or trades,
             "Add the plans: upload them under Plans and documents (PDF, DWG or DXF)" if have_plans or trades else
             "Add the plans — or, with no plans, have ✨ AI design draw them or type the measurements: pick one below",
             "the quantities come from the plans; without plans, type the measurements into each trade",
             f"#/projects/{eid}?go=plans", choices)
        # 2026-11-24 (David: "If the user does not have plans I want the user to be able to use AI Design button so the
        # user can just describe the plans and have AI Design it for him"): the AI draws the plans from a description
        busy_or_ready = design_job.get("status") in ("working", "proposed")
        if not have_plans and not trades and not busy_or_ready:
            item("design", False, "No plans? ✨ Describe the job and AI design draws the plans (then every trade is"
                                  " measured from them)",
                 "a few sentences - sizes, materials, where things go - become a site plan, floor plan, foundation and"
                 " roof sheets you review and approve", f"#/projects/{eid}?go=design")
    # 2026-11-25 (David: "the user is not notified of a plan to look at ... it would be nice if there is an AI Busy"): the
    # Director says when the AI is drawing the plans, and when they're ready to look over and approve
    if design_job.get("status") == "working" and not str(design_job.get("step") or "").startswith("approving"):
        item("design_busy", False, "⏳ AI busy: ✨ AI design is drawing the plans - they open on the project page when"
                                   " they're ready",
             "it usually takes under a minute; nothing is priced until you approve the plans", f"#/projects/{eid}?go=design")
    elif design_job.get("status") == "proposed":
        item("design_review", False, f"✅ The AI's plans are ready (revision {design_job.get('rev') or 1}): look them over,"
                                     " change anything in plain words, then approve them",
             "approving makes them the project's plans: every trade they answer is measured and priced from them"
             " (or 🗑 Discard them)", f"#/projects/{eid}?go=design")
    # An uploaded plan set isn't read until someone starts it (📖 Read the plans on its page), so say that,
    # with a link straight to it; "wait" is only for a set that is actually being read (2026-11-15, David).
    if plans.get("uploaded"):
        unread = [r["id"] for r in conn.execute(
            "SELECT id FROM plan_sets WHERE company_id = ? AND estimate_id = ? AND status = 'uploaded' ORDER BY id",
            (ctx.company_id, eid))]
        from estimator.drawing_model.store import plan_set_number      # the project's own numbering (#1), not the id
        sets = ", ".join(f"#{plan_set_number(conn, ctx.company_id, eid, i)}" for i in unread) or "the uploaded plans"
        item("read", False, f"Read the plans: open plan set {sets} and click 📖 Read the plans",
             "uploaded plans aren't read until you start the reading, and the sheets have to be read before they can be measured",
             f"#/plan-sets/{unread[0]}" if unread else f"#/projects/{eid}?go=plans")
    if plans.get("processing"):
        item("reading", False, "Wait for the plans to be read (it runs in the background)",
             "the sheets have to be read before they can be measured", f"#/projects/{eid}?go=plans")
    if plans.get("failed"):
        item("failed", False, f"{plans['failed']} plan set(s) couldn't be read: open the project and upload them again",
             "a plan set that wasn't read can't be measured", f"#/projects/{eid}?go=plans")
    if plans.get("need_scale"):
        item("scale", False, f"Set the scale on {plans['need_scale']} sheet(s)",
             "a measurement on a sheet with no scale can't be turned into feet", f"#/projects/{eid}/plans")
    if sym.get("to_check"):
        item("symbols", False, f"Check {sym['to_check']} symbol(s) the plans reader wasn't sure of",
             "only symbols a person approved are counted", f"#/projects/{eid}/symbols")
    if have_plans or tk:
        # 2026-11-21 (David): measuring by hand is too much work - the Director sends people to AI Auto Measure/Count (and, for
        # Electrical, ⚡ Run wiring for the cable), then to approve what they found.
        waiting = tk.get("proposed", 0)
        wiring = "electrical" in (want or trades)
        runs = "🤖 AI Auto Measure/Count" + (" and ⚡ Run wiring" if wiring else "")
        # 2026-12-11 (David): a project quoting several trades measures each one on 📐 Estimate from the plans
        # (a card per trade: its sheets, measure, approve, price); one trade keeps going to Measure.
        multi = len(want or trades) > 1
        # 2026-12-23: a trade the AI can't measure yet (civil) isn't sent to a button that does nothing for it
        from estimator.api.autorun_api import STRATEGIES
        by_hand = bool(want or trades) and not any(t in STRATEGIES for t in (want or trades))
        item("measure", (tk.get("approved") and not waiting) or (trades and not tk),
             (f"Approve the {waiting} measurement(s) waiting (📐 Estimate from the plans, or Measure → Measurements)"
              if waiting and multi else
              f"Approve the {waiting} measurement(s) {'waiting' if by_hand else runs + ' found'} (Measure → Measurements: Approve all, or one by one)"
              if waiting else
              "Measure each trade from the plans: 📐 Estimate from the plans (a card per trade)" if multi and not tk.get("approved") else
              "Measure the plans: on Measure, use the 📏 Length and ⬠ Area tools" if by_hand and not tk.get("approved") else
              f"Measure the plans: on Measure, click {runs}" if not tk.get("approved") else
              f"Measurements approved ({tk['approved']})"),
             "AI Auto Measure/Count doesn't do this trade yet; only approved measurements are priced" if by_hand else
             ("AI Auto Measure/Count reads the plans and measures and counts everything for you"
              + (", and the wiring run routes the cable from the panel" if wiring else "")
              + "; only approved measurements are priced"), f"#/plan-estimate/{eid}" if multi else f"#/takeoffs/{eid}")
    # 2026-11-20 (David): the measurement audit is part of the estimating stage - a step the user can run any time
    # (its link opens Audit & clean up on the Measure screen) and the last check before the estimate moves on.
    audit = {"count": 0}
    if have_plans or tk:
        from estimator.takeoff import audit as _audit
        audit = _audit.price_problems(conn, ctx, eid)
        item("audit", not audit["count"],
             (f"🧹 Audit & clean up: {audit['summary']}" if audit["count"] else
              "🧹 Measurements audited: nothing priced twice or out of step with the drawing"),
             "a count priced twice, or one the drawing disagrees with, prices the job wrong",
             f"#/takeoffs/{eid}?audit=1")
    # Priced trades that don't match their approved measurements (new counts approved, new plans measured): one click
    # on the estimate brings them in line (🔄 Update from the plans, 2026-11-20/21).
    behind = []
    if tk.get("approved"):
        from estimator.api.estimate_api import plan_changes
        behind = [t["name"] for t in plan_changes(conn, ctx, est, reg)]
    if trades:
        item("price", not behind,
             ("Update the prices from the approved measurements: on the estimate, click 🔄 Update from the plans ("
              + ", ".join(behind) + ")") if behind else f"{_words.heading(trades, reg)} priced: " + ", ".join(name(t) for t in trades),
             ("the approved measurements changed since the trades were priced" if behind else
              "nothing is priced yet, so there's no total to check"), f"#/estimates/{eid}")
    elif tk.get("approved"):
        item("price", False, "Price the trades from the approved measurements: on the estimate, click 🔄 Update from "
                             "the plans", "nothing is priced yet, so there's no total to check",
             f"#/estimates/{eid}")
    elif not want:
        item("price", False, "Price the trades: type the measurements (⚡ Add a quick estimate)",
             "nothing is priced yet, so there's no total to check", f"#/quick/{eid}")
    # One to-do per picked trade that isn't priced yet, each with its own link.
    still = [t for t in want if t not in trades]
    for t in still:
        # 2026-12-11 (David: "we need buttons ... to run estimates using the plans, not just quick estimates using
        # manually entered numbers"): with plans, the link opens the trade on 📐 Estimate from the plans - its sheets,
        # measure, approve and price buttons in order - not the quick estimate.
        item("price_" + t, False,
             (f"Price {name(t)} from the plans: 📐 pick its sheets, measure, approve, price") if have_plans else
             f"Price {name(t)}: type the measurements (⚡ quick estimate)",
             f"{name(t)} is in this quote but has no price yet",
             f"#/plan-estimate/{eid}?module={t}" if have_plans else f"#/quick/{eid}?module={t}")
    # 2026-12-01 (David: "I reopened the estimate to make changes but the director did not show me links to get back
    # to type in changes"): a reopened estimate lists, for each priced trade, a link straight to its answers (the
    # windows list, the counts ...) - like the start of the project did - and one for the hand-added lines. They are
    # things you may do, not things you must, so they never become the next step and never hold the estimate back.
    from estimator.estimating import reopen as _reopen
    since = _reopen.changes_since_approval(conn, ctx, eid, registry=reg)
    if since:
        for t in trades:
            item("change_" + t, False,
                 f"Change {name(t)}: open its answers to add, remove or change items, then click Price it again",
                 f"you reopened the estimate to make changes - {name(t)}'s answers are where they're made",
                 f"#/estimates/{eid}?edit={t}")
        item("change_lines", False, "Change a line by hand: on the estimate, Edit… or Delete… a line, or add one",
             "lines added by hand (and from the inspection review) are changed one by one", f"#/estimates/{eid}")
    cust = job.get("customer") or {}
    has_customer = bool(cust.get("name") or cust.get("email") or cust.get("customer_id"))
    item("customer", has_customer,
         ("Customer: " + (cust.get("name") or cust.get("email") or cust.get("customer_id")) if has_customer else
          "Add the customer's name and email"),
         "the quote is made out to the customer and sent to their email", f"#/projects/{eid}?go=customer")

    if ready:
        if total <= 0:
            notes.append("Not ready yet: nothing on the estimate is priced.")
        elif still:
            notes.append("Not ready yet: " + ", ".join(name(t) for t in still) + " still to price (or take "
                         + ("it" if len(still) == 1 else "them") + " off this project's trades).")
        elif audit["count"] and not skip_audit:
            # The last check before the estimate moves on (2026-11-20, David): stop on what makes the price wrong.
            audit_blocked = True
            notes.append(f"Not ready yet: the measurement audit found {audit['summary']}. Open 🧹 Audit & clean up and "
                         "apply the fixes (one click), or choose Move on anyway.")
        else:
            left = [t["text"] for t in todo if not t["done"] and t["key"] in ("read", "reading", "scale", "symbols", "measure")]
            if left:
                notes.append("Moving on with things still open on the plans: " + "; ".join(left) + ".")
            if audit["count"]:
                notes.append(f"Moving on without fixing what the audit found: {audit['summary']}.")
            _tx(conn, lambda: jobstore.log_step(conn, ctx, job["id"], stage.id, stage.agent, "done",
                                                f"estimate ready at {format_cents(total)}",
                                                {"total_cents": total, "trades": trades,
                                                 "hand_lines": len(st["hand_lines"]),
                                                 **({"audit_skipped": audit["summary"]} if audit["count"] else {})}))
            return True

    # 2026-12-23 (David: the link "took me to upload files ... and it did not light the button"): how each open step is done and the button
    # it's done with. The page lights that button, and Lexi says the same words.
    from estimator.director.page_guide import how_to
    for t in todo:
        if not t["done"]:
            t["how"], t["target"] = how_to(t["key"], t["text"], want or trades)
    first = next((t for t in todo if not t["done"] and t["key"] != "customer"
                  and not t["key"].startswith("change_")), None)
    choices = None
    if first is not None:
        say, why = first["text"] + ".", first["why"]
        choices = first.get("choices")                 # shown as buttons right under the next step
    else:
        say = (f"The estimate is {format_cents(total)}" + (f" across {_words.count(trades, reg)}" if trades else "")
               + (f" plus {len(st['hand_lines'])} line(s) added by hand" if st["hand_lines"] else "")
               + ". Look it over; when it's complete, tell me it's ready and I'll check it, get it approved and write "
                 "the quote.")
        why = "I check and approve only when you say the estimate is complete, so a half-built price never goes out"
        if not has_customer:
            say += " Add the customer's name and email too: the quote is sent to them."
        if since:
            say = ("Reopened for changes. " + since["summary"] + ". To change the work, use the Change links below - "
                   "each opens a trade's answers on the estimate. " + say)
    if co:
        # The job total only means something once the extra work has a price.
        say = (f"Change order {co['n']} for job {co['job_id']}: {co['summary']}. It adds to accepted quote "
               f"{co['of_number']} ({format_cents(co['of_total_cents'])})"
               + (f"; with this the job comes to {format_cents(co['job_total_cents'])}" if total > 0 else "")
               + ". " + say)
    _wait(conn, ctx, job, "waiting_on_user", "user", {
        "stage": stage.id, "agent": stage.agent, "say": say, "why": why, "todo": todo, "estimate_id": eid,
        **({"change_order": co} if co else {}),
        **({"choices": choices} if choices else {}),
        **({"next_key": first["key"]} if first is not None else {}),
        "total_cents": total, "ready_ok": total > 0 and not still, "needs_customer": not has_customer,
        "kinds": _words.kinds([*want, *trades], reg), "trades_wanted": want, "trades_priced": trades, "pick_trades": not (want or trades),
        # the measurement audit: what makes the price wrong, and whether it just stopped the estimate moving on
        "audit": {"problems": audit["count"], "summary": audit.get("summary", ""), "link": f"#/takeoffs/{eid}?audit=1",
                  "can_run": bool(have_plans or tk)},
        "audit_blocked": audit_blocked,
        "tools": ["est_director_next(job_id, ready=true)", "est_director_next(job_id, customer={name, email})",
                  "est_project_status(estimate_id)"]})
    return False


_HANDLERS = {
    "guide_build": lambda *a, **k: _guide_build(*a, **k),
    "collect_answers": _collect_answers,
    "price_quick": _price_quick,
    "approve": _approve,
    "write_bid": lambda *a, **k: _write_bid(*a, **k),
    "follow_up": lambda *a, **k: _follow_up(*a, **k),
    "collect_job": _collect_answers,
    "price": _price_quick,
    "review": lambda *a, **k: _review(*a, **k),
    "collect_trades": _collect_trades,
    "read_plans": _read_plans,
    "run_takeoff": _run_takeoff,
}


def _newer_version(conn, ctx, estimate_id: int) -> dict | None:
    """The latest revision made from this estimate, if any (follows v2 -> v3 -> ...)."""
    newest, eid = None, estimate_id
    for _ in range(50):
        row = conn.execute("SELECT id, revision, status FROM estimates WHERE parent_estimate_id = ? AND company_id = ?",
                           (eid, ctx.company_id)).fetchone()
        if row is None:
            break
        newest, eid = dict(row), row["id"]
    return newest


def _result(conn, ctx, job, reg) -> dict:
    est = service.get_estimate(conn, ctx, job["estimate_id"]) if job["estimate_id"] else None
    next_step = job["next_step"]
    newer = _newer_version(conn, ctx, est["id"]) if est else None
    if newer and job["state"] in ("done", "cancelled"):
        # 2026-12-02 (David: the old version said "This job is finished" while the Dashboard said it needed
        # attention): say where the work went
        next_step = dict(next_step or {}, stage="done", newer_estimate_id=newer["id"],
                         say=f"This is an older version: v{newer['revision']} replaced it (project #{newer['id']}, "
                             f"now {newer['status']}). Open that one to see where it stands; this one is kept "
                             "for reference.")
    return {
        "ok": True,
        "job": {k: job[k] for k in ("id", "rev", "lane", "module_id", "playbook_id", "stage", "state", "waiting_on",
                                    "estimate_id", "answers", "trades", "open_questions", "assigned_to",
                                    "request_text")},
        "next_step": next_step,
        "estimate": {"id": est["id"], "rev": est["rev"], "status": est["status"],
                     "total_cents": (est["totals"] or {}).get("total_cents", 0)} if est else None,
        "assembly_offers": _assembly_offers(conn, ctx, job, est),
        **_new_sizes(conn, ctx, job, est, reg),
    }


def _new_sizes(conn, ctx, job, est, reg) -> dict:
    """What's highlighted on the pictures isn't what the price says: every answer of the Director carries it, so nobody sends the old price."""
    if not est or job["state"] in ("done", "cancelled"):
        return {}
    from estimator.estimating import picture_prices
    found = picture_prices.pending(conn, ctx, est, reg)
    return {"pictures_changed": found} if found else {}


def _assembly_offers(conn, ctx, job, est) -> list[dict]:
    """2026-12-05 (A3): the company's own assemblies that fit the request, while the job's estimate can still change -
    the job page offers them ("🧩 Your AC pad assembly fits this job") before or beside the trade's questions."""
    if not est or job["state"] in ("done", "cancelled") or est["status"] not in service.EDITABLE_STATUSES \
            or ctx.role not in service.EDIT_ROLES or not (job.get("request_text") or "").strip():
        return []
    from estimator.estimating import company_assemblies as ca
    used = {(json.loads(r["calc_json"] or "{}").get("company_assembly") or {}).get("key") for r in conn.execute(
        "SELECT li.calc_json FROM line_items li JOIN trade_sections ts ON ts.id = li.trade_section_id"
        " WHERE ts.estimate_id = ? AND ts.module_id = ?", (est["id"], service.CUSTOM_MODULE))}
    return [dict(a, route=f"#/estimates/{est['id']}?assembly={a['key']}", added=a["key"] in used)
            for a in ca.matching(conn, ctx, job["request_text"])]
