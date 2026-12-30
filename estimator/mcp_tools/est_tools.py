"""Estimator MCP tools.

Thin wrappers over estimator.estimating: each opens estimator.db, calls the
service layer with the caller's RequestContext and returns a JSON string.
Errors come back as {"ok": false, "error": <code>, "message": ...} so the AI
can explain them and retry (for example re-read after stale_revision).

Money is integer cents. Every change needs the estimate's current `rev`
(from est_get_estimate or the previous change), so two chats or agents can't
silently overwrite each other.

To expose these tools in AI-Prowler, ai_prowler_mcp.py calls register(mcp)
once after the FastMCP server is created.
"""
from __future__ import annotations

import functools
import json
from contextlib import closing

from estimator.context import RequestContext, personal_context
from estimator.database import open_database
from estimator.errors import EstimatorError, InvalidInput, PermissionDenied
from estimator.bids import service as bids
from estimator.director import briefing as director_briefing
from estimator.director import engine as director
from estimator.director import overrides as director_overrides
from estimator.director import settings as director_settings
from estimator.director import watch as director_watch
from estimator.estimating import assemblies, bom, change_orders, inspection_review, quick, scenarios, service, setup, tax_review, validate
from estimator import agent_manager
from estimator.runner import runner
from estimator.agents import queue as agent_queue
from estimator.agents import roles as agent_roles
from estimator.modules import get_registry
from estimator.pricing import price_book
from estimator.pricing import importer as price_import
from estimator.learning import history
from estimator import data_move, exports, practice, team
from estimator.drawing_model import engine as plan_engine
from estimator.drawing_model import store as plans
from estimator.takeoff import measurements as takeoffs
from estimator.takeoff import reviews
from estimator.takeoff import from_plans as plan_takeoffs
from estimator.takeoff import auto_calibrate
from estimator.takeoff import takeoff_import as takeoff_importer
from estimator.drawing_model import crops, revisions, server_jobs

# Server mode will replace this with the API key / signed-in user's context.
_context_provider = personal_context


def set_context_provider(fn) -> None:
    global _context_provider
    _context_provider = fn


def _ctx() -> RequestContext:
    return _context_provider()


def context_for(caller):
    """A context provider for a company server (2026-12-27; before, everybody's chat worked here as the owner).
    caller() is the AI-Prowler user behind this call, {} when there's a caller nobody knows, or None when it is the server itself."""
    def provide() -> RequestContext:
        who = caller()
        if who is None:
            return personal_context()
        from estimator.api.prowler_link import estimator_role
        role = estimator_role(who)
        if not role or not who.get("id"):
            raise PermissionDenied("you don't have access to the Estimator; ask the owner", role=str(who.get("role") or ""))
        return RequestContext(company_id=str(who.get("company_id") or personal_context().company_id), user_id=str(who["id"]), role=role, mode="server")
    return provide


# Field crew look at estimates and plans, without costs or margins, and change nothing: what the app's own pages show them (api/nav.py).
FIELD_TOOLS = frozenset({
    "est_list_estimates", "est_get_estimate", "est_project_status", "est_jobs_board", "est_job_status", "est_list_change_orders",
    "est_get_change_order", "est_list_modules", "how_to_estimate", "plan_status", "plan_get_sheets", "plan_get_viewports", "plan_get_schedules",
    "plan_get_legends", "symbol_detections_list"})


def _for_caller(fn):
    """The tool as the person calling may use it."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        try:
            role = _ctx().role
            if role == "field" and fn.__name__ not in FIELD_TOOLS:
                raise PermissionDenied("field crew can look at estimates and plans, but not use this; ask the office", role=role)
        except EstimatorError as exc:
            return json.dumps(exc.as_dict(), default=str)
        out = fn(*args, **kwargs)
        if role != "field":
            return out
        from estimator.api import router
        try:
            return json.dumps(router._no_paths(router.redact(json.loads(out), False)), default=str)
        except (TypeError, ValueError):
            return json.dumps({"ok": False, "error": "not_available", "message": "this can't be shown to field crew"})
    return run


def _run(fn, *args, **kwargs) -> str:
    try:
        with closing(open_database()) as conn:
            result = fn(conn, *args, **kwargs)
    except EstimatorError as exc:
        return json.dumps(exc.as_dict(), default=str)
    except Exception as exc:  # never crash the MCP server; report it
        return json.dumps({"ok": False, "error": "internal_error", "message": f"{type(exc).__name__}: {exc}"})
    return json.dumps(result, default=str)


def _obj(value, name: str) -> dict:
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip() else {}
        except json.JSONDecodeError:
            raise InvalidInput(f"{name} must be a JSON object") from None
    if not isinstance(value, dict):
        raise InvalidInput(f"{name} must be an object")
    return value


def est_list_modules(category: str = "") -> str:
    """List the Estimator's trade and service modules (id, name, category, quick-estimate or measuring from plans).

    category: optional filter, "service" or "construction". Trades the company switched off (AI-Prowler's 🏗 Estimator
    tab → Trades) aren't listed: the company doesn't quote them; they're named under switched_off.
    """
    from estimator.agent_manager.configs import trades_off
    reg = get_registry()

    def go(c):
        off = trades_off(c, _ctx().company_id)
        mods = [m.summary() for m in reg.list() if (not category or m.category == category) and m.id not in off]
        return {"ok": True, "count": len(mods), "modules": mods, "switched_off": sorted(off), "load_errors": reg.errors}
    return _run(go)


def est_create_estimate(title: str = "", customer_id: str = "", address: str = "", due_date: str = "") -> str:
    """Create a new draft estimate (a project). Returns the estimate with its id and rev (needed for later changes),
    and director_job_id: every project gets a Director job that says what to do next, through to sending the quote."""
    def go(c):
        ctx = _ctx()
        est = service.create_estimate(c, ctx, title, customer_id=customer_id or None, address=address or None,
                                      due_date=due_date or None)
        job = director.adopt(c, ctx, est["id"])
        return {**est, "director_job_id": job["job"]["id"] if job else None,
                "director_next_step": job["next_step"] if job else None}
    return _run(go)


def est_get_estimate(estimate_id: int) -> str:
    """Get an estimate: status, rev, trade sections, line items with full price breakdown, and totals (cents)."""
    return _run(lambda c: service.get_estimate(c, _ctx(), int(estimate_id)))


def est_list_estimates(status: str = "", limit: int = 50) -> str:
    """List estimates, newest first. status: optional filter (draft, in_review, approved, sent, won, lost…)."""
    return _run(lambda c: service.list_estimates(c, _ctx(), status or None, limit))


def est_add_line_item(estimate_id: int, rev: int, kind: str, description: str, quantity: str, unit: str,
                      unit_cost_cents: int | None = None, price_key: str = "", waste_pct: str = "0") -> str:
    """Add a hand-entered line item to an estimate's custom section.

    kind: material, labor, equipment, sub or other. quantity and waste_pct are numbers as text
    ("12.5", "0.10" = 10%). Give unit_cost_cents (integer cents) or a price_key from the price book.
    rev: the estimate's current rev.
    """
    return _run(lambda c: service.add_line_item(
        c, _ctx(), int(estimate_id), rev, kind=kind, description=description, quantity=quantity, unit=unit,
        unit_cost_cents=unit_cost_cents, price_key=price_key or None, waste_pct=waste_pct))


def est_update_line_item(estimate_id: int, rev: int, line_id: int, quantity: str = "", unit_cost_cents: int | str = "",
                         waste_pct: str = "", description: str = "", reason: str = "", revert: bool = False,
                         remove: bool = False, confirm: bool = False) -> str:
    """Change one line on an estimate (quantity, unit_cost_cents, waste_pct as a fraction, description), put a changed
    line back the way it was (revert=true), or take a line off (remove=true). A change to a line the trade's pricing
    made is an override: give the reason; it's kept with who changed it and when, and shows on the line. Re-applying
    the trade keeps cost, waste and description overrides, not quantity ones. Asks first (confirm=true).
    rev: the estimate's current rev."""
    return _run(lambda c: assemblies.update_line_item(
        c, _ctx(), int(estimate_id), rev, int(line_id), quantity=quantity or None,
        unit_cost_cents=unit_cost_cents if unit_cost_cents not in ("", None) else None, waste_pct=waste_pct or None,
        description=description or None, reason=reason or None, revert=bool(revert), remove=bool(remove),
        confirm=bool(confirm)))


def est_get_assemblies(module_id: str) -> str:
    """A trade's assembly: its inputs (which ones a measurement can fill), the lines it makes (formula, waste, price
    key), its good/better/best options, and whether the plans can answer it. Read only."""
    try:
        return json.dumps(assemblies.get_assemblies(module_id), default=str)
    except EstimatorError as exc:
        return json.dumps(exc.as_dict(), default=str)


def est_apply_assembly(estimate_id: int, rev: int, module_id: str, params: dict | str = "", option: str = "",
                       use_measurements: bool = True, measurement_ids: list | str = "", keep_overrides: bool = True,
                       confirm: bool = False) -> str:
    """Price a trade on an estimate from its approved measurements plus parameters: each quantity comes from the
    trade's approved measurements (or the measurement_ids you pick), params are the other answers (e.g.
    {"material": "tile"}), option picks a good/better/best choice. Answers the trade already has are kept, then
    defaults. Proposed measurements are never priced. Replaces the trade's lines and records what was used; hand
    changes to cost, waste and description carry over (keep_overrides). Asks first, showing every answer and where it
    came from. rev: the estimate's current rev."""
    return _run(lambda c: assemblies.apply_assembly(
        c, _ctx(), int(estimate_id), rev, module_id, params=_opt_obj(params, "params"), option=option or None,
        use_measurements=bool(use_measurements),
        measurement_ids=_ids(measurement_ids, "measurement_ids") if measurement_ids not in ("", None) else None,
        keep_overrides=bool(keep_overrides), confirm=bool(confirm)))


def est_add_trade(estimate_id: int, rev: int, module_id: str) -> str:
    """Add a trade section to an estimate (est_list_modules lists the trades; 'custom' is for hand lines). It starts
    empty: price it with est_quick_answer, est_apply_assembly or the Runner. rev: the estimate's current rev."""
    return _run(lambda c: service.add_trade(c, _ctx(), int(estimate_id), (module_id or "").strip().lower(), rev))


def est_remove_trade(estimate_id: int, rev: int, module_id: str, confirm: bool = False) -> str:
    """Take a trade off an estimate: its lines and saved options go; its measurements stay with the plans. Asks first
    (confirm=true). rev: the estimate's current rev."""
    def go(c):
        est = service._load_row(c, _ctx(), int(estimate_id))
        mid = (module_id or "").strip().lower()
        sid = service._section_id(c, _ctx(), est["id"], mid, create=False)
        if sid is None:
            raise InvalidInput(f"estimate {est['id']} has no '{mid}' trade", module_id=mid)
        lines, total = c.execute("SELECT COUNT(*), COALESCE(SUM(total_cents), 0) FROM line_items WHERE"
                                 " trade_section_id = ?", (sid,)).fetchone()
        if not confirm:
            from estimator.errors import ConfirmationRequired
            from estimator.core.units.money import format_cents
            raise ConfirmationRequired(f"Take {mid} off estimate {est['id']} ({lines} line(s), {format_cents(total)})?"
                                       " Call again with confirm=true.", lines=lines, total_cents=total)
        return service.remove_trade(c, _ctx(), est["id"], mid, rev)
    return _run(go)


def est_calculate(estimate_id: int, rev: int) -> str:
    """Re-run the pricing stack for an estimate (after prices or markups changed). Returns the new totals."""
    return _run(lambda c: service.calculate(c, _ctx(), int(estimate_id), rev))


def est_quick_questions(module_id: str) -> str:
    """Get the questions to ask for a quick estimate (e.g. pressure_washing, house_cleaning).

    Ask the customer or user these, then call est_quick_answer with the answers.
    """
    try:
        return json.dumps(quick.questions(module_id), default=str)
    except EstimatorError as exc:
        return json.dumps(exc.as_dict(), default=str)


def est_quick_answer(estimate_id: int, module_id: str, answers: dict | str, rev: int) -> str:
    """Price a quick estimate from answers (question id -> answer) and put the lines on the estimate.

    Booleans as true/false, choices by their value (e.g. "heavy"), numbers as numbers. A "list" question takes rows,
    one object per item with its columns, e.g. windows_doors "openings": [{"location": "Kitchen", "width": 36,
    "height": 48, "qty": 2, "style": "casement", "glass": "impact", "frame": "aluminum"}] (sizes in inches; each row
    becomes its own priced line). Answering again replaces that module's lines. Watch "warnings": sample prices are
    placeholders.
    """
    def go(c):
        return quick.answer(c, _ctx(), int(estimate_id), module_id, _obj(answers, "answers"), rev)
    return _run(go)


def _opt_obj(value, name: str) -> dict | None:
    if value is None or value == "":
        return None
    return _obj(value, name)


# ---------------------------------------------------------------- Estimating Director

def _list(value, name: str) -> list | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        v = value.strip()
        if v.startswith("["):
            try:
                value = json.loads(v)
            except ValueError:
                raise InvalidInput(f"{name} must be a list", field=name) from None
        else:
            value = [x.strip() for x in v.split(",") if x.strip()]
    if not isinstance(value, list):
        raise InvalidInput(f"{name} must be a list", field=name)
    return value


def est_director_start(request: str, customer_id: str = "", address: str = "", module_id: str = "",
                       has_plans: bool = False, answers: dict | str | None = None, due_date: str = "",
                       customer: dict | str | None = None) -> str:
    """START HERE for any new estimate or quote. The Estimating Director takes a plain-language request
    ("customer wants their driveway pressure washed", "bid the roof on the Smith house", "pour a 400 sq ft patio"),
    picks the lane (quick quote for services; standard estimate for one construction trade from measurements;
    full measure from plans with has_plans=true, where the Estimate Runner makes one measuring task per trade), creates the
    estimate and job, and returns next_step:
    what to ask, what to say and which tool to call next. Pass any answers you already have.
    customer: optional {name, email, phone, address, city, state, zip} — needed later to send the quote.
    Follow next_step.say and call est_director_next with what the user supplies.
    """
    def go(c):
        return director.start(c, _ctx(), request, customer_id=customer_id or None, address=address or None,
                              module_id=module_id or None, has_plans=bool(has_plans),
                              answers=_opt_obj(answers, "answers"), due_date=due_date or None,
                              customer=_opt_obj(customer, "customer"))
    return _run(go)


def est_director_next(job_id: int, answers: dict | str | None = None, module_id: str = "", approve: bool = False,
                      confirm_sample_prices: bool = False, rev: int | None = None,
                      customer: dict | str | None = None, send: bool = False, send_to: str = "",
                      outcome: str = "", convert: bool = False, service_date: str = "",
                      revise: bool = False, change_summary: str = "", change_order: bool = False,
                      reprice: bool = False,
                      reviewed: bool = False, scenarios: bool = False, choose_scenario: str = "",
                      scenario_module: str = "", checklist_done: bool = False,
                      trades: list | str | None = None, confirm: bool = False, ready: bool = False,
                      without_scope: bool = False, skip_audit: bool = False, new_quote: bool = False,
                      quote_pictures: str = "") -> str:
    """Continue a Director job with what it asked for:
    (ready=true runs the measurement audit first; if counts are priced twice or out of step with the drawing it stops
    and says so - send skip_audit=true with ready=true only when the user chose to move on anyway.)
    answers / module_id; approve=true at the approval checkpoint (only when the user clearly said yes;
    confirm_sample_prices=true only if they knowingly accept sample prices); customer={name, email, ...};
    send=true (optionally send_to) to email the quote; outcome='won' or 'lost' when the customer answers;
    convert=true (optional service_date YYYY-MM-DD) to make a won quote an AI-Prowler job. send and convert ask
    first: without confirm=true nothing happens and you get needs_confirmation with the question — ask the user,
    and call again with confirm=true only once they say yes. approve=true, send=true and confirm=true can go
    together for a one-tap quote after the user said yes to sending it.
    revise=true (with change_summary) when the customer wants changes to an approved or sent quote: makes a new
    version and goes back to the questions. change_order=true (with change_summary) when the customer wants
    more work after accepting a quote: makes a change order on the won estimate and hands over its own Director
    job; the accepted quote stays as signed. reprice=true re-prices a not-yet-approved quote after price changes.
    reviewed=true when the owner, a manager or a staff member has checked a standard estimate over the review limit (can go with
    approve=true). scenarios=true prices good/better/best options (they go on the bid); choose_scenario=<id> switches
    the quote to that option (scenario_module when several trades have options). checklist_done=true when the
    person confirms the company's approval checklist. trades=["framing", "drywall", ...] says which trades are in a
    measure-from-plans job (full_takeoff lane). ready=true on a project job (project lane: every project gets one) when the
    person says the estimate they built on the screens is complete: the Director then checks, approves and quotes it.
    without_scope=true makes the quote without waiting for the Bid Writer's scope and Included / Not included lists
    (only when the user says so). new_quote=true makes a new quote at the same price after one was voided. quote_pictures="all", "none" or picture
    numbers: which of the job's pictures the customer sees in the quote (not sent yet); it can go with approve=true. If the answer has
    pictures_changed, tell the user the highlighted sizes differ from the priced ones before anything is sent. Returns the next step.
    """
    def go(c):
        if quote_pictures.strip():
            from estimator.director import jobs as jobstore
            bids.set_quote_pictures(c, _ctx(), jobstore.load_job(c, _ctx(), int(job_id))["estimate_id"], quote_pictures)
        return director.next_step(c, _ctx(), int(job_id), answers=_opt_obj(answers, "answers"),
                                  module_id=module_id or None, approve=bool(approve),
                                  confirm_sample_prices=bool(confirm_sample_prices), rev=rev,
                                  customer=_opt_obj(customer, "customer"), send=bool(send),
                                  send_to=send_to or None, outcome=outcome or None, convert=bool(convert),
                                  service_date=service_date or None, revise=bool(revise),
                                  change_summary=change_summary or None, change_order=bool(change_order),
                                  reprice=bool(reprice),
                                  reviewed=bool(reviewed), scenarios=bool(scenarios),
                                  choose_scenario=choose_scenario or None, scenario_module=scenario_module or None,
                                  checklist_done=bool(checklist_done), trades=_list(trades, "trades"),
                                  confirm=bool(confirm), ready=bool(ready), without_scope=bool(without_scope),
                                  skip_audit=bool(skip_audit), new_quote=bool(new_quote))
    return _run(go)


def est_director_change_lane(job_id: int, lane: str, module_id: str = "", reason: str = "") -> str:
    """Move a Director job to another lane, keeping its estimate, answers and customer: quick_quote (one-tap
    service quote) or standard_estimate (measurements plus a second check by job size). Use it when a quick quote
    turns out bigger than expected, or to pick the trade module for a standard job (module_id)."""
    return _run(lambda c: director.change_lane(c, _ctx(), int(job_id), lane, module_id=module_id or None,
                                               reason=reason or None))


def est_director_add_trade(job_id: int, module_id: str, answers: dict | str | None = None,
                           remove: bool = False) -> str:
    """Add another service or trade to a Director job so it's priced, approved and bid together (e.g. pressure washing
    plus window cleaning, or roofing plus flooring). Call again to change its answers; remove=true takes it off.
    Adding a construction trade to a quick quote makes it a standard estimate (with a second check)."""
    return _run(lambda c: director.add_trade(c, _ctx(), int(job_id), module_id, _opt_obj(answers, "answers"),
                                             remove=bool(remove)))


def _find_project(conn, ctx, project) -> dict:
    """A project by its number (estimate id) or by part of its name; the newest one when none is given."""
    listing = service.list_estimates(conn, ctx, limit=500)["estimates"]
    text = str(project if project is not None else "").strip().lstrip("#")
    if text.isdigit():
        return service.get_estimate(conn, ctx, int(text))
    live = [e for e in listing if not e.get("practice")]
    if not text:
        if not live:
            raise InvalidInput("there are no projects yet; make one first (est_create_estimate)")
        return service.get_estimate(conn, ctx, live[0]["id"])
    low = text.lower()
    exact = [e for e in live if (e.get("title") or "").lower() == low]
    hits = exact or [e for e in live if low in (e.get("title") or "").lower()]
    if len(hits) == 1:
        return service.get_estimate(conn, ctx, hits[0]["id"])
    if not hits:
        raise InvalidInput(f"no project called '{text}'", field="project",
                           recent=[{"id": e["id"], "title": e["title"]} for e in live[:10]])
    raise InvalidInput(f"more than one project matches '{text}'; say which (by number)", field="project",
                       matches=[{"id": e["id"], "title": e["title"]} for e in hits[:10]])


def est_project_trades(project: str = "", trades: str | list | None = None, action: str = "set") -> str:
    """Tell the Estimator which trades a project quotes, in plain words: "concrete and framing", "add drywall",
    "take painting off". One project can quote several trades; each is priced on its own and they go out together in
    one quote, and the Director asks for each trade still to price.

    project: the project's number or part of its name (blank = the newest project).
    trades:  trade names as the user says them ("concrete, framing", "Drywall", "paint") or ids. Leave it out to see
             the project's trades and every trade you can pick.
    action:  set (the trades are exactly these), add (keep the others too) or remove (take these off)."""
    def go(c):
        ctx = _ctx()
        est = _find_project(c, ctx, project)
        job = director.project_job_for(c, ctx, est["id"])
        current = director.project_trades(job) if job else []
        reg = get_registry()
        name = lambda t: reg.modules[t].name if t in reg.modules else t      # noqa: E731
        if trades in (None, "", []):
            return {"ok": True, "estimate_id": est["id"], "title": est["title"],
                    "trades": [{"module_id": t, "name": name(t)} for t in current],
                    "choices": director.trade_choices(reg),
                    "how": "call again with trades=\"concrete and framing\" (action=set, add or remove)"}
        mode = (action or "set").strip().lower()
        if mode not in ("set", "add", "remove"):
            raise InvalidInput("action is set, add or remove", field="action")
        ids, unknown = director.resolve_trades(trades if isinstance(trades, (list, tuple)) else str(trades), reg)
        if unknown:
            raise InvalidInput(f"no trade called {', '.join(repr(u) for u in unknown)}", field="trades",
                               choices=[f"{ch['name']} ({ch['module_id']})" for ch in director.trade_choices(reg)])
        new = (ids if mode == "set" else list(dict.fromkeys([*current, *ids])) if mode == "add"
               else [t for t in current if t not in ids])
        if not new:
            raise InvalidInput("a project needs at least one trade; set the trades it quotes instead of removing them all",
                               field="trades")
        out = director.set_project_trades(c, ctx, est["id"], new, registry=reg)
        out["project"] = {"estimate_id": est["id"], "title": est["title"]}
        out["trades_now"] = [name(t) for t in new]
        return out
    return _run(go)


def est_director_book_site_visit(job_id: int, date: str, start_time: str = "", end_time: str = "", notes: str = "",
                                 customer: dict | str | None = None, confirm: bool = False) -> str:
    """Book a site visit to measure, as a scheduled job in AI-Prowler (date YYYY-MM-DD, times HH:MM). Only works when
    the owner turned on calendar_booking_enabled (off by default). Without confirm=true it returns
    needs_confirmation: ask the user, then call again."""
    return _run(lambda c: director.book_site_visit(c, _ctx(), int(job_id), date, start_time=start_time or None,
                                                   end_time=end_time or None, notes=notes or None,
                                                   customer=_opt_obj(customer, "customer"), confirm=bool(confirm)))


def est_scenarios(estimate_id: int, module_id: str = "", options: list | str | None = None) -> str:
    """Price good/better/best options for a trade on the estimate (roofing, flooring, concrete, window cleaning and
    pressure washing have built-in ones), or your own: options=[{id, label, answers}, ...] (2 to 4). Shows each
    option's total job price; changes nothing on the estimate. The options are shown on the next bid."""
    def go(c):
        opts = options
        if isinstance(opts, str):
            opts = json.loads(opts) if opts.strip() else None
        return scenarios.price_options(c, _ctx(), int(estimate_id), module_id or None, opts)
    return _run(go)


def est_choose_scenario(estimate_id: int, option_id: str, rev: int, module_id: str = "") -> str:
    """Switch an estimate to one of its priced options (re-prices that trade). The estimate must not be approved yet."""
    return _run(lambda c: scenarios.choose_option(c, _ctx(), int(estimate_id), option_id, rev, module_id or None))


def est_inspection_review(estimate_id: int, zip_code: str = "", module_id: str = "") -> str:
    """Run the Inspector agent's code review on an estimate: checks each construction trade's answers and lines
    against that trade's code checklist for the job's zip code and returns the checklists (what passes, what's
    flagged, what's missing, and items to add). module_id reviews one trade only; without it, every construction
    trade on the estimate with a checklist is reviewed. The Inspector role must be on (an API provider); the zip
    defaults to the one in the estimate's address. Always give the user its ai_warning."""
    return _run(lambda c: {**inspection_review.run_review(c, _ctx(), int(estimate_id), zip_code or None, module_id or None), "ai_warning": inspection_review.CAUTION})


def est_compliance_review(estimate_id: int, zip_code: str = "", module_id: str = "", property_type: str = "unknown",
                          flood_zone: str = "") -> str:
    """License & permit review of an estimate (2026-12-09): for each trade, whether the company may do this work at
    the job's address (licenses needed and held, by state, county and city - works in every state) and whether a
    permit is needed or exempt, with why and the source. Uses the shared compliance rules (the same ones the CRM's
    bid screen uses); places with no rules researched yet show unknown. property_type: single_family, residential,
    commercial or unknown. flood_zone: "yes", "no" or "" (unknown). zip_code defaults to the estimate's address.
    No AI cost and no change to the estimate; the result is kept for est_validate (a missing license blocks approval),
    each trade lists suggested permit_lines, and places not researched yet go on the License Research list. Always give
    the user its ai_warning."""
    from estimator.estimating import compliance_review
    flood = {"yes": True, "true": True, "no": False, "false": False}.get(str(flood_zone or "").strip().lower())
    return _run(lambda c: {**compliance_review.run_review(c, _ctx(), int(estimate_id), zip_code or None,
                                                          module_id or None, property_type or "unknown", flood), "ai_warning": compliance_review.CAUTION})


def est_compliance_action(estimate_id: int, action: str, module_id: str = "", name: str = "", license_number: str = "",
                          license_category: str = "", note: str = "", rev: int = 0) -> str:
    """Act on the License & permit review (2026-12-09):
    - action="subcontract" + module_id + name + license_number (+ license_category): the trade is done by a licensed
      subcontractor - a missing license for it no longer blocks approval once the review checks the sub's license.
      action="clear_subcontract" + module_id takes that back.
    - action="add_permit_lines" (+ module_id): add the permit lines the latest review suggested (the user accepting
      them; never added twice; a $0 fee is flagged to fill in).
    - action="override" + module_id + note: the owner or a manager lets a missing license through, with the reason.
      action="clear_override" + module_id takes it back.
    rev: the estimate's rev (optional, guards against another change made meanwhile)."""
    from estimator.estimating import compliance_review as cr
    act = (action or "").strip().lower()
    r = int(rev) if rev else None
    if act in ("subcontract", "clear_subcontract"):
        return _run(lambda c: cr.subcontract(c, _ctx(), int(estimate_id), module_id, name=name,
                                             license_number=license_number, license_category=license_category,
                                             clear=act == "clear_subcontract", rev=r))
    if act == "add_permit_lines":
        return _run(lambda c: cr.add_permit_lines(c, _ctx(), int(estimate_id), module_id or None, rev=r))
    if act in ("override", "clear_override"):
        return _run(lambda c: cr.override(c, _ctx(), int(estimate_id), module_id, note=note,
                                          clear=act == "clear_override"))
    return json.dumps({"ok": False, "error": "action must be subcontract, clear_subcontract, add_permit_lines, "
                                              "override or clear_override"})


def est_tax_review(estimate_id: int, zip_code: str = "", building_type: str = "", owner_type: str = "") -> str:
    """Run the Tax collection review on an estimate: checks the tax collected on each trade against the
    sales-tax rules for the job's zip code and returns, per trade, whether the tax is right, what should be collected,
    and what mismatches - with the building type (residential or nonresidential) it assumed and why. building_type
    sets it ("residential" / "nonresidential"); without it the review says which it assumes from the address. The
    rules are looked up for the job's zip in any state (AI credits, then kept until January 1st). owner_type "exempt" (a public school, city or
    church) or "private" sets whether materials can be bought tax free. The
    Tax Collection role must be on (an API provider); the zip defaults to the one in the estimate's address. Read-only:
    it never changes tax settings or line prices. Always give the user its ai_warning."""
    from estimator.estimating import tax_guide
    return _run(lambda c: {**tax_review.run_review(c, _ctx(), int(estimate_id), zip_code or None,
                                                  building_type or None, owner_type or "unknown"), "ai_warning": tax_guide.CAUTION})


async def est_spec_check(estimate_id: int, action: str = "status", spec: str = "", older: str = "", addenda: str = "",
                         answer: str = "", item: int = 0, rev: int = 0, price_key: str = "", quantity: str = "", unit_cost: str = "",
                         part: int = 1, picture: int = 0, yes: bool = False, check_id: int = 0):
    """Check an estimate against its job's spec: what a new spec revision or an addendum changes, and what that does to the
    estimate's price. "A new spec came out, how does it change my estimate?", "Did addendum 2 change my price?", "Does my
    quote cover what the spec asks for?". Personal installs only.

    - action="compare" + spec (the newest spec) (+ older: the revision the estimate was made from) (+ addenda, separated by
      ";"): full file paths, or ids from status. Compares wording, tables and pictures and checks each addendum. With no older
      and no addenda, the estimate is checked against the spec itself. Two different documents are refused. An addendum
      bound INTO the spec is found and checked by itself: don't give it again. With a third revision, older is the one the
      ESTIMATE follows ("plan" in status), which isn't always the one before.
    - action="status": the documents, the latest check and its result (call again while state is "working").
    - action="match" (+ part): the changes and the estimate for YOU to match, with the rules. No API cost. Look at changed
      pictures with action="picture" + picture. L refs are the user's learnings: use them. Then action="submit" + answer (the one JSON object). The app prices it; never
      state money yourself. Prefer this in a chat.
    - action="run": the Inspector agent does the matching instead (API key and budget).
    - action="apply" + item + rev (+ price_key and quantity, or unit_cost in dollars, when it needs a price): puts one
      suggestion on the estimate. ONLY after the user agreed to that item.
    - action="learn" + yes: after giving the results, ASK the user whether AI-Prowler should remember these spec changes.

    Tell the user, in this order: the summary of what changed; addendum instructions that are wrong or not carried out; what
    changes on the estimate and by how much; what must still be found out; what wasn't checked. For an approved, sent or won
    estimate say it needs reopening, a new version or a change order first."""
    import asyncio

    from estimator.estimating import spec_check as sc
    act = (action or "status").strip().lower()
    eid, cid = int(estimate_id), int(check_id) or None

    def doc(c, x, role):
        x = str(x or "").strip().strip('"')
        import re as _re
        return x if not x or _re.fullmatch(r"[sb]\d+", x) else sc.add_document(c, _ctx(), eid, x, role)["id"]

    def go(c):
        ctx = _ctx()
        if act == "compare":
            out = sc.start(c, ctx, eid, doc(c, spec, "spec"), doc(c, older, "spec"),
                           [doc(c, a, "addendum") for a in addenda.split(";") if a.strip()], wait=60)
        elif act == "match":
            return sc.for_chat(c, ctx, eid, cid, part)
        elif act == "submit":
            out = sc.submit(c, ctx, eid, answer, cid)
        elif act == "run":
            out = sc.run_impact(c, ctx, eid, cid)
        elif act == "apply":
            chk = cid or (sc.view(c, ctx, eid) or {}).get("id") or 0
            cents = int(round(float(str(unit_cost).replace("$", "").replace(",", "")) * 100)) if str(unit_cost).strip() else None
            return sc.apply_item(c, ctx, eid, chk, int(item), int(rev), price_key=price_key or None, quantity=quantity or None,
                                 unit_cost_cents=cents)
        elif act == "learn":
            return sc.learn(c, ctx, eid, cid or (sc.view(c, ctx, eid) or {}).get("id") or 0, bool(yes))
        elif act == "status":
            out = sc.view(c, ctx, eid, cid, wait=45)
            docs = [{k: d[k] for k in ("id", "name", "role", "from")} for d in sc.documents(c, ctx, eid)]
            return {"ok": True, "documents": docs, "plan": sc.plan(c, ctx, eid), "check": out}
        else:
            raise InvalidInput("action is compare, status, match, submit, run, apply, picture or learn")
        return {"ok": True, "check": out}

    if act == "picture":
        def look(c):
            return {"ok": True, "file": str(sc.picture_file(c, _ctx(), eid, cid, int(picture)))}
        got = json.loads(await asyncio.to_thread(_run, look))
        if not got.get("ok"):
            return json.dumps(got)
        from mcp.server.fastmcp import Image
        return [f"Picture {picture}: old on the left, new on the right, differences boxed in red.", Image(path=got["file"])]
    return await asyncio.to_thread(_run, go)


def est_bom(estimate_id: int) -> str:
    """The bill of materials for an estimate: per construction trade, the material lines aggregated by price
    book item, with the quantity to order (waste included), the supplier, and which items are already ordered.
    Service trades have no materials list."""
    def go(c):
        ctx = _ctx()
        return {"ok": True, "estimate_id": int(estimate_id),
                "bom": bom.bom_for_estimate(c, ctx.company_id, int(estimate_id))}
    return _run(go)


def est_playbook_update(playbook_id: str, changes: dict | str, reset: bool = False) -> str:
    """Change how a Director lane works for this company (owner only; confirm with the user first):
    review_required_over_cents (standard_estimate), quick_send_limit_cents (quick_quote), and checklist, things to
    confirm before approval: {"*": ["..."], "roofing": ["Site photo taken"]}. A value of null removes it; reset=true
    clears all changes."""
    return _run(lambda c: director_overrides.update_overrides(c, _ctx(), playbook_id, _obj(changes, "changes"),
                                                              reset=bool(reset)))


def est_validate(estimate_id: int) -> str:
    """Reviewer QA checks on an estimate: errors that block approval, warnings to look at (sample prices, unit
    costs far from normal, margin under 10%, $0 lines) and reminders (minimum charge, trade notes such as
    hot-weather pours). Changes nothing."""
    return _run(lambda c: validate.validate(c, _ctx(), int(estimate_id)))


def est_job_status(job_id: int) -> str:
    """Where a Director job stands: lane, stage, who it's waiting on, open questions, total, steps so far."""
    return _run(lambda c: director.status(c, _ctx(), int(job_id)))


def est_jobs_board(mine: bool = False, include_done: bool = False) -> str:
    """All open Director jobs grouped by lane and stage. mine=true for jobs assigned to the current user."""
    return _run(lambda c: director.board(c, _ctx(), mine=bool(mine), include_done=bool(include_done)))


def est_director_settings_get() -> str:
    """Director settings: quick-send (one-tap) limit in cents (default 10000 = $100), review limit for standard
    estimates (review_required_over_cents, default 50000 = $500; 0 = review everything), the watcher
    (watcher_enabled, watch_interval_minutes 15, auto_expire_bids, due_soon_days 2, briefing_email), calendar site-visit booking
    (default off), customer-facing intake (off), follow-up days, review reminder days, daily briefing."""
    return _run(lambda c: {"ok": True, "settings": director_settings.get_settings(c, _ctx().company_id)})


def est_director_settings_update(changes: dict | str) -> str:
    """Change Director settings (owner only), e.g. {"quick_send_limit_cents": 25000, "calendar_booking_enabled": true}.
    Confirm with the user before changing anything."""
    return _run(lambda c: director_settings.update_settings(c, _ctx(), _obj(changes, "changes")))


def est_playbook_list() -> str:
    """The Director's playbooks: the steps of each lane, which agent does each, the approval checkpoints, and this
    company's changes (limits, approval checklist)."""
    return _run(lambda c: {"ok": True, "playbooks": director_overrides.list_with_overrides(c, _ctx().company_id)})


# ---------------------------------------------------------------- Setup wizard

def est_setup_status() -> str:
    """Setup wizard progress: each step's status, the next step, and whether sample prices are still in use."""
    return _run(lambda c: setup.setup_status(c, _ctx()))


def est_setup_step(step: str, data: dict | str | None = None, status: str = "done") -> str:
    """Save one setup step (owner only). Steps: company_profile {name, address, phone, license_no},
    services {modules: [...]}, tax {tax_pct, taxable_kinds, tax_base}, labor_rates {prices: {key: "dollars"}},
    markups {overhead_pct, profit_pct, labor_burden_pct, minimum_charge}, price_book_review {prices: {key: "dollars"},
    keep_samples}, bid_template, ai_check, sample_quote. Percentages are fractions ("0.10" = 10%).
    status: done or skipped. Confirm money changes with the user first."""
    return _run(lambda c: setup.setup_step(c, _ctx(), step, _opt_obj(data, "data"), status))


# ---------------------------------------------------------------- Bids

def bid_generate(estimate_id: int, customer: dict | str | None = None, scope_text: str = "", inclusions: str = "",
                 exclusions: str = "", terms: str = "", valid_days: int = 0, price_detail: str = "",
                 pictures: str = "") -> str:
    """Make a bid (HTML, plus PDF when Edge/Chrome is available) from an APPROVED estimate. Freezes the prices.
    Doesn't send anything. Customers see line prices and the total, never costs or margins. price_detail: "lines"
    (every line priced) or "trade_totals" (one price per trade, scope listed); the default is the bid template's.
    pictures: the job's pictures to show the customer: "all", "none" or their numbers; left out, the ones ticked before."""
    return _run(lambda c: bids.generate(c, _ctx(), int(estimate_id), customer=_opt_obj(customer, "customer"),
                                        scope_text=scope_text or None, inclusions=inclusions or None,
                                        exclusions=exclusions or None, terms=terms or None,
                                        valid_days=int(valid_days) or None, price_detail=price_detail or None,
                                         pictures_of_job=pictures.strip() or None))


def bid_preview(bid_id: int) -> str:
    """A bid's text version, lines, totals and file paths, to show the user before sending."""
    return _run(lambda c: bids.preview(c, _ctx(), int(bid_id)))


def bid_send(bid_id: int, to: str = "", confirm: bool = False, message: str = "") -> str:
    """Email a bid to the customer through AI-Prowler's email (PDF attached when allowed, quote in the body).
    Without confirm=true it returns needs_confirmation with what would be sent: ask the user, then call again."""
    return _run(lambda c: bids.send(c, _ctx(), int(bid_id), to=to or None, confirm=bool(confirm),
                                    message=message or None))


def bid_set_status(bid_id: int, status: str) -> str:
    """Mark a bid viewed, won, lost, expired or void. The estimate's status follows. Won does not make a job: ask the
    user if they want one in the Jobs app, then bid_convert_to_job."""
    def go(c):
        out = bids.set_status(c, _ctx(), int(bid_id), status)
        if out.get("status") == "won" and not out.get("job_id"):
            out["say"] = (f"Quote {out['number']} is marked won, but it isn't in the Jobs app yet. Ask the user: do you want to "
                          "create a job for it? If yes: who is the customer and what's the service date, then bid_convert_to_job.")
        return out
    return _run(go)


def bid_convert_to_job(bid_id: int, confirm: bool = False, customer: dict | str | None = None,
                       service_date: str = "") -> str:
    """Turn a won (or accepted) bid into AI-Prowler records: a customer (if new), an Approved quote and a job.
    Without confirm=true it returns needs_confirmation: ask the user first."""
    return _run(lambda c: bids.convert_to_job(c, _ctx(), int(bid_id), confirm=bool(confirm),
                                              customer=_opt_obj(customer, "customer"),
                                              service_date=service_date or None))


def bid_list(status: str = "", estimate_id: int = 0) -> str:
    """List bids, newest first; filter by status (draft, sent, viewed, won, lost, expired, void) or estimate."""
    return _run(lambda c: bids.list_bids(c, _ctx(), status or None, int(estimate_id) or None))


def est_followups_due(mine: bool = False) -> str:
    """Quotes that need a follow-up today (sent and past the follow-up days), quotes about to expire, and jobs that
    haven't moved in a while. mine=true for the current user's jobs only."""
    return _run(lambda c: director_briefing.followups_due(c, _ctx(), mine=bool(mine)))


def est_director_inbox(unread_only: bool = True, mark_read: bool = False, limit: int = 50) -> str:
    """What the Director noticed on its own: follow-ups due, quotes expiring or expired, jobs waiting on a second check
    or approval too long, jobs that haven't moved, jobs near or past their due date, and the daily briefing.
    mark_read=true marks the ones shown as read."""
    return _run(lambda c: director_watch.inbox(c, _ctx(), bool(unread_only), bool(mark_read), int(limit)))


def est_director_watch_now() -> str:
    """Run the Director's check right now (it also runs on its own every watch_interval_minutes while AI-Prowler is
    open). Never sends anything to customers; may mark overdue quotes expired (setting auto_expire_bids)."""
    return _run(lambda c: director_watch.tick(c, _ctx()))


def est_director_watch_status() -> str:
    """Is the Director checking jobs on its own: on/off, how often, the last run and what it found, the briefing
    time and channel, unread notices."""
    return _run(lambda c: director_watch.status(c, _ctx()))


def est_director_briefing(mine: bool = False) -> str:
    """Today's Estimator briefing: quotes sent, won and lost, approvals waiting, quotes ready to send, follow-ups
    due, quotes expiring, jobs out with customers. Show the 'text' to the user."""
    return _run(lambda c: director_briefing.briefing(c, _ctx(), mine=bool(mine)))


# ---------------------------------------------------------------- Price book and revisions

def pricebook_get(module_id: str = "", samples_only: bool = False) -> str:
    """The company's prices (cost per unit, in cents), marked "yours" or "sample", with the supplier each came from.
    Filter by module_id (e.g. pressure_washing) or samples_only=true to see which prices still need setting.
    Estimates price only from this price book. To shop around when the user asks: read the prices here, look the
    items up at the user's suppliers (or ones they name), then save what they pick with pricebook_update."""
    return _run(lambda c: price_book.list_prices(c, _ctx().company_id, module_id or None, bool(samples_only)))


def pricebook_update(prices: dict | str, confirm: bool = False, effective_date: str = "", supplier: str = "",
                     source: str = "") -> str:
    """Set your own costs: {"price_key": "dollars"}, e.g. {"pw_driveway_sqft": "0.18", "hc_labor_hr": "45"}.
    After shopping, record where each price came from: {"hv_hp_goodman_5t": {"cost": "6064.80", "supplier":
    "Ferguson", "source": "https://... or quote #123"}}; supplier/source given to the call apply to every price
    that doesn't name its own. Prices are the company's cost from its suppliers; the user picks which supplier.
    Without confirm=true it returns needs_confirmation listing old -> new: show the user, then call again.
    Bids already made keep their prices; use est_director_next(reprice=true) to re-price an open quote."""
    return _run(lambda c: price_book.update_prices(c, _ctx(), _obj(prices, "prices"), confirm=bool(confirm),
                                                   effective_date=effective_date or None,
                                                   supplier=supplier or None, source=source or None))


def pricebook_import(file_path: str = "", csv_text: str = "", mapping: dict | str | None = None, sheet: str = "",
                     effective_date: str = "", add_new: bool = False, confirm: bool = False) -> str:
    """Import a supplier's price list into the price book: file_path (a .csv or .xlsx on this PC) or csv_text
    (pasted CSV). Columns are found by name (item code / price key, unit price / cost, description, unit, kind,
    supplier) or by mapping, e.g. {"cost": "Net Price", "description": "Item"}. Rows update existing prices by key or
    description; add_new=true adds unmatched rows as new prices (they need a unit). Rows with a different unit are
    skipped, never converted. Without confirm=true it returns needs_confirmation with the changes: show the user."""
    return _run(lambda c: price_import.import_prices(
        c, _ctx(), file_path=file_path or None, csv_text=csv_text or None,
        mapping=_obj(mapping, "mapping") if mapping else None, sheet=sheet or None,
        effective_date=effective_date or None, add_new=bool(add_new), confirm=bool(confirm)))


def est_record_actuals(estimate_id: int, actuals: list | str, replace: bool = False, note: str = "") -> str:
    """After a sold job is done, record what it really cost (dollars). Items: {"line_id": 12, "cost": "480", "quantity":
    "1900", "hours": "6"} for one line, {"price_key": "...", "cost": "..."}, {"kind": "labor", "cost": "2200", "hours":
    "40"} for all of one kind, or {"total": "9800"} for the whole job. replace=true clears earlier records. The estimate
    itself never changes; est_compare_history uses these to show where prices run high or low."""
    def go(c):
        items = json.loads(actuals) if isinstance(actuals, str) and actuals.strip() else actuals
        if isinstance(items, dict):
            items = [items]
        return history.record_actuals(c, _ctx(), int(estimate_id), items, replace=bool(replace), note=note)
    return _run(go)


def est_compare_history(estimate_id: int = 0, price_key: str = "", module_id: str = "") -> str:
    """Compare unit costs with past estimates and with what jobs really cost (from est_record_actuals). With
    estimate_id: each line against your usual unit cost and real job costs, flagging lines 25% off. With price_key: that
    price's history. Neither: every price with job costs, biggest gaps first, plus suggested pricebook_update calls when
    two or more jobs show your price is 10% or more off. Changes nothing."""
    return _run(lambda c: history.compare_history(c, _ctx(), int(estimate_id) or None, price_key or None,
                                                  module_id or None))


def est_export(estimate_id: int = 0, status: str = "", format: str = "csv", kind: str = "estimate",  # noqa: A002
               summary: str = "", include_waiting: bool = False) -> str:
    """Export to a file in the Estimator's exports folder. kind="estimate" (CSV or Excel, format="xlsx"): with
    estimate_id its line items and totals; without, a list of estimates (optionally one status, e.g. "won").
    kind="takeoff" (format pdf, html, xlsx or csv; estimate_id needed): the takeoff report - a scope summary, then per
    trade and sheet every approved measurement (quantity, slope and true quantity, source, approver, date) with a picture
    of the sheet area it covers. summary is the scope paragraph printed at the top: leave it out and the report drafts
    one from the approved totals and returns it as "summary" - write a better one from that and the measurements, show
    it to the person, then export again with it. include_waiting adds the not-yet-approved ones, marked.
    Returns the file path for send_file or get_file_download_url."""
    if (kind or "estimate").lower() == "takeoff":
        from estimator.takeoff import takeoff_report
        if not int(estimate_id or 0):
            return json.dumps({"ok": False, "error": "invalid_input", "message": "a takeoff report needs estimate_id"})
        return _run(lambda c: takeoff_report.export(c, _ctx(), int(estimate_id), format, summary=summary or None,
                                                    include_waiting=bool(include_waiting)))
    return _run(lambda c: exports.export(c, _ctx(), int(estimate_id) or None, status or None, format))


def est_assign(user_id: str, estimate_id: int = 0, job_id: int = 0, note: str = "") -> str:
    """Assign an estimate (and its Director job) to a person by their sign-in name, e.g. "maria"; they get a notice in
    their inbox. user_id="" clears the assignment. Owner, manager or staff."""
    return _run(lambda c: team.assign(c, _ctx(), user_id, estimate_id=int(estimate_id) or None,
                                      job_id=int(job_id) or None, note=note))


def est_my_work(user_id: str = "") -> str:
    """Open estimates and Director jobs assigned to me (or, for the owner or office, to user_id), with new notices.
    Practice jobs come back separately under "practice", labelled, and never count as real work."""
    return _run(lambda c: team.my_work(c, _ctx(), user_id or None))


def est_sample_project(action: str = "create", confirm: bool = False) -> str:
    """The practice project: action="create" makes "Practice: Garcia house" (a roof and a house wash, priced from your
    price book) to try things on; action="delete" removes it and anything made from it (needs confirm=true). Practice
    estimates stay out of your history comparisons; in "my work" they are listed apart, labelled practice."""
    return _run(lambda c: practice.run(c, _ctx(), action, bool(confirm)))


def est_data_export(include_practice: bool = False) -> str:
    """Pack all of this company's Estimator data (estimates, quotes and their PDFs, prices, settings, Director jobs,
    job costs) into one .zip in the exports folder, to move to AI-Prowler Server or another PC. Owner only."""
    return _run(lambda c: data_move.export_data(c, _ctx(), bool(include_practice)))


def est_data_import(file_path: str, confirm: bool = False) -> str:
    """Load a .zip made by est_data_export into this company. Every estimate gets a new number here; quote numbers stay.
    A company that already has estimates keeps its own settings and prices. Without confirm=true it shows what would
    come in. Owner only."""
    return _run(lambda c: data_move.import_data(c, _ctx(), file_path, bool(confirm)))


def est_create_revision(estimate_id: int, change_summary: str) -> str:
    """Make a new editable version (v2, v3…) of an approved, sent, lost or expired estimate. The original stays
    unchanged and its open bids are voided."""
    return _run(lambda c: service.create_revision(c, _ctx(), int(estimate_id), change_summary))


def est_create_change_order(estimate_id: int, change_summary: str, confirm: bool = False) -> str:
    """Make a change order on an accepted (won) estimate: a new estimate just for the extra or changed work,
    priced, approved and quoted on its own; when the customer accepts it, the existing job's amount goes up
    by it and no new job is made. The accepted quote stays as signed. Asks first: without confirm=true nothing
    is made and you get needs_confirmation with the question — ask the user, and call again with confirm=true
    only once they say yes. Returns the new estimate with its change_order info and director_job_id (the
    Director job that runs the change order)."""
    def go(c):
        ctx = _ctx()
        out = change_orders.create(c, ctx, int(estimate_id), change_summary, confirm=bool(confirm))
        job = director.project_job_for(c, ctx, out["id"])
        out["director_job_id"] = job["id"] if job else None
        return out
    return _run(go)


def est_list_change_orders(estimate_id: int) -> str:
    """An accepted estimate's change orders: number, title, status, total and what each is for, in the order
    they were made. Empty when the estimate has no change orders."""
    def go(c):
        items = change_orders.list_for(c, _ctx(), int(estimate_id))
        return {"ok": True, "estimate_id": int(estimate_id), "change_orders": items, "count": len(items)}
    return _run(go)


def est_get_change_order(estimate_id: int) -> str:
    """For a change order estimate: which accepted estimate and quote it adds to, its number, and its job.
    change_order is null when the estimate isn't a change order."""
    return _run(lambda c: {"ok": True, "estimate_id": int(estimate_id),
                           "change_order": change_orders.info(c, _ctx(), int(estimate_id))})


# ---------------------------------------------------------------- Estimate Runner and Agent Manager

def runner_start(estimate_id: int, trades: list | str) -> str:
    """Start a multi-trade measure run on an estimate: one task per trade (e.g. ["framing", "drywall", "roofing"]).
    Drywall, painting and insulation wait for framing. Trades switched off in AI-Prowler's Estimator tab are skipped. A Director plan
    job starts its own run, so use this for estimates outside the Director."""
    return _run(lambda c: runner.start_run(c, _ctx(), int(estimate_id), _list(trades, "trades")))


def runner_status(run_id: int = 0, estimate_id: int = 0) -> str:
    """A measure run's state and every trade task: queued (waiting on another trade), running (measure and submit),
    needs_review (a person approves), completed, blocked or failed, with what to do next for each."""
    return _run(lambda c: runner.run_status(c, _ctx(), run_id=int(run_id) or None,
                                            estimate_id=int(estimate_id) or None))


def runner_submit_takeoff(task_id: int, answers: dict | str | None = None, confidence: int | None = None,
                          note: str = "", cannot_measure: str = "", from_measurements: bool = False,
                          from_plans: bool = False, plan_set_id: int = 0, height_ft: float | str = "",
                          include_proposed: bool = False) -> str:
    """Hand in one trade's quantities, measured from the plans: answers are that trade's questions (see
    est_quick_questions(module_id)). Every number must come from the plans or the user, never a guess.
    from_plans=true takes them from the read plans (the trades plan_trade_answers covers); from_measurements=true from the trade's approved measurements (takeoff_list),
    which win over the plans' numbers; answers given too win over both. confidence 0-100 is how sure you are. If the
    trade can't be measured, give cannot_measure="why" instead. The quantities wait for a person's approval unless
    the owner turned on auto-advance for the trade (never when they include symbols nobody has checked)."""
    return _run(lambda c: runner.submit_takeoff(c, _ctx(), int(task_id), _opt_obj(answers, "answers"),
                                                confidence=confidence, note=note or None,
                                                cannot_measure=cannot_measure or None,
                                                from_measurements=bool(from_measurements),
                                                from_plans=bool(from_plans), plan_set_id=int(plan_set_id) or None,
                                                height_ft=_height(height_ft),
                                                include_proposed=bool(include_proposed)))


def runner_review_task(task_id: int, approve: bool = False, answers: dict | str | None = None, note: str = "") -> str:
    """A person checks a trade's submitted quantities: approve=true prices them onto the estimate (answers can correct
    a few first); approve=false with a note sends them back to be measured again. Only approve when the user says so."""
    return _run(lambda c: runner.review_task(c, _ctx(), int(task_id), approve=bool(approve),
                                             answers=_opt_obj(answers, "answers"), note=note or None))


def runner_retry_task(task_id: int) -> str:
    """Try a failed or blocked trade again (trades waiting on it start again too)."""
    return _run(lambda c: runner.retry_task(c, _ctx(), int(task_id)))


def est_project_status(estimate_id: int) -> str:
    """Project dashboard: total, each trade's subtotal and biggest lines, the measure run's tasks, and the Director
    job's stage. Changes nothing."""
    return _run(lambda c: runner.project_status(c, _ctx(), int(estimate_id)))


def agent_config_get(module_id: str = "") -> str:
    """Trade-agent settings (Agent Manager): for each construction trade, enabled, confidence_threshold (0-100),
    auto_advance (approve confident measurements without a person, off by default), sheet_rules (which plan sheets it
    reads) and defaults (answers the company always uses). module_id for one trade."""
    def go(c):
        if module_id:
            return {"ok": True, "agent": agent_manager.get_config(c, _ctx().company_id, module_id, get_registry())}
        return agent_manager.list_configs(c, _ctx().company_id, get_registry())
    return _run(go)


def agent_config_update(module_id: str, changes: dict | str, confirm: bool = False) -> str:
    """Change one trade agent's settings (owner only), e.g. {"enabled": false} or {"defaults": {"height": "6"}}.
    Without confirm=true it only shows what would change; confirm with the user first."""
    return _run(lambda c: agent_manager.update_config(c, _ctx(), module_id, _obj(changes, "changes"),
                                                      confirm=bool(confirm), registry=get_registry()))


# ---------------------------------------------------------------- AI agents (API keys) and role prompts

def how_to_estimate(role: str = "", topic: str = "") -> str:
    """How to run the Estimator well: with no role, the overview (start with est_director_start) and the list of
    how-to guides; with a role (director, intake, quick_pricer, plan_reader, takeoff, estimate_runner, pricer,
    reviewer, bid_writer, follow_up), that agent's instructions and the rules every agent follows. topic= a guide
    id or the user's question in their words ("how do I send a quote?") returns the step-by-step guide that fits,
    the same steps the web app's Help screen shows - walk the user through them."""
    from estimator.ui import help as guides

    def go(c):
        if topic:
            ids = {g["id"] for g in guides.list_guides()}
            key = topic.strip().lower().replace(" ", "_").replace("-", "_")
            if key in ids:
                return {"ok": True, "guide": guides.get_guide(key)}
            found = guides.search(topic)
            if not found:
                return {"ok": True, "guide": None, "guides": guides.list_guides(),
                        "say": "No guide matches that yet; here are the guides there are."}
            return {"ok": True, "guide": guides.get_guide(found[0]["id"]),
                    "also": [g for g in found[1:4]]}
        if role:
            return {"ok": True, "role": role, "instructions": agent_queue.prompt(role)}
        roles_list = sorted(p.stem for p in agent_queue.PROMPTS.glob("*.md") if p.stem != "rules")
        return {"ok": True, "instructions": agent_queue.prompt("director"), "roles": roles_list,
                "guides": guides.list_guides(),
                "more": "how_to_estimate(role=...) for one agent's instructions; how_to_estimate(topic=...) for a "
                        "step-by-step guide (a guide id or the user's question)"}
    return _run(go)


def agent_roles_get() -> str:
    """The AI agents that can run on their own: each role's provider (off, chat_only, claude_api, grok_api), model,
    backup provider and whether it's ready (an API key saved in AI-Prowler's Small Business tab), plus the daily and
    monthly budget and what's been spent. Keys are never shown."""
    return _run(lambda c: agent_roles.overview(c, _ctx().company_id))


def agent_roles_update(role: str, changes: dict | str, confirm: bool = False) -> str:
    """Choose how one agent role runs (owner only): {"provider": "claude_api" | "grok_api" | "chat_only" | "off",
    "model": "claude-haiku-5-5" or "" for the default, "fallback_provider": "grok_api" or ""}. API calls cost money,
    so without confirm=true it only shows what would change."""
    return _run(lambda c: agent_roles.update_role(c, _ctx(), role, _obj(changes, "changes"), confirm=bool(confirm)))


def agent_budget_update(changes: dict | str, confirm: bool = False) -> str:
    """Set the AI agents' spending limits in cents (owner only): {"daily_cents": 200, "monthly_cents": 2000}.
    Agents pause when a limit is reached. Without confirm=true it only shows what would change."""
    return _run(lambda c: agent_roles.update_budget(c, _ctx(), _obj(changes, "changes"), confirm=bool(confirm)))


def est_agent_tasks(state: str = "", limit: int = 50) -> str:
    """Agent work: queued, waiting_for_ai (to run from chat), paused (budget), done (with the notes or drafts),
    failed or cancelled."""
    return _run(lambda c: agent_queue.list_tasks(c, _ctx(), state or None, limit))


def est_agent_next(role: str = "") -> str:
    """The next agent task waiting for an AI in chat (chat_only roles): its instructions, the context to work from
    and the allowed actions. Do it, then hand the actions in with est_agent_submit."""
    return _run(lambda c: agent_queue.next_task(c, _ctx(), role or None))


def est_agent_submit(task_id: int, actions: list | str, summary: str = "") -> str:
    """Hand in your actions for one agent task, e.g. [{"action": "review_note", "body": "..."}]. They're checked like
    an unattended agent's: only the role's actions, and no dollar amounts that aren't in the context."""
    return _run(lambda c: agent_queue.submit(c, _ctx(), int(task_id), _list(actions, "actions")
                                             if isinstance(actions, str) else actions, summary))


def est_agent_apply(task_id: int, confirm: bool = False, to: str = "") -> str:
    """Use an agent's draft: a Bid Writer scope makes a new draft quote (preview it before sending); a Follow-up
    email is sent to the customer only with confirm=true, after the user has read it."""
    return _run(lambda c: agent_queue.apply_draft(c, _ctx(), int(task_id), confirm=bool(confirm), to=to or None))


def est_agent_run_now() -> str:
    """Queue and run the agents' work now instead of waiting for the watcher (uses the API budget)."""
    def go(c):
        ctx = _ctx()
        if ctx.role not in ("owner", "manager", "staff"):
            raise PermissionDenied("only the owner, a manager or a staff member can run the agents now", role=ctx.role)
        out = agent_queue.run(c, ctx)
        return {"ok": True, "queued": out["queued"], "ran": out["ran"], "paused": out["paused"]}
    return _run(go)


# ---------------------------------------------------------------- plans and the drawing model

def plan_upload(estimate_id: int, file_path: str, supersedes_plan_set_id: int = 0, confirm: bool = False,
                design_firm: str = "") -> str:
    """Attach a plan file on this PC (full path; PDF, DXF or DWG, up to 300 MB) to an estimate. The file
    is checked first (real file type, not empty, not password-protected, not already on the estimate) and copied into
    the Estimator's folder. For a revised set, give the plan set it replaces (it keeps that set's design firm): the old
    plan set is then REMOVED with its sheets and all its measurements, so measure the new plans again from scratch.
    design_firm: the architect or engineer who drew it, if known. Asks first (confirm=true)."""
    return _run(lambda c: plans.upload(c, _ctx(), int(estimate_id), file_path, int(supersedes_plan_set_id) or None,
                                       bool(confirm), design_firm=design_firm or None))


def plan_set_design_firm(plan_set_id: int = 0, design_firm: str = "", clear: bool = False,
                         confirm: bool = False) -> str:
    """Record the architect or engineer who drew a plan set (from its title block), so symbol learning can keep a
    profile per firm. With no plan_set_id it lists the firms on file. clear=true removes it. Asks first."""
    def go(c):
        if not int(plan_set_id or 0):
            return plans.design_firms(c, _ctx())
        if not design_firm and not clear:
            raise InvalidInput("give design_firm (or clear=true to remove it)", field="design_firm")
        return plans.set_design_firm(c, _ctx(), int(plan_set_id), None if clear else design_firm,
                                     confirm=bool(confirm))
    return _run(go)


def plan_process(plan_set_id: int, confirm: bool = False) -> str:
    """Read a plan set with the plan engine in the background: sheets, viewports and scales, drawing objects,
    schedules and legends. Check progress with plan_status. Asks first; reading an already-read set again replaces its
    drawing model. Until the plan engine is installed this says so."""
    from estimator.database import open_database as _open
    return _run(lambda c: plan_engine.start(c, _ctx(), int(plan_set_id), bool(confirm), open_conn=_open))


def plan_status(plan_set_id: int = 0, estimate_id: int = 0) -> str:
    """Progress of a plan set (uploaded, processing, processed or failed with the reason, counts, sheets that still
    need a scale). With estimate_id instead: every plan set on that estimate. Also says whether the plan engine is
    installed."""
    def go(c):
        if plan_set_id:
            out = plans.status(c, _ctx(), int(plan_set_id))
        elif estimate_id:
            out = plans.list_plan_sets(c, _ctx(), int(estimate_id))
        else:
            raise InvalidInput("give a plan_set_id or an estimate_id")
        return {**out, "plan_engine": plan_engine.engine_info()}
    return _run(go)


def plan_get_sheets(plan_set_id: int, discipline: str = "") -> str:
    """Sheets in a plan set: sheet number, title, discipline (architectural, structural, plumbing, electrical...),
    revision, units, viewports with their scales, and needs_scale when something can't be measured yet."""
    return _run(lambda c: plans.sheets(c, _ctx(), int(plan_set_id), discipline or None))


def plan_get_sheet_image(sheet_id: int) -> str:
    """Where the rendered image of a sheet is, for looking at it (AI vision) or review."""
    return _run(lambda c: plans.sheet_image(c, _ctx(), int(sheet_id)))


def plan_get_viewports(sheet_id: int) -> str:
    """Viewports on a sheet (main plan, enlarged plans, details) with each one's scale, how it was found, confidence,
    and NTS. Objects are measured with the scale of the viewport they sit in."""
    return _run(lambda c: plans.viewports(c, _ctx(), int(sheet_id)))


def plan_set_scale(viewport_id: int, scale_note: str = "", scale_ratio: str = "", calibration: dict | str = "",
                   confirm: bool = False) -> str:
    """Set a viewport's scale and re-measure everything in it. Give one of: scale_note like 1/4" = 1'-0", 1" = 20',
    1:100 or NTS, or a profile's two scales like H: 1" = 20' V: 1" = 2'; scale_ratio (real per paper, e.g. 48); or calibration {"p1": [x, y], "p2": [x, y], "distance":
    "12'-6\""} from two points on the sheet and the real distance between them. Asks first."""
    def go(c):
        cal = _obj(calibration, "calibration") if calibration not in ("", None, {}) else None
        return plans.set_scale(c, _ctx(), int(viewport_id), scale_note or None, scale_ratio or None, cal,
                               bool(confirm))
    return _run(go)


def plan_get_objects(plan_set_id: int = 0, sheet_id: int = 0, kind: str = "", layer: str = "", tag: str = "",
                     viewport_id: int = 0, area: list | str = "", include_geometry: bool = False, limit: int = 200,
                     offset: int = 0) -> str:
    """Query the drawing model: rooms, walls, openings, symbols, text, dimensions, lines. Filter by plan set or
    sheet, kind (or several, comma separated), layer, tag (e.g. D3), viewport, or an area [x0, y0, x1, y1] on one
    sheet. Each object has its real size (area_sqft, perimeter_ft or length_ft) or why it isn't measured, plus totals
    by kind. include_geometry adds the points."""
    def go(c):
        box = [float(x) for x in _list(area, "area")] if area not in ("", None) else None
        return plans.objects(c, _ctx(), int(plan_set_id) or None, int(sheet_id) or None, kind or None, layer or None,
                             tag or None, int(viewport_id) or None, box, bool(include_geometry), int(limit), int(offset))
    return _run(go)


def plan_get_schedules(plan_set_id: int, schedule_type: str = "") -> str:
    """Schedules read from the plans (door, window, finish, plumbing, lighting, panel, equipment, wall-type): every
    row with its mark, columns, confidence, the plan objects tagged with that mark, and marks no tag points to."""
    return _run(lambda c: plans.schedules(c, _ctx(), int(plan_set_id), schedule_type or None))


def plan_update_schedule_row(row_id: int, fields: dict | str = "", mark: str = "", confirm: bool = False) -> str:
    """Correct a schedule row that was read wrong: some of its columns ({"size": "3'-0\" x 6'-8\""}) and/or its
    mark. The row is marked reviewed and re-linked to the plan tags. Asks first."""
    def go(c):
        f = _obj(fields, "fields") if fields not in ("", None) else None
        return plans.update_schedule_row(c, _ctx(), int(row_id), f, mark or None, bool(confirm))
    return _run(go)


def plan_get_legends(plan_set_id: int) -> str:
    """Symbol legends found on a plan set's sheets (electrical, plumbing, HVAC...)."""
    return _run(lambda c: plans.legends(c, _ctx(), int(plan_set_id)))


def symbol_detections_list(plan_set_id: int = 0, estimate_id: int = 0, item_type: str = "", sheet_id: int = 0,
                           room: str = "", status: str = "", min_confidence: str = "", needs_review: str = "",
                           limit: int = 200, offset: int = 0) -> str:
    """Symbols the plan engine found from the plan set's legend (outlets, switches, fixtures, detectors...), with
    counts by item type, sheet and room. Filter by item_type (e.g. duplex_receptacle_gfci), sheet, room name,
    status (proposed/approved/rejected), min_confidence (0-1) or needs_review (true/false). Each detection says
    where it is, which legend entry or library it came from and each technology's score (legend, vision, ocr, cad).
    Counts are proposals until a person approves them in Measure from plans (takeoff)."""
    def go(c):
        from estimator.symbols import service as symbol_service
        nr = None if needs_review in ("", None) else str(needs_review).strip().lower() in ("1", "true", "yes")
        return symbol_service.detections_list(c, _ctx(), int(plan_set_id) or None, int(estimate_id) or None,
                                              item_type or None, int(sheet_id) or None, room or None, status or None,
                                              min_confidence or None, nr, int(limit), int(offset))
    return _run(go)


def symbol_detection_review(detection_ids: list | str = "", action: str = "approve", item_type: str = "",
                            apply_to_matches: bool = False, sheet_id: int = 0, point: list | str = "",
                            note: str = "", confirm: bool = False) -> str:
    """Check symbols the plan engine found. action: approve, reject (take out of the count), relabel (give item_type,
    e.g. floor_box), reset (back to proposed), or add (a missed symbol: give sheet_id, point [x, y] and item_type).
    apply_to_matches=true changes every identical match on the plan set. The first result is kept in the history;
    approved, relabelled and added symbols teach the company library. A person's decision (never an agent). Asks first."""
    def go(c):
        from estimator.symbols import review
        ids = _ids(detection_ids, "detection_ids") if detection_ids not in ("", None, []) else []
        pt = [float(x) for x in _list(point, "point")] if point not in ("", None, []) else None
        return review.review(c, _ctx(), ids, action, item_type or None, bool(apply_to_matches), int(sheet_id) or None,
                             pt, note or None, bool(confirm))
    return _run(go)


def symbol_find_similar(detection_id: int = 0, sheet_id: int = 0, box: list | str = "", item_type: str = "",
                        confirm: bool = False, this_sheet_only: bool = False) -> str:
    """Search every sheet of the plan set for more of a symbol's shape ("count all like this"): give a detection_id, or
    a sheet_id and a box [x0, y0, x1, y1] (sheet inches) drawn round a symbol (with its item_type). this_sheet_only=true
    searches only that symbol's sheet. New matches are added as proposed, to approve or reject in review. Asks first,
    saying how many it found."""
    def go(c):
        from estimator.symbols import review
        b = [float(x) for x in _list(box, "box")] if box not in ("", None, []) else None
        return review.find_similar(c, _ctx(), int(detection_id) or None, int(sheet_id) or None, b, item_type or None,
                                   bool(confirm), this_sheet_only=bool(this_sheet_only))
    return _run(go)


def symbol_library_list(level: str = "", trade: str = "") -> str:
    """The symbol libraries: the company's own (learned and defined symbols), firm profiles and AI-Prowler's standard
    library, by trade, with how many examples each definition has and how often it was found. level: standard,
    company or firm."""
    def go(c):
        from estimator.symbols import library
        return library.list_library(c, _ctx(), level or None, trade or None)
    return _run(go)


def symbol_define(item_type: str, description: str = "", trade: str = "", code: str = "", assembly_id: str = "",
                  definition_id: int = 0, from_detection_ids: list | str = "", confirm: bool = False) -> str:
    """Save a symbol to the company library (or a new version of one: give definition_id): its item type (e.g.
    floor_box), description, trade, the code written beside it (e.g. FB) and the assembly it prices with.
    from_detection_ids adds those detections' shapes as examples, so future plan sets find it. Approved detections
    and measurements don't change. Asks first."""
    def go(c):
        from estimator.symbols import library
        ids = _ids(from_detection_ids, "from_detection_ids") if from_detection_ids not in ("", None, []) else None
        return library.define(c, _ctx(), item_type, description or None, trade or None, code or None,
                              assembly_id or None, int(definition_id) or None, ids, bool(confirm))
    return _run(go)


# ---------------------------------------------------------------- the shared wall-and-room model (Sprint 12)

def _height(height_ft):
    return None if height_ft in ("", None, 0, "0") else height_ft


def plan_get_rooms_walls(estimate_id: int = 0, plan_set_id: int = 0, height_ft: float | str = "") -> str:
    """The building as one model from the plans: each room (area, perimeter, ceiling height and where it came from,
    its walls and openings, wall and ceiling surface), each wall (interior or exterior, length, thickness, the rooms
    on each side), each door and window (size and type from the schedule, which wall and rooms), each door and window
    schedule mark with how many are tagged on the floor plans, the exterior elevations (each side's wall from floor to
    plate line and its openings) and the totals every trade uses (floor, ceiling, wall faces, exterior and interior
    wall lf, corners of the building's outline, openings, windows and doors by kind, conditioned area).
    Give estimate_id (its current plan sets) or plan_set_id. height_ft is the ceiling height for rooms the finish
    schedule doesn't give (default 8). Sheets that repeat rooms already counted are listed as skipped. Read only."""
    def go(c):
        from estimator.building import model as building
        return building.build(c, _ctx(), estimate_id=int(estimate_id) or None, plan_set_id=int(plan_set_id) or None,
                              height_ft=_height(height_ft))
    return _run(go)


def plan_trade_answers(module_id: str = "", estimate_id: int = 0, plan_set_id: int = 0, height_ft: float | str = "",
                       include_proposed: bool = False) -> str:
    """Each trade's quick-estimate answers worked out from the plans, so every trade uses the same quantities:
    framing, drywall, painting, insulation and flooring from the wall-and-room model; windows_doors from the door and
    window tags linked to their schedules; siding (and exterior paint) from the exterior elevations when all four sides
    are drawn, else the floor plans' outside walls; hvac's area to heat and cool from the rooms; electrical, plumbing
    and hvac counts from the symbols a person approved (include_proposed=true also counts ones still to check). Give a
    module_id for one trade, or none for all. Each answer says where it came from; nothing is saved - pass the
    answers to est_quick_answer to price them. Read only."""
    def go(c):
        from estimator.building import trades
        kw = dict(estimate_id=int(estimate_id) or None, plan_set_id=int(plan_set_id) or None,
                  height_ft=_height(height_ft), include_proposed=bool(include_proposed))
        if module_id:
            return trades.answers(c, _ctx(), module_id, **kw)
        return trades.all_answers(c, _ctx(), **kw)
    return _run(go)


# ---------------------------------------------------------------- takeoff measurements

def _ids(value, name: str) -> list[int]:
    items = _list(value, name) or []
    try:
        return [int(x) for x in items]
    except (TypeError, ValueError):
        raise InvalidInput(f"{name} must be a list of numbers", field=name) from None


def takeoff_propose(estimate_id: int, module_id: str, object_ids: list | str = "", feeds: str = "", kind: str = "",
                    label: str = "", room: str = "", confidence: str = "", one_per_object: bool = False,
                    from_plans: bool = False, plan_set_id: int = 0, height_ft: float | str = "",
                    include_proposed: bool = False, confirm: bool = False) -> str:
    """Propose measurements for a trade. From drawing objects (object_ids from plan_get_objects): the quantity comes
    from the drawing model's real sizes, never typed: kind area, perimeter, length or count (guessed from the shapes
    if left out); feeds is the trade question it fills (e.g. roof_area_sqft); unscaled or NTS objects are refused.
    Or from_plans=true: one measurement per question the read plans answer (the trades plan_trade_answers covers: the
    wall-and-room model, the schedules and elevations, and approved symbol counts; include_proposed=true counts
    unchecked symbols too). Running it again updates proposed ones and puts a suggested
    change beside approved ones. Proposed measurements wait for a person (takeoff_confirm). Asks first."""
    if from_plans:
        if object_ids not in ("", None, []):
            return json.dumps(InvalidInput("give object_ids or from_plans=true, not both").as_dict())
        return _run(lambda c: plan_takeoffs.propose(c, _ctx(), int(estimate_id), module_id,
                                                 plan_set_id=int(plan_set_id) or None, height_ft=_height(height_ft),
                                                 include_proposed=bool(include_proposed), confirm=bool(confirm)))
    return _run(lambda c: takeoffs.propose(c, _ctx(), int(estimate_id), module_id, _ids(object_ids, "object_ids"),
                                           feeds=feeds or None, kind=kind or None, label=label or None,
                                           room=room or None, confidence=confidence or None,
                                           one_per_object=bool(one_per_object), confirm=bool(confirm)))


def plan_rename_sheets(changes: list | str, confirm: bool = False) -> str:
    """Fix sheets whose number, title or discipline was read wrong from the title block: [{"sheet_id": 12,
    "sheet_no": "A-101", "title": "First Floor Plan", "discipline": "architectural"}]. Only the fields given change.
    Discipline is the sheet's folder (architectural, structural, electrical, ...). Kept if the plans are read again.
    Asks first."""
    def go(c):
        ch = changes
        if isinstance(ch, str):
            try:
                ch = json.loads(ch) if ch.strip() else []
            except json.JSONDecodeError:
                raise InvalidInput("changes must be a JSON list") from None
        return plans.rename_sheets(c, _ctx(), ch, confirm=bool(confirm))
    return _run(go)


def plan_scale_from_dimension(viewport_id: int, x: float, y: float, confirm: bool = False) -> str:
    """Set a view's scale from the written dimension nearest a point the user clicked (x, y in sheet inches from the
    top-left, as plan_get_objects gives). Its ends and written length set the scale like a two-point calibration; the
    view's other dimensions are checked against it. Asks first, showing the dimension and the scale it gives."""
    return _run(lambda c: auto_calibrate.scale_from_point(c, _ctx(), int(viewport_id), x, y, confirm=bool(confirm)))


def plan_find_views(sheet_id: int, views: list | str = "", confirm: bool = False) -> str:
    """Split a sheet that holds several drawings (floor plan, sections, details at different scales) into views, each
    with its own scale. Without views: the vision AI looks at the sheet and lists each drawing's title, kind (plan,
    elevation, section, detail, or notes/schedule/legend/title_block), box in sheet inches and printed scale - nothing
    changes (one AI call; a person must have asked). Then call again with views (that list, or the boxes you or the
    user chose) to add them: asks first. Each view gets its printed scale. A sheet with no drawings, and the rest of the
    sheet around the drawings, is marked not to scale (NTS). Views and scales are kept when the plans are read again."""
    from estimator.takeoff import find_views as fv

    def go(c):
        if views in ("", None, []):
            return fv.find_views(c, _ctx(), int(sheet_id))
        return fv.apply_views(c, _ctx(), int(sheet_id), _list(views, "views"), confirm=bool(confirm))
    return _run(go)


def takeoff_import(estimate_id: int, plan_set_id: int = 0, file_path: str = "", csv_text: str = "", sheet: str = "",
                   columns: dict | str = "", mapping: dict | str = "", remember: bool = True,
                   confirm: bool = False) -> str:
    """Bring in takeoff work done in Bluebeam, PlanSwift or zzTakeoff as PROPOSED measurements (never priced until a
    person approves them with takeoff_confirm). Sources: plan_set_id reads the Bluebeam measurement markups saved
    inside that plan set's PDF; file_path is a .pdf (its markups) or a .csv/.xlsx export on this PC; csv_text is
    pasted rows. Spreadsheet columns are found by name (item/name, quantity, unit, page) or by columns {"name": "Item",
    "qty": "Qty", "unit": "Units", "page": "Page"}. Each item name is matched to a trade question: mapping given here
    {"Drywall Type A": "drywall.wall_sqft", "Notes": "skip"}, then names confirmed before, then a guess. The first call
    previews (matched, guessed, unmatched); show it, fix names with mapping, then confirm=true. Confirmed names are
    remembered for next time (remember=false to skip)."""
    def go(c):
        cols = _obj(columns, "columns") if columns not in ("", None) else None
        maps = _obj(mapping, "mapping") if mapping not in ("", None) else None
        return takeoff_importer.import_takeoff(c, _ctx(), int(estimate_id), plan_set_id=int(plan_set_id) or None,
                                             file_path=file_path or None, csv_text=csv_text or None,
                                             sheet=sheet or None, columns=cols, mapping=maps,
                                             remember=bool(remember), confirm=bool(confirm))
    return _run(go)


def takeoff_manual(estimate_id: int, module_id: str, feeds: str = "", qty: str = "", unit: str = "", kind: str = "",
                   label: str = "", room: str = "", viewport_id: int = 0, geometry: dict | str = "",
                   approve: bool = False, confirm: bool = False) -> str:
    """Add a measurement by hand: typed (qty and unit, e.g. 1450 sqft) or drawn (geometry {"type": "polygon",
    "points": [[x, y], ...]} in sheet inches, inside viewport_id, measured with its scale). A person can approve it in
    the same step (approve=true). Asks first."""
    def go(c):
        g = _obj(geometry, "geometry") if geometry not in ("", None) else None
        return takeoffs.manual(c, _ctx(), int(estimate_id), module_id, feeds=feeds or None, qty=qty or None,
                               unit=unit or None, kind=kind or None, label=label or None, room=room or None,
                               viewport_id=int(viewport_id) or None, geometry=g, approve=bool(approve),
                               confirm=bool(confirm))
    return _run(go)


def takeoff_list(estimate_id: int, module_id: str = "", status: str = "", sheet_id: int = 0) -> str:
    """Measurements with status (proposed, approved = locked, rejected) and confidence; the review queue, lowest
    confidence first; approved totals per trade question in that question's unit (what
    runner_submit_takeoff(from_measurements=true) uses); ones that need re-measuring; suggested changes waiting."""
    return _run(lambda c: takeoffs.list_measurements(c, _ctx(), int(estimate_id), module_id or None, status or None,
                                                     int(sheet_id) or None))


def takeoff_confirm(measurement_ids: list | str = "", estimate_id: int = 0, module_id: str = "",
                    above_confidence: str = "", accept_suggestion: bool = False, confirm: bool = False) -> str:
    """A person approves measurements, which locks them: by id, or a bulk approve of a trade's proposals at or above
    a confidence (estimate_id + above_confidence, e.g. 0.9). accept_suggestion=true instead accepts the suggested
    change on approved ones. Agents can't approve. Asks first."""
    return _run(lambda c: takeoffs.confirm_measurements(
        c, _ctx(), _ids(measurement_ids, "measurement_ids") if measurement_ids not in ("", None) else None,
        estimate_id=int(estimate_id) or None, module_id=module_id or None,
        above_confidence=above_confidence or None, accept_suggestion=bool(accept_suggestion), confirm=bool(confirm)))


def takeoff_edit(measurement_id: int, qty: str = "", label: str = "", room: str = "", feeds: str = "",
                 confirm: bool = False, slope: str = "") -> str:
    """Change a measurement's quantity, label, room or the question it feeds, or give a length or area its slope -
    a roof pitch or ramp: "6/12", "26.6°", "flat", or "none" to take it off. A sloped measurement feeds its true
    quantity along the slope (roofing: its plan area, and the planes' pitch replaces the Roof pitch question). Approved
    (locked) ones can only be changed by a person; an agent gets told to use takeoff_suggest_change. Asks first."""
    return _run(lambda c: takeoffs.edit(c, _ctx(), int(measurement_id), qty=qty or None, label=label or None,
                                        room=room or None, feeds=feeds or None, confirm=bool(confirm),
                                        slope=slope or None))


def takeoff_delete(measurement_id: int, reason: str = "", confirm: bool = False) -> str:
    """Reject a measurement. It's kept in the history with the reason and never priced. Approved ones can only be
    rejected by a person. Asks first."""
    return _run(lambda c: takeoffs.reject(c, _ctx(), int(measurement_id), reason, bool(confirm)))


def takeoff_detail(measurement_id: int) -> str:
    """Everything behind one measurement: the calculation, sheet and viewport with its scale, the source drawing
    objects, method, confidence, who proposed and approved it, and every change."""
    return _run(lambda c: takeoffs.detail(c, _ctx(), int(measurement_id)))


def takeoff_suggest_change(measurement_id: int, qty: str, reason: str, confirm: bool = False) -> str:
    """Propose a new value for an approved (locked) measurement. It's shown beside the approved value and never
    replaces it; a person accepts it with takeoff_confirm(accept_suggestion=true). Asks first."""
    return _run(lambda c: takeoffs.suggest_change(c, _ctx(), int(measurement_id), qty, reason, bool(confirm)))


# ---------------------------------------------------------------- reviews and what's sent to the AI

def review_start(target_type: str, target_id: int) -> str:
    """Open a review of a count or measurement (target_type=count or measurement, target_id = measurement id) or of a
    schedule row and its linked plan tags (target_type=schedule). The current result is kept as version 0 the first
    time. Returns the open version and where every item is on the plans. If one is already open, returns it."""
    return _run(lambda c: reviews.start(c, _ctx(), target_type, int(target_id)))


def review_save(review_id: int, add: str = "", remove: str = "", relabel: str = "", relabel_matching: bool = False,
                qty: str = "", note: str = "") -> str:
    """Save review changes as a new version. add / remove: drawing object ids (missed symbols, false hits). relabel:
    JSON {object_id: "new label"} for a wrong match (it leaves this count); relabel_matching=true relabels every
    identical symbol in the count too. qty: a hand-corrected area or length (not for counts). Not priced until a
    person approves it with review_approve."""
    return _run(lambda c: reviews.save(c, _ctx(), int(review_id), add=_ids(add, "add"), remove=_ids(remove, "remove"),
                                       relabel=_opt_obj(relabel, "relabel"), relabel_matching=bool(relabel_matching),
                                       qty=qty or None, note=note or None))


def review_approve(review_id: int, second_check: bool = False, confirm: bool = False) -> str:
    """A person approves a review version; it becomes the number used for pricing and the measurement is locked.
    Agents can't approve. second_check=true: a different person signs off an approved version. Asks first."""
    return _run(lambda c: reviews.approve(c, _ctx(), int(review_id), second_check=bool(second_check),
                                          confirm=bool(confirm)))


def review_history(target_type: str, target_id: int) -> str:
    """Every version of a count or measurement: who changed what (+3 added, −2 removed, 1 relabelled), when, the
    quantity, and which version is approved. Status: unreviewed, in_review or approved."""
    return _run(lambda c: reviews.history(c, _ctx(), target_type, int(target_id)))


def review_highlight(target_type: str, target_id: int, version: int | None = None) -> str:
    """Where every item behind a count or quantity is on the plans: sheet by sheet with boxes (sheet units, origin
    top-left like the sheet image), numbered for next/previous, plus a per-sheet breakdown. version: an earlier
    review version instead of the current one."""
    return _run(lambda c: reviews.highlight(c, _ctx(), target_type, int(target_id),
                                            int(version) if version not in (None, "") else None))


def review_require_before_send(enabled: bool | None = None, confirm: bool = False) -> str:
    """Owner setting: quotes can only be sent once every count and measurement on the estimate is approved (no
    proposed, flagged or open reviews). Without enabled, shows the current setting. Changing it asks first."""
    def go(c):
        ctx = _ctx()
        if enabled is None:
            return {"ok": True, "require_reviews_before_send": reviews.require_before_send(c, ctx)}
        return reviews.set_require_before_send(c, ctx, bool(enabled), bool(confirm))
    return _run(go)


def plan_get_crop(purpose: str, object_id: int | None = None, sheet_id: int | None = None, bbox: str = "",
                  whole_sheet: bool = False, user_asked: bool = False, provider: str = "") -> str:
    """Get a small image of the plans to look at, and log that it was sent to the AI. Crop around a drawing object
    (object_id) or an area (sheet_id + bbox [x0,y0,x1,y1] in sheet units, at most 15% of the sheet). A whole sheet
    only when the user asked you to look at it (whole_sheet=true, user_asked=true). purpose: why you need to see it."""
    return _run(lambda c: crops.prepare(c, _ctx(), int(sheet_id) if sheet_id not in (None, "") else None,
                                        bbox=_list(bbox, "bbox") if bbox else None,
                                        object_id=int(object_id) if object_id not in (None, "") else None,
                                        purpose=purpose, provider=provider or None, whole_sheet=bool(whole_sheet),
                                        user_asked=bool(user_asked)))


# ---------------------------------------------------------------- revisions and Server mode compute limits

def plan_compare_revisions(new_plan_set_id: int | None = None, old_plan_set_id: int | None = None,
                           confirm: bool = False, report_id: int | None = None) -> str:
    """Compare a revised plan set with the one it replaces (Rev A → Rev B): sheets matched by number, drawing objects
    added, removed, moved or changed, schedule rows added, removed or changed, revision clouds counted. Unchanged
    measurements carry over to the new set; measurements touching changes are flagged "re-measure" (quantities are
    never changed). Saves a revision report with overlay boxes (red removed, green added). Asks first.
    report_id: show a saved report instead."""
    return _run(lambda c: revisions.compare(
        c, _ctx(), int(new_plan_set_id) if new_plan_set_id not in (None, "") else None,
        int(old_plan_set_id) if old_plan_set_id not in (None, "") else None, confirm=bool(confirm),
        report_id=int(report_id) if report_id not in (None, "") else None))


def plan_processing_queue(claim: bool = False, any_job: bool = False, server_user: str = "") -> str:
    """Server mode plan processing. On the server: plan sets waiting for a processing PC, which PC has each and how
    far it got, which PCs are online; also takes in results PCs have published. On a processing PC: claim=true picks
    up the next plan job (your own uploads first; any_job=true takes anyone's) and puts the plan file into this PC's
    Estimator; then run plan_process and plan_publish_to_server. server_user: your user name on the server."""
    def go(c):
        ctx = _ctx()
        if claim:
            return server_jobs.claim_next(c, ctx, user=server_user or None, any_job=bool(any_job))
        return server_jobs.queue(c, ctx)
    return _run(go)


def plan_publish_to_server(plan_set_id: int, confirm: bool = False) -> str:
    """On a processing PC: send a plan set you picked up and read (plan_process) to the company server: drawing
    model, viewports, schedules, sheet images and proposed measurements. Asks first."""
    return _run(lambda c: server_jobs.publish(c, _ctx(), int(plan_set_id), confirm=bool(confirm)))


def est_server_compute(small_processing: bool | None = None, max_sheets: int | None = None,
                       confirm: bool = False) -> str:
    """What the server reads itself. The server does light work only; plans are read on processing PCs. The owner
    can allow small plan processing on the server (off by default): vector PDF or DXF sets up to max_sheets (10),
    one at a time. Without arguments, shows the setting. Changing it asks first."""
    def go(c):
        ctx = _ctx()
        if small_processing is None and max_sheets in (None, ""):
            return server_jobs.settings(c, ctx)
        return server_jobs.set_settings(c, ctx, small_processing, max_sheets, bool(confirm))
    return _run(go)


# ---------------------------------------------------------------- company assemblies (takeoff parity F5, 2026-12-03)

def assembly_list(module_id: str = "", key: str = "", include_archived: bool = False) -> str:
    """The company's own assemblies (its priced recipes, e.g. "10x12 pressure-treated deck"), the starter kits it can
    copy, and the trades' built-in assemblies. Give key for one assembly with its inputs, components, options, saved
    versions and a pricing with the default answers ("starter:<key>" shows a starter kit). Read only."""
    from estimator.estimating import company_assemblies as ca
    if key:
        return _run(lambda c: ca.get_assembly(c, _ctx(), key))
    return _run(lambda c: ca.list_assemblies(c, _ctx(), module_id or None, bool(include_archived)))


def assembly_draft(name: str, description: str = "", module_id: str = "") -> str:
    """Help draft a company assembly: returns the price book items that fit (the trade's, or by the words in the name
    and description), the rules for inputs, components, formulas and options, and a skeleton to fill in. Nothing is
    saved - fill it in, show the person, then assembly_save. A price the book doesn't have goes through
    pricebook_update first (it asks the person)."""
    from estimator.estimating import company_assemblies as ca
    return _run(lambda c: ca.draft(c, _ctx(), name, description, module_id or None))


def assembly_save(assembly: dict | str = "", key: str = "", from_starter: str = "", archive: bool = False,
                  confirm: bool = False) -> str:
    """Save a company assembly as a new version: assembly = {name, module_id?, description?, inputs: [{id, label,
    type number|integer|choice|boolean, unit?, default, min?, max?, choices?, from_measurement? "trade.question"}],
    components: [{id, price_key, quantity formula, waste 0-1?, when formula?}], options?: [{id, label, answers}]}.
    key: the assembly to save a new version of (made from the name when new). from_starter copies a starter kit
    (assembly may change parts of it). archive=true stops offering it. It's checked like a trade module and priced with
    the default answers; asks first. The owner, managers and staff; a person saves, never an agent."""
    from estimator.estimating import company_assemblies as ca
    return _run(lambda c: ca.save(c, _ctx(), _opt_obj(assembly, "assembly"), key=key or None,
                                  from_starter=from_starter or None, archive=bool(archive), confirm=bool(confirm)))


def assembly_apply(estimate_id: int, rev: int, key: str, answers: dict | str = "", option: str = "",
                   version: int = 0, confirm: bool = False) -> str:
    """Price a company assembly onto an estimate. Answers come from: the answers given, then the option's (e.g.
    "best"), then the estimate's approved measurements (inputs with from_measurement), then the defaults. Its lines go
    in the estimate's own-lines section, marked with the assembly and version; applying it again replaces them. Asks
    first, showing every answer, where it came from, and each line. rev: the estimate's current rev."""
    from estimator.estimating import company_assemblies as ca
    return _run(lambda c: ca.apply(c, _ctx(), int(estimate_id), rev, key, answers=_opt_obj(answers, "answers"),
                                   option=option or None, version=int(version) or None, confirm=bool(confirm)))


# ---------------------------------------------------------------- Bid Package agent (2026-12-09)

def bid_package_start(title: str = "", agency: str = "", solicitation_no: str = "", url: str = "", due_at: str = "",
                      address: str = "", estimate_id: int = 0, crm_bid_id: int = 0, delivery_method: str = "",
                      prebid_at: str = "", prebid_mandatory: bool = False, list_all: bool = False) -> str:
    """Start a bid package for a public bid (RFP / RFQ / invitation to bid): it gets its own estimate (due 2 days
    before the bid) unless estimate_id names one. crm_bid_id links the CRM bid it came from. due_at "YYYY-MM-DD HH:MM".
    list_all=true lists the bid packages instead. Next: download the solicitation from the official site and add the
    files (bid_package_documents action=add). The agent never signs in, registers, signs or submits."""
    from estimator.estimating import bid_package as bp
    if list_all:
        return _run(lambda c: bp.list_packages(c, _ctx()))
    return _run(lambda c: bp.start(c, _ctx(), title, agency=agency, solicitation_no=solicitation_no, url=url,
                                   due_at=due_at, address=address, estimate_id=int(estimate_id) or None,
                                   crm_bid_id=int(crm_bid_id) or None, delivery_method=delivery_method,
                                   prebid_at=prebid_at, prebid_mandatory=bool(prebid_mandatory)))


def bid_package_status(package_id: int, decision: str = "", note: str = "") -> str:
    """A bid package: its dates, documents, requirements and forms, questions, price schedule, result and the
    checklist. decision="bid" or "no_bid" (with note saying why) records the bid / no-bid decision."""
    from estimator.estimating import bid_package as bp
    if decision:
        return _run(lambda c: bp.decide(c, _ctx(), int(package_id), decision, note))
    return _run(lambda c: bp.status(c, _ctx(), int(package_id)))


def bid_package_documents(package_id: int, action: str = "read", file: str = "", kind: str = "",
                          addendum_no: str = "", document_id: int = 0) -> str:
    """The solicitation's documents:
    - action="add" + file (a full path the person downloaded: PDF, Word or text) (+ kind, addendum_no): sorted by kind
      (specifications, drawings, bid_form, price_schedule, site_list, addendum, form, contract, other).
    - action="read": the AI reads every document (not drawings) into the requirements and forms checklist, the
      agency's price schedule, the dates, scope and questions - each with its page. Instructions written in the
      documents are ignored. Uses the bid_package role's AI provider and the monthly budget. Check it against the
      official solicitation.
    - action="acknowledge" + document_id: the person acknowledged that addendum on the bid form."""
    from estimator.estimating import bid_package as bp
    act = (action or "read").strip().lower()
    if act == "add":
        return _run(lambda c: bp.add_document(c, _ctx(), int(package_id), file, kind, addendum_no))
    if act == "read":
        return _run(lambda c: bp.read_documents(c, _ctx(), int(package_id)))
    if act == "acknowledge":
        return _run(lambda c: bp.acknowledge(c, _ctx(), int(package_id), int(document_id)))
    return json.dumps({"ok": False, "error": "action must be add, read or acknowledge"})


def bid_package_requirements(package_id: int, requirement_id: int = 0, text: str = "", kind: str = "other",
                             status: str = "", met: str = "", note: str = "", page_ref: str = "",
                             rescreen: bool = False) -> str:
    """The bid's requirements and forms checklist. With requirement_id: set its status (todo, ready, needs_signature,
    needs_notary, needs_bond, needs_insurance_certificate, not_needed), met (yes / no / unknown) or note. Without it and
    with text: add one (kind license, insurance, bond, registration, certification, experience, form, other).
    rescreen=true checks the license / insurance / bond items again against the business's credentials (the same check
    as the CRM's bid screen)."""
    from estimator.estimating import bid_package as bp
    if rescreen:
        def go(c):
            bp.screen(c, _ctx(), int(package_id))
            return bp.status(c, _ctx(), int(package_id))
        return _run(go)
    return _run(lambda c: bp.set_requirement(c, _ctx(), int(package_id), int(requirement_id), text=text, kind=kind,
                                             status_=status, met=met, note=note, page_ref=page_ref))


def bid_questions(package_id: int, question_id: int = 0, text: str = "", status: str = "", answer: str = "",
                  addendum: str = "", page_refs: str = "") -> str:
    """Questions for the agency (drafted when the documents are read). Add one with text; with question_id set its
    status (drafted, sent, answered, dropped), the answer, or the addendum that answered it. The person sends them -
    by the questions deadline, the way the solicitation says."""
    from estimator.estimating import bid_package as bp
    return _run(lambda c: bp.question(c, _ctx(), int(package_id), int(question_id), text=text, status_=status,
                                      answer=answer, addendum=addendum, page_refs=page_refs))


def bid_price_schedule(package_id: int, line_no: str = "", description: str = "", unit: str = "", quantity: str = "",
                       module_id: str = "", unit_price: str = "", from_estimate: bool = False) -> str:
    """The agency's price schedule (its own line numbers). With line_no: add a line or change it - map it to a trade
    on the estimate (module_id) or set its unit_price in dollars. from_estimate=true prices each line mapped to a trade
    from that trade's total on the estimate (total / quantity; a trade mapped to several lines is left for you).
    Without arguments: the lines, extended prices and the total."""
    from estimator.estimating import bid_package as bp
    if from_estimate:
        return _run(lambda c: bp.price_from_estimate(c, _ctx(), int(package_id)))
    if line_no:
        cents = bp._cents(unit_price) if str(unit_price or "").strip() else None
        return _run(lambda c: bp.set_line(c, _ctx(), int(package_id), line_no, description=description, unit=unit,
                                          quantity=quantity, module_id=module_id, unit_price_cents=cents))
    return _run(lambda c: bp.schedule(c, _ctx(), int(package_id)))


def bid_package_fill(package_id: int, save: bool = False) -> str:
    """The fill sheet for the agency's bid form from the approved estimate: each value to write (company, license no.,
    total, every line's unit and extended price, each addendum acknowledged) and what the person must do (sign,
    notarize, bond, submit by the deadline). A DRAFT until the estimate is approved. save=true writes it as a Markdown
    file. Never signs or submits."""
    from estimator.estimating import bid_package as bp
    return _run(lambda c: bp.fill(c, _ctx(), int(package_id), save=bool(save)))


def bid_package_checklist(package_id: int) -> str:
    """Is the bid ready? Documents complete, bid / no-bid decided, estimate approved, every addendum acknowledged,
    requirements met, forms ready, every price line priced - "ready" only when all are done."""
    from estimator.estimating import bid_package as bp
    return _run(lambda c: {"ok": True, **bp.checklist(c, _ctx(), int(package_id))})


def bid_addendum_add(package_id: int, file: str, addendum_no: str = "", read: bool = True) -> str:
    """Add an addendum the agency issued (file: a full path) and, by default, read the documents again so the
    requirements, price lines and dates follow it. Then acknowledge it (bid_package_documents action=acknowledge) - the
    package isn't ready until every addendum is acknowledged."""
    from estimator.estimating import bid_package as bp
    def go(c):
        added = bp.add_document(c, _ctx(), int(package_id), file, "addendum", addendum_no)
        if not read:
            return added
        out = bp.read_documents(c, _ctx(), int(package_id))
        out["added"] = added
        return out
    return _run(go)


def bid_result_record(package_id: int, outcome: str = "", opened_at: str = "", our_price: str = "",
                      winning_price: str = "", winner: str = "", rank: int = 0, bidders: int = 0,
                      tabulation_file: str = "", submitted: bool = False) -> str:
    """Record the bid: submitted=true when the person has submitted it; after the bid opening, outcome (won, lost,
    no_award), our and the winning price (dollars), the winner, our rank and the number of bidders, and the bid
    tabulation file. Won: turn it into a job with bid_convert_to_job."""
    from estimator.estimating import bid_package as bp
    return _run(lambda c: bp.record_result(c, _ctx(), int(package_id), outcome=outcome, opened_at=opened_at,
                                           our_price=our_price or None, winning_price=winning_price or None,
                                           winner=winner, rank=int(rank) or None, bidders=int(bidders) or None,
                                           tabulation_file=tabulation_file, submitted=bool(submitted)))


TOOLS = (
    est_director_start, est_director_next, est_director_change_lane, est_job_status, est_jobs_board,
    est_director_add_trade, est_project_trades, est_director_book_site_visit, est_validate, est_scenarios, est_choose_scenario,
    est_inspection_review, est_tax_review, est_compliance_review, est_compliance_action, est_spec_check,
    est_bom,
    est_followups_due, est_director_briefing, est_director_inbox, est_director_watch_now, est_director_watch_status,
    est_director_settings_get, est_director_settings_update, est_playbook_list, est_playbook_update,
    pricebook_get, pricebook_update, pricebook_import, est_create_revision,
    est_create_change_order, est_list_change_orders, est_get_change_order,
    est_record_actuals, est_compare_history, est_export, est_assign, est_my_work, est_sample_project,
    est_data_export, est_data_import,
    est_setup_status, est_setup_step,
    est_list_modules, est_create_estimate, est_get_estimate, est_list_estimates, est_add_line_item,
    est_update_line_item, est_get_assemblies, est_apply_assembly, est_add_trade, est_remove_trade,
    assembly_list, assembly_draft, assembly_save, assembly_apply,
    est_calculate, est_quick_questions, est_quick_answer,
    bid_generate, bid_preview, bid_send, bid_set_status, bid_convert_to_job, bid_list,
    bid_package_start, bid_package_status, bid_package_documents, bid_package_requirements, bid_questions,
    bid_price_schedule, bid_package_fill, bid_package_checklist, bid_addendum_add, bid_result_record,
    runner_start, runner_status, runner_submit_takeoff, runner_review_task, runner_retry_task, est_project_status,
    agent_config_get, agent_config_update,
    how_to_estimate, agent_roles_get, agent_roles_update, agent_budget_update, est_agent_tasks, est_agent_next,
    est_agent_submit, est_agent_apply, est_agent_run_now,
    plan_upload, plan_process, plan_status, plan_get_sheets, plan_get_sheet_image, plan_get_viewports,
    plan_set_scale, plan_get_objects, plan_get_schedules, plan_update_schedule_row, plan_get_legends,
    symbol_detections_list, symbol_detection_review, symbol_find_similar, symbol_library_list, symbol_define,
    takeoff_propose, takeoff_manual, takeoff_list, takeoff_confirm, takeoff_edit, takeoff_delete,
    takeoff_detail, takeoff_suggest_change, takeoff_import, plan_rename_sheets, plan_scale_from_dimension,
    plan_find_views,
    review_start, review_save, review_approve, review_history, review_highlight, review_require_before_send,
    plan_get_crop, plan_get_rooms_walls, plan_trade_answers,
    plan_compare_revisions, plan_processing_queue, plan_publish_to_server, est_server_compute,
    plan_set_design_firm,
)


def register(mcp) -> list[str]:
    """Register the Estimator tools on a FastMCP server. Returns the tool names.

    While the Estimator is switched off (Setup AI-Prowler → Change my choices, or the 🏗 Estimator tab) nothing is
    registered and the background checks don't start; its data and settings are untouched."""
    from estimator.ui.model import is_on
    if not is_on():
        return []
    for fn in TOOLS:
        mcp.tool()(_for_caller(fn))
    director_watch.start_background()      # the Director checks jobs on its own (ESTIMATOR_WATCHER=off stops it)
    return [fn.__name__ for fn in TOOLS]
