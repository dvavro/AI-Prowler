"""📐 Estimate from the plans, trade by trade (2026-12-11, David: "I have a multi trade estimate, and I am confused how
to run the individual estimates and how to see what uploaded images are used and counted for the estimation. We need
buttons ... to run estimates using the plans, not just quick estimates using manually entered numbers.")

Everything a trade needs to be priced from the plans already existed, spread over four screens: which sheets count for
the trade (Plans), measuring (🤖 AI Auto Measure/Count on Measure, one sheet at a time; the wall-and-room model, with no
button), approving (Measure) and pricing (the estimate). This puts them in order for each trade the project quotes:

  1. Sheets   - every read sheet of the project: on or off for the trade, has a scale, which one
                the AI reads first, how many of the trade's measurements are on it, and its last AI run.
  2. Measure  - the wall-and-room model (framing, drywall, painting, insulation, flooring, windows and doors, siding,
                HVAC, fencing, landscaping, asphalt: one ask, all sheets the model uses) and/or the AI on one sheet.
  3. Approve  - the trade's measurements waiting for a person.
  4. Price    - the approved measurements put on the estimate (the trade's own "use measurements").

board() reads; measure_from_model() asks first. The other steps use the calls that were already there
(POST /auto-run, /measurements/approve, /estimates/<id>/use-measurements, /sheets/<id>/trade-active).
"""
from __future__ import annotations

import json

from estimator.context import RequestContext
from estimator.errors import EstimatorError, InvalidInput

STEPS = ("sheets", "measure", "approve", "price", "done")


def _project_trades(conn, ctx, est: dict) -> list[str]:
    from estimator.director import engine as director
    try:
        job = director.project_job_for(conn, ctx, est["id"])
    except Exception:  # noqa: BLE001 - no Director job: the estimate's own trades
        job = None
    want = director.project_trades(job) if job else []
    for s in est.get("sections") or []:
        from estimator.estimating import service
        if s["module_id"] not in want and s["module_id"] != service.CUSTOM_MODULE:
            want.append(s["module_id"])
    return want


def _sheets(conn, ctx, est_id: int) -> list[dict]:
    out = []
    sets = [dict(r) for r in conn.execute(
        "SELECT id, original_name, file_type FROM plan_sets WHERE company_id = ? AND estimate_id = ? AND status = 'processed'"
        " ORDER BY id", (ctx.company_id, est_id))]
    for ps in sets:
        for s in conn.execute("SELECT * FROM sheets WHERE company_id = ? AND plan_set_id = ? ORDER BY page_no",
                              (ctx.company_id, ps["id"])):
            vps = [dict(v) for v in conn.execute("SELECT id, label, scale_ratio, is_nts, drawn_by FROM viewports"
                                                 " WHERE sheet_id = ?", (s["id"],))]
            measurable = [v for v in vps if v["scale_ratio"] and not v["is_nts"]]
            out.append({"id": s["id"], "plan_set_id": ps["id"], "file": ps["original_name"], "page_no": s["page_no"],
                        "sheet_no": s["sheet_no"], "title": s["title"], "discipline": s["discipline"],
                        "views": len(vps), "measurable_views": len(measurable),
                        "needs_scale": not measurable and not (vps and all(v["is_nts"] for v in vps)),
                        "all_nts": bool(vps) and all(v["is_nts"] for v in vps)})
    return out


def _ai_order(conn, ctx, sheets: list[dict], module_id: str) -> dict:
    """{sheet_id: rank} - the order the AI reads the trade's sheets in (1 = the one it reads when none is picked)."""
    from estimator.takeoff import llm_takeoff, sheet_trades
    ranked = []
    for ps in sorted({s["plan_set_id"] for s in sheets}, reverse=True):
        try:
            ranked += [r for r in llm_takeoff.pick_foundation_sheets(conn, ctx.company_id, ps, module_id=module_id)
                       if sheet_trades.is_active(conn, ctx.company_id, r["id"], module_id)]
        except Exception:  # noqa: BLE001 - no rules for the trade: no order
            pass
    ranked.sort(key=lambda r: (-r["score"], r["page_no"]))
    return {int(r["id"]): i + 1 for i, r in enumerate(ranked)}


def _runs(conn, ctx, est_id: int, module_id: str) -> dict:
    """{sheet_id: the latest AI run of the trade on that sheet}."""
    out = {}
    try:
        rows = conn.execute("SELECT * FROM auto_runs WHERE company_id = ? AND estimate_id = ? AND module_id = ?"
                            " ORDER BY id", (ctx.company_id, est_id, module_id)).fetchall()
    except Exception:  # noqa: BLE001
        return out
    for r in rows:
        r = dict(r)
        out[r["sheet_id"]] = {"id": r["id"], "status": r["status"], "step": r.get("step"), "error": r.get("error"),
                              "measurements": len(json.loads(r.get("measurement_ids_json") or "[]")),
                              "at": r.get("updated_at") or r.get("created_at")}
    return out


def _model_sheets(conn, ctx, est_id: int) -> dict:
    """The sheets the wall-and-room model uses (its rooms come from them) and the ones it leaves out, with why."""
    from estimator.building import model as building
    try:
        m = building.build(conn, ctx, estimate_id=est_id)
    except EstimatorError as exc:
        return {"used": [], "skipped": [], "note": exc.message, "rooms": 0}
    except Exception as exc:  # noqa: BLE001 - never stop the page
        return {"used": [], "skipped": [], "note": str(exc), "rooms": 0}
    used = sorted({r["sheet_id"] for r in m.get("rooms") or []})
    return {"used": used, "skipped": [{"sheet_id": s["sheet_id"], "why": s["why"]} for s in m.get("skipped_sheets") or []],
            "rooms": len(m.get("rooms") or []), "note": (m.get("summary") or "")}


def board(conn, ctx: RequestContext, estimate_id: int, registry=None) -> dict:
    """Each trade the project quotes, from the plans: its sheets, how it can be measured, what is waiting and what is
    priced, and the next step. Changes nothing."""
    from estimator.api import autorun_api, links
    from estimator.building import trades as model_trades
    from estimator.estimating import service
    from estimator.modules import get_registry
    from estimator.takeoff import llm_takeoff, sheet_trades
    reg = registry or get_registry()
    est = service.get_estimate(conn, ctx, int(estimate_id))
    sheets = _sheets(conn, ctx, est["id"])
    setting = llm_takeoff.llm_setting(conn, ctx.company_id)
    model = _model_sheets(conn, ctx, est["id"]) if sheets else {"used": [], "skipped": [], "rooms": 0, "note": ""}
    sections = {s["module_id"]: s for s in est.get("sections") or []}
    out = []
    for t in _project_trades(conn, ctx, est):
        name = reg.modules[t].name if t in reg.modules else t
        rows = [dict(r) for r in conn.execute(
            "SELECT id, status, sheet_id, feeds, label, qty, unit, calc_json, suggested_qty FROM measurements"
            " WHERE company_id = ? AND estimate_id = ? AND module_id = ?", (ctx.company_id, est["id"], t))]
        counts = {k: sum(1 for r in rows if r["status"] == k) for k in ("proposed", "approved", "rejected")}
        suggested = sum(1 for r in rows if r["status"] == "approved" and r["suggested_qty"] is not None)
        from_model = sum(1 for r in rows if r["status"] != "rejected"
                         and json.loads(r["calc_json"] or "{}").get("from") == "plans")
        on_sheet = {}
        for r in rows:
            if r["sheet_id"] and r["status"] != "rejected":
                on_sheet.setdefault(r["sheet_id"], {"proposed": 0, "approved": 0})[r["status"]] += 1
        order = _ai_order(conn, ctx, sheets, t) if t in autorun_api.STRATEGIES else {}
        runs = _runs(conn, ctx, est["id"], t)
        uses_model = t in model_trades.TRADES
        tsheets = []
        for s in sheets:
            on = sheet_trades.is_active(conn, ctx.company_id, s["id"], t)
            tsheets.append({**s, "on": on, "ai_rank": order.get(s["id"]),
                            "model_uses": uses_model and s["id"] in model["used"],
                            "measured": on_sheet.get(s["id"], {"proposed": 0, "approved": 0}),
                            "last_run": runs.get(s["id"])})
        priced = sections.get(t)
        can_price, changes = False, {}
        if counts["approved"]:
            try:
                _answers, changes = links.answers_from_measurements(conn, ctx, est, t, reg)
                can_price = bool(changes) or priced is None
            except EstimatorError:
                can_price = False
        on_count = sum(1 for s in tsheets if s["on"])
        if not on_count and sheets:
            nxt = "sheets"
        elif counts["proposed"]:
            nxt = "approve"
        elif not counts["approved"]:
            nxt = "measure"
        elif can_price or suggested:
            nxt = "price"
        else:
            nxt = "done"
        running = any(r["status"] == "running" for r in runs.values())
        out.append({
            "module_id": t, "name": name, "next": nxt, "running": running,
            "can_ai": t in autorun_api.STRATEGIES, "can_model": uses_model,
            "sheets": tsheets, "sheets_on": on_count,
            "measurements": {**counts, "suggested": suggested, "from_model": from_model,
                             "waiting_ids": [r["id"] for r in rows if r["status"] == "proposed"],
                             "waiting": [{"id": r["id"], "label": r["label"] or r["feeds"], "qty": r["qty"], "unit": r["unit"],
                                          "sheet_id": r["sheet_id"]} for r in rows if r["status"] == "proposed"][:40]},
            "priced": ({"subtotal_cents": priced["subtotal_cents"], "lines": len(priced["lines"])} if priced else None),
            "can_price": can_price, "changes": changes,
        })
    return {"ok": True, "estimate_id": est["id"], "title": est["title"], "rev": est["rev"], "status": est["status"],
            "sheets": len(sheets), "trades": out, "model": model,
            "ai": {"on": bool(setting["enabled"]), "ready": bool(setting["ready"]),
                   "why_not": setting.get("why_not") or "", "provider": setting.get("provider_label")},
            "totals": est.get("totals")}


def measure_from_model(conn, ctx: RequestContext, estimate_id: int, module_id: str, confirm: bool = False) -> dict:
    """Measure a trade from the wall-and-room model (asks first, listing each number): one proposed measurement per
    question the plans answer, waiting for a person to approve. The same as takeoff_propose from_plans=true."""
    from estimator.building import trades as model_trades
    from estimator.takeoff import from_plans
    module_id = (module_id or "").strip().lower()
    if module_id not in model_trades.TRADES:
        raise InvalidInput(f"the wall-and-room model doesn't measure {module_id} - use 🤖 AI measure on its sheet",
                           module_id=module_id)
    return from_plans.propose(conn, ctx, int(estimate_id), module_id, confirm=confirm)
