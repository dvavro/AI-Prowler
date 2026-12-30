"""The highlights on a job's pictures against its price (2026-12-29, the owner: "I made changes to the markup drawing that changed the square footage
... the director did not sense that and I don't see a reprice option").

What was measured on the pictures (job_pictures.py, info.totals) is compared with the answers the estimate was priced with. A difference is something
to ask about, never changed by itself: reprice() puts the new sizes in, keep() leaves the price as it is until something else is measured. An approved
or sent estimate is reopened first, the same way as "Update from the plans".
"""
from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation

from estimator.context import RequestContext
from estimator.errors import ConfirmationRequired, InvalidInput, NotEditable, PermissionDenied

UNITS = {"sqft": "sq ft", "lf": "ft"}
KEPT = "measured_kept"


def measured(conn, ctx: RequestContext, estimate_id: int) -> dict[tuple[str, str], int]:
    """{(service, question): the size over all the pictures}."""
    from estimator.estimating import job_pictures
    out: dict[tuple[str, str], int] = {}
    for p in job_pictures.listing(conn, ctx, estimate_id):
        for t in (p["info"].get("totals") if isinstance(p["info"], dict) else None) or []:
            try:
                key = (str(t["module"]), str(t["id"]))
                out[key] = out.get(key, 0) + int(round(float(t["value"])))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def _signature(sizes: dict) -> dict:
    return {f"{m}.{q}": v for (m, q), v in sorted(sizes.items())}


def _kept(conn, ctx, estimate_id: int) -> dict | None:
    r = conn.execute("SELECT after_json FROM estimate_events WHERE company_id = ? AND estimate_id = ? AND action = ? ORDER BY id DESC LIMIT 1",
                     (ctx.company_id, int(estimate_id), KEPT)).fetchone()
    return (json.loads(r["after_json"] or "{}").get("measured")) if r else None


def _number(value) -> Decimal:
    try:
        return Decimal(str(value).replace(",", "").strip() or "0")
    except InvalidOperation:
        return Decimal(0)


def differences(conn, ctx, est: dict, registry=None) -> list[dict]:
    """Where a priced service says something else than its pictures: [{module_id, name, question, label, unit, from, to}]."""
    from estimator.modules import get_registry
    mods = (registry or get_registry()).modules
    sizes = measured(conn, ctx, est["id"])
    out = []
    for sec in est["sections"]:
        mod = mods.get(sec["module_id"])
        if mod is None or not sec.get("lines"):
            continue
        answers, questions = sec.get("answers") or {}, {q.id: q for q in mod.questions}
        for (mid, qid), size in sizes.items():
            q = questions.get(qid) if mid == mod.id else None
            if q is None or q.type not in ("number", "integer"):
                continue
            if q.max is not None and size > q.max:
                size = int(q.max)
            was = _number(answers.get(qid) or 0)
            if was != size:
                out.append({"module_id": mod.id, "name": mod.name, "question": qid, "label": q.label.replace(" (optional)", ""), "unit": q.unit or "",
                            "from": int(was) if was == int(was) else float(was), "to": size})
    return out


def _said(c: dict) -> str:
    unit = UNITS.get(c["unit"], "")
    return f"{c['label']} {c['from']:,} \u2192 {c['to']:,}" + (f" {unit}" if unit else "")


def pending(conn, ctx: RequestContext, est, registry=None) -> dict | None:
    """What the Director says about it, or None: nothing differs, it was answered with keep(), or it can't be changed any more."""
    from estimator.estimating import reopen, service
    if not isinstance(est, dict):
        est = service.get_estimate(conn, ctx, int(est))
    open_now = est["status"] in service.EDITABLE_STATUSES
    if ctx.role not in service.EDIT_ROLES or not (open_now or reopen.can_reopen(conn, est)):
        return None
    diff = differences(conn, ctx, est, registry)
    if not diff or _kept(conn, ctx, est["id"]) == _signature(measured(conn, ctx, est["id"])):
        return None
    return {"changes": diff, "rev": est["rev"], "status": est["status"], "reopens": not open_now,
            "say": "What's highlighted on the pictures changed since this was priced: " + "; ".join(_said(c) for c in diff) + "."}


def reprice(conn, ctx: RequestContext, estimate_id: int, rev, confirm: bool = False, registry=None) -> dict:
    """Price it again with the measured sizes; asks first. The other answers stay as they are."""
    from estimator.core.units.money import format_cents
    from estimator.estimating import quick, reopen, service
    from estimator.modules import get_registry
    reg = registry or get_registry()
    if ctx.role not in service.EDIT_ROLES:
        raise PermissionDenied("only the owner, a manager or a staff member can price this again", role=ctx.role)
    est = service.get_estimate(conn, ctx, int(estimate_id))
    if rev is None or int(rev) != int(est["rev"]):
        raise service.StaleRevision(f"estimate {est['id']} changed since you read it", estimate_id=est["id"], current_rev=int(est["rev"]))
    diff = differences(conn, ctx, est, reg)
    if not diff:
        raise InvalidInput("the price already matches what's highlighted on the pictures", estimate_id=est["id"])
    locked = est["status"] not in service.EDITABLE_STATUSES
    if locked and not reopen.can_reopen(conn, est):
        raise NotEditable(f"estimate {est['id']} is {est['status']}; make a change order or a new version to change it", estimate_id=est["id"], status=est["status"])
    said = "; ".join(_said(c) for c in diff)
    before = (est.get("totals") or {}).get("total_cents", 0)
    if not confirm:
        ask = f"Price it again with the new size? {said}. It's {format_cents(before)} now."
        if locked:
            ask += (f" It's {est['status']}, so it goes back to draft first: a quote that wasn't sent yet is voided, one that was sent is replaced by an "
                    "updated one, and you approve it again.")
        raise ConfirmationRequired(ask, estimate_id=est["id"], total_cents=before, reopens=locked)
    if locked:
        reopen.reopen(conn, ctx, est["id"], est["rev"], reason=f"New sizes on the pictures: {said}"[:480], confirm=True)
    for mid in dict.fromkeys(c["module_id"] for c in diff):
        cur = service.get_estimate(conn, ctx, est["id"])
        answers = dict(next(s for s in cur["sections"] if s["module_id"] == mid)["answers"] or {})
        answers.update({c["question"]: c["to"] for c in diff if c["module_id"] == mid})
        quick.answer(conn, ctx, est["id"], mid, answers, cur["rev"], reg)
    out = service.get_estimate(conn, ctx, est["id"])
    return {"estimate_id": est["id"], "rev": out["rev"], "status": out["status"], "reopened": locked, "changes": diff,
            "total_cents": (out["totals"] or {}).get("total_cents", 0), "before_cents": before}


def keep(conn, ctx: RequestContext, estimate_id: int) -> dict:
    """The price stays, whatever the pictures say. Asked again only when something else is measured."""
    from estimator.estimating import service
    if ctx.role not in service.QUICK_ROLES:
        raise PermissionDenied("your role can't change an estimate", role=ctx.role)
    est = service.get_estimate(conn, ctx, int(estimate_id))
    if not differences(conn, ctx, est):
        return {"kept": False}
    with service.transaction(conn):
        service._log(conn, ctx, est["id"], KEPT, {"measured": _signature(measured(conn, ctx, est["id"]))})
    return {"kept": True}
