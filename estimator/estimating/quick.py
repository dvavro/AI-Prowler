"""Quick estimates: answer a module's questions, get priced line items.

Used for service jobs with no plans (pressure washing, house cleaning…). The
module's manifest lists the questions and the line rules; each line's quantity
is a formula over the answers, run by the sandboxed formula engine.

Answers become formula variables like this:
- number / integer: the number
- boolean: 1 or 0
- choice: the chosen option's factor (e.g. condition "heavy" -> 1.35)

Answering again replaces that section's lines (the answers are stored on the
section, so the estimate always shows where the numbers came from). Hand
changes on the old lines are replaced, with one exception: a price book item
the user picked on a line (an override whose changed fields include price_key)
is carried forward onto the regenerated line for the same rule, so the picked
item (key, cost, description) survives the re-price while the quantity still
comes from the new answers. The rule id (calc_json.rule, the module manifest's
line id) is the stable identity, not the price key, since the user changed it.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

from estimator.context import RequestContext
from estimator.core.formula_engine import FormulaError, evaluate
from estimator.errors import InvalidInput, NotFound
from estimator.estimating import service
from estimator.pricing.price_book import ensure_sample_prices, get_price
from estimator.pricing.stack import LineInput

QTY_PLACES = Decimal("0.0001")
_TRUE = {"true", "yes", "y", "1", "on"}
_FALSE = {"false", "no", "n", "0", "off", ""}

# The fields a price book pick carries forward on a re-price (the quantity still comes from the new answers).
SWAP_FIELDS = ("price_key", "unit_cost_cents", "description")


def _registry(registry=None):
    from estimator.modules import get_registry
    return registry or get_registry()


def questions(module_id: str, registry=None) -> dict:
    mod = _registry(registry).get(module_id)
    if mod.path not in ("quick_estimate", "both"):
        raise InvalidInput(f"module '{module_id}' doesn't support quick estimates", module_id=module_id)
    return {"ok": True, "module": mod.summary(), "questions": [q.as_dict() for q in mod.questions]}


def _coerce(q, value):
    """Return (stored_answer, variable_value) for one question, or raise InvalidInput."""
    where = {"field": q.id}
    if q.type == "boolean":
        if isinstance(value, bool):
            b = value
        elif isinstance(value, (int, Decimal)) and value in (0, 1):
            b = bool(value)
        elif isinstance(value, str) and value.strip().lower() in _TRUE | _FALSE:
            b = value.strip().lower() in _TRUE
        else:
            raise InvalidInput(f"'{q.label}' must be yes or no", **where)
        return b, Decimal(1 if b else 0)
    if q.type == "choice":
        v = str(value)
        for c in q.choices:
            if c["value"] == v:
                return v, c["factor"]
        raise InvalidInput(f"'{q.label}' must be one of: " + ", ".join(c["value"] for c in q.choices),
                           **where, choices=[c["value"] for c in q.choices])
    # number / integer
    if isinstance(value, bool):
        raise InvalidInput(f"'{q.label}' must be a number", **where)
    if isinstance(value, float):
        value = repr(value)
    try:
        d = Decimal(str(value).strip().replace(",", ""))
    except (InvalidOperation, ValueError):
        raise InvalidInput(f"'{q.label}' must be a number", **where) from None
    if not d.is_finite():
        raise InvalidInput(f"'{q.label}' must be a number", **where)
    if q.type == "integer" and d != d.to_integral_value():
        raise InvalidInput(f"'{q.label}' must be a whole number", **where)
    if q.min is not None and d < q.min:
        raise InvalidInput(f"'{q.label}' must be at least {q.min}", **where)
    if q.max is not None and d > q.max:
        raise InvalidInput(f"'{q.label}' must be at most {q.max}", **where)
    stored = int(d) if d == d.to_integral_value() else str(d)
    return stored, d


class Variables(dict):
    """The formula variables (numbers only), plus each list question's rows in .rows:
    {list id: [{"vars": {name: Decimal}, "show": {column: text}}, ...]}."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.rows = {}


def _blank(v) -> bool:
    return v is None or (isinstance(v, str) and not v.strip())


def _coerce_list(q, value) -> tuple[list, list]:
    """A list question's rows: (stored rows, [{"vars", "show"}, ...]). Rows left completely blank are skipped."""
    from estimator.modules.registry import MAX_LIST_ROWS
    if isinstance(value, str):
        try:
            value = json.loads(value) if value.strip() else []
        except ValueError:
            raise InvalidInput(f"'{q.label}' must be a list of rows", field=q.id) from None
    if not isinstance(value, list):
        raise InvalidInput(f"'{q.label}' must be a list of rows", field=q.id)
    cols = {c.id: c for c in q.columns}
    stored, rows = [], []
    for n, row in enumerate(value, start=1):
        if not isinstance(row, dict):
            raise InvalidInput(f"'{q.label}' row {n} must be an object of column -> value", field=q.id, row=n)
        extra = sorted(set(row) - set(cols))
        if extra:
            raise InvalidInput(f"'{q.label}' row {n}: unknown columns {extra}", field=q.id, row=n,
                               valid=list(cols))
        if all(_blank(row.get(c)) for c in cols):
            continue
        if len(stored) >= MAX_LIST_ROWS:
            raise InvalidInput(f"'{q.label}' can have at most {MAX_LIST_ROWS} rows", field=q.id)
        srow, rvars, show = {}, {}, {}
        for c in q.columns:
            v = row.get(c.id)
            if _blank(v):
                v = c.default
            if c.type == "text":
                text = "" if v is None else str(v).strip()[:80]
                srow[c.id] = text
                show[c.id] = text
                continue
            if _blank(v):
                raise InvalidInput(f"'{q.label}' row {n}: please fill in {c.label}", field=q.id, row=n,
                                   column=c.id)
            try:
                s, d = _coerce(c, v)
            except InvalidInput as exc:
                raise InvalidInput(f"'{q.label}' row {n}: {exc.message}", field=q.id, row=n, column=c.id) from None
            srow[c.id] = s
            rvars[c.id] = d
            if c.type == "choice":
                ch = next(x for x in c.choices if x["value"] == s)
                rvars.update(ch.get("vars") or {})
                show[c.id] = ch["label"]
            else:
                show[c.id] = str(s)
        stored.append(srow)
        rows.append({"vars": rvars, "show": show})
    return stored, rows


def resolve_answers(mod, answers: dict) -> tuple[dict, dict]:
    """Validate answers against the module's questions. Returns (stored answers, formula variables)."""
    if not isinstance(answers, dict):
        raise InvalidInput("answers must be an object of question id -> answer")
    unknown = sorted(set(answers) - {q.id for q in mod.questions})
    if unknown:
        raise InvalidInput(f"unknown questions: {unknown}", unknown=unknown,
                           valid=[q.id for q in mod.questions])
    stored, variables, missing = {}, Variables(), []
    for q in mod.questions:
        if q.type == "list":
            stored[q.id], rows = _coerce_list(q, answers.get(q.id) or [])
            if q.required and not rows:
                missing.append(q.id)
                continue
            variables.rows[q.id] = rows
            for name, formula in q.totals:
                total = Decimal(0)
                for r in rows:
                    try:
                        total += evaluate(formula, r["vars"])
                    except FormulaError as exc:
                        raise InvalidInput(f"'{q.label}' total {name} couldn't be worked out: {exc}",
                                           field=q.id) from None
                variables[name] = total
            continue
        if q.id in answers and answers[q.id] is not None and answers[q.id] != "":
            value = answers[q.id]
        elif q.default is not None:
            value = q.default
        elif q.required:
            missing.append(q.id)
            continue
        else:
            value = False if q.type == "boolean" else 0 if q.type in ("number", "integer") else None
            if value is None:
                missing.append(q.id)
                continue
        stored[q.id], variables[q.id] = _coerce(q, value)
    if missing:
        raise InvalidInput("please answer: " + ", ".join(missing), missing=missing)
    return stored, variables


def build_lines(mod, variables: dict) -> list[dict]:
    """Evaluate the module's line rules. Lines whose `when` is false or quantity is 0 are left out."""
    out = []
    all_rows = getattr(variables, "rows", {}) or {}
    for rule in mod.lines:
        if rule.per_row is None:
            runs = [(None, dict(variables), rule.description, {})]
        else:                                  # one line per row of the list, with that row's columns
            runs = [(n, {**variables, **r["vars"]}, _fill(rule.description, r["show"]), r["show"])
                    for n, r in enumerate(all_rows.get(rule.per_row) or [], start=1)]
        for row, env, description, show_row in runs:
            where = rule.id if row is None else f"{rule.id} (row {row})"
            try:
                if rule.when is not None and not evaluate(rule.when, env):
                    continue
                qty = evaluate(rule.quantity, env).quantize(QTY_PLACES, rounding=ROUND_HALF_UP)
                waste = evaluate(rule.waste, env)
                show = evaluate(rule.show, env) if rule.show else None
            except FormulaError as exc:
                raise InvalidInput(f"line '{where}' couldn't be calculated: {exc}", line=rule.id) from None
            if qty < 0:
                raise InvalidInput(f"line '{where}' came out negative ({qty}); check the answers", line=rule.id)
            if qty == 0:
                continue
            p = {"rule": rule, "quantity": qty, "waste_pct": waste, "show": show,
                 "description": description, "key": line_key(rule.id, row)}
            if row is not None:
                p["row"] = row
            if getattr(rule, "merge_into_row", False) and rule.merge_text:
                p["merge_text"] = _fill(rule.merge_text, show_row)
            out.append(p)
    return _merge_into_rows(out)


def _merge_into_rows(planned: list[dict]) -> list[dict]:
    """2026-12-01 (David): a merge_into_row line (a window's shape premium) joins its row's main line - one line per
    window - instead of reading like a second window. The main line is the first non-merged line of the same list
    row priced per the same unit; with none, the line stays on its own."""
    mains = {}
    for p in planned:
        r = p["rule"]
        if p.get("row") is not None and not getattr(r, "merge_into_row", False):
            mains.setdefault((r.per_row, p["row"], r.unit), p)
    out = []
    for p in planned:
        r = p["rule"]
        main = mains.get((r.per_row, p.get("row"), r.unit)) if getattr(r, "merge_into_row", False) else None
        if main is None:
            out.append(p)
            continue
        main.setdefault("addons", []).append(p)
        if p.get("merge_text"):
            main["description"] = f"{main['description']} — {p['merge_text']}"
    return out


def addon_cents(conn, company_id: str, mod, p: dict) -> tuple[int, list[dict], list[str]]:
    """What a planned line's folded-in lines add to its unit cost: (cents per main unit, what was folded in for the
    line's calc, the sample price keys used). Each add-on's total (its price x its quantity) is spread over the main
    line's quantity, so the line total is the same as the separate lines were."""
    extra_total, parts, samples = Decimal(0), [], []
    for a in p.get("addons") or []:
        rule = a["rule"]
        price = get_price(conn, company_id, rule.price_key)
        if price is None:
            cost, sample = mod.sample_prices[rule.price_key].cost_cents, True
        else:
            if price.unit != rule.unit:
                raise InvalidInput(f"your price '{rule.price_key}' is per {price.unit} but this line is per"
                                   f" {rule.unit}; fix the price book", price_key=rule.price_key)
            cost, sample = price.cost_cents, price.is_sample
        if sample:
            samples.append(rule.price_key)
        extra_total += Decimal(cost) * a["quantity"]
        parts.append({"rule": rule.id, "price_key": rule.price_key, "unit_cost_cents": int(cost),
                      "quantity": service.qty_text(a["quantity"])})
    if not parts or not p["quantity"]:
        return 0, parts, samples
    per_unit = (extra_total / p["quantity"]).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    return int(per_unit), parts, samples


def line_key(rule_id: str, row=None) -> str:
    """A planned line's identity across re-prices: the rule id, plus '#<row>' for a per-row line."""
    return rule_id if row is None else f"{rule_id}#{row}"


def _fill(template: str, show: dict) -> str:
    """A per-row description with its {column} names filled in; an empty "( )" (a blank location) drops out."""
    text = re.sub(r"\{(\w+)\}", lambda m: str(show.get(m.group(1), "")), template)
    # 2026-12-01: a choice left at "—" (a door's swing or glass pattern not chosen) drops out with its comma
    text = re.sub(r",\s*—(?=\s*(,|\(|$))", "", text)
    text = re.sub(r"\(\s*\)", "", text)
    return re.sub(r"\s{2,}", " ", text).strip(" ,-")


def check_warnings(mod, variables: dict) -> list[str]:
    """2026-11-27 (Jamie): the module's checks that these answers trip - answers that price but probably aren't what
    the person meant (a hedge 'by the foot' with no length charges the 42 ft minimum). Shown with the price."""
    out = []
    for c in getattr(mod, "checks", ()) or ():
        try:
            if evaluate(c["when"], variables):
                out.append(c["say"])
        except FormulaError:
            continue
    return out


def plan_items(conn, company_id: str, mod, answers: dict) -> tuple[list, bool, dict]:
    """Price a module's answers without saving anything: (pricing-stack lines, uses sample prices, answers)."""
    stored, variables = resolve_answers(mod, answers)
    items, samples = [], False
    for p in build_lines(mod, variables):
        rule = p["rule"]
        price = get_price(conn, company_id, rule.price_key)
        if price is None:
            sp = mod.sample_prices[rule.price_key]
            cost, sample = sp.cost_cents, True
        else:
            cost, sample = price.cost_cents, price.is_sample
        extra, _parts, extra_samples = addon_cents(conn, company_id, mod, p)     # a folded-in shape premium
        cost += extra
        samples = samples or sample or bool(extra_samples)
        items.append(LineInput(rule.kind, p["quantity"], rule.unit, cost, p["waste_pct"],
                               p.get("description", rule.description), p.get("key", rule.id),
                               getattr(mod, "category", "") or ""))
    return items, samples, stored


def _swaps_to_carry(conn, ctx, mod, sid: int, rules_now: set) -> tuple[dict, list]:
    """Price book items the user picked on the old lines, by rule id, that a re-price must keep.

    A pick is an override whose changed fields include price_key; the line's rule id is the stable identity, not
    the price key, since the user changed the key. Returns ({rule_id: pick}, [warnings]) — a pick whose item is
    gone from the book, or priced per another unit now, can't be carried and is reported instead of failing the
    re-price. Picks on rules the new answers don't make (the line is gone) are left out quietly.
    """
    rules = {r.id: r for r in mod.lines}
    swaps, warnings = {}, []
    for li in conn.execute("SELECT * FROM line_items WHERE trade_section_id = ? AND override_by IS NOT NULL",
                           (sid,)):
        calc = json.loads(li["calc_json"] or "{}")
        ov = calc.get("override") or {}
        if "price_key" not in (ov.get("changed") or {}):
            continue
        rule = rules.get(calc.get("rule") or "")
        key = line_key(rule.id, calc.get("row")) if rule is not None else None
        if rule is None or key not in rules_now:
            continue
        price = get_price(conn, ctx.company_id, li["price_key"])
        if price is None:
            warnings.append(f"the price book item '{li['price_key']}' on the {rule.description} line is gone, so"
                            " that line went back to the trade's item")
            continue
        if price.unit != rule.unit:
            warnings.append(f"the price book item '{li['price_key']}' is per {price.unit} now, not per {rule.unit},"
                            f" so the {rule.description} line went back to the trade's item")
            continue
        swaps[key] = {"price_key": li["price_key"], "unit_cost_cents": int(li["unit_cost_cents"]),
                          "description": li["description"], "sample": price.is_sample,
                          "reason": li["override_reason"]}
    return swaps, warnings


def _replaced_hand_changes(conn, sid: int, swaps: dict) -> int:
    """How many overridden lines lose at least one hand change to the re-price.

    A line whose override is only a price book pick that is carried forward loses nothing; anything else (a
    quantity or waste change, a cost change on its own, or a pick that can't be carried) is replaced.
    """
    n = 0
    for li in conn.execute("SELECT * FROM line_items WHERE trade_section_id = ? AND override_by IS NOT NULL",
                           (sid,)):
        calc = json.loads(li["calc_json"] or "{}")
        changed = set(((calc.get("override") or {}).get("changed") or {}))
        if changed and changed <= set(SWAP_FIELDS) and "price_key" in changed \
                and line_key(calc.get("rule") or "", calc.get("row")) in swaps:
            continue
        n += 1
    return n


def _carry_swap(conn, ctx, line_id: int, rule, planned_line: dict, price, swap: dict, calc: dict) -> None:
    """Put a carried price book pick onto a regenerated line, as an override of the trade's own item."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    original = {"quantity": service.qty_text(planned_line["quantity"]), "unit_cost_cents": price.cost_cents,
                "waste_pct": str(planned_line["waste_pct"]),
                "description": planned_line.get("description", rule.description),
                "price_key": rule.price_key}
    new = {"price_key": swap["price_key"], "unit_cost_cents": swap["unit_cost_cents"],
           "description": swap["description"]}
    changed = {k: {"from": original[k], "to": v} for k, v in new.items() if str(v) != str(original[k])}
    calc["override"] = {"original": original, "changed": changed, "by": ctx.actor, "at": now,
                        "reason": swap["reason"] or "kept from before"}
    calc["sample_price"] = swap["sample"]
    conn.execute("UPDATE line_items SET price_key = ?, unit_cost_cents = ?, description = ?, calc_json = ?,"
                 " override_by = ?, override_reason = ?, override_at = ?, updated_at = ? WHERE id = ?",
                 (swap["price_key"], swap["unit_cost_cents"], swap["description"], json.dumps(calc),
                  ctx.actor, swap["reason"] or "kept from before", now, now, line_id))


def _refuse_trade_off(conn, ctx, estimate_id: int, mod) -> None:
    """A trade switched off in AI-Prowler's 🏗 Estimator tab (2026-11-17, David: "we don't do this trade") can't be
    added to an estimate. One the estimate already has can still be priced again (Edit answers keeps working)."""
    from estimator.agent_manager.configs import trades_off
    if mod.id not in trades_off(conn, ctx.company_id):
        return
    if conn.execute("SELECT 1 FROM trade_sections WHERE estimate_id = ? AND module_id = ?",
                    (int(estimate_id), mod.id)).fetchone():
        return
    raise InvalidInput(f"{mod.name} is switched off - turn it on in AI-Prowler's 🏗 Estimator tab (Trades) to quote it",
                       module_id=mod.id)


def answer(conn, ctx: RequestContext, estimate_id: int, module_id: str, answers: dict, rev: int,
           registry=None) -> dict:
    """Price a quick estimate from answers, replacing that module's section on the estimate."""
    reg = _registry(registry)
    mod = reg.get(module_id)
    if mod.path not in ("quick_estimate", "both"):
        raise InvalidInput(f"module '{module_id}' doesn't support quick estimates", module_id=module_id)
    _refuse_trade_off(conn, ctx, estimate_id, mod)
    stored, variables = resolve_answers(mod, answers)
    planned = build_lines(mod, variables)
    warnings: list[str] = check_warnings(mod, variables)
    carried = 0
    # Price it: the tax agent looks up this trade's tax at the job site first when it isn't cached (outside the write
    # transaction - it can take a minute). Its problem, if any, shows in the estimate's tax note.
    from estimator.estimating import tax_guide
    if conn.execute("SELECT 1 FROM estimates WHERE id = ?", (estimate_id,)).fetchone():
        looked = tax_guide.ensure_rules(conn, ctx, estimate_id, [module_id])
        if looked.get("problem"):
            warnings.append(f"Sales tax wasn't looked up: {looked['problem']}")
    with service.transaction(conn):
        service._check_writable(conn, ctx, estimate_id, rev, service.QUICK_ROLES)
        seeded = ensure_sample_prices(conn, ctx.company_id, mod, actor=ctx.actor)
        sid = service._section_id(conn, ctx, estimate_id, module_id, mod.version)
        rules_now = {p["key"] for p in planned}
        swaps, swap_warnings = _swaps_to_carry(conn, ctx, mod, sid, rules_now)
        replaced = _replaced_hand_changes(conn, sid, swaps)
        if replaced:
            warnings.append(f"{replaced} hand change(s) on the old {mod.name} lines were replaced by the new pricing")
        warnings.extend(swap_warnings)
        conn.execute("DELETE FROM line_items WHERE trade_section_id = ?", (sid,))
        conn.execute("UPDATE trade_sections SET params_json = ?, module_version = ?, needs_reprice = 0 WHERE id = ?",
                     (json.dumps(stored), mod.version, sid))
        sample_keys = []
        for order, p in enumerate(planned):
            rule = p["rule"]
            price = get_price(conn, ctx.company_id, rule.price_key)
            if price is None:   # only possible if the price exists with a future date only
                raise NotFound(f"no current price for '{rule.price_key}'", price_key=rule.price_key)
            if price.unit != rule.unit:
                raise InvalidInput(f"your price '{rule.price_key}' is per {price.unit} but this line is per"
                                   f" {rule.unit}; fix the price book", price_key=rule.price_key)
            key = p["key"]
            if key in swaps:
                if swaps[key]["sample"]:
                    sample_keys.append(swaps[key]["price_key"])
            elif price.is_sample:
                sample_keys.append(rule.price_key)
            extra, parts, extra_samples = addon_cents(conn, ctx.company_id, mod, p)
            sample_keys.extend(extra_samples)
            calc = {"rule": rule.id, "formula": rule.quantity, "quantity": service.qty_text(p["quantity"]),
                    "sample_price": price.is_sample or bool(extra_samples)}
            if parts:     # 2026-12-01: what was folded into this line (a window's shape premium), for the record
                calc["includes"] = parts
                calc["base_unit_cost_cents"] = price.cost_cents
            if p.get("row") is not None:          # a per-row line (list question): which row it came from
                calc["row"] = p["row"]
                calc["per_row"] = rule.per_row
            if p.get("show") is not None:      # what the customer's quote shows (2026-11-15)
                calc["show_quantity"] = service.qty_text(p["show"])
                calc["show_unit"] = rule.show_unit
            lid = service._insert_line(
                conn, ctx, sid, kind=rule.kind, description=p.get("description", rule.description),
                quantity=p["quantity"], unit=rule.unit, unit_cost_cents=price.cost_cents + extra, waste_pct=p["waste_pct"],
                price_key=rule.price_key, sort_order=order, calc=calc)
            if key in swaps:
                _carry_swap(conn, ctx, lid, rule, p, price, swaps[key], calc)
                carried += 1
        if carried:
            warnings.append(f"kept the price book item you picked on {carried} line(s)")
        if sample_keys:
            # named as the Price Book shows them, not by key (2026-12-04, David: UX review U3 - people read this)
            def _named(k):
                pr = get_price(conn, ctx.company_id, k)
                return (getattr(pr, "description", None) or k) if pr is not None else k
            warnings.append("These prices are samples, not yours yet: "
                            + ", ".join(dict.fromkeys(_named(k) for k in sample_keys))
                            + ". Set your own in the price book before sending this bid.")
        service._log(conn, ctx, estimate_id, "quick_estimate_answered",
                     {"module_id": module_id, "answers": stored, "lines": len(planned),
                      "seeded_sample_prices": seeded, "swaps_kept": carried})
        service._recalculate(conn, ctx, estimate_id, reg)
        service._bump(conn, ctx, estimate_id)
    _tell_director(conn, ctx, estimate_id, mod, stored)
    result = service.get_estimate(conn, ctx, estimate_id)
    result["warnings"] = warnings
    return result


def _tell_director(conn, ctx, estimate_id: int, mod, stored: dict) -> None:
    """A quick quote's Director job keeps the answers too and prices from them after a reopen. Priced on the project or estimate page, they stayed
    as they were: a second reopen quietly put the old size and price back (2026-12-29)."""
    from estimator.director import engine
    from estimator.director import jobs as jobstore
    job = engine.project_job_for(conn, ctx, estimate_id)
    if not job or job["lane"] not in ("quick_quote", "standard_estimate") or not job["module_id"] or job["state"] in ("done", "cancelled"):
        return
    main = job["module_id"] == mod.id
    has = job["answers"] if main else job["trades"].get(mod.id)
    try:
        if has is not None and resolve_answers(mod, has)[0] == stored:
            return
    except InvalidInput:
        pass
    if main:
        job["answers"] = dict(stored)
    else:
        job["trades"][mod.id] = dict(stored)
    with service.transaction(conn):
        jobstore.save_job(conn, ctx, job)
