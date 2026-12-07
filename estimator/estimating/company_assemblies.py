"""Company assemblies (takeoff parity F5, 2026-12-03): the company's own priced recipes beside the trade modules.

The trade modules are the built-in assemblies (est_get_assemblies / est_apply_assembly). A company assembly is a small
recipe a contractor uses again and again - "10x12 pressure-treated deck", "Bathroom exhaust fan install", "R-38 attic
blow-in" - made of:

- inputs: the numbers and choices it asks for (number, integer, choice, boolean), each with a default. An input can
  name the trade question it can be measured as ("flooring.area_sqft"): the estimate's approved measurements fill it;
- components: one priced line each - a price book key, a quantity formula over the inputs, waste, and an optional
  "when" formula - using the same sandboxed formula engine as the trade manifests;
- options: named sets of answers (good / better / best).

Every save is checked like a module manifest (ids, formulas, the variables they use, price keys and their units, and a
test pricing with the default answers) and becomes a new version; the newest active version is the one used. Applying
one to an estimate puts its lines in the estimate's own-lines section (the trade sections are rebuilt when a trade is
priced again, which would wipe them), each line marked with the assembly and version; applying it again replaces its
earlier lines. Saving and applying ask first; the owner, managers and staff save and apply.

Starter kits (assembly_starters.json) are ready-made assemblies for common jobs; the company copies one and edits it.
The AI drafts with assembly_draft (it gets the price book items and the rules, and returns nothing saved); the person
saves with assembly_save.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import ConfirmationRequired, InvalidInput, NotFound, PermissionDenied
from estimator.estimating import service

KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,59}$")
ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
INPUT_TYPES = ("number", "integer", "choice", "boolean")
LINE_KINDS = ("material", "labor", "equipment", "sub", "other")
MAX_INPUTS, MAX_COMPONENTS, MAX_OPTIONS, MAX_CHOICES = 30, 60, 10, 20
SAVE_ROLES = service.EDIT_ROLES                      # owner, manager, staff
STARTERS = Path(__file__).with_name("assembly_starters.json")
RESERVED = {"ceil", "floor", "round", "ceil_to", "sqrt", "min", "max", "clamp", "true", "false"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _confirm(confirm: bool, message: str, **details) -> None:
    if not confirm:
        raise ConfirmationRequired(message + " Call again with confirm=true.", **details)


def _role(ctx: RequestContext, roles, what: str) -> None:
    if ctx.role not in roles:
        raise PermissionDenied(f"role '{ctx.role}' can't {what}", role=ctx.role)


def _registry():
    from estimator.modules import get_registry
    return get_registry()


def key_for(name: str) -> str:
    k = re.sub(r"[^a-z0-9]+", "_", str(name or "").lower()).strip("_")
    k = k if k[:1].isalpha() else "a_" + k
    return k[:60] or "assembly"


# ---------------------------------------------------------------- prices

def price_of(conn, company_id: str, key: str) -> dict | None:
    """The company's price for a key, else the trade's sample price: {cost_cents, unit, description, kind, sample}."""
    from estimator.pricing import price_book
    p = price_book.get_price(conn, company_id, key)
    if p is not None:
        return {"cost_cents": p.cost_cents, "unit": p.unit, "description": p.description, "kind": p.kind,
                "sample": bool(p.is_sample)}
    mod, sp = price_book._module_defaults(None).get(key, (None, None))
    if sp is None:
        return None
    return {"cost_cents": sp.cost_cents, "unit": sp.unit, "description": sp.description, "kind": sp.kind,
            "sample": True}


def _unit(u) -> str:
    from estimator.core.units.units import normalize_unit
    try:
        return normalize_unit(str(u or "").strip())
    except Exception:  # noqa: BLE001
        raise InvalidInput(f"'{u}' isn't a unit the Estimator knows (sqft, lf, ea, hr, cuyd, sq, gal ...)") from None


# ---------------------------------------------------------------- checking a definition

def _num(v, where: str) -> Decimal:
    try:
        d = Decimal(str(v))
    except (InvalidOperation, ValueError):
        raise InvalidInput(f"{where} must be a number, not {v!r}") from None
    if not d.is_finite():
        raise InvalidInput(f"{where} must be a number")
    return d


def _clean_inputs(raw, problems: list) -> list[dict]:
    if not isinstance(raw, list) or not raw:
        problems.append("give at least one input (what the assembly asks for, e.g. the deck's length)")
        return []
    if len(raw) > MAX_INPUTS:
        problems.append(f"at most {MAX_INPUTS} inputs")
    out, seen = [], set()
    reg = None
    for n, i in enumerate(raw[:MAX_INPUTS], 1):
        if not isinstance(i, dict):
            problems.append(f"input {n} must be an object")
            continue
        iid = str(i.get("id") or "").strip().lower()
        where = f"input '{iid or n}'"
        if not ID_RE.match(iid) or iid in RESERVED:
            problems.append(f"{where}: the id must be lower-case letters, digits and _ (e.g. deck_length_ft)")
            continue
        if iid in seen:
            problems.append(f"{where}: two inputs have this id")
            continue
        seen.add(iid)
        typ = str(i.get("type") or "number").strip().lower()
        if typ not in INPUT_TYPES:
            problems.append(f"{where}: type must be one of {', '.join(INPUT_TYPES)}")
            continue
        q = {"id": iid, "label": str(i.get("label") or iid.replace("_", " ")).strip()[:120], "type": typ,
             "help": str(i.get("help") or "").strip()[:300]}
        try:
            if typ in ("number", "integer"):
                if i.get("unit"):
                    q["unit"] = _unit(i["unit"])
                for k in ("min", "max"):
                    if i.get(k) not in (None, ""):
                        q[k] = str(_num(i[k], f"{where} {k}"))
                d = _num(i.get("default", 0), f"{where} default")
                if typ == "integer" and d != d.to_integral_value():
                    raise InvalidInput(f"{where}: the default of a whole-number input must be whole")
                q["default"] = str(d)
                src = str(i.get("from_measurement") or "").strip()
                if src:
                    reg = reg or _registry()
                    mid, _, qid = src.partition(".")
                    try:
                        mq = reg.get(mid).question(qid)
                    except Exception:  # noqa: BLE001
                        raise InvalidInput(f"{where}: from_measurement '{src}' isn't a trade question "
                                           "(module.question, e.g. flooring.area_sqft)") from None
                    if mq.type not in ("number", "integer"):
                        raise InvalidInput(f"{where}: '{src}' isn't a number a measurement can fill")
                    q["from_measurement"] = f"{mid}.{qid}"
            elif typ == "choice":
                ch = i.get("choices")
                if not isinstance(ch, list) or len(ch) < 2 or len(ch) > MAX_CHOICES:
                    raise InvalidInput(f"{where}: a choice needs 2 to {MAX_CHOICES} choices")
                choices, values = [], set()
                for k, c in enumerate(ch, 1):
                    c = c if isinstance(c, dict) else {"value": c}
                    v = str(c.get("value") or "").strip().lower()
                    if not ID_RE.match(v) or v in values:
                        raise InvalidInput(f"{where}: each choice needs its own value (letters, digits, _)")
                    values.add(v)
                    choices.append({"value": v, "label": str(c.get("label") or v.replace("_", " "))[:120],
                                    "factor": str(_num(c.get("factor", k), f"{where} choice '{v}' factor"))})
                q["choices"] = choices
                default = str(i.get("default") or choices[0]["value"]).strip().lower()
                if default not in values:
                    raise InvalidInput(f"{where}: the default '{default}' isn't one of its choices")
                q["default"] = default
            else:
                q["default"] = bool(i.get("default", False))
        except InvalidInput as exc:
            problems.append(exc.message)
            continue
        out.append(q)
    return out


def _clean_components(conn, company_id, raw, inputs: list, problems: list, warnings: list) -> list[dict]:
    from estimator.core.formula_engine.evaluator import FormulaError, formula_variables
    if not isinstance(raw, list) or not raw:
        problems.append("give at least one component (a priced line)")
        return []
    if len(raw) > MAX_COMPONENTS:
        problems.append(f"at most {MAX_COMPONENTS} components")
    names = {i["id"] for i in inputs}
    out, seen = [], set()
    for n, c in enumerate(raw[:MAX_COMPONENTS], 1):
        if not isinstance(c, dict):
            problems.append(f"component {n} must be an object")
            continue
        cid = str(c.get("id") or f"c{n}").strip().lower()
        where = f"component '{cid}'"
        if not ID_RE.match(cid) or cid in seen:
            problems.append(f"{where}: each component needs its own id (letters, digits, _)")
            continue
        seen.add(cid)
        key = str(c.get("price_key") or "").strip()
        p = price_of(conn, company_id, key) if key else None
        if p is None:
            problems.append(f"{where}: there's no price '{key}' in the price book - add it first (pricebook_update)"
                            if key else f"{where}: give its price_key from the price book")
            continue
        try:
            unit = _unit(c.get("unit") or p["unit"])
        except InvalidInput as exc:
            problems.append(f"{where}: {exc.message}")
            continue
        if unit != _unit(p["unit"]):
            problems.append(f"{where}: the price '{key}' is per {p['unit']}, but the component is per {unit}")
            continue
        kind = str(c.get("kind") or p["kind"] or "material").strip().lower()
        if kind not in LINE_KINDS:
            problems.append(f"{where}: kind must be one of {', '.join(LINE_KINDS)}")
            continue
        comp = {"id": cid, "description": str(c.get("description") or p["description"]).strip()[:200], "kind": kind,
                "unit": unit, "price_key": key, "quantity": str(c.get("quantity") or "").strip(),
                "waste": "0", "when": str(c.get("when") or "").strip() or None}
        try:
            w = _num(c.get("waste") or 0, f"{where} waste")
            if w < 0 or w > 1:
                raise InvalidInput(f"{where}: waste is a fraction from 0 to 1 (0.10 = 10%)")
            comp["waste"] = str(w)
            for field in ("quantity", "when"):
                f = comp[field]
                if field == "quantity" and not f:
                    raise InvalidInput(f"{where}: give its quantity formula (e.g. length_ft * width_ft)")
                if f:
                    unknown = formula_variables(f) - names
                    if unknown:
                        raise InvalidInput(f"{where}: the {field} formula uses {', '.join(sorted(unknown))}, which "
                                           f"isn't an input (inputs: {', '.join(sorted(names)) or 'none'})")
        except InvalidInput as exc:
            problems.append(exc.message)
            continue
        except FormulaError as exc:
            problems.append(f"{where}: {exc}")
            continue
        if p["sample"]:
            warnings.append(f"'{key}' is a sample price; set your own in the price book")
        out.append(comp)
    return out


def _clean_options(raw, inputs: list, problems: list) -> list[dict]:
    if raw in (None, "", []):
        return []
    if not isinstance(raw, list) or len(raw) > MAX_OPTIONS:
        problems.append(f"options must be a list of at most {MAX_OPTIONS}")
        return []
    out, seen = [], set()
    for n, o in enumerate(raw, 1):
        oid = str((o or {}).get("id") or "").strip().lower() if isinstance(o, dict) else ""
        if not ID_RE.match(oid) or oid in seen:
            problems.append(f"option {n}: each option needs its own id (e.g. good, better, best)")
            continue
        seen.add(oid)
        own = o.get("answers") or {}
        try:
            ans = _coerce_answers(inputs, own)                 # checked, but only the answers it sets are kept
        except InvalidInput as exc:
            problems.append(f"option '{oid}': {exc.message}")
            continue
        out.append({"id": oid, "label": str(o.get("label") or oid).strip()[:120],
                    "answers": {k: _shown(v) for k, v in ans.items() if k in own}})
    return out


def check(conn, company_id: str, spec: dict) -> dict:
    """A definition checked the way a module manifest is: {"spec": clean definition, "warnings": [...]}. Raises
    InvalidInput listing every problem."""
    if not isinstance(spec, dict):
        raise InvalidInput("give the assembly as an object: {name, inputs, components, options?}")
    problems, warnings = [], []
    name = str(spec.get("name") or "").strip()
    if not name:
        problems.append("give the assembly a name")
    module_id = str(spec.get("module_id") or "").strip().lower() or None
    if module_id:
        try:
            _registry().get(module_id)
        except Exception:  # noqa: BLE001
            problems.append(f"there's no trade module '{module_id}'")
    inputs = _clean_inputs(spec.get("inputs"), problems)
    components = _clean_components(conn, company_id, spec.get("components"), inputs, problems, warnings)
    options = _clean_options(spec.get("options"), inputs, problems)
    clean = {"name": name[:120], "module_id": module_id, "description": str(spec.get("description") or "").strip()[:500],
             "inputs": inputs, "components": components, "options": options,
             "shared": spec.get("shared") is not False}
    if not problems:
        try:                                         # a test pricing with the default answers
            _lines(conn, company_id, clean, _coerce_answers(inputs, {}))
        except InvalidInput as exc:
            problems.append("with the default answers: " + exc.message)
    if problems:
        raise InvalidInput("the assembly isn't ready: " + "; ".join(problems[:12]), problems=problems)
    return {"spec": clean, "warnings": sorted(set(warnings))}


# ---------------------------------------------------------------- answers and lines

def _shown(v):
    return format(v.normalize(), "f") if isinstance(v, Decimal) else v      # 62.0 -> "62", 1.50 -> "1.5"


def _coerce_answers(inputs: list, given: dict) -> dict:
    """{input id: value} - given answers checked against each input, the rest from the defaults."""
    if not isinstance(given, dict):
        raise InvalidInput("answers must be an object of input id -> value")
    by_id = {i["id"]: i for i in inputs}
    unknown = sorted(set(given) - set(by_id))
    if unknown:
        raise InvalidInput(f"no input called {', '.join(unknown)} (inputs: {', '.join(by_id)})")
    out = {}
    for i in inputs:
        v = given.get(i["id"], i.get("default"))
        if i["type"] in ("number", "integer"):
            d = _num(v if v not in (None, "") else 0, f"'{i['id']}'")
            if i["type"] == "integer" and d != d.to_integral_value():
                raise InvalidInput(f"'{i['id']}' must be a whole number")
            if "min" in i and d < Decimal(i["min"]):
                raise InvalidInput(f"'{i['id']}' must be at least {i['min']}")
            if "max" in i and d > Decimal(i["max"]):
                raise InvalidInput(f"'{i['id']}' must be at most {i['max']}")
            out[i["id"]] = d
        elif i["type"] == "choice":
            s = str(v or "").strip().lower()
            if s not in {c["value"] for c in i["choices"]}:
                raise InvalidInput(f"'{i['id']}' must be one of {', '.join(c['value'] for c in i['choices'])}")
            out[i["id"]] = s
        else:
            out[i["id"]] = v is True or str(v).strip().lower() in ("true", "1", "yes")
    return out


def _variables(inputs: list, answers: dict) -> dict:
    out = {}
    for i in inputs:
        v = answers[i["id"]]
        if i["type"] == "choice":
            out[i["id"]] = Decimal(next(c["factor"] for c in i["choices"] if c["value"] == v))
        elif i["type"] == "boolean":
            out[i["id"]] = Decimal(1 if v else 0)
        else:
            out[i["id"]] = v
    return out


def _lines(conn, company_id: str, spec: dict, answers: dict) -> list[dict]:
    """The priced lines for these answers (components whose "when" is false, or whose quantity is 0, make none)."""
    from estimator.core.formula_engine.evaluator import FormulaError, evaluate
    vars_ = _variables(spec["inputs"], answers)
    out = []
    for c in spec["components"]:
        try:
            if c.get("when") and not evaluate(c["when"], vars_):
                continue
            qty = evaluate(c["quantity"], vars_)
        except FormulaError as exc:
            raise InvalidInput(f"component '{c['id']}': {exc}") from None
        if qty < 0:
            raise InvalidInput(f"component '{c['id']}': the quantity came out negative ({qty})")
        if qty == 0:
            continue
        qty = qty.quantize(Decimal("0.0001"), ROUND_HALF_UP).normalize()
        p = price_of(conn, company_id, c["price_key"])
        if p is None:
            raise InvalidInput(f"component '{c['id']}': there's no price '{c['price_key']}' in the price book any more")
        if _unit(p["unit"]) != c["unit"]:
            raise InvalidInput(f"component '{c['id']}': the price '{c['price_key']}' is per {p['unit']} now, not "
                               f"{c['unit']}; fix the assembly or the price book")
        waste = Decimal(c["waste"])
        cost = (qty * (1 + waste) * p["cost_cents"]).quantize(Decimal(1), ROUND_HALF_UP)
        out.append({"component": c["id"], "description": c["description"], "kind": c["kind"], "unit": c["unit"],
                    "quantity": str(qty), "waste": str(waste), "price_key": c["price_key"],
                    "unit_cost_cents": p["cost_cents"], "cost_cents": int(cost), "sample_price": p["sample"]})
    return out


# ---------------------------------------------------------------- reading

def _row_out(r, with_spec: bool = True) -> dict:
    d = {"key": r["key"], "version": r["version"], "name": r["name"], "module_id": r["module_id"],
         "description": r["description"], "shared": bool(r["shared"]), "status": r["status"], "source": r["source"],
         "saved_by": r["created_by"], "saved_at": r["created_at"]}
    spec = {"inputs": json.loads(r["inputs_json"]), "components": json.loads(r["components_json"]),
            "options": json.loads(r["options_json"])}
    if with_spec:
        d.update(spec)
    else:
        d.update({"inputs": len(spec["inputs"]), "components": len(spec["components"]),
                  "options": [o["label"] for o in spec["options"]]})
    return d


def _latest(conn, ctx, key: str, version: int | None = None, any_status: bool = False):
    sql = "SELECT * FROM company_assemblies WHERE company_id = ? AND key = ?"
    args = [ctx.company_id, key]
    if version:
        sql += " AND version = ?"
        args.append(int(version))
    r = conn.execute(sql + " ORDER BY version DESC LIMIT 1", args).fetchone()
    if r is None or (not any_status and r["status"] != "active" and not version):
        raise NotFound(f"no company assembly '{key}'", key=key)
    if not r["shared"] and r["created_by"] != ctx.actor and ctx.role != "owner":
        raise NotFound(f"no company assembly '{key}'", key=key)
    return r


def starters() -> list[dict]:
    try:
        return json.loads(STARTERS.read_text(encoding="utf-8"))["assemblies"]
    except (OSError, ValueError, KeyError):
        return []


def list_assemblies(conn, ctx, module_id: str | None = None, include_archived: bool = False) -> dict:
    """The company's assemblies (newest version of each), the starter kits to copy, and the trades' built-in ones."""
    rows = conn.execute(
        "SELECT a.* FROM company_assemblies a JOIN (SELECT key, MAX(version) v FROM company_assemblies"
        " WHERE company_id = ? GROUP BY key) m ON m.key = a.key AND m.v = a.version WHERE a.company_id = ?"
        " ORDER BY a.name COLLATE NOCASE", (ctx.company_id, ctx.company_id)).fetchall()
    mine = [_row_out(r, with_spec=False) for r in rows
            if (include_archived or r["status"] == "active")
            and (r["shared"] or r["created_by"] == ctx.actor or ctx.role == "owner")
            and (not module_id or r["module_id"] == module_id)]
    have = {r["source"] for r in rows if r["source"]}
    kits = [{"key": s["key"], "name": s["name"], "module_id": s.get("module_id"), "description": s.get("description"),
             "copied": f"starter:{s['key']}" in have}
            for s in starters() if not module_id or s.get("module_id") == module_id]
    reg = _registry()
    built_in = [{"module_id": m.id, "name": m.name} for m in reg.list()
                if not module_id or m.id == module_id]
    return {"ok": True, "company": mine, "count": len(mine), "starters": kits, "built_in": built_in,
            "can_save": ctx.role in SAVE_ROLES}


_STOP = {"a", "an", "the", "and", "or", "for", "of", "to", "in", "on", "at", "my", "our", "with", "new", "need", "needs",
         "please", "quote", "price", "job", "it", "is", "this", "that", "some", "get", "do", "can", "you", "we", "i"}


def _words(text: str) -> set[str]:
    out = set()
    for w in re.findall(r"[a-z0-9]+", str(text or "").lower()):
        if w in _STOP or len(w) < 2:
            continue
        out.add(w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w)    # pads -> pad
    return out


def matching(conn, ctx, request: str, limit: int = 3) -> list[dict]:
    """The company's own assemblies that fit a plain-language request, best first (2026-12-05, A3: the Director offers
    them before a trade's questions). A word of the request in the assembly's name counts 2, in its description 1;
    it must share at least one name word and score 3 or more, so "AC pad" finds "Concrete pad for an AC unit" and a
    request that only shares "concrete" doesn't."""
    want = _words(request)
    if not want:
        return []
    try:
        rows = conn.execute(
            "SELECT a.key, a.name, a.description, a.module_id, a.version FROM company_assemblies a WHERE a.company_id = ?"
            " AND a.status = 'active' AND a.version = (SELECT MAX(b.version) FROM company_assemblies b"
            " WHERE b.company_id = a.company_id AND b.key = a.key)", (ctx.company_id,)).fetchall()
    except Exception:  # noqa: BLE001 - a database older than the assemblies table
        return []
    out = []
    for r in rows:
        name, desc = _words(r["name"]), _words(r["description"]) - _words(r["name"])
        hit_name = want & name
        score = 2 * len(hit_name) + len(want & desc)
        if hit_name and score >= 3:
            out.append({"key": r["key"], "name": r["name"], "module_id": r["module_id"], "score": score,
                        "matched": sorted(hit_name | (want & desc))})
    out.sort(key=lambda a: (-a["score"], a["name"]))
    return out[:limit]


def get_assembly(conn, ctx, key: str, version: int | None = None) -> dict:
    """One assembly, with its inputs, components and options, the versions saved, and a pricing with the defaults."""
    if str(key).startswith("starter:"):
        s = next((x for x in starters() if x["key"] == str(key)[8:]), None)
        if s is None:
            raise NotFound(f"no starter assembly '{key[8:]}'", key=key)
        out = check(conn, ctx.company_id, s)
        spec = out["spec"]
        return {"ok": True, "key": key, "starter": True, **spec, "warnings": out["warnings"],
                "preview": _lines(conn, ctx.company_id, spec, _coerce_answers(spec["inputs"], {}))}
    r = _latest(conn, ctx, key, version, any_status=True)
    d = _row_out(r)
    d["versions"] = [{"version": v["version"], "saved_by": v["created_by"], "saved_at": v["created_at"],
                      "status": v["status"]} for v in conn.execute(
        "SELECT version, created_by, created_at, status FROM company_assemblies WHERE company_id = ? AND key = ?"
        " ORDER BY version DESC", (ctx.company_id, key))]
    try:
        d["preview"] = _lines(conn, ctx.company_id, d, _coerce_answers(d["inputs"], {}))
    except InvalidInput as exc:
        d["preview"], d["problem"] = [], exc.message
    return {"ok": True, **d}


# ---------------------------------------------------------------- drafting (for the AI) and saving

def draft(conn, ctx, name: str, description: str = "", module_id: str | None = None) -> dict:
    """What the AI needs to draft an assembly: the price book items that fit (the trade's, or by words in the name
    and description), the rules, and a skeleton. Nothing is saved."""
    from estimator.pricing import price_book
    if not str(name or "").strip():
        raise InvalidInput("give the assembly's name, e.g. '10x12 pressure-treated deck'")
    module_id = (module_id or "").strip().lower() or None
    if module_id:
        prices = price_book.list_prices(conn, ctx.company_id, module_id)["prices"]
    else:
        words = {w for w in re.findall(r"[a-z]{3,}", (name + " " + (description or "")).lower())} - {
            "the", "and", "with", "for", "install", "new", "per", "each", "one"}
        allp = price_book.list_prices(conn, ctx.company_id)["prices"]
        prices = [p for p in allp if words & set(re.findall(r"[a-z]{3,}", (p["description"] or "").lower()))][:80]
    items = [{"price_key": p["price_key"], "description": p["description"], "unit": p["unit"], "kind": p["kind"],
              "cost": f"{p['cost_cents'] / 100:.2f}", "sample": p["sample"]} for p in prices]
    skeleton = {"name": name.strip(), "module_id": module_id, "description": description or "",
                "inputs": [{"id": "length_ft", "label": "Length", "type": "number", "unit": "ft", "default": 10,
                            "min": 1}],
                "components": [{"id": "material", "price_key": items[0]["price_key"] if items else "<price_key>",
                                "quantity": "length_ft", "waste": "0.10"}],
                "options": []}
    return {"ok": True, "draft_only": True, "price_items": items, "skeleton": skeleton,
            "rules": [
                "inputs: id (lower_case), label, type number|integer|choice|boolean, unit, default, min/max; a choice "
                "has choices [{value, label, factor}] and its factor is the number formulas see",
                "from_measurement on a number input (e.g. 'flooring.area_sqft') fills it from the estimate's approved "
                "measurements",
                "components: id, price_key (must be in price_items or the price book - a new item goes through "
                "pricebook_update first, which asks the person), quantity formula over the input ids, waste 0-1, "
                "optional when formula; the unit is the price's unit",
                "formulas: + - * / ** ( ), comparisons, 'a if cond else b', and ceil, floor, round, ceil_to, sqrt, "
                "min, max",
                "options: [{id, label, answers}] e.g. good/better/best",
                "show the person the draft priced (assembly_save without confirm previews it), then save with "
                "confirm=true"],
            "next": "fill in the skeleton, then call assembly_save (it checks and previews before saving)"}


def save(conn, ctx, spec: dict | None = None, *, key: str | None = None, from_starter: str | None = None,
         archive: bool = False, confirm: bool = False) -> dict:
    """Save a new version of a company assembly (or copy a starter kit, or archive one). Checked like a module manifest
    and priced with the default answers before it asks."""
    _role(ctx, SAVE_ROLES, "save assemblies")
    if ctx.agent:
        raise PermissionDenied("a person saves assemblies; an agent can draft one (assembly_draft)", role=ctx.role)
    key = (key or "").strip().lower() or None
    prev = None
    if key:
        try:
            prev = _latest(conn, ctx, key, any_status=True)
        except NotFound:
            prev = None
    if archive:
        if prev is None:
            raise NotFound(f"no company assembly '{key}'", key=key)
        _confirm(confirm, f"Archive '{prev['name']}'? It's no longer offered; estimates that used it keep their "
                          "lines, and saving it again brings it back.", key=key)
        with service.transaction(conn):
            conn.execute("UPDATE company_assemblies SET status = 'archived' WHERE company_id = ? AND key = ?",
                         (ctx.company_id, key))
            service._log(conn, ctx, None, "assembly_archived", {"key": key})
        return {"ok": True, "key": key, "status": "archived"}
    source = None
    if from_starter:
        s = next((x for x in starters() if x["key"] == from_starter.replace("starter:", "")), None)
        if s is None:
            raise NotFound(f"no starter assembly '{from_starter}'", key=from_starter)
        spec = {**s, **(spec or {})}
        source = "starter:" + s["key"]
        key = key or s["key"]
    if spec is None:
        if prev is None:
            raise InvalidInput("give the assembly (name, inputs, components, options)")
        spec = {**_row_out(prev), "shared": bool(prev["shared"])}          # restore an archived one as it was
    out = check(conn, ctx.company_id, spec)
    clean = out["spec"]
    key = key or key_for(clean["name"])
    if not KEY_RE.match(key):
        raise InvalidInput("the key must be lower-case letters, digits and _ (e.g. pt_deck_10x12)", field="key")
    if prev is None:                                  # saving the same name again makes a new version of it
        try:
            prev = _latest(conn, ctx, key, any_status=True)
        except NotFound:
            prev = None
    version = (prev["version"] + 1) if prev else 1
    preview = _lines(conn, ctx.company_id, clean, _coerce_answers(clean["inputs"], {}))
    total = sum(x["cost_cents"] for x in preview)
    changes = []
    if prev is not None:
        old = _row_out(prev)
        for part in ("inputs", "components", "options"):
            a, b = len(old[part]), len(clean[part])
            if old[part] != clean[part]:
                changes.append(f"{part}: {a} → {b}" if a != b else f"{part} changed")
    _confirm(confirm,
             (f"Save '{clean['name']}' as version {version}" + (f" ({', '.join(changes) or 'no changes'})"
                                                                if prev else " (new)"))
             + f": {len(clean['inputs'])} input(s), {len(clean['components'])} component(s)"
             + (f", options {', '.join(o['label'] for o in clean['options'])}" if clean["options"] else "")
             + f". With the default answers it costs ${total / 100:,.2f} before markup.",
             key=key, version=version, preview=preview, warnings=out["warnings"], changes=changes)
    with service.transaction(conn):
        conn.execute(
            "INSERT INTO company_assemblies (company_id, key, version, name, module_id, description, inputs_json,"
            " components_json, options_json, shared, status, source, created_by, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,'active',?,?,?)",
            (ctx.company_id, key, version, clean["name"], clean["module_id"], clean["description"],
             json.dumps(clean["inputs"]), json.dumps(clean["components"]), json.dumps(clean["options"]),
             1 if clean["shared"] else 0, source or (prev["source"] if prev else None), ctx.actor, _now()))
        conn.execute("UPDATE company_assemblies SET status = 'active' WHERE company_id = ? AND key = ?",
                     (ctx.company_id, key))
        service._log(conn, ctx, None, "assembly_saved", {"key": key, "version": version, "name": clean["name"]})
    return {"ok": True, "key": key, "version": version, "name": clean["name"], "preview": preview,
            "warnings": out["warnings"]}


# ---------------------------------------------------------------- applying to an estimate

def _measured_answers(conn, ctx, estimate_id: int, inputs: list) -> tuple[dict, dict]:
    from estimator.takeoff import measurements as ms
    want = [i for i in inputs if i.get("from_measurement")]
    if not want:
        return {}, {}
    approved = ms.approved_answers(conn, ctx, estimate_id)
    out, sources = {}, {}
    for i in want:
        mid, qid = i["from_measurement"].split(".", 1)
        if qid in approved.get(mid, {}):
            out[i["id"]] = approved[mid][qid]
            sources[i["id"]] = f"measured ({i['from_measurement']})"
    return out, sources


def apply(conn, ctx, estimate_id: int, rev: int, key: str, *, answers: dict | None = None, option: str | None = None,
          version: int | None = None, confirm: bool = False) -> dict:
    """Price a company assembly onto an estimate. Answers: the ones given, then the option's, then the estimate's
    approved measurements (inputs with from_measurement), then the defaults. Its lines go in the estimate's own-lines
    section marked with the assembly; applying it again replaces them. Asks first, showing every answer and line."""
    service._check_writable(conn, ctx, int(estimate_id), rev)
    r = _latest(conn, ctx, key, version)
    spec = _row_out(r)
    given = dict(answers or {})
    if not isinstance(answers or {}, dict):
        raise InvalidInput("answers must be an object of input id -> value", field="answers")
    sources = {k: "given" for k in given}
    if option:
        o = next((x for x in spec["options"] if x["id"] == option), None)
        if o is None:
            raise InvalidInput(f"no option '{option}' (options: {', '.join(x['id'] for x in spec['options']) or 'none'})",
                               field="option")
        for k, v in o["answers"].items():
            if k not in given:
                given[k], sources[k] = v, f"option {o['label']}"
    measured, msrc = _measured_answers(conn, ctx, int(estimate_id), spec["inputs"])
    for k, v in measured.items():
        if k not in given:
            given[k], sources[k] = v, msrc[k]
    final = _coerce_answers(spec["inputs"], given)
    for i in spec["inputs"]:
        sources.setdefault(i["id"], "default")
    lines = _lines(conn, ctx.company_id, spec, final)
    if not lines:
        raise InvalidInput("with these answers the assembly makes no lines (every quantity is 0)")
    old = [x for x in conn.execute(
        "SELECT li.id, li.calc_json FROM line_items li JOIN trade_sections ts ON ts.id = li.trade_section_id"
        " WHERE ts.estimate_id = ? AND ts.module_id = ?", (int(estimate_id), service.CUSTOM_MODULE))
        if (json.loads(x["calc_json"] or "{}").get("company_assembly") or {}).get("key") == key]
    total = sum(x["cost_cents"] for x in lines)
    shown = {k: _shown(v) for k, v in final.items()}
    _confirm(confirm,
             f"Add '{spec['name']}' (version {spec['version']}) to estimate {estimate_id}: {len(lines)} line(s), "
             f"${total / 100:,.2f} before markup" + (f"; it replaces the {len(old)} line(s) it added before"
                                                    if old else "") + "?",
             estimate_id=int(estimate_id), key=key, version=spec["version"], answers=shown, sources=sources,
             lines=lines, replaces=len(old))
    with service.transaction(conn):
        service._check_writable(conn, ctx, int(estimate_id), rev)
        sid = service._section_id(conn, ctx, int(estimate_id), service.CUSTOM_MODULE)
        for x in old:
            conn.execute("DELETE FROM line_items WHERE id = ?", (x["id"],))
        made = []
        for ln in lines:
            calc = {"company_assembly": {"key": key, "version": spec["version"], "name": spec["name"],
                                         "answers": shown, "sources": sources},
                    "component": ln["component"], "sample_price": ln["sample_price"]}
            made.append(service._insert_line(
                conn, ctx, sid, kind=ln["kind"], description=ln["description"], quantity=Decimal(ln["quantity"]),
                unit=ln["unit"], unit_cost_cents=ln["unit_cost_cents"], waste_pct=Decimal(ln["waste"]),
                price_key=ln["price_key"], calc=calc))
        service._log(conn, ctx, int(estimate_id), "company_assembly_applied",
                     {"key": key, "version": spec["version"], "line_ids": made, "replaced": [x["id"] for x in old],
                      "answers": shown})
        service._recalculate(conn, ctx, int(estimate_id))
        service._bump(conn, ctx, int(estimate_id))
    result = service.get_estimate(conn, ctx, int(estimate_id))
    result["applied"] = {"key": key, "version": spec["version"], "line_ids": made, "replaced": len(old)}
    return result
