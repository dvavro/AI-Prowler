"""The Tax Collection agent: an AI-powered review of the tax an estimate collects.

(2026-12-06, David): before the final quote is approved, the tax on an estimate
can be checked against the sales-tax rules for the job's zip code. Tax Collection
is an agent role (agents/roles.py) - it starts Off, like every role,
and does nothing until the owner picks a provider, so pros who don't need it
see nothing new. Running a review is interactive (no queue, no detached
runner): one LLM call per estimate through the providers layer, within the
shared company budget, logged to the AI Log.

The AI matches, it does not invent: the prompt carries the estimate's lines
with the tax actually charged on each one (from the pricing stack), the
company's markups (tax_pct, taxable_kinds, tax_base), the jurisdiction
(city/state/county) and an app-provided taxability reference list
that the AI checks against: the rules looked up for the job's zip code, in any
state (tax_check_rules.py, 2026-12-24), plus the Florida rules built in
(tax_refs.py). It answers with STRICT JSON. A
parse failure rejects the whole response and stores nothing.

The review is READ-ONLY: it reports per trade whether the tax collected is
right, what should be collected, and flags mismatches. It never changes tax
settings or line prices - the owner fixes those by hand.

Residential vs nonresidential decides the Florida cleaning rules, and
estimates carry no building-type flag: the review MUST state its assumption
explicitly (residential or nonresidential, and why, from the address and the
estimate title), and the review card shows it. The owner can set the building
type on the card before running the review; the pick is passed through and
stored with the review. Never silently assume.

company_profile.tax_rules_json is NOT the home for the reference list: it is a
per-company settings column (NULL in the live database, nothing reads it), and
the list is the app's verified rules, the same for every company - like the
Inspector's reference list, it lives in code (tax_refs.py). The column stays
available if David later wants per-company tax overrides.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from estimator.agents import ai_log, providers, roles
from estimator.context import RequestContext
from estimator.errors import EstimatorError, InvalidInput, NotFound
from estimator.estimating import service, tax_check_rules
from estimator.estimating.tax_refs import county_surtax, tax_reference_items
from estimator.estimating.zip_lookup import lookup_zip, parse_zip_from_address

ROLE = "tax_collector"           # the agent role that turns this on (roles.py)
STATUSES = ("ok", "over", "under", "flag")
BUILDING_TYPES = ("residential", "nonresidential", "unknown")
OWNER_TYPES = ("private", "exempt", "unknown")          # exempt: a public school, a city, a church
# "unknown" is what the card sends when the owner lets the review say: the AI
# states its assumption, and the stored building_type is always residential or
# nonresidential - never "unknown".


def _trade_name(module_id: str) -> str:
    """The trade's display name from the registry ('Window Cleaning'), or plain words."""
    try:
        from estimator.modules import get_registry
        return get_registry().get(module_id).name
    except Exception:  # noqa: BLE001 - without the registry the id still reads
        return module_id.replace("_", " ")


def _dollars(cents: int) -> str:
    return f"${cents / 100:,.2f}"


def _system_prompt() -> str:
    """The system prompt: match only against the reference list, STRICT JSON, one item per trade."""
    return (
        "You are a sales-tax assistant reviewing the sales tax on an estimate against the sales-tax rules "
        "for the job's state. Check the estimate ONLY against the reference list of rules in the request - "
        "do not add other rules, do not invent a tax rate, a county surtax rate, or a rule for a state that "
        "isn't in the list. Reply with ONLY one JSON object, nothing else: "
        '{"building_type": "residential|nonresidential", "assumption": "...", '
        '"checklist": [{"id": "trade:<module_id>", "trade": "<module_id>", "description": "...", '
        '"tax_ref": "...", "status": "ok|over|under|flag", "note": "...", '
        '"tax_charged_cents": 0, "tax_should_be_cents": 0}]}. '
        "One checklist item per trade on the estimate, plus one item with id \"rate\" and trade \"company\" for "
        "the company's tax rate against the state's rate. status: ok when the tax collected is right, over "
        "when too much was collected, under when too little was collected, flag when the rules don't cover "
        "the trade's lines or something must be confirmed before calling it right or wrong.")


# The system prompt, kept for callers that still import it.
SYSTEM_PROMPT = _system_prompt()


class TaxReviewError(EstimatorError):
    """The review couldn't run or the AI's answer couldn't be used. The message is safe to show."""
    code = "not_available"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ the setting

def tax_collector_setting(conn, company_id: str) -> dict:
    """The Tax Collection setting: on when the tax_collector role has an API provider (like inspector_setting)."""
    cfg = roles.get_role(conn, company_id, ROLE)
    enabled = cfg["provider"] in providers.API_PROVIDERS
    return {"enabled": enabled,
            "provider": cfg["provider"] if enabled else None,
            "provider_label": providers.PROVIDER_LABELS[cfg["provider"]] if enabled else None,
            "model": cfg["model"] if enabled else None,
            "ready": bool(cfg["ready"]) if enabled else False,
            "why_not": cfg["why_not"] if enabled else "",
            "fallback_provider": cfg.get("fallback_provider") if enabled else None}


# ------------------------------------------------------------------ the prompt

def _ref_lines(items) -> str:
    return "\n".join(f"- [{r['id']}] {r['description']} ({r['tax_ref']})"
                     + (f" — {r['note']}" if r.get("note") else "") for r in items)


def _line_text(ln: dict) -> str:
    """One priced line as the AI sees it: kind, quantity, cost, and the tax actually charged on it."""
    price = (ln.get("calc") or {}).get("price") or {}
    paid = price.get("contractor_tax_cents") or 0
    return ("- %s %s — %s (%s, cost %s, tax charged %s%s)"
            % (ln["quantity"], ln["unit"], ln["description"], ln["kind"],
               _dollars(price.get("cost_cents") or 0), _dollars(price.get("tax_cents") or 0),
               f", contractor pays tax {_dollars(paid)} - included in the cost" if paid else ""))


def build_prompt(est: dict, markups, jurisdiction: dict, building_type: str, looked: dict | None = None, owner_type: str = "unknown") -> tuple[str, str]:
    """(system, user) for the review: every trade's lines with the tax charged, the company's
    markups, the jurisdiction, the building type (or that none was given), and the reference
    taxability rules the AI checks against. looked: tax_check_rules.reference(), the rules looked up for this zip."""
    trade_ids = [s["module_id"] for s in est["sections"] if s["lines"]]
    # The tax guide (2026-12-16): when the estimate was priced from the guide, its per-trade notes say what was
    # charged and why - the review checks those, never the manual rate (which isn't used then).
    notes = ((est.get("totals") or {}).get("tax_notes") or [])
    guide = {n.get("trade"): n.get("text") or "" for n in notes}
    if jurisdiction.get("city"):
        place = f"{jurisdiction['city']}, {jurisdiction['state']} ({jurisdiction['state_abbr']})"
    else:
        place = (f"unknown — the zip lookup was unreachable, so the city and state are unverified "
                 f"(zip {jurisdiction['zip']})")
    if looked:
        county = (f"{jurisdiction.get('county') or 'see the zip'}. The full rate at this zip was LOOKED UP and is CONFIRMED at {looked['rate']} (state plus every local "
                  f"rate) - use it, and don't call the local part unconfirmed")
    elif jurisdiction.get("county"):
        county = (f"{jurisdiction['county']} (from the zip code's center - a zip that crosses a county line may be "
                  f"in the other county; say to verify when that matters)")
        known = county_surtax(jurisdiction.get("state_abbr"), jurisdiction.get("county"))
        if known:
            county += (f". Its discretionary sales surtax is CONFIRMED at {known[0]} ({known[1]}) - use the state rate "
                       f"plus this surtax, and don't call the surtax unconfirmed")
    else:
        county = "not looked up - name the county this zip code is in and flag it to verify"
    total_tax = sum((ln.get("calc") or {}).get("price", {}).get("tax_cents") or 0
                    for s in est["sections"] for ln in s["lines"])
    sections = []
    for s in est["sections"]:
        if not s["lines"]:
            continue
        charged = sum((ln.get("calc") or {}).get("price", {}).get("tax_cents") or 0 for ln in s["lines"])
        cat = service.trade_category(s["module_id"])
        kind = ("construction - installs into the building (a real-property contract)" if cat == "construction"
                else "service" if cat == "service" else "custom lines")
        note = guide.get(_trade_name(s["module_id"])) if guide else None
        if guide:                       # 2026-12-16: the tax guide's rule for the job site, not the manual setting
            who = ("tax guide: " + note) if note else "tax guide: no rule looked up for this trade"
        else:
            who = "company setting: " + (
                "the contractor pays the tax on its materials, built into the price - the customer is charged none"
                if markups.contractor_pays(cat) else "sales tax is charged to the customer")
        sections.append(f"\n{_trade_name(s['module_id'])} [module_id: {s['module_id']}; {kind}; {who}] "
                        f"(tax charged on this trade: {_dollars(charged)}):\n"
                        + "\n".join(_line_text(ln) for ln in s["lines"]))
    if building_type in ("residential", "nonresidential"):
        building = (f"The owner says this job is {building_type.upper()} - use that, do not second-guess it, "
                    f"and say so in 'assumption' (\"owner said {building_type}\").")
    else:
        building = ("No building type was given. Say which you assume - residential or nonresidential - from the "
                    "address and the estimate title, and why, in 'assumption'. The Florida cleaning rules turn "
                    "on this, so never silently assume: the assumption is shown on the review.")
    state = (looked or {}).get("state") or jurisdiction.get("state_abbr")
    items = ([r for r in tax_reference_items(state) if r["id"] not in ("other_state", "fl_rate")] + looked["items"]) if looked else tax_reference_items(state)
    refs = _ref_lines(items)
    paid = tax_in_cost(est)
    owner = {"exempt": "The owner of this project is TAX EXEMPT (the user says so): apply the exempt-owner rule.",
             "private": "The owner of this project is private, not tax exempt (the user says so): the exempt-owner rule doesn't apply.",
             }.get(owner_type, "Whether the owner is tax exempt isn't given. If the title or address suggests a public school, city, county, state or church, say in "
                               "the trade's note what would change if it is, and that the user should confirm it. Don't call the item wrong for that alone.")
    if paid["total"]:
        owner += (f" The contractor's own tax inside the cost is {_dollars(paid['total'])}, of which {_dollars(paid['material'])} is on materials: when the "
                  f"exempt-owner rule applies, name the amount that could come out of the cost, and use status 'flag' until the certificate is in hand.")
    kinds = ", ".join(markups.taxable_kinds) or "(none)"
    if guide:
        settings_text = (
            f"\nHow the tax was figured: the company uses the TAX GUIDE - the tax agent looked up the sales tax rate "
            f"and who pays it for each trade at the job site's zip code ({(est.get('totals') or {}).get('tax_zip') or jurisdiction['zip']}); "
            f"each trade's rule is shown with its lines below. The company's manual tax rate is NOT used - never "
            f"mention or compare it. The tax base is the line's {markups.tax_base}. "
            f"The estimate's total tax collected from the customer is {_dollars(total_tax)}.\n")
        rate_text = ("Then add the \"rate\" item (trade \"company\"): the tax guide's rate (in the trades' notes) against "
                     "the state's rate plus the county surtax - tax_charged_cents is the estimate's total tax collected, "
                     "tax_should_be_cents is the sum of the trades' tax_should_be_cents, tax_ref is the rate rule's id; "
                     "the description says 'Tax guide rate ...', never 'Company tax rate'.\n")
    else:
        settings_text = (
            f"\nThe company's tax settings: tax rate {markups.tax_pct} (as a decimal, e.g. 0.07 is 7%), who pays: "
            f"{markups.tax_mode} (collect = charged to the customer; contractor = the contractor pays it on materials, "
            f"built into the price; by_trade = contractor for construction trades, collect for services), on "
            f"lines whose kind is in ({kinds}), on the {markups.tax_base} "
            f"('cost' means the line's cost before overhead and profit; 'price' means cost + overhead + profit). "
            f"The estimate's total tax collected is {_dollars(total_tax)}.\n")
        rate_text = ("Then add the \"rate\" item (trade \"company\"): the company's tax rate against the state's rate plus "
                     "the county surtax (the rate the contractor pays on materials and charges on taxed services) - "
                     "tax_charged_cents is the estimate's total tax collected, tax_should_be_cents is the sum of the "
                     "trades' tax_should_be_cents, tax_ref is the rate rule's id.\n")
    user = (
        f"Estimate: {est['title']} (#{est['id']}) — {est.get('address') or 'no address'}\n"
        f"Job zip code: {jurisdiction['zip']}\n"
        f"Jurisdiction: {place}\n"
        f"County: {county}\n"
        f"\nBuilding type: {building}\n"
        f"\nOwner: {owner}\n"
        + settings_text +
        f"\nLine items, per trade (the tax charged is what the estimate actually collects on each line):"
        + "".join(sections) +
        "\n\nReference - the sales-tax rules to check the estimate against (do not add other rules):\n" + refs +
        "\n\nFor each trade on the estimate add one checklist item with id \"trade:<module_id>\" and trade "
        "\"<module_id>\", copying the module_id exactly as given with its lines, never made up from the trade's name. The checklist's "
        "ids are exactly these: " + ", ".join([f'"trade:{m}"' for m in trade_ids] + ['"rate"']) + ". For each trade tax_charged_cents is the tax charged on that trade's lines as listed above - add them "
        "up, do not re-price them. tax_should_be_cents is what the reference list says should be collected on "
        "that trade's lines: the taxable base is each line's cost (or cost + overhead + profit when the "
        "company's tax_base is 'price'); the rate is the state's rate plus any county surtax - when the surtax "
        "rate isn't confirmed, use the state rate as the floor, say in the note that the surtax is still to "
        "confirm, and flag the item rather than calling it ok. A line kind the reference list doesn't cover "
        "is flagged, not guessed. A construction trade (installed into the building) is matched against the "
        "real-property contractor rule when the state's list has one: the customer should be charged NO sales tax "
        "(tax_should_be_cents 0); the contractor's own tax on materials is a cost, and when the company's setting "
        "already has the contractor pay it, the trade is ok - say in the note how much tax the contractor pays and "
        "that the price covers it. A construction trade that charges the customer sales tax is 'over': say to set "
        "'Who pays the sales tax' to 'By trade' in Settings so the tax moves into the price. "
        "tax_ref is the reference id the trade was matched against.\n"
        + rate_text +
        "\n\nReply with ONLY one JSON object: {\"building_type\": \"residential|nonresidential\", "
        "\"assumption\": \"...\", \"checklist\": [{\"id\", \"trade\", \"description\", \"tax_ref\", "
        "\"status\": \"ok|over|under|flag\", \"note\", \"tax_charged_cents\", \"tax_should_be_cents\"}]}.")
    return _system_prompt(), user


# ------------------------------------------------------------------ the answer

def _words(text: str) -> frozenset:
    return frozenset(re.findall(r"[a-z0-9]+", text.lower())) - {"and", "the", "of", "trade"}


def _match_trade(said: str, trade_ids: list[str]) -> str | None:
    """The estimate's trade the AI meant when it wrote the trade's name instead of its id (2026-12-24, David's drainage job:
    'civil_construction_drainage_utilities' for civil). None when no trade, or more than one, fits: that is never guessed."""
    if said in trade_ids:
        return said
    w, names = _words(said), {m: (_words(m), _words(_trade_name(m))) for m in trade_ids}
    if not w:
        return None
    for fits in (lambda own: w in own, lambda own: any(w <= o or o <= w for o in own if o)):
        hits = [m for m, own in names.items() if fits(own)]
        if hits:
            return hits[0] if len(hits) == 1 else None
    return None


def parse_tax_response(text: str, trade_ids: list[str]) -> dict:
    """The AI's reply as a validated review. Anything wrong rejects the whole response -
    never a partial review. One item per trade on the estimate, plus the rate item."""
    t = re.sub(r"^```(?:json)?|```$", "", (text or "").strip(), flags=re.M).strip()
    start, end = t.find("{"), t.rfind("}")
    if start < 0 or end <= start:
        raise TaxReviewError("the AI didn't answer with JSON")
    try:
        obj = json.loads(t[start:end + 1])
    except ValueError as exc:
        raise TaxReviewError(f"the AI's JSON couldn't be read: {exc}") from None
    if not isinstance(obj, dict):
        raise TaxReviewError("the AI's answer isn't a JSON object")
    building_type = obj.get("building_type")
    if building_type not in ("residential", "nonresidential"):
        raise TaxReviewError("the AI's answer doesn't say which building type it used"
                             " (residential or nonresidential)")
    assumption = obj.get("assumption")
    if not isinstance(assumption, str) or not assumption.strip():
        raise TaxReviewError("the AI's answer doesn't say why it assumed that building type")
    if not isinstance(obj.get("checklist"), list) or not obj["checklist"]:
        raise TaxReviewError("the AI's answer has no checklist")
    expected = {"rate"} | {"trade:" + m for m in trade_ids}
    out, seen = [], set()
    for i, item in enumerate(obj["checklist"]):
        where = f"checklist item {i + 1}"
        if not isinstance(item, dict):
            raise TaxReviewError(f"{where} isn't an object")
        for key in ("id", "trade", "description", "tax_ref", "status"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise TaxReviewError(f"{where} is missing {key}")
        if item["id"].strip().startswith("trade:"):
            by_id, by_trade = (_match_trade(v.strip(), trade_ids) for v in (item["id"].strip()[len("trade:"):], item["trade"]))
            if by_id and by_trade in (by_id, None) and (by_trade or item["trade"] == item["id"][len("trade:"):]):
                item = {**item, "id": "trade:" + by_id, "trade": by_id}
        if item["status"] not in STATUSES:
            raise TaxReviewError(f"{where} has status '{item['status']}' (ok, over, under or flag)")
        if item["id"] in seen:
            raise TaxReviewError(f"checklist item '{item['id']}' appears twice")
        seen.add(item["id"])
        for key in ("tax_charged_cents", "tax_should_be_cents"):
            v = item.get(key)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise TaxReviewError(f"{where} has {key} that isn't a whole number of cents (0 or more)")
        if item["id"] == "rate":
            if item["trade"] != "company":
                raise TaxReviewError("the rate item's trade must be 'company'")
        elif item["id"].startswith("trade:"):
            if item["trade"] != item["id"][len("trade:"):]:
                raise TaxReviewError(f"{where} names trade '{item['trade']}' but its id is '{item['id']}'")
        clean = {"id": item["id"].strip()[:80], "trade": item["trade"].strip()[:64],
                 "description": item["description"].strip()[:500],
                 "tax_ref": item["tax_ref"].strip()[:80], "status": item["status"],
                 "note": str(item.get("note") or "").strip()[:1500],
                 "tax_charged_cents": item["tax_charged_cents"],
                 "tax_should_be_cents": item["tax_should_be_cents"]}
        out.append(clean)
    if seen != expected:
        missing = sorted(expected - seen)
        extra = sorted(seen - expected)
        raise TaxReviewError("the AI's checklist doesn't cover the estimate's trades"
                             + (f" (missing: {', '.join(missing)})" if missing else "")
                             + (f" (extra: {', '.join(extra)})" if extra else ""))
    return {"building_type": building_type, "assumption": assumption.strip()[:1000], "checklist": out}


# ------------------------------------------------------------------ the call

def tax_in_cost(est: dict) -> dict:
    """{"total", "material"} cents of sales tax the contractor pays itself, inside the estimate's cost."""
    out = {"total": 0, "material": 0}
    for ln in (ln for s in est["sections"] for ln in s["lines"]):
        cents = ((ln.get("calc") or {}).get("price") or {}).get("contractor_tax_cents") or 0
        out["total"] += cents
        out["material"] += cents if ln["kind"] == "material" else 0
    return out


def _call(conn, ctx: RequestContext, cfg: dict, est: dict, system: str, user: str) -> tuple[str, str, str, int]:
    """One text call on the main provider, then the backup. (text, provider, model, AI Log id).

    Follows inspection_review._call: the budget is checked first; every attempt's
    usage is recorded (agents/roles.py), including failed ones; every attempt
    is written to the AI Log (agents/ai_log.py) - the prompt, the reply (or
    the error), tokens and cost. The caller fills in the parsed result after.
    """
    ok_budget, why = roles.budget_left(conn, ctx.company_id, provider=cfg["provider"])
    if not ok_budget:
        raise TaxReviewError(f"the tax review can't run: {why}")
    errors = []
    for which in [p for p in (cfg["provider"], cfg.get("fallback_provider")) if p]:
        ok, why = providers.ready(which)
        if not ok:
            errors.append(f"{which}: {why}")
            continue
        model = providers.model_for_step(which, ROLE, "review",
                                         cfg.get("model_pinned") if which == cfg["provider"] else None)
        started = time.monotonic()
        try:
            text, usage = providers.ask(which, system, user, model, waiting=True)
        except providers.ProviderError as exc:
            spent = getattr(exc, "usage", None)          # a cut-off answer was still paid for (2026-11-20)
            roles.record_usage(conn, ctx, task_id=None, role=ROLE, provider=which, model=model,
                               usage=spent, ok=False, error=str(exc))
            ai_log.record(conn, ctx, provider=which, model=model, role=ROLE, purpose="Tax review",
                          system_prompt=system, user_prompt=user, estimate_id=est["id"], usage=spent,
                          duration_ms=int((time.monotonic() - started) * 1000), ok=False, error=str(exc))
            errors.append(f"{which}: {exc}")
            continue
        roles.record_usage(conn, ctx, task_id=None, role=ROLE, provider=which, model=model,
                           usage=usage, ok=True)
        log_id = ai_log.record(conn, ctx, provider=which, model=model, role=ROLE, purpose="Tax review",
                               system_prompt=system, user_prompt=user, estimate_id=est["id"],
                               response_text=text, usage=usage,
                               duration_ms=int((time.monotonic() - started) * 1000))
        return text, which, model, log_id
    raise TaxReviewError("the AI couldn't answer: " + "; ".join(errors))


# ------------------------------------------------------------------ running and reading reviews

def _shape(row) -> dict:
    checklist = json.loads(row["checklist_json"])
    trades = [c for c in checklist if c["id"].startswith("trade:")]
    return {"id": row["id"], "estimate_id": row["estimate_id"],
            "zip_code": row["zip_code"],
            "jurisdiction": json.loads(row["jurisdiction_json"] or "{}"),
            "building_type": row["building_type"], "assumption": row["assumption"],
            "checklist": checklist,
            "tax_charged_cents": sum(c["tax_charged_cents"] for c in trades),
            "tax_should_be_cents": sum(c["tax_should_be_cents"] for c in trades),
            "status": row["status"], "created_by": row["created_by"], "created_at": row["created_at"]}


def latest_review(conn, company_id: str, estimate_id: int) -> dict | None:
    """The estimate's latest tax review, or None."""
    row = conn.execute("SELECT * FROM tax_reviews WHERE company_id = ? AND estimate_id = ?"
                       " ORDER BY id DESC LIMIT 1", (company_id, estimate_id)).fetchone()
    if not row:
        return None
    out = _shape(row)
    # 2026-12-16 (David: "it still refers to the 7% tax setting"): a review made before the estimate was last priced
    # (e.g. before the tax guide re-priced it) describes old numbers - the card says so and asks to run it again.
    est = conn.execute("SELECT updated_at FROM estimates WHERE id = ?", (estimate_id,)).fetchone()
    out["outdated"] = bool(est and (est["updated_at"] or "") > (row["created_at"] or ""))
    return out


def look_up_rules(conn, ctx: RequestContext, estimate_id: int, zip_code: str | None = None, waiting: bool = False) -> dict:
    """Start (or ask about) the lookup of the rules for the job's zip: tax_check_rules.start(). waiting: only asking whether it's done."""
    service._require_edit_role(ctx)
    est = service.get_estimate(conn, ctx, estimate_id)
    zip_code = (zip_code or "").strip() or parse_zip_from_address(est.get("address") or "")
    cfg = roles.get_role(conn, ctx.company_id, ROLE)
    if not re.fullmatch(r"\d{5}", zip_code or "") or cfg["provider"] not in providers.API_PROVIDERS or not cfg["ready"]:
        return {"state": "ready", "why": ""}                 # run_review says what's wrong
    return tax_check_rules.start(conn, ctx, zip_code, [s["module_id"] for s in est["sections"] if s["lines"]], again=not waiting)


def run_review(conn, ctx: RequestContext, estimate_id: int, zip_code: str | None = None,
               building_type: str = "unknown", owner_type: str = "unknown") -> dict:
    """Run the tax review and store it. Returns {"review": the shaped review}.

    One LLM call for the whole estimate (not one per trade), after the rules for the
    job's zip are looked up when they aren't kept yet (tax_check_rules.py). The zip comes from
    the caller or the estimate's address; the jurisdiction comes from the zip
    lookup (unverified when the lookup is unreachable, and the review still
    runs). The building type comes from the caller ("residential" /
    "nonresidential") or is left for the AI to assume from the address and the
    estimate title - either way the stored review says which it used and why.
    Refuses when the Tax Collection role is off or has no ready provider, when
    there's no zip, when the estimate has no priced lines, and when the budget
    is used up. A parse failure aborts the run and stores nothing. The review
    never changes tax settings or line prices.
    """
    service._require_edit_role(ctx)  # EDIT_ROLES: it costs money and stores a review
    est = service.get_estimate(conn, ctx, estimate_id)
    trade_ids = [s["module_id"] for s in est["sections"] if s["lines"]]
    if not trade_ids:
        raise InvalidInput(f"estimate {estimate_id} has no priced lines - there is no tax to review",
                           estimate_id=estimate_id)
    zip_code = (zip_code or "").strip() or parse_zip_from_address(est.get("address") or "")
    if not zip_code:
        raise InvalidInput("no zip code: the estimate's address has none — give a zip code to run the review",
                           estimate_id=estimate_id)
    if not re.fullmatch(r"\d{5}", zip_code):
        raise InvalidInput(f"'{zip_code}' isn't a zip code (5 digits)", field="zip_code")
    building_type = (building_type or "unknown").strip().lower()
    if building_type not in BUILDING_TYPES:
        raise InvalidInput("building_type must be residential, nonresidential or unknown",
                           field="building_type")
    owner_type = (owner_type or "unknown").strip().lower()
    if owner_type not in OWNER_TYPES:
        raise InvalidInput("owner_type must be private, exempt or unknown", field="owner_type")
    cfg = roles.get_role(conn, ctx.company_id, ROLE)
    if cfg["provider"] not in providers.API_PROVIDERS:
        raise InvalidInput("the Tax Collection agent is off — turn it on in AI-Prowler's 🏗 Estimator tab → 🤖 AI agents"
                           " and budget (Tax Collection) to run a tax review")
    if not cfg["ready"]:
        raise InvalidInput(f"the Tax Collection agent can't run yet: {cfg['why_not'] or 'its provider is not ready'}")
    place = lookup_zip(zip_code, conn)
    jurisdiction = dict(place) if place else {"zip": zip_code, "city": None, "state": None,
                                              "state_abbr": None}
    jurisdiction["verified"] = place is not None
    markups, _settings = service.company_markups(conn, ctx.company_id)
    problem = tax_check_rules.ensure(conn, ctx, zip_code, trade_ids)
    looked = tax_check_rules.reference(conn, ctx.company_id, zip_code, trade_ids)
    system, user = build_prompt(est, markups, jurisdiction, building_type, looked, owner_type)
    text, _provider, _model, log_id = _call(conn, ctx, cfg, est, system, user)
    try:
        parsed = parse_tax_response(text, trade_ids)
    except TaxReviewError as exc:
        ai_log.set_error(conn, ctx.company_id, log_id, str(exc))
        raise TaxReviewError(f"the tax review couldn't be used: {exc}") from None
    ai_log.set_parsed(conn, ctx.company_id, log_id, parsed)
    names = {r["id"]: r["tax_ref"] for r in (looked or {}).get("items") or []}
    for item in parsed["checklist"]:                         # the statute, not the lookup's own id for it
        if item["tax_ref"].strip("[]") in names:
            item["rule_name"] = names[item["tax_ref"].strip("[]")][:200]
    jurisdiction.update(owner_type=owner_type, tax_paid_in_cost=tax_in_cost(est),
                        rules={"looked_up_at": looked["looked_up_at"], "rate": looked["rate"], "sources": looked["sources"], "note": looked["note"]} if looked else None,
                        rules_problem=problem)
    stored_jurisdiction = dict(jurisdiction)
    with service.transaction(conn):
        cur = conn.execute("INSERT INTO tax_reviews (company_id, estimate_id, zip_code, jurisdiction_json,"
                           " building_type, assumption, checklist_json, status, created_by, created_at)"
                           " VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (ctx.company_id, estimate_id, zip_code, json.dumps(stored_jurisdiction),
                            parsed["building_type"], parsed["assumption"], json.dumps(parsed["checklist"]),
                            "complete", ctx.actor, _now()))
        rid = int(cur.lastrowid)
    row = conn.execute("SELECT * FROM tax_reviews WHERE id = ?", (rid,)).fetchone()
    return {"review": _shape(row)}
