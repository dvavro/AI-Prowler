"""The sales-tax rules the Tax collection review checks against, looked up for the job's zip code (2026-12-24, David: "always look up tax per zipcode and
use AI credits if needed"). His drainage job was in Texas, and the review only knew Florida's rules.

The state's own pages (compliance/official_pages.py), or else one AI call with web search (the tax guide's agent, key and monthly budget: compliance/ai.py), say: the rate at the zip, who pays on
each trade for a residential and for a nonresidential customer, rented equipment, and what changes when the owner is tax exempt (a public school, a city).
Each (zip, trade) is kept in tax_check_rules until January 1st, so the next review at that zip costs nothing extra. Separate from the tax guide's lookup
that priced the estimate: a check that repeats the thing it checks finds nothing.

When it can't be looked up, the review still runs on the rules built in (tax_refs.py) and says why.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from datetime import date

from estimator.errors import EstimatorError, InvalidInput
from estimator.estimating import tax_guide as tg

AGENT = "estimator_tax_check"
SITUATIONS = ("residential", "nonresidential")
_busy: set = set()
_lock = threading.Lock()
_problem: dict = {}          # (company, zip) -> why the last lookup failed
_told: set = set()           # (company, zip) whose lookup just failed for the page: the review that follows doesn't pay for the same one again

SYSTEM = tg.SYSTEM


def _prompt(zip_code: str, place: dict | None, mods: list, today: str) -> str:
    where = (f"{place.get('city')}, {place.get('state_abbr')} - {place.get('county') or 'county not known'}" if place and place.get("city")
             else "not looked up - find the city, county and state for this zip")
    trades = "\n".join(f"- {m.id}: {m.name} ({'construction - installs into a building or land' if m.category == 'construction' else m.category})"
                       + (f" - {m.description[:160]}" if getattr(m, "description", "") else "") for m in mods)
    return (
        f"Job site zip code: {zip_code}\nPlace: {where}\nToday: {today}\n\n"
        "These rules will be used to CHECK the sales tax on a contractor's estimate, so each must come from the state's own statute, rule or publication.\n"
        "1. rate: the sales tax rate at this zip today: the state rate plus every local rate, as decimals (0.065 = 6.5%), and rate_ref: where it is stated.\n"
        "2. For each trade below, twice, for a RESIDENTIAL and for a NONRESIDENTIAL customer: who_pays (\"contractor\" = the business pays the tax on the "
        "materials it buys and charges the customer none; \"customer\" = the business charges the customer; \"none\" = no tax either way), rule: one to three "
        "plain sentences on what is taxed, on what amount, and what changes between new construction and repair or remodeling, and between a lump-sum "
        "contract and one with materials priced separately, and rule_ref: the statute or rule.\n"
        "3. rentals: is equipment the business rents and runs itself taxed, and who pays.\n"
        "4. exempt_owner: when the owner is tax exempt (a public school district, city, county, state or church), can the contractor and its "
        "subcontractors buy the materials built into the job without tax, with which certificate and from whom, and are rented equipment and supplies "
        "that are used up on the job included or not.\n"
        f"Trades:\n{trades}\n\n"
        'Answer: {"state": "FL", "county": "...", "city": "...", "state_rate": "0.06", "local_rate": "0.005", "rate": "0.065", "rate_ref": "...", '
        '"trades": [{"trade": "<id, exactly as listed>", "residential": {"who_pays": "contractor|customer|none", "rule": "...", "rule_ref": "..."}, '
        '"nonresidential": {"who_pays": "...", "rule": "...", "rule_ref": "..."}}], "rentals": {"rule": "...", "rule_ref": "..."}, '
        '"exempt_owner": {"rule": "...", "rule_ref": "..."}, "unsure": "", "sources": [{"title": "...", "url": "https://..."}]} - one item per trade listed.')


_CITE = re.compile(r"</?cite\b[^>]*>?", re.I)          # web search marks its quotes with <cite index="2-1">: not for people to read


def _text(v, n: int) -> str:
    return re.sub(r"\s+", " ", _CITE.sub("", str(v or ""))).strip()[:n]


def _rule(d, what: str) -> dict:
    if not isinstance(d, dict) or not _text(d.get("rule"), 900) or not _text(d.get("rule_ref"), 200):
        raise tg.TaxGuideError(f"the AI's answer has no rule for {what}, or doesn't say where it's written")
    return {"rule": _text(d["rule"], 900), "rule_ref": _text(d["rule_ref"], 200)}


def parse_answer(data, module_ids: list[str], web: bool) -> dict:
    """The AI's answer, checked. Anything wrong rejects all of it - never half a rule book."""
    from estimator.estimating.tax_review import _match_trade
    if not isinstance(data, dict):
        raise tg.TaxGuideError("the AI's answer isn't a JSON object")
    fixed = [{**t, "trade": _match_trade(str(t.get("trade") or ""), module_ids) or t.get("trade")} for t in data.get("trades") or [] if isinstance(t, dict)]
    base = tg.parse_answer({**data, "trades": [{"trade": m, "who_pays": "none"} for m in module_ids]}, module_ids, web)      # the place, the rates and the sources
    trades: dict = {}
    for t in fixed:
        if t["trade"] not in module_ids:
            continue
        for sit in SITUATIONS:
            r = _rule(t.get(sit), f"{t['trade']} ({sit})")
            who = str(t[sit].get("who_pays") or "").strip().lower()
            if who not in tg.PAYERS:
                raise tg.TaxGuideError(f"the AI's answer for {t['trade']} has who_pays '{who}'")
            trades.setdefault(t["trade"], {})[sit] = {**r, "who_pays": who}
    missing = [m for m in module_ids if m not in trades]
    if missing:
        raise tg.TaxGuideError("the AI's answer leaves out " + ", ".join(missing))
    return {"state": base["state"], "county": base["county"], "city": base["city"], "state_rate": str(base["state_rate"]), "local_rate": str(base["local_rate"]),
            "rate": str(base["rate"]), "rate_ref": _text(data.get("rate_ref"), 200) or "the state's rate table", "rentals": _rule(data.get("rentals"), "rented equipment"),
            "exempt_owner": _rule(data.get("exempt_owner"), "a tax exempt owner"), "note": base["note"], "sources": base["sources"], "trades": trades}


def _from_pages(z: str, place: dict | None, mods: list) -> dict | None:
    """The whole answer from the state's own pages, every rule proven by words on them; None when anything is missing (then the AI searches)."""
    from compliance import official_pages as op
    state = (place or {}).get("state_abbr")
    op.prepare(AGENT, state, (place or {}).get("state"), ("rate", "rules", "services", "rentals", "exempt"), place=place)     # finds or repairs this state's pages when needed
    pages = op.tax_pages(state, ("rules", "services", "rentals", "exempt", "rate"), place=place)
    if not {"rules", "rentals", "exempt"} <= {p["topic"] for p in pages}:
        return None
    prompt = (_prompt(z, place, mods, date.today().isoformat()) + "\n\n" + op.RATE_ASK + f" Put [] in sources.\n{op.PROOF}\n"
              'So the answer also has "grounds": [...], and "basis" in each trade\'s residential and nonresidential, in rentals and in exempt_owner. When the pages don\'t settle one of '
              'them, answer only {"not_answered": ["what is missing"]}.')
    words = [*op.TAX_WORDS, "governmental", "school", "certificate", "tangible personal property", *op.words_of(*(f"{m.name} {getattr(m, 'description', '')}" for m in mods)), *op.place_words(place)]
    data, _info = op.ask(AGENT, prompt, pages, words, f"sales tax rules to check an estimate at {z} ({len(mods)} trade(s))")
    grounds = op.proven(data, pages)
    parts = [data.get("rentals"), data.get("exempt_owner"), *(t.get(s) for t in data.get("trades") or [] if isinstance(t, dict) for s in SITUATIONS)]
    if data.get("not_answered") or not all(op.rests_on(p, grounds) for p in parts):
        return None
    table = op.rate_from(data, pages, place) or tg._rate_search(z, place)[0]
    used = {p["url"]: p["title"] for p in grounds.values()}
    try:
        got = parse_answer({**data, "state": state, "state_rate": str(table["state_rate"]), "local_rate": str(table["local_rate"]), "rate": str(table["rate"]),
                            "rate_ref": table["title"], "sources": [{"title": t, "url": u} for u, t in used.items()]}, [m.id for m in mods], True)
    except tg.TaxGuideError:
        return None
    return _table(got, table)


def _table(got: dict, table: dict) -> dict:
    from decimal import Decimal
    full = tg.with_table_rate({**got, **{k: Decimal(got[k]) for k in ("state_rate", "local_rate", "rate")}}, table)
    return {**full, **{k: str(full[k]) for k in ("state_rate", "local_rate", "rate")}, "rate_ref": table["title"]}


# ------------------------------------------------------------------ what's kept

def _kept(conn, company_id: str, zip_code: str) -> dict:
    """{module_id: {"trade": its two rules, "place": rates and general rules, "looked_up_at"}} still good today."""
    try:
        rows = conn.execute("SELECT * FROM tax_check_rules WHERE company_id = ? AND zip = ? AND good_until > ?", (company_id, zip_code, date.today().isoformat())).fetchall()
    except sqlite3.OperationalError:                         # before migration 51
        return {}
    return {r["module_id"]: {"trade": json.loads(r["trade_json"]), "place": json.loads(r["place_json"]), "looked_up_at": r["looked_up_at"]} for r in rows}


def _modules(module_ids) -> list[str]:
    from estimator.modules import get_registry
    known = get_registry().modules
    return [m for m in dict.fromkeys(module_ids) if m in known]


def missing(conn, company_id: str, zip_code: str, module_ids) -> list[str]:
    have = _kept(conn, company_id, zip_code)
    return [m for m in _modules(module_ids) if m not in have]


def lookup(conn, ctx, zip_code: str, module_ids) -> list[str]:
    """Look up what isn't kept yet, in one AI call. Returns the trades looked up; raises TaxGuideError in plain words."""
    from estimator.estimating.zip_lookup import lookup_zip
    from estimator.modules import get_registry
    if not re.fullmatch(r"\d{5}", str(zip_code or "")):
        raise InvalidInput(f"'{zip_code}' isn't a zip code (5 digits)", field="zip_code")
    todo = missing(conn, ctx.company_id, zip_code, module_ids)
    if not todo:
        return []
    try:
        from compliance import ai
    except ImportError:
        raise tg.TaxGuideError("the tax agent isn't installed with this AI-Prowler") from None
    if ai.ASK is None and "PYTEST_CURRENT_TEST" in os.environ:
        raise tg.TaxGuideError("the tax agent isn't run in tests")
    ok, why = ai.ready()
    if not ok:
        raise tg.TaxGuideError(why)
    mods = [get_registry().modules[m] for m in todo]
    place = lookup_zip(zip_code, conn)
    try:
        try:
            got = _from_pages(zip_code, place, mods)
        except (ai.AgentAnswerError, tg.TaxGuideError):     # its answer couldn't be read, or the rate wasn't found: search instead
            got = None
        if got is None:
            data, info = ai.ask_json(AGENT, SYSTEM, _prompt(zip_code, place, mods, date.today().isoformat()), web=True,
                                     summary=f"sales tax rules to check an estimate at {zip_code} ({len(mods)} trade(s))")
            got = parse_answer(data, todo, ai.searched(info))
    except (ai.AgentNotReady, ai.AgentAnswerError) as exc:
        raise tg.TaxGuideError(str(exc)) from None
    trades = got.pop("trades")
    with tg._tx(conn):
        for mid, t in trades.items():
            conn.execute("INSERT INTO tax_check_rules (company_id, zip, module_id, trade_json, place_json, looked_up_at, good_until) VALUES (?,?,?,?,?,?,?)"
                         " ON CONFLICT (company_id, zip, module_id) DO UPDATE SET trade_json = excluded.trade_json, place_json = excluded.place_json,"
                         " looked_up_at = excluded.looked_up_at, good_until = excluded.good_until",
                         (ctx.company_id, zip_code, mid, json.dumps(t), json.dumps(got), tg._now(), tg.good_until()))
    return list(trades)


def ensure(conn, ctx, zip_code: str, module_ids) -> str:
    """Look up what's missing now. "" when the rules are there, or why they aren't (the review then uses the built-in ones)."""
    key = (ctx.company_id, zip_code)
    with _lock:
        just_failed = key in _told
        _told.discard(key)
    if just_failed and _problem.get(key):
        return _problem[key]
    try:
        lookup(conn, ctx, zip_code, module_ids)
        _problem.pop(key, None)
        return ""
    except EstimatorError as exc:
        _problem[key] = str(exc)[:300]
        return _problem[key]


def start(conn, ctx, zip_code: str, module_ids, again: bool = True) -> dict:
    """{"state": "ready" | "looking" | "problem", "why"}: starts the lookup in the background when it's needed, so the web page can wait for it in short
    calls (a lookup can take longer than a browser connection through the tunnel lasts). again: a lookup that failed is tried once more."""
    key, path = (ctx.company_id, zip_code), tg._db_path(conn)
    with _lock:
        if key in _busy:
            return {"state": "looking", "why": ""}
    if not missing(conn, ctx.company_id, zip_code, module_ids):
        return {"state": "ready", "why": ""}
    if not again and _problem.get(key):
        return {"state": "problem", "why": _problem[key]}
    if not path or "PYTEST_CURRENT_TEST" in os.environ:
        _told.discard(key)
        why = ensure(conn, ctx, zip_code, module_ids)
        if why:
            _told.add(key)
        return {"state": "problem" if why else "ready", "why": why}
    with _lock:
        _busy.add(key)
        _told.discard(key)
        _problem.pop(key, None)

    def run():
        try:
            from estimator.database import open_database
            c = open_database(path)
            try:
                ensure(c, ctx, zip_code, module_ids)
            finally:
                c.close()
        except Exception as exc:  # noqa: BLE001 - the page shows it, and the review goes on with the built-in rules
            _problem[key] = str(exc)[:300]
        finally:
            with _lock:
                _busy.discard(key)
                if _problem.get(key):
                    _told.add(key)
    threading.Thread(target=run, name=f"tax-check-{zip_code}", daemon=True).start()
    return {"state": "looking", "why": ""}


# ------------------------------------------------------------------ as the review's reference list

def reference(conn, company_id: str, zip_code: str, module_ids) -> dict | None:
    """{"items": reference items like tax_refs.py's, "rate", "state", "place", "sources", "note", "looked_up_at"} or None when nothing is kept."""
    have = {m: r for m, r in _kept(conn, company_id, zip_code).items() if m in set(module_ids)}
    if not have:
        return None
    first = max(have.values(), key=lambda r: r["looked_up_at"])
    p = first["place"]
    st = p["state"].lower()
    items = [{"id": f"{st}_rate_{zip_code}", "tax_ref": p["rate_ref"],
              "description": f"The sales tax rate at zip {zip_code} is {tg._pct(p['rate'])}: {p['state']} {tg._pct(p['state_rate'])} plus local {tg._pct(p['local_rate'])}"}]
    for m, r in have.items():
        for sit in SITUATIONS:
            t = r["trade"][sit]
            who = {"contractor": "the contractor pays the tax on its materials and charges the customer none", "customer": "the customer is charged the tax",
                   "none": "no sales tax either way"}[t["who_pays"]]
            items.append({"id": f"{st}_{m}_{sit}", "tax_ref": t["rule_ref"], "description": f"{m}, {sit} customer: {who}. {t['rule']}"})
    items += [{"id": f"{st}_rentals", "tax_ref": p["rentals"]["rule_ref"], "description": "Rented equipment: " + p["rentals"]["rule"]},
              {"id": f"{st}_exempt_owner", "tax_ref": p["exempt_owner"]["rule_ref"],
               "description": "ONLY when the owner is tax exempt (public school district, city, county, state, church): " + p["exempt_owner"]["rule"]}]
    items = [{**r, "tax_ref": _text(r["tax_ref"], 200), "description": _text(r["description"], 1200)} for r in items]      # also for rules kept before 2026-12-24
    return {"items": items, "rate": p["rate"], "state": p["state"], "sources": p["sources"], "note": _text(p["note"], 600), "looked_up_at": first["looked_up_at"]}
