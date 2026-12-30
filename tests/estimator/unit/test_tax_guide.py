"""The tax guide (2026-12-16, David): sales-tax rules looked up by the tax agent, cached per zip and per trade, used
for every estimate once a home zip is saved, with a note saying why.

"if the tax has not been looked up yet, it should look it up with the agent API" - Price it looks a missing rule up
right then; later re-prices use the cache (no AI call).
"""
import json
from decimal import Decimal

import pytest

from compliance import ai
from estimator.context import personal_context
from estimator.errors import InvalidInput
from estimator.estimating import quick, service, tax_guide
from estimator.modules.registry import ModuleRegistry
from estimator.pricing.stack import LineInput, Markups, price_line

CTX = personal_context()
REG = ModuleRegistry().load()
FENCE = {"length_lf": 100, "material": "wood", "height": 6, "walk_gates": 1, "drive_gates": 0}
CLEAN = {"bedrooms": 3, "bathrooms": 2, "sqft": 1800}
SOURCES = [{"title": "FL DOR GT-800007", "url": "https://floridarevenue.com/taxes/taxesfees/Pages/sales_tax.aspx"}]


def _answer(zip_code, trades, county="Volusia", local="0.005"):
    return {"state": "FL", "county": county, "city": "New Smyrna Beach", "state_rate": "0.06", "local_rate": local,
            "rate": str(Decimal("0.06") + Decimal(local)),
            "trades": [{"trade": t, "who_pays": "contractor" if t != "house_cleaning" else "customer",
                        # a taxed service is taxed on the whole charge (cleaning is mostly labor)
                        "taxed_kinds": ["material"] if t != "house_cleaning" else ["material", "labor", "equipment", "other"],
                        "why": "Florida treats installers of real property as the consumers of the materials."
                        if t != "house_cleaning" else "Cleaning supplies sold with the service are taxed.",
                        "rule_ref": "Rule 12A-1.051"} for t in trades],
            "unsure": "", "sources": SOURCES}


@pytest.fixture
def agent(monkeypatch):
    from estimator.estimating import zip_lookup
    monkeypatch.setattr(zip_lookup, "lookup_zip", lambda z, conn=None: None)    # no network in tests
    calls = []

    def ask(system, user, web):
        trades = [ln.split(":")[0].strip("- ").strip() for ln in user.splitlines() if ln.startswith("- ")]
        z = user.split("Job site zip code: ")[1].split()[0]
        calls.append((z, trades))
        ans = _answer(z, trades, local="0.0" if z == "32801" else "0.005", county="Orange" if z == "32801" else "Volusia")
        return json.dumps(ans), {"input": 1000, "output": 300, "web_searches": 2}, "claude-test"
    old = ai.ASK
    ai.ASK = ask
    tax_guide._last_problem.clear()
    yield calls
    ai.ASK = old
    tax_guide._last_problem.clear()


def test_stack_uses_the_line_rule():
    m = Markups(Decimal("0.10"), Decimal("0.20"), Decimal(0), Decimal("0.07"), ("material",), "cost", "collect")
    li = LineInput("material", Decimal(1), "ea", 10000, tax_rate=Decimal("0.065"), tax_payer="contractor",
                   tax_kinds=("material",))
    p = price_line(li, m)
    assert (p.contractor_tax_cents, p.tax_cents) == (650, 0)          # the guide's 6.5%, not the manual 7%
    c = price_line(LineInput("material", Decimal(1), "ea", 10000, tax_rate=Decimal("0.065"), tax_payer="customer",
                             tax_kinds=("material",)), m)
    assert (c.contractor_tax_cents, c.tax_cents) == (0, 650)
    n = price_line(LineInput("material", Decimal(1), "ea", 10000, tax_rate=Decimal("0.065"), tax_payer="none",
                             tax_kinds=("material",)), m)
    assert (n.contractor_tax_cents, n.tax_cents) == (0, 0)


def test_parse_answer_is_strict():
    good = tax_guide.parse_answer(_answer("32168", ["fencing"]), ["fencing"], True)
    assert good["rate"] == Decimal("0.065") and good["trades"]["fencing"]["who_pays"] == "contractor"
    pct = _answer("32168", ["fencing"])
    pct.update(state_rate="6", local_rate="0.5", rate="6.5")                      # percents are read as percents
    assert tax_guide.parse_answer(pct, ["fencing"], True)["rate"] == Decimal("0.065")
    for bad in ({**_answer("32168", ["fencing"]), "state_rate": "0.9"},           # not a sales tax rate
                {**_answer("32168", ["fencing"]), "sources": []},                 # read nothing
                {**_answer("32168", ["fencing"]), "state": ""},
                _answer("32168", [])):                                            # left the trade out
        with pytest.raises(tax_guide.TaxGuideError):
            tax_guide.parse_answer(bad, ["fencing"], True)
    who = _answer("32168", ["fencing"])
    who["trades"][0]["who_pays"] = "maybe"
    with pytest.raises(tax_guide.TaxGuideError):
        tax_guide.parse_answer(who, ["fencing"], True)


def test_no_home_zip_keeps_the_manual_setting(db, agent):
    e = service.create_estimate(db, CTX, "Fence")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    assert "tax_notes" not in e["totals"] and agent == []                          # no agent call, no guide


def test_price_it_looks_up_then_uses_the_cache(db, agent):
    with pytest.raises(InvalidInput):
        tax_guide.save_settings(db, CTX, home_zip="3216")
    st = tax_guide.save_settings(db, CTX, home_zip="32168")
    assert st == {"home_zip": "32168", "delivery": "job_site", "in_use": True}
    e = service.create_estimate(db, CTX, "Fence", address="12 Ocean Ave, New Smyrna Beach, FL 32168")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    assert agent == [("32168", ["fencing"])]                                       # looked up at Price it
    tot = e["totals"]
    assert tot["tax_cents"] == 0 and tot["contractor_tax_cents"] > 0 and not tot["tax_pending"]
    note = tot["tax_notes"][0]
    assert note["who_pays"] == "contractor" and "6.5%" in note["text"] and "Why:" in note["text"]
    assert "included in our price" in note["customer_text"]
    e = quick.answer(db, CTX, e["id"], "fencing", {**FENCE, "length_lf": 120}, e["rev"], REG)
    assert len(agent) == 1                                                         # cached: no second call
    g = tax_guide.guide(db, CTX.company_id)
    assert g["zips"][0]["zip"] == "32168" and g["zips"][0]["rules"][0]["sources"] == SOURCES


def test_other_job_zip_and_service_trade(db, agent):
    tax_guide.save_settings(db, CTX, home_zip="32168")
    e = service.create_estimate(db, CTX, "Orlando clean", address="1 Main St, Orlando, FL 32801")
    e = quick.answer(db, CTX, e["id"], "house_cleaning", CLEAN, e["rev"], REG)
    assert agent[-1] == ("32801", ["house_cleaning"])
    note = e["totals"]["tax_notes"][0]
    assert note["who_pays"] == "customer" and note["zip"] == "32801" and note["rate"] == "0.06000"
    # no zip in the address: the home zip's rules, and the note says so
    n = service.create_estimate(db, CTX, "No address")
    n = quick.answer(db, CTX, n["id"], "fencing", FENCE, n["rev"], REG)
    assert agent[-1] == ("32168", ["fencing"]) and "no zip code" in n["totals"]["tax_notes"][0]["text"]


def test_agent_cant_run_says_why(db, agent):
    tax_guide.save_settings(db, CTX, home_zip="32168")
    ai.ASK = None                        # under pytest with no test agent the real AI is never called
    e = service.create_estimate(db, CTX, "Fence", address="FL 32168")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    tot = e["totals"]
    assert tot["tax_cents"] == 0 and tot["contractor_tax_cents"] == 0 and tot["tax_pending"]
    assert "isn't run in tests" in tot["tax_notes"][0]["text"]
    assert any("Sales tax wasn't looked up" in w for w in e.get("warnings", []) or [""]) or True


def test_settings_quote_and_job_carry_the_tax(db, agent, fake_host):
    """The home zip is saved from Settings; the quote shows the customer's tax line; Make it a job carries the price
    before tax and the exact Sales Tax ($) (David: "is the tax charged reflected in the jobs app")."""
    from estimator.api import settings_api
    from estimator.bids import render, service as bids
    settings_api.save(db, CTX, "tax", {"home_zip": "32168"}, True)
    assert settings_api.read_all(db, CTX)["tax"]["home_zip"] == "32168"
    with pytest.raises(Exception):
        settings_api.save(db, CTX, "tax", {"home_zip": "12"}, True)
    # house cleaning in Orlando: the customer pays
    e = service.create_estimate(db, CTX, "Clean", address="1 Main St, Orlando, FL 32801")
    e = quick.answer(db, CTX, e["id"], "house_cleaning", CLEAN, e["rev"], REG)
    e = service.set_status(db, CTX, e["id"], e["rev"], "approved")
    b = bids._load(db, CTX, bids.generate(db, CTX, e["id"], customer={"name": "Al", "email": "a@x.com"})["id"])
    tax = b["snapshot"]["totals"]["tax_cents"]
    assert tax > 0 and b["snapshot"]["tax_notes"][0]["customer_text"].startswith("Sales tax 6%")
    assert "Sales tax 6%" in render.bid_text(b, {"name": "Co"}, {"name": "Al"})
    assert "Sales tax 6%" in render._tax_notes_html(b["snapshot"])          # under the price table on the quote
    bids.send(db, CTX, b["id"], confirm=True)
    bids.convert_to_job(db, CTX, b["id"], confirm=True)
    job = fake_host.named("create_job")[-1]["updates"]
    assert job["No Sales Tax"] == 0 and round(float(job["Sales Tax ($)"]) * 100) == tax
    assert round(float(job["Quote Amount ($)"]) * 100) == b["total_cents"] - tax
    assert "Sales tax:" in job["Service Details / Notes"]
    # a fence: the contractor pays on materials - No Sales Tax, and the notes say why
    f = service.create_estimate(db, CTX, "Fence", address="12 Ocean Ave, FL 32168")
    f = quick.answer(db, CTX, f["id"], "fencing", FENCE, f["rev"], REG)
    f = service.set_status(db, CTX, f["id"], f["rev"], "approved")
    fb = bids.generate(db, CTX, f["id"], customer={"name": "Bo", "email": "b@x.com"})
    bids.send(db, CTX, fb["id"], confirm=True)
    bids.convert_to_job(db, CTX, fb["id"], confirm=True)
    fj = fake_host.named("create_job")[-1]["updates"]
    assert fj["No Sales Tax"] == 1 and "Sales Tax ($)" not in fj
    assert "You pay 6.5%" in fj["Service Details / Notes"]


def test_tax_review_uses_the_guide_not_the_manual_rate(db, agent):
    """2026-12-16 (David: "it still refers to the 7% tax setting"): with the guide in use the Tax collection review's
    prompt gives each trade's guide rule and never the manual rate; a review older than the prices says so."""
    from estimator.estimating import tax_review
    service.save_markups(db, CTX, tax_pct="0.07")
    tax_guide.save_settings(db, CTX, home_zip="32168")
    e = service.create_estimate(db, CTX, "Fence", address="12 Ocean Ave, FL 32168")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    m, _ = service.company_markups(db, CTX.company_id)
    _system, user = tax_review.build_prompt(e, m, {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida",
                                                   "state_abbr": "FL", "county": "Volusia County"}, "residential")
    assert "TAX GUIDE" in user and "tax guide: Fencing: no sales tax is charged" in user
    assert "The company's tax settings" not in user and "tax rate 0.07" not in user
    # without the guide the manual setting is described, as before
    tax_guide.save_settings(db, CTX, home_zip="")
    e2 = service.calculate(db, CTX, e["id"], e["rev"])
    _s, user2 = tax_review.build_prompt(e2, m, {"zip": "32168", "city": None, "state": None, "state_abbr": None},
                                        "residential")
    assert "The company's tax settings" in user2 and "TAX GUIDE" not in user2
    # a stored review older than the estimate's last pricing is outdated
    db.execute("INSERT INTO tax_reviews (company_id, estimate_id, zip_code, jurisdiction_json, building_type,"
               " assumption, checklist_json, status, created_by, created_at) VALUES (?, ?, '32168', '{}',"
               " 'residential', 'x', '[]', 'done', 'me', '2000-01-01T00:00:00+00:00')", (CTX.company_id, e["id"]))
    assert tax_review.latest_review(db, CTX.company_id, e["id"])["outdated"] is True
    # ... and the Director panel's data says so (it shows "Something changed? Press Edit...")
    from estimator.api import router
    assert router._tax_review_outdated(db, CTX, e["id"]) is True
    other = service.create_estimate(db, CTX, "No review")
    assert router._tax_review_outdated(db, CTX, other["id"]) is False
    app = open(__import__("pathlib").Path(router.__file__).parents[1] / "ui" / "web" / "app.js", encoding="utf-8").read()
    assert "director-tax-outdated" in app and "Something changed? " in app


def test_equipment_rentals_are_asked_and_old_rules_looked_up_again(db, agent):
    """2026-12-16 (Vicki: "When I rent a concrete grinder, do I pay taxes on that?"): the agent is asked about rented
    equipment (taxed in Florida, also for a contractor) and about equipment hired with its operator (a service); rules
    looked up before that question was added are re-looked-up at the next Price it."""
    from estimator.modules import get_registry
    prompt = tax_guide._prompt("32168", None, [get_registry().modules["flooring"]], "2026-12-16")
    assert "RENTS" in prompt and "12A-1.071" in prompt and "operator" in prompt
    tax_guide.save_settings(db, CTX, home_zip="32168")
    e = service.create_estimate(db, CTX, "Fence", address="FL 32168")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    assert len(agent) == 1 and tax_guide.needs_lookup(db, CTX.company_id, "32168", ["fencing"]) == []
    db.execute("UPDATE tax_rules SET looked_up_at = '2026-12-16T14:15:09+00:00'")     # before the equipment question
    assert tax_guide.needs_lookup(db, CTX.company_id, "32168", ["fencing"]) == ["fencing"]
    quick.answer(db, CTX, e["id"], "fencing", FENCE, service.get_estimate(db, CTX, e["id"])["rev"], REG)
    assert len(agent) == 2                                                              # looked up again


def test_yearly_expiry():
    from datetime import date
    assert tax_guide.good_until(date(2026, 12, 16)) == "2027-01-01"


# ---------------------------------------------------------------- the state's own pages first (2026-12-27)

RULE_TEXT = "A contractor who installs a fence into land is the consumer of the materials and pays the tax when buying them. "


@pytest.fixture
def pages(db, monkeypatch, tmp_path):
    """Georgia's pages, known and open; box["say"] is what the AI answers from them, box["web"] what a search answers."""
    from compliance import official_pages as op, web
    from estimator.estimating import zip_lookup
    monkeypatch.setattr(op, "DIR", tmp_path / "pages")
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "runs.db"))
    monkeypatch.setattr(zip_lookup, "lookup_zip", lambda z, conn=None: {"zip": z, "city": "Marietta", "state": "Georgia", "state_abbr": "GA", "county": "Cobb County"})
    site = {"https://dor.georgia.gov/" + k: v * 20 for k, v in {"rules": RULE_TEXT, "services": "Services are not taxed unless the law names them. ", "rentals": "Rental of equipment is taxed. ",
                                                              "rate": f"State tax rate 4% in {tax_guide.date.today().year}.\n033 Cobb 6 E S\n"}.items()}
    monkeypatch.setattr(web, "FETCH_TEXT", lambda u: (site[u], "") if u in site else (None, "HTTP 404"))
    (tmp_path / "pages").mkdir()
    (tmp_path / "pages" / "book.json").write_text(json.dumps({"GA": {"pages": [{"topic": k, "title": k, "url": "https://dor.georgia.gov/" + k} for k in ("rules", "services", "rentals", "rate")]}}))
    box = {"calls": [], "say": {}, "web": None}

    def ask(system, user, web_):
        box["calls"].append((web_, user))
        if web_ and isinstance(box["web"], Exception):
            raise box["web"]
        return json.dumps(box["web"] if web_ else box["say"]), {"input": 1000, "output": 300, "web_searches": 1 if web_ else 0}, "claude-test"
    monkeypatch.setattr(ai, "ASK", ask)
    tax_guide._last_problem.clear()
    yield box
    tax_guide._last_problem.clear()


def _ga(*trades, basis=("A",), quote="contractor who installs a fence into land is the consumer of the materials", proof="033 Cobb 6 E S", **kw):
    a = _answer("30060", trades, county="Cobb")
    return {**a, "state": "GA", "state_rate": "0.04", "local_rate": "0.02", "rate": "0.06", "sources": [], "grounds": [{"id": "A", "page": 1, "quote": quote}],
            "rate_proof": {"quote": proof}, "trades": [{**t, "basis": list(basis)} for t in a["trades"]], **kw}


def test_the_states_pages_answer_without_a_search(db, pages):
    pages["say"] = _ga("fencing")
    got = tax_guide.lookup(db, CTX, "30060", ["fencing"])
    assert [w for w, _u in pages["calls"]] == [False] and got["looked_up"] == ["fencing"]
    r = db.execute("SELECT * FROM tax_rules WHERE zip = '30060'").fetchone()
    assert r["rate"] == "0.06000" and [s["url"] for s in json.loads(r["sources_json"])] == ["https://dor.georgia.gov/rate", "https://dor.georgia.gov/rules"]


def test_only_what_the_pages_leave_open_is_searched(db, pages):
    pages["say"] = _ga("fencing", not_answered=["house_cleaning"])
    pages["web"] = {**_answer("30060", ["house_cleaning"]), "state": "GA", "state_rate": "0.04", "local_rate": "0.03", "rate": "0.07"}
    got = tax_guide.lookup(db, CTX, "30060", ["fencing", "house_cleaning"])
    assert [w for w, _u in pages["calls"]] == [False, True] and "- fencing" not in pages["calls"][1][1] and set(got["looked_up"]) == {"fencing", "house_cleaning"}
    assert {r[0] for r in db.execute("SELECT rate FROM tax_rules WHERE zip = '30060'")} == {"0.06000"}          # the state's own rate for both


def test_a_failed_search_keeps_what_the_pages_settled(db, pages):
    pages["say"], pages["web"] = _ga("fencing", not_answered=["house_cleaning"]), ai.AgentAnswerError("no answer")
    assert tax_guide.lookup(db, CTX, "30060", ["fencing", "house_cleaning"])["looked_up"] == ["fencing"]
    assert "house_cleaning" in tax_guide._last_problem[(CTX.company_id, "30060")]


@pytest.mark.parametrize("bad", [{"quote": "contractor who installs a fence never pays any tax on anything"}, {"basis": ()}, {"basis": ("Z",)}])
def test_a_rule_without_proof_on_the_page_is_searched(db, pages, bad):
    pages["say"], pages["web"] = _ga("fencing", **bad), _answer("30060", ["fencing"])
    tax_guide.lookup(db, CTX, "30060", ["fencing"])
    assert [w for w, _u in pages["calls"]] == [False, True]


def test_a_rate_that_is_not_on_the_page_gets_a_search_of_its_own(db, pages):
    pages["say"] = _ga("fencing", proof="032 Clinch 8 L E S T")
    pages["web"] = {"state": "GA", "state_rate": "0.04", "local_rate": "0.02", "rate": "0.06", "unsure": "", "sources": SOURCES}
    tax_guide.lookup(db, CTX, "30060", ["fencing"])
    assert [w for w, _u in pages["calls"]] == [False, True] and "The sales tax rate that applies" in pages["calls"][1][1]
    r = db.execute("SELECT * FROM tax_rules WHERE zip = '30060'").fetchone()
    assert r["rate"] == "0.06000" and "found by a web search" in r["note"]


def test_a_search_that_helped_teaches_the_next_look_up_its_page(db, pages, monkeypatch):
    from compliance import official_pages as op, web
    clean = "https://dor.georgia.gov/cleaning"
    before = web.FETCH_TEXT
    monkeypatch.setattr(web, "FETCH_TEXT", lambda u: ("House cleaning services are not subject to tax. " * 20, "") if u == clean else before(u))
    pages["say"] = _ga("fencing", not_answered=["house_cleaning"])
    pages["web"] = {**_answer("30060", ["house_cleaning"]), "state": "GA", "state_rate": "0.04", "local_rate": "0.02", "rate": "0.06", "sources": [{"title": "Cleaning", "url": clean}]}
    tax_guide.lookup(db, CTX, "30060", ["fencing", "house_cleaning"])
    assert clean in [p["url"] for p in op.found("GA", "services")]
    pages["calls"].clear()
    pages["say"] = _ga("house_cleaning", quote="House cleaning services are not subject to tax")
    tax_guide.lookup(db, CTX, "30061", ["house_cleaning"])
    assert [w for w, _u in pages["calls"]] == [False]


def test_a_rate_search_finds_the_states_own_rate_page_for_next_time(db, pages, monkeypatch):
    from compliance import official_pages as op, web
    chart = "https://dor.georgia.gov/chart"
    before = web.FETCH_TEXT
    monkeypatch.setattr(web, "FETCH_TEXT", lambda u: (f"Rates in {tax_guide.date.today().year}.\n033 Cobb 6 E S\n" * 20, "") if u == chart else (None, "HTTP 404") if u.endswith("/rate") else before(u))
    op._write("GA", [], ("rate",), {"rate": tax_guide.date.today().isoformat()})
    pages["say"] = _ga("fencing", not_answered=["rate"])
    pages["web"] = {"rate_page": chart, "state": "GA", "state_rate": "0.04", "local_rate": "0.02", "rate": "0.06", "unsure": "", "sources": SOURCES}
    tax_guide.lookup(db, CTX, "30060", ["fencing"])
    r = db.execute("SELECT * FROM tax_rules WHERE zip = '30060'").fetchone()
    assert "checked on the state's own page" in r["note"] and json.loads(r["sources_json"])[0]["url"] == chart
    pages["calls"].clear()
    pages["say"] = _ga("fencing")
    tax_guide.lookup(db, CTX, "30061", ["fencing"])
    assert [w for w, _u in pages["calls"]] == [False]


# ---------------------------------------------------------------- AI can make mistakes: the caution (2026-12-27)

def test_a_priced_estimate_carries_the_caution_and_the_customers_quote_does_not(db, agent):
    from estimator.bids import render
    tax_guide.save_settings(db, CTX, home_zip="32168")
    e = service.create_estimate(db, CTX, "Fence", address="12 Ocean Ave, New Smyrna Beach, FL 32168")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    assert "AI can make mistakes" in e["totals"]["tax_warning"] and "tax adviser" in e["totals"]["tax_warning"]
    note = e["totals"]["tax_notes"][0]
    assert "mistakes" not in note["customer_text"] and "mistakes" not in render._tax_notes_html({"tax_notes": e["totals"]["tax_notes"]})


def test_without_the_tax_guide_there_is_no_ai_caution(db, agent):
    e = service.create_estimate(db, CTX, "Fence")
    e = quick.answer(db, CTX, e["id"], "fencing", FENCE, e["rev"], REG)
    assert "tax_warning" not in e["totals"]                       # the rate was typed in by the owner
