"""The tax review looks up the rules for the job's zip code, in any state (2026-12-24, David: "always look up tax per zipcode and use AI credits if
needed"). A test agent stands in for the AI: nothing is sent and nothing is spent."""
import json

import pytest

from compliance import ai
from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.errors import InvalidInput
from estimator.estimating import service, tax_check_rules as tc, tax_guide as tg, tax_review

CTX = personal_context()
ZIP = "78645"


def answer(*trades, **over):
    two = {"residential": {"who_pays": "contractor", "rule": "New construction under a lump-sum contract: the contractor pays.", "rule_ref": "34 TAC 3.291"},
           "nonresidential": {"who_pays": "contractor", "rule": "New construction: the contractor pays. Repair is taxed on the total.", "rule_ref": "34 TAC 3.291, 3.357"}}
    return {"state": "TX", "county": "Travis County", "city": "Lago Vista", "state_rate": "0.0625", "local_rate": "0.02", "rate": "0.0825", "rate_ref": "Comptroller rate table",
            "trades": [{"trade": t, **two} for t in trades], "rentals": {"rule": "Rentals are taxed.", "rule_ref": "34 TAC 3.294"},
            "exempt_owner": {"rule": "Materials built into a public school are bought tax free with an exemption certificate.", "rule_ref": "Tex. Tax Code 151.311"},
            "unsure": "", "sources": [{"title": "Texas Comptroller", "url": "https://comptroller.texas.gov/x"}], **over}


@pytest.fixture
def agent(tmp_path, monkeypatch):
    calls, box = [], {"reply": None}

    def ask(system, user, web):
        calls.append(user)
        return (box["reply"] if isinstance(box["reply"], str) else json.dumps(box["reply"] or answer("civil"))), {"input": 1, "output": 1}, "test"
    monkeypatch.setattr(ai, "ASK", ask)
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "runs.db"))
    tc._problem.clear()
    tc._told.clear()
    box["calls"] = calls
    return box


@pytest.fixture
def school(db):
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips, looked_up_at) VALUES ('78645', 'Leander', 'Texas', 'TX', "
               "'30.4', '-97.9', 'Travis County', '48453', '2026-12-06T10:00:00+00:00')")
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0", tax_pct="0.0825", taxable_kinds=("material",), tax_base="cost", minimum_charge_cents=0,
                         tax_mode="by_trade")
    e = service.create_estimate(db, CTX, "School drainage", address="Austin Texas 78645")
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="material", description="Storm drain, 18 in RCP", quantity=100, unit="lf", unit_cost_cents=1000, module_id="civil")
    roles.update_role(db, CTX, "tax_collector", {"provider": "claude_api"}, confirm=True)
    return e["id"]


class Reviewer:
    """The review's own AI call: it answers with whatever rule ids it was given."""
    def __init__(self):
        self.asked = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "m"

    def cost(self, model, usage):
        return 0.0

    def ask(self, provider, system, user, model=""):
        self.asked.append(user)
        item = {"id": "trade:civil", "trade": "civil", "description": "Civil", "tax_ref": "tx_civil_nonresidential" if "tx_civil_nonresidential" in user else "other_state",
                "status": "ok", "note": "", "tax_charged_cents": 0, "tax_should_be_cents": 0}
        return json.dumps({"building_type": "nonresidential", "assumption": "a school", "checklist": [item, {**item, "id": "rate", "trade": "company"}]}), {"input": 1, "output": 1}


@pytest.fixture
def reviewer():
    r = Reviewer()
    providers.set_provider(r)
    yield r
    providers.set_provider(None)


def test_a_texas_job_is_checked_against_texas_rules(db, agent, school, reviewer):
    got = tax_review.run_review(db, CTX, school, building_type="nonresidential", owner_type="exempt")["review"]
    asked = reviewer.asked[0]
    assert "is 8.25%: TX 6.25% plus local 2%" in asked and "Repair is taxed on the total" in asked and "151.311" in asked
    assert "This state is not in the local table" not in asked and "owner of this project is TAX EXEMPT" in asked
    assert got["checklist"][0]["rule_name"] == "34 TAC 3.291, 3.357"                       # the statute, not the lookup's own id
    j = got["jurisdiction"]
    assert j["rules"]["rate"] == "0.08250" and j["rules"]["sources"][0]["title"] == "Texas Comptroller" and j["rules_problem"] == "" and j["owner_type"] == "exempt"
    assert j["tax_paid_in_cost"] == {"total": 8250, "material": 8250} and "$82.50 is on materials" in asked
    # looked up once for the zip, then kept
    tax_review.run_review(db, CTX, school)
    assert len(agent["calls"]) == 1 and "Whether the owner is tax exempt isn't given" in reviewer.asked[1]
    # until January 1st
    db.execute("UPDATE tax_check_rules SET good_until = '2026-01-01'")
    tax_review.run_review(db, CTX, school)
    assert len(agent["calls"]) == 2


def test_when_the_lookup_fails_the_review_still_runs_and_says_so(db, agent, school, reviewer):
    agent["reply"] = answer("civil", sources=[])
    got = tax_review.run_review(db, CTX, school)["review"]
    assert "names no sources" in got["jurisdiction"]["rules_problem"] and got["jurisdiction"]["rules"] is None
    assert "This state is not in the local table" in reviewer.asked[0]
    assert db.execute("SELECT COUNT(*) FROM tax_check_rules").fetchone()[0] == 0
    agent["reply"] = None                                                                   # pressing it again tries again
    assert tax_review.run_review(db, CTX, school)["review"]["jurisdiction"]["rules"]


def test_florida_keeps_its_own_rules_and_gets_the_looked_up_rate(db, agent, school, reviewer):
    est = service.get_estimate(db, CTX, school)
    markups, _s = service.company_markups(db, CTX.company_id)
    looked = {"items": [{"id": "fl_rate_32168", "description": "The sales tax rate at zip 32168 is 6.5%", "tax_ref": "DR-15DSS"}], "rate": "0.065", "state": "FL"}
    _s, user = tax_review.build_prompt(est, markups, {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL", "county": "Volusia County"}, "residential", looked)
    assert "[fl_real_property_contractor]" in user and "[fl_rate_32168]" in user and "[fl_rate]" not in user


def test_the_answer_is_checked_and_never_half_used():
    good = tc.parse_answer(answer("civil"), ["civil"], True)
    assert good["rate"] == "0.08250" and good["trades"]["civil"]["nonresidential"]["who_pays"] == "contractor"
    named = tc.parse_answer(answer("civil_construction_drainage_utilities"), ["civil"], True)           # the trade's name for its id
    assert list(named["trades"]) == ["civil"]
    no_ref = answer("civil")
    no_ref["trades"][0]["residential"] = {"who_pays": "contractor", "rule": "x", "rule_ref": ""}
    for bad in (answer("concrete"), no_ref, answer("civil", exempt_owner={}), answer("civil", sources=[]), answer("civil", rate="nine")):
        with pytest.raises(tg.TaxGuideError):
            tc.parse_answer(bad, ["civil"], True)


def test_the_page_can_wait_for_the_lookup(db, agent, school, reviewer):
    assert tax_review.look_up_rules(db, CTX, school) == {"state": "ready", "why": ""} and len(agent["calls"]) == 1
    assert tax_review.look_up_rules(db, CTX, school, waiting=True)["state"] == "ready" and len(agent["calls"]) == 1
    db.execute("DELETE FROM tax_check_rules")
    agent["reply"] = {"state": "TX"}
    assert tax_review.look_up_rules(db, CTX, school)["state"] == "problem" and len(agent["calls"]) == 2
    assert tax_review.look_up_rules(db, CTX, school, waiting=True)["state"] == "problem" and len(agent["calls"]) == 2      # asking about it never pays again
    tc._busy.add((CTX.company_id, ZIP))
    try:
        assert tax_review.look_up_rules(db, CTX, school, waiting=True)["state"] == "looking"
    finally:
        tc._busy.clear()


def test_an_answer_closed_too_early_is_read_and_not_paid_for_again(db, agent, school, reviewer):
    """2026-12-24 (David: "Is the warning a bug?"): "the AI's JSON could not be read (Extra data: line 1 column 2100)"."""
    whole = json.dumps(answer("civil"))
    agent["reply"] = whole.replace('}}], "rentals"', '}}]}, "rentals"')                      # one brace too many in the middle
    assert agent["reply"] != whole
    got = tax_review.run_review(db, CTX, school)["review"]["jurisdiction"]
    assert got["rules"]["rate"] == "0.08250" and got["rules_problem"] == "" and len(agent["calls"]) == 1


def test_a_lookup_that_failed_is_paid_for_once_per_press(db, agent, school, reviewer):
    """The page's lookup failed and the review tried the same one again: the first real run cost two of them."""
    agent["reply"] = {"state": "TX"}
    assert tax_review.look_up_rules(db, CTX, school)["state"] == "problem"
    assert tax_review.run_review(db, CTX, school)["review"]["jurisdiction"]["rules_problem"] and len(agent["calls"]) == 1
    agent["reply"] = None
    assert tax_review.look_up_rules(db, CTX, school)["state"] == "ready" and len(agent["calls"]) == 2          # the next press tries again


def test_the_searchs_quote_marks_are_not_shown(db, agent, school, reviewer):
    """2026-12-24, his first real lookup: "city-rates.pdf): <cite index='2-1'>Lago Vista (Travis Co) local rate .010000"."""
    agent["reply"] = answer("civil", rate_ref="Rate table: <cite index='2-1'>Lago Vista .010000</cite>", unsure="<cite index=\"3-1\">The transit part</cite>")
    tax_review.look_up_rules(db, CTX, school)
    db.execute("UPDATE tax_check_rules SET place_json = replace(place_json, 'Rate table: ', 'Rate table: <cite index=2>')")      # one kept from before
    got = tc.reference(db, CTX.company_id, ZIP, ["civil"])
    assert got["items"][0]["tax_ref"] == "Rate table: Lago Vista .010000" and got["note"] == "The transit part" and "cite" not in json.dumps(got)


def test_a_wrong_owner_type_is_refused(db, agent, school):
    with pytest.raises(InvalidInput):
        tax_review.run_review(db, CTX, school, owner_type="friend")
    assert not agent["calls"]
