"""The Tax Collection agent: the role, the reference list, the prompt, parsing and running.

A fake provider stands in for Claude, Grok and Muse: no real API calls, no
token cost. The zip lookup is served from the seeded zip_cache: no network.

The fake's replies are scripted, so what the tests pin is the app's side of
the contract: the prompt carries the estimate's lines with the tax actually
charged, the company's markups and the Florida reference list; the parse
rejects a bad answer whole; a good answer is stored with the building type
and its assumption; and nothing is stored when the run can't be used. The
Florida verdicts themselves (commercial window cleaning taxable, pressure
washing not taxable, residential cleaning not taxable) are what the fake
answers say - the app's job is to carry them faithfully, not to re-derive
them.
"""
import json

import pytest

from estimator.agents import providers, roles
from estimator.agents.providers import ProviderError
from estimator.context import personal_context
from estimator.errors import InvalidInput
from estimator.estimating import service, tax_refs
from estimator.estimating import tax_review as tr

CTX = personal_context()
NOW = "2026-12-06T10:00:00+00:00"
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
NY_ADDR = "350 5th Ave, New York, NY 10001"


class FakeTextProvider:
    """Answers like Claude or Grok would. replies[provider] is a list of texts
    (or exceptions) used in order. ask_vision must never be called - the
    tax review is text-only, no images."""

    def __init__(self):
        self.keys = {"claude_api": True, "grok_api": True, "muse_api": True}
        self.replies = {"claude_api": [], "grok_api": [], "muse_api": []}
        self.calls = []

    def ready(self, provider):
        return (True, "") if self.keys.get(provider) else (False, "no API key saved")

    def model_for(self, provider):
        return {"claude_api": "claude-sonnet-5-5", "grok_api": "grok-4.3",
                "muse_api": "muse-spark-1.3"}[provider]

    def ask(self, provider, system, user, model=""):
        self.calls.append({"provider": provider, "system": system, "user": user, "model": model})
        r = self.replies[provider].pop(0) if self.replies[provider] else "{}"
        if isinstance(r, Exception):
            raise r
        return r, {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        raise AssertionError("the tax review must use ask, not ask_vision")

    def cost(self, model, usage):           # $2 / $10 per 1M tokens, like Sonnet
        return round((usage["input"] * 2 + usage["output"] * 10) / 1_000_000, 5)


@pytest.fixture
def fake():
    f = FakeTextProvider()
    providers.set_provider(f)
    yield f
    providers.set_provider(None)


def _cache_zip(db, zip_code, city, state, abbr, lat, lon, county, fips):
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES (?,?,?,?,?,?,?,?,?)",
               (zip_code, city, state, abbr, lat, lon, county, fips, NOW))


def _cache_nsb(db):
    """32168 in the zip cache with its county, so nothing goes to the network."""
    _cache_zip(db, "32168", "New Smyrna Beach", "Florida", "FL", "29.0258", "-80.9270",
               "Volusia County", "12127")


def _markups(db, tax_pct="0.07"):
    """The live company's settings: 7% tax, on material lines only, on the cost."""
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0",
                         tax_pct=tax_pct, taxable_kinds=("material",), tax_base="cost",
                         minimum_charge_cents=1000)


def _estimate_with_lines(db, title, address, module_id, lines):
    """An estimate with hand-entered lines on one trade. lines are
    (kind, description, quantity, unit, unit_cost_cents)."""
    e = service.create_estimate(db, CTX, title, address=address)
    for kind, desc, qty, unit, cents in lines:
        e = service.add_line_item(db, CTX, e["id"], e["rev"], kind=kind, description=desc,
                                  quantity=qty, unit=unit, unit_cost_cents=cents,
                                  module_id=module_id)
    return e


@pytest.fixture
def windows(db):
    """A nonresidential window-cleaning estimate in New Smyrna Beach: $100 of materials
    (tax $7.00 charged, the only taxable kind) and $200 of labor (tax $0 charged)."""
    _cache_nsb(db)
    _markups(db)
    return _estimate_with_lines(db, "Office window cleaning", ADDR, "window_cleaning", [
        ("material", "Cleaning solution and squeegee rubbers", 1, "ea", 10000),
        ("labor", "Window cleaning, two storeys", 1, "ea", 20000),
    ])


@pytest.fixture
def house(db):
    """A residential house-cleaning estimate: $100 of materials (tax $7.00 charged) and $50 of labor."""
    _cache_nsb(db)
    _markups(db)
    return _estimate_with_lines(db, "House cleaning", ADDR, "house_cleaning", [
        ("material", "Cleaning supplies", 1, "ea", 10000),
        ("labor", "House cleaning", 1, "ea", 5000),
    ])


@pytest.fixture
def pressure(db):
    """A commercial pressure-washing estimate: $100 of materials (tax $7.00 charged) and $200 of labor."""
    _cache_nsb(db)
    _markups(db)
    return _estimate_with_lines(db, "Warehouse pressure washing", ADDR, "pressure_washing", [
        ("material", "Detergent", 1, "ea", 10000),
        ("labor", "Pressure washing, warehouse exterior", 1, "ea", 20000),
    ])


def _on(db, provider="claude_api", **extra):
    return roles.update_role(db, CTX, "tax_collector", {"provider": provider, **extra}, confirm=True)


def _reply(building_type, assumption, *items):
    return json.dumps({"building_type": building_type, "assumption": assumption,
                       "checklist": list(items)})


def _trade_item(module_id, status, charged, should_be, tax_ref, note=""):
    return {"id": f"trade:{module_id}", "trade": module_id,
            "description": f"{module_id} - tax collected vs what the rules say",
            "tax_ref": tax_ref, "status": status, "note": note,
            "tax_charged_cents": charged, "tax_should_be_cents": should_be}


def _rate_item(status, charged, should_be, tax_ref="fl_rate", note=""):
    return {"id": "rate", "trade": "company",
            "description": "Company tax rate 7% on material lines, on the cost, vs Florida 6% plus county surtax",
            "tax_ref": tax_ref, "status": status, "note": note,
            "tax_charged_cents": charged, "tax_should_be_cents": should_be}


# ------------------------------------------------------------------ the role and the reference list

def test_tax_collector_role_exists_starts_off_and_works_now(db):
    meta = roles.ROLES["tax_collector"]
    assert meta["label"] == "Tax Collection" and meta["works_now"] is True
    got = roles.get_role(db, "default", "tax_collector")
    assert got["provider"] == "off" and got["ready"] is False
    assert "tax_collector" in {r["role"] for r in roles.overview(db, "default")["roles"]}


def test_florida_reference_list_names_the_real_authorities():
    items = tax_refs.tax_reference_items("FL")
    by_id = {r["id"]: r for r in items}
    assert set(by_id) == {"fl_rate", "fl_nonres_cleaning", "fl_res_cleaning", "fl_carpet_cleaning",
                          "fl_pressure_cleaning", "fl_supplies_consumed", "fl_tangible_goods",
                          "fl_real_property_contractor"}          # 2026-12-15: installing into a building
    assert "12A-1.051(4)" in by_id["fl_real_property_contractor"]["tax_ref"]
    assert "NO sales tax" in by_id["fl_real_property_contractor"]["description"]
    assert tax_refs.county_surtax("FL", "Volusia County")[0] == "0.005"
    assert tax_refs.county_surtax("FL", "Brevard County") is None          # not confirmed: never guessed
    assert "212.05(1)(i)" in by_id["fl_nonres_cleaning"]["tax_ref"]
    assert "12A-1.0091" in by_id["fl_nonres_cleaning"]["tax_ref"]
    assert "GT-800015" in by_id["fl_nonres_cleaning"]["tax_ref"]
    assert "6%" in by_id["fl_rate"]["description"] and "surtax" in by_id["fl_rate"]["description"]
    assert "NOT taxable" in by_id["fl_res_cleaning"]["description"]
    assert "NOT taxable" in by_id["fl_carpet_cleaning"]["description"]
    assert "NOT taxable" in by_id["fl_pressure_cleaning"]["description"]
    assert "even for a commercial building" in by_id["fl_pressure_cleaning"]["description"]
    assert tax_refs.has_local_table("FL") is True


def test_other_states_get_the_confirm_with_the_state_fallback():
    items = tax_refs.tax_reference_items("NY")
    assert [r["id"] for r in items] == ["other_state"]
    assert "revenue department" in items[0]["description"]
    assert tax_refs.has_local_table("NY") is False
    assert tax_refs.tax_reference_items(None) == tax_refs.tax_reference_items("NY")


# ------------------------------------------------------------------ parsing

def test_parse_accepts_a_good_reply():
    parsed = tr.parse_tax_response(_reply(
        "nonresidential", "the estimate title says office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning", "service is taxable"),
        _rate_item("under", 700, 1800, note="surtax still to confirm")), ["window_cleaning"])
    assert parsed["building_type"] == "nonresidential"
    assert parsed["assumption"] == "the estimate title says office cleaning"
    assert [c["id"] for c in parsed["checklist"]] == ["trade:window_cleaning", "rate"]
    assert parsed["checklist"][0]["tax_should_be_cents"] == 1800


@pytest.mark.parametrize("bad,why", [
    ("not json at all", "no JSON"),
    (json.dumps({"building_type": "unknown", "assumption": "x", "checklist": []}), "building type"),
    (json.dumps({"building_type": "nonresidential", "assumption": "  ", "checklist": []}), "assumption"),
    (json.dumps({"building_type": "nonresidential", "assumption": "x", "checklist": []}), "no checklist"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "wrong", 700, 1800,
                                               "fl_nonres_cleaning")), "status"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "under", -1, 1800,
                                               "fl_nonres_cleaning"),
            _rate_item("under", 700, 1800)), "cents"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "under", 700, 1800,
                                               "fl_nonres_cleaning")), "missing"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "under", 700, 1800,
                                               "fl_nonres_cleaning"),
            _rate_item("under", 700, 1800),
            _trade_item("roofing", "ok", 0, 0, "fl_tangible_goods")), "extra"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "under", 700, 1800,
                                               "fl_nonres_cleaning"),
            _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
            _rate_item("under", 700, 1800)), "twice"),
    (_reply("nonresidential", "x", {**_trade_item("window_cleaning", "under", 700, 1800,
                                                 "fl_nonres_cleaning"), "trade": "roofing"},
            _rate_item("under", 700, 1800)), "trade"),
    (_reply("nonresidential", "x", _trade_item("window_cleaning", "under", 700, 1800,
                                               "fl_nonres_cleaning"),
            {**_rate_item("under", 700, 1800), "trade": "window_cleaning"}), "rate"),
])
def test_parse_rejects_a_bad_reply_whole(bad, why):
    with pytest.raises(tr.TaxReviewError):
        tr.parse_tax_response(bad, ["window_cleaning"])


# ------------------------------------------------------------------ the prompt

def test_prompt_carries_lines_markups_jurisdiction_and_reference(db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    tr.run_review(db, CTX, windows["id"], building_type="nonresidential")
    user = fake.calls[0]["user"]
    assert "Window cleaning" in user
    assert "tax charged $7.00" in user and "tax charged $0.00" in user
    assert "tax rate 0.07" in user and "material" in user and "on the cost" in user
    assert "New Smyrna Beach, Florida (FL)" in user and "Volusia County" in user
    assert "fl_nonres_cleaning" in user and "6%" in user
    assert "No building type was given" not in user
    assert "owner says this job is NONRESIDENTIAL" in user
    assert "do not invent a tax rate" in fake.calls[0]["system"]


def test_prompt_says_the_assumption_is_required_when_no_building_type(db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office in the title",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    tr.run_review(db, CTX, windows["id"])
    assert "No building type was given" in fake.calls[0]["user"]
    assert "never silently assume" in fake.calls[0]["user"]


# ------------------------------------------------------------------ running: the Florida cases

def test_run_flags_commercial_window_cleaning_under_collected(db, windows, fake):
    """Nonresidential window cleaning is taxable, service and all: $300 of cost at 6% is $18.00,
    but only the $100 material line was charged, $7.00."""
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "the estimate title says office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning",
                    "the cleaning service is taxable, not just the materials"),
        _rate_item("under", 700, 1800, note="county surtax still to confirm"))]
    out = tr.run_review(db, CTX, windows["id"], building_type="nonresidential")
    review = out["review"]
    assert review["zip_code"] == "32168"
    assert review["building_type"] == "nonresidential"
    assert review["assumption"] == "the estimate title says office cleaning"
    assert review["jurisdiction"]["city"] == "New Smyrna Beach"
    assert review["jurisdiction"]["county"] == "Volusia County"
    assert review["tax_charged_cents"] == 700 and review["tax_should_be_cents"] == 1800
    item = next(c for c in review["checklist"] if c["id"] == "trade:window_cleaning")
    assert item["status"] == "under" and item["tax_ref"] == "fl_nonres_cleaning"
    assert tr.latest_review(db, "default", windows["id"])["id"] == review["id"]


def test_run_flags_residential_cleaning_over_collected(db, house, fake):
    """Residential cleaning is not taxable, and the supplies were consumed, not sold: the $7.00
    charged on the materials line should not have been collected at all."""
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "residential", "owner said residential",
        _trade_item("house_cleaning", "over", 700, 0, "fl_res_cleaning",
                    "residential cleaning is not taxable and the supplies are consumed, not sold"),
        _rate_item("over", 700, 0))]
    out = tr.run_review(db, CTX, house["id"], building_type="residential")
    review = out["review"]
    assert review["building_type"] == "residential"
    item = next(c for c in review["checklist"] if c["id"] == "trade:house_cleaning")
    assert item["status"] == "over" and item["tax_charged_cents"] == 700
    assert item["tax_should_be_cents"] == 0
    assert review["tax_should_be_cents"] == 0


def test_run_flags_pressure_washing_not_taxable_even_commercial(db, pressure, fake):
    """Pressure washing a building's exterior is not taxable, even for a commercial building."""
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "owner said nonresidential",
        _trade_item("pressure_washing", "over", 700, 0, "fl_pressure_cleaning",
                    "pressure washing is not taxable, even for a commercial building"),
        _rate_item("over", 700, 0))]
    out = tr.run_review(db, CTX, pressure["id"], building_type="nonresidential")
    item = next(c for c in out["review"]["checklist"] if c["id"] == "trade:pressure_washing")
    assert item["status"] == "over" and item["tax_ref"] == "fl_pressure_cleaning"
    assert item["tax_should_be_cents"] == 0


def test_run_stores_the_assumption_when_no_building_type_given(db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office in the title and a commercial street address",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    out = tr.run_review(db, CTX, windows["id"])
    assert out["review"]["building_type"] == "nonresidential"
    assert "office" in out["review"]["assumption"]


def test_run_changes_nothing_on_the_estimate(db, windows, fake):
    """Read-only: the markups and the lines are exactly as they were after the review."""
    _on(db)
    before = service.get_estimate(db, CTX, windows["id"])
    markups_before, _ = service.company_markups(db, "default")
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    tr.run_review(db, CTX, windows["id"], building_type="nonresidential")
    after = service.get_estimate(db, CTX, windows["id"])
    markups_after, _ = service.company_markups(db, "default")
    assert markups_after == markups_before
    assert [(s["module_id"], [(ln["kind"], ln["total_cents"]) for ln in s["lines"]]) for s in after["sections"]] == \
        [(s["module_id"], [(ln["kind"], ln["total_cents"]) for ln in s["lines"]]) for s in before["sections"]]


def test_run_uses_the_fallback_list_outside_florida(db, fake):
    _cache_zip(db, "10001", "New York", "New York", "NY", "40.7484", "-73.9967",
               "New York County", "36061")
    _markups(db)
    e = _estimate_with_lines(db, "Office window cleaning", NY_ADDR, "window_cleaning", [
        ("material", "Cleaning solution", 1, "ea", 10000),
        ("labor", "Window cleaning", 1, "ea", 20000),
    ])
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office in the title",
        _trade_item("window_cleaning", "flag", 700, 700, "other_state",
                    "New York is not in the local table - confirm with the state's revenue department"),
        _rate_item("flag", 700, 700, tax_ref="other_state"))]
    out = tr.run_review(db, CTX, e["id"], building_type="nonresidential")
    assert out["review"]["jurisdiction"]["state_abbr"] == "NY"
    assert out["review"]["checklist"][0]["status"] == "flag"
    assert "not in the local table" in fake.calls[0]["user"]


# ------------------------------------------------------------------ refusals and failures

def test_run_refuses_when_the_role_is_off(db, windows, fake):
    with pytest.raises(InvalidInput, match="off"):
        tr.run_review(db, CTX, windows["id"])
    assert fake.calls == []                                     # refused before any LLM call


def test_run_refuses_with_no_zip(db, fake):
    _markups(db)
    e = service.create_estimate(db, CTX, "No address", address="12 Oak St")
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="material", description="Supplies",
                              quantity=1, unit="ea", unit_cost_cents=10000, module_id="window_cleaning")
    _on(db)
    with pytest.raises(InvalidInput, match="no zip code"):
        tr.run_review(db, CTX, e["id"])
    assert fake.calls == []


def test_run_refuses_an_estimate_with_no_lines(db, fake):
    _cache_nsb(db)
    e = service.create_estimate(db, CTX, "Empty", address=ADDR)
    _on(db)
    with pytest.raises(InvalidInput, match="no priced lines"):
        tr.run_review(db, CTX, e["id"])
    assert fake.calls == []


def test_run_refuses_a_bad_building_type(db, windows, fake):
    _on(db)
    with pytest.raises(InvalidInput, match="building_type"):
        tr.run_review(db, CTX, windows["id"], building_type="industrial")
    assert fake.calls == []


def test_run_refuses_when_the_budget_is_used_up(db, windows, fake):
    _on(db)
    roles.update_budget(db, CTX, {"daily_cents": 0, "monthly_cents": 0}, confirm=True)
    with pytest.raises(tr.TaxReviewError, match="budget"):
        tr.run_review(db, CTX, windows["id"])
    assert fake.calls == []


def test_parse_failure_stores_nothing_and_marks_the_log(db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = ["this is not JSON at all"]
    with pytest.raises(tr.TaxReviewError, match="couldn't be used"):
        tr.run_review(db, CTX, windows["id"])
    assert tr.latest_review(db, "default", windows["id"]) is None
    rows = db.execute("SELECT ok, error FROM ai_log WHERE company_id = 'default' AND role = 'tax_collector'").fetchall()
    assert len(rows) == 1 and rows[0]["ok"] == 0 and "JSON" in rows[0]["error"]
    assert len(fake.calls) == 1


def test_backup_provider_answers_when_the_first_fails(db, windows, fake):
    _on(db, "claude_api", fallback_provider="grok_api")
    fake.replies["claude_api"] = [ProviderError("claude is down")]
    fake.replies["grok_api"] = [_reply(
        "nonresidential", "office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    out = tr.run_review(db, CTX, windows["id"], building_type="nonresidential")
    assert out["review"]["checklist"][0]["status"] == "under"
    assert [c["provider"] for c in fake.calls] == ["claude_api", "grok_api"]
    rows = db.execute("SELECT provider, ok FROM ai_log WHERE company_id = 'default' AND role = 'tax_collector'"
                      " ORDER BY id").fetchall()
    assert [(r["provider"], r["ok"]) for r in rows] == [("claude_api", 0), ("grok_api", 1)]


def test_the_log_records_the_call_under_the_tax_collector_role(db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    tr.run_review(db, CTX, windows["id"], building_type="nonresidential")
    row = db.execute("SELECT role, purpose, estimate_id, ok FROM ai_log"
                     " WHERE company_id = 'default'").fetchone()
    assert (row["role"], row["purpose"], row["estimate_id"], row["ok"]) == \
        ("tax_collector", "Tax review", windows["id"], 1)


# ------------------------------------------------------------------ the MCP tool

def test_mcp_tool_runs_the_review(db, windows, fake):
    from estimator.mcp_tools import est_tools as t

    _on(db)
    fake.replies["claude_api"] = [_reply(
        "nonresidential", "office cleaning",
        _trade_item("window_cleaning", "under", 700, 1800, "fl_nonres_cleaning"),
        _rate_item("under", 700, 1800))]
    out = json.loads(t.est_tax_review(windows["id"], building_type="nonresidential"))
    assert "AI can make mistakes" in out["ai_warning"]
    assert out["review"]["building_type"] == "nonresidential"
    assert out["review"]["checklist"][0]["status"] == "under"
    assert out["review"]["zip_code"] == "32168"


def test_director_playbook_names_the_tax_review_call():
    # 2026-12-07 (David): the Director must know about Tax Collection and recommend
    # its review before a quote is sent - one playbook line naming est_tax_review.
    from pathlib import Path

    text = (Path(__file__).resolve().parents[3] / "estimator" / "agents" / "prompts" / "director.md"
            ).read_text(encoding="utf-8")
    assert "est_tax_review" in text and "Tax collection review" in text
    assert "before a quote goes out" in text
