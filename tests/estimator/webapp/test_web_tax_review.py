"""Webapp: the Tax collection review endpoints and the estimate detail page.

A fake provider stands in for Claude, Grok and Muse: no real API calls, no
token cost. The zip lookup is served from the seeded zip_cache: no network.
"""
import json
from pathlib import Path

import pytest

from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import service

API = "/estimator-api"
WEB = Path(__file__).resolve().parents[3] / "estimator" / "ui" / "web"
CTX = personal_context()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
MARKERS = ["tax-review", "tax-jurisdiction", "tax-building-type", "tax-building-type-pick",
           "tax-zip", "tax-run", "tax-status", "tax-checklist", "tax-totals", "Tax collection review"]


class FakeTextProvider:
    """Answers like Claude or Grok would. ask_vision must never be called."""

    def __init__(self):
        self.replies = {"claude_api": []}
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append({"provider": provider, "system": system, "user": user, "model": model})
        r = self.replies[provider].pop(0) if self.replies[provider] else "{}"
        if isinstance(r, Exception):
            raise r
        return r, {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        raise AssertionError("the tax review must use ask, not ask_vision")

    def cost(self, model, usage):
        return round((usage["input"] * 2 + usage["output"] * 10) / 1_000_000, 5)


@pytest.fixture
def fake():
    f = FakeTextProvider()
    providers.set_provider(f)
    yield f
    providers.set_provider(None)


def _cache_nsb(db):
    """32168 cached with its county, so nothing goes to the network."""
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0258', '-80.9270',"
               " 'Volusia County', '12127', '2026-12-06T10:00:00+00:00')")


@pytest.fixture
def windows(db):
    """A nonresidential window-cleaning estimate: $100 of materials (tax $7.00 charged) and $200 of labor."""
    _cache_nsb(db)
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0",
                         tax_pct="0.07", taxable_kinds=("material",), tax_base="cost",
                         minimum_charge_cents=1000)
    e = service.create_estimate(db, CTX, "Office window cleaning", address=ADDR)
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="material",
                              description="Cleaning solution and squeegee rubbers",
                              quantity=1, unit="ea", unit_cost_cents=10000, module_id="window_cleaning")
    return service.add_line_item(db, CTX, e["id"], e["rev"], kind="labor",
                                 description="Window cleaning, two storeys",
                                 quantity=1, unit="ea", unit_cost_cents=20000, module_id="window_cleaning")


def _on(db, provider="claude_api"):
    return roles.update_role(db, CTX, "tax_collector", {"provider": provider}, confirm=True)


def _reply(building_type, assumption, *items):
    return json.dumps({"building_type": building_type, "assumption": assumption,
                       "checklist": list(items)})


WINDOW_ITEM = {"id": "trade:window_cleaning", "trade": "window_cleaning",
               "description": "Window cleaning - tax collected vs what the rules say",
               "tax_ref": "fl_nonres_cleaning", "status": "under",
               "note": "the cleaning service is taxable, not just the materials",
               "tax_charged_cents": 700, "tax_should_be_cents": 1800}
RATE_ITEM = {"id": "rate", "trade": "company",
             "description": "Company tax rate 7% on material lines, on the cost, vs Florida 6% plus county surtax",
             "tax_ref": "fl_rate", "status": "under", "note": "county surtax still to confirm",
             "tax_charged_cents": 700, "tax_should_be_cents": 1800}


# ------------------------------------------------------------------ the endpoints

def test_post_runs_a_review_and_get_returns_it(call, db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply("nonresidential", "office in the title", WINDOW_ITEM, RATE_ITEM)]
    r = call("POST", f"{API}/estimates/{windows['id']}/tax-review",
             {"building_type": "nonresidential"})
    assert r.status == 200, r.json()
    out = r.json()
    assert out["review"]["zip_code"] == "32168"            # from the address, no zip posted
    assert out["review"]["building_type"] == "nonresidential"
    assert out["review"]["assumption"] == "office in the title"
    assert out["review"]["jurisdiction"]["county"] == "Volusia County"
    assert out["review"]["tax_charged_cents"] == 700
    assert out["review"]["tax_should_be_cents"] == 1800
    assert out["review"]["checklist"][0]["status"] == "under"

    r = call("GET", f"{API}/estimates/{windows['id']}/tax-review")
    assert r.status == 200, r.json()
    assert r.json()["review"]["id"] == out["review"]["id"]


def test_get_returns_no_review_when_none_exists(call, db, windows, fake):
    r = call("GET", f"{API}/estimates/{windows['id']}/tax-review")
    assert r.status == 200, r.json()
    assert r.json()["review"] is None


def test_post_refuses_when_the_role_is_off(call, db, windows, fake):
    r = call("POST", f"{API}/estimates/{windows['id']}/tax-review", {})
    assert r.status == 400
    assert "off" in r.json()["message"]
    assert fake.calls == []                                 # refused before any LLM call


def test_post_refuses_a_bad_building_type(call, db, windows, fake):
    _on(db)
    r = call("POST", f"{API}/estimates/{windows['id']}/tax-review",
             {"building_type": "industrial"})
    assert r.status == 400
    assert "building_type" in r.json()["message"]
    assert fake.calls == []


def test_post_refuses_with_no_zip(call, db, fake):
    service.save_markups(db, CTX, tax_pct="0.07")
    e = service.create_estimate(db, CTX, "No address", address="12 Oak St")
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="material", description="Supplies",
                              quantity=1, unit="ea", unit_cost_cents=10000, module_id="window_cleaning")
    _on(db)
    r = call("POST", f"{API}/estimates/{e['id']}/tax-review", {})
    assert r.status == 400
    assert "no zip code" in r.json()["message"]
    assert fake.calls == []


# ------------------------------------------------------------------ the detail page

def test_detail_carries_tax_collector_and_review(call, db, windows, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply("nonresidential", "office in the title", WINDOW_ITEM, RATE_ITEM)]
    call("POST", f"{API}/estimates/{windows['id']}/tax-review", {"building_type": "nonresidential"})
    detail = call("GET", f"{API}/estimates/{windows['id']}/detail").json()
    tax = detail["tax_collector"]
    assert tax["enabled"] is True and tax["provider"] == "claude_api"
    review = detail["tax_review"]
    assert review["building_type"] == "nonresidential"
    assert review["assumption"] == "office in the title"
    assert review["checklist"][0]["id"] == "trade:window_cleaning"


def test_detail_carries_no_review_when_none_exists(call, db, windows, fake):
    detail = call("GET", f"{API}/estimates/{windows['id']}/detail").json()
    assert detail["tax_review"] is None
    assert detail["tax_collector"]["enabled"] is False


def test_ui_has_the_review_markers():
    """The tax card exists in the shipped estimates.js."""
    js = (WEB / "estimates.js").read_text(encoding="utf-8")
    for marker in MARKERS:
        assert marker in js, marker
    assert "taxReviewCard(d, msg)" in js
    assert "tax-collector-off-hint" in js


# ------------------------------------------------------------------ the fix: runnable on approved estimates

def test_detail_can_tax_review_on_approved_estimate(call, db, windows, session_for):
    """2026-12-07 (David: "I hit the tax collector review and nothing happened"):
    the Run button was gated on can_edit, and an approved estimate is not
    editable - so the owner saw a disabled button and no click ever reached
    the backend. The review is read-only, so it is gated on the role only."""
    service.set_status(db, CTX, windows["id"], windows["rev"], "approved")
    detail = call("GET", f"{API}/estimates/{windows['id']}/detail").json()
    assert detail["estimate"]["status"] == "approved"
    assert detail["can_edit"] is False
    assert detail["can_tax_review"] is True
    for role in ("manager", "staff"):
        d = call("GET", f"{API}/estimates/{windows['id']}/detail",
                 headers=session_for(role)).json()
        assert d["can_tax_review"] is True, role
    d = call("GET", f"{API}/estimates/{windows['id']}/detail",
             headers=session_for("field")).json()
    assert d["can_tax_review"] is False


def test_post_runs_on_an_approved_estimate_and_refuses_field_crew(call, db, windows, fake, session_for):
    _on(db)
    service.set_status(db, CTX, windows["id"], windows["rev"], "approved")
    fake.replies["claude_api"] = [_reply("nonresidential", "office in the title", WINDOW_ITEM, RATE_ITEM)]
    r = call("POST", f"{API}/estimates/{windows['id']}/tax-review",
             {"building_type": "nonresidential"})
    assert r.status == 200, r.json()
    assert r.json()["review"]["building_type"] == "nonresidential"
    r = call("POST", f"{API}/estimates/{windows['id']}/tax-review", {},
             headers=session_for("field"))
    assert r.status == 403


def test_tax_review_card_shows_busy_state_while_running():
    """The Run handler says it is working (button + seconds counter) while the
    AI call runs, and says when it is done - so a click that takes a minute
    does not look dead."""
    js = (WEB / "estimates.js").read_text(encoding="utf-8")
    card = js[js.index("function taxReviewCard"):]
    card = card[:card.index('box.append(runRow, runStatus);')]
    assert "⏳ Reviewing…" in card
    assert "is checking the tax on each trade for zip" in card
    assert "✓ Review done — loading it…" in card
    assert "run.textContent = label" in card          # the button is restored on failure


# ---- 2026-12-24 (David's drainage job): "the AI's checklist doesn't cover the estimate's trades (missing: trade:civil)
#      (extra: trade:civil_construction_drainage_utilities)"

def _item(tid, trade=None):
    return {**WINDOW_ITEM, "id": "trade:" + tid, "trade": tid if trade is None else trade}


def _parse(ids, *items):
    from estimator.estimating import tax_review
    text = _reply("nonresidential", "a school", *items, {**WINDOW_ITEM, "id": "rate", "trade": "company"})
    return [c["id"] for c in tax_review.parse_tax_response(text, ids)["checklist"]]


def test_a_trade_the_ai_wrote_by_its_name_is_the_estimates_trade():
    for said in ("civil_construction_drainage_utilities", "civil_construction", "Civil Construction (Drainage and Utilities)", "civil"):
        assert _parse(["civil"], _item(said)) == ["trade:civil", "rate"], said
    assert _parse(["civil"], _item("civil", "Civil Construction (Drainage and Utilities)")) == ["trade:civil", "rate"]
    assert _parse(["civil", "concrete"], _item("concrete"), _item("civil_construction")) == ["trade:concrete", "trade:civil", "rate"]


def test_a_trade_that_is_not_on_the_estimate_is_still_refused():
    from estimator.estimating.tax_review import TaxReviewError
    for ids, items in ((["civil"], [_item("plumbing")]), (["civil"], [_item("construction_plumbing")]), (["civil"], [_item("civil"), _item("civil_construction")]),
                       (["civil", "concrete"], [_item("civil")]), (["civil"], [_item("civil", "plumbing")])):
        with pytest.raises(TaxReviewError):
            _parse(ids, *items)


def test_the_ai_is_given_each_trades_id(call, db, windows, fake):
    from estimator.estimating import tax_review
    est = service.get_estimate(db, CTX, windows["id"])
    markups, _s = service.company_markups(db, CTX.company_id)
    _system, user = tax_review.build_prompt(est, markups, {"zip": "78645", "city": "Leander", "state": "Texas", "state_abbr": "TX"}, "nonresidential")
    assert "[module_id: window_cleaning;" in user and 'exactly these: "trade:window_cleaning", "rate"' in user


def test_the_card_does_not_send_a_texas_job_to_florida():
    src = (Path(__file__).resolve().parents[3] / "estimator" / "ui" / "web" / "estimates.js").read_text(encoding="utf-8")
    assert "the revenue department of the state the job is in" in src and "Florida Department of Revenue" not in src


def test_the_ai_caution_is_beside_every_tax_rate_and_inspection():
    """The owner, 2026-12-27: a warning "on inspections and tax rates that AI can make mistakes and should be checked"."""
    from pathlib import Path
    from estimator.estimating import inspection_review, tax_guide
    web = Path(tax_guide.__file__).parents[1] / "ui" / "web"
    est, settings = (web / "estimates.js").read_text(encoding="utf-8"), (web / "settings.js").read_text(encoding="utf-8")
    assert tax_guide.CAUTION in est and inspection_review.CAUTION in est             # the same words as the chat tools
    for fn, kind in (("function taxNotes(", "tax"), ("function inspectionReviewCard(", "inspection"), ("function taxReviewCard(", "tax")):
        body = est.split(fn, 1)[1].split("\n}\n", 1)[0]
        assert f'aiCaution("{kind}")' in body, fn
    assert 'aiCaution("tax")' in settings.split("function taxGuideCard(", 1)[1].split("\n}\n", 1)[0]
