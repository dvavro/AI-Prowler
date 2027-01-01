"""Tax collection review card: the Run button works on an approved estimate.

    run_tests_estimator.bat browser -k tax_review [--human]

TX-B01 (2026-12-07, David: "I hit the tax collector review and nothing
happened"): the Run button was gated on can_edit, so on an approved estimate
it was disabled and the click never reached the backend. The review is
read-only, so the button is gated on the role only - it runs on approved
estimates, and while the AI call runs the button says it is working.
"""
import json
import time

import pytest

from e2e_helpers import dismiss_tour
from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import service

CTX = personal_context()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"


class SlowFakeTextProvider:
    """Answers after a pause, so the busy state is visible while it runs."""

    def __init__(self):
        self.replies = {"claude_api": []}

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        time.sleep(2)
        r = self.replies[provider].pop(0) if self.replies[provider] else "{}"
        return r, {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        raise AssertionError("the tax review must use ask, not ask_vision")

    def cost(self, model, usage):
        return round((usage["input"] * 2 + usage["output"] * 10) / 1_000_000, 5)


@pytest.fixture
def approved_estimate(db):
    """An approved window-cleaning estimate with a zip in the address."""
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0258', '-80.9270',"
               " 'Volusia County', '12127', '2026-12-06T10:00:00+00:00')")
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0",
                         tax_pct="0.07", taxable_kinds=("material",), tax_base="cost",
                         minimum_charge_cents=1000)
    e = service.create_estimate(db, CTX, "Office window cleaning", address=ADDR)
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="material",
                              description="Cleaning solution and squeegee rubbers",
                              quantity=1, unit="ea", unit_cost_cents=10000, module_id="window_cleaning")
    e = service.add_line_item(db, CTX, e["id"], e["rev"], kind="labor",
                              description="Window cleaning, two storeys",
                              quantity=1, unit="ea", unit_cost_cents=20000, module_id="window_cleaning")
    service.set_status(db, CTX, e["id"], e["rev"], "approved")
    db.commit()
    return e["id"]


def test_run_button_works_on_an_approved_estimate(page, db, approved_estimate):
    """TX-B01: the Run button is enabled on an approved estimate, shows it is
    working while the review runs, and the review renders when it is done."""
    fake = SlowFakeTextProvider()
    fake.replies["claude_api"] = [json.dumps({
        "building_type": "nonresidential", "assumption": "office in the title",
        "checklist": [{"id": "trade:window_cleaning", "trade": "window_cleaning",
                       "description": "Window cleaning - tax collected vs what the rules say",
                       "tax_ref": "fl_nonres_cleaning", "status": "under",
                       "note": "the cleaning service is taxable, not just the materials",
                       "tax_charged_cents": 700, "tax_should_be_cents": 1800},
                      {"id": "rate", "trade": "company",
                       "description": "Company tax rate 7% on material lines, on the cost, vs Florida 6% plus county surtax",
                       "tax_ref": "fl_rate", "status": "under", "note": "county surtax still to confirm",
                       "tax_charged_cents": 700, "tax_should_be_cents": 1800}]})]
    roles.update_role(db, CTX, "tax_collector", {"provider": "claude_api"}, confirm=True)
    providers.set_provider(fake)
    try:
        page.goto(page.base + f"#/estimates/{approved_estimate}")
        page.wait_for_selector("#tax-run")
        dismiss_tour(page)
        assert page.is_enabled("#tax-run")
        page.click("#tax-run")
        assert page.inner_text("#tax-run") == "⏳ Reviewing…"
        page.wait_for_function("() => document.querySelector('#tax-status').innerText.includes('checking the tax')")
        page.wait_for_selector("#tax-checklist")
        assert "Volusia County" in page.inner_text("#tax-jurisdiction")
        assert page.inner_text("#tax-run") == "Run the review again"
    finally:
        providers.set_provider(None)


@pytest.mark.parametrize("status,shows", [(524, True), (400, False)])
def test_a_review_that_outlives_the_connection_still_shows(page, db, approved_estimate, status, shows):
    """TX-B02 (2026-12-31): the way to the PC drops after about 100 seconds; the AI on this PC can need longer. The page waits for the review."""
    fake = SlowFakeTextProvider()
    one = {"id": "trade:window_cleaning", "trade": "window_cleaning", "description": "d", "tax_ref": "fl_nonres_cleaning", "status": "ok", "note": "n",
           "tax_charged_cents": 0, "tax_should_be_cents": 0}
    fake.replies["claude_api"] = [json.dumps({"building_type": "nonresidential", "assumption": "a", "checklist": [one, {**one, "id": "rate", "trade": "company"}]})]
    roles.update_role(db, CTX, "tax_collector", {"provider": "claude_api"}, confirm=True)
    providers.set_provider(fake)
    page.add_init_script("window.__reviewWait = 200")

    def drop(route):
        if route.request.method != "POST":
            return route.fallback()
        if shows:
            route.fetch()                                  # the PC does the work, but its answer never arrives
            return route.fulfill(status=status, body="a timeout occurred")
        return route.fulfill(status=status, content_type="application/json", body=json.dumps({"ok": False, "message": "No way today"}))
    page.route("**/tax-review", drop)
    try:
        page.goto(page.base + f"#/estimates/{approved_estimate}")
        page.wait_for_selector("#tax-run")
        dismiss_tour(page)
        page.click("#tax-run")
        if shows:
            page.wait_for_selector("#tax-checklist", timeout=20000)
        else:
            page.wait_for_function("() => document.querySelector('#tax-status').innerText.includes('No way today')")
            assert page.is_enabled("#tax-run")
        assert page.problems and all(str(status) in x for x in page.problems), page.problems
        page.problems.clear()                              # the dropped answer is what this test is about
    finally:
        providers.set_provider(None)


def test_a_texas_school_is_checked_against_texas_rules(page, db, monkeypatch):
    """2026-12-24 (David: "always look up tax per zipcode"): the rules are looked up first, the owner can be set as tax exempt, and the card says
    which rules it used and how much tax is inside the cost."""
    import os
    from compliance import ai
    look = {"state": "TX", "county": "Travis County", "city": "Lago Vista", "state_rate": "0.0625", "local_rate": "0.02", "rate": "0.0825", "rate_ref": "Comptroller",
            "trades": [{"trade": "civil", "residential": {"who_pays": "contractor", "rule": "a", "rule_ref": "r"}, "nonresidential": {"who_pays": "contractor", "rule": "b", "rule_ref": "34 TAC 3.291"}}],
            "rentals": {"rule": "c", "rule_ref": "r"}, "exempt_owner": {"rule": "Bought tax free with a certificate.", "rule_ref": "Tex. Tax Code 151.311"},
            "unsure": "", "sources": [{"title": "Texas Comptroller", "url": "https://comptroller.texas.gov/x"}]}
    calls = []

    def ask(system, user, web):
        calls.append(user)
        time.sleep(1.5)
        return json.dumps(look), {"input": 1, "output": 1}, "test"
    monkeypatch.setattr(ai, "ASK", ask)
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips, looked_up_at) VALUES ('78645', 'Leander', 'Texas', 'TX', '30.4', '-97.9',"
               " 'Travis County', '48453', '2026-12-06T10:00:00+00:00')")
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0", tax_pct="0.0825", taxable_kinds=("material",), tax_base="cost", minimum_charge_cents=0, tax_mode="by_trade")
    e = service.create_estimate(db, CTX, "School drainage", address="Austin Texas 78645")
    service.add_line_item(db, CTX, e["id"], e["rev"], kind="material", description="Storm drain, 18 in RCP", quantity=100, unit="lf", unit_cost_cents=1000, module_id="civil")
    fake = SlowFakeTextProvider()
    item = {"id": "trade:civil_construction_drainage_utilities", "trade": "civil_construction_drainage_utilities", "description": "Civil", "tax_ref": "tx_exempt_owner", "status": "flag",
            "note": "$82.50 could come out with the certificate", "tax_charged_cents": 0, "tax_should_be_cents": 0}
    fake.replies["claude_api"] = [json.dumps({"building_type": "nonresidential", "assumption": "a school", "checklist": [item, {**item, "id": "rate", "trade": "company"}]})]
    roles.update_role(db, CTX, "tax_collector", {"provider": "claude_api"}, confirm=True)
    db.commit()
    providers.set_provider(fake)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)                                 # the lookup in the background, as in the app
    try:
        page.goto(page.base + f"#/estimates/{e['id']}")
        page.wait_for_selector("#tax-run")
        dismiss_tour(page)
        page.select_option("#tax-owner-pick", "exempt")
        page.click("#tax-run")
        page.wait_for_function("() => document.querySelector('#tax-status').innerText.includes('Looking up the sales-tax rules for zip 78645')")
        page.wait_for_selector("#tax-checklist", timeout=30000)
        said = page.inner_text("#tax-review")
        assert "Tex. Tax Code 151.311" in page.inner_text("#tax-checklist") and "the rate is 8.25%" in said
        assert page.get_attribute("#tax-rules a", "href") == "https://comptroller.texas.gov/x"
        assert "already inside the cost: $82.50 ($82.50 of it on materials)" in said and "get the exemption certificate first" in said
        assert page.input_value("#tax-owner-pick") == "exempt" and len(calls) == 1
        assert "Florida" not in said
        assert page.is_visible('#tax-review [data-ai-caution="tax"]') and "AI can make mistakes" in said          # 2026-12-27
        if os.environ.get("ESTIMATOR_SHOT"):
            page.locator("#tax-review").screenshot(path=os.environ["ESTIMATOR_SHOT"] + "/tax.png")
    finally:
        providers.set_provider(None)
