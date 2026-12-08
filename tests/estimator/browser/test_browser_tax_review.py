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
        assert "checking the tax" in page.inner_text("#tax-status")
        page.wait_for_selector("#tax-checklist")
        assert "Volusia County" in page.inner_text("#tax-jurisdiction")
        assert page.inner_text("#tax-run") == "Run the review again"
    finally:
        providers.set_provider(None)
