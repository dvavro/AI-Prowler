"""Inspector review card: the Run button works on an approved estimate.

    run_tests_estimator.bat browser -k inspection_review [--human]

IN-B01 (2026-12-07, David: the Inspector's Run button was dead the same way as
the Tax collection review's): the Run button was gated on can_edit, so on an
approved estimate it was disabled and the click never reached the backend.
Running a review is read-only, so the button is gated on the role only - it runs
on approved estimates, and while the AI call runs the button itself shows it is
working (label + aria-busy + bp-auto-run-busy). Adding a suggested item still
needs an editable estimate, so no Add to estimate button shows here.
"""
import json
import time

import pytest

from e2e_helpers import dismiss_tour
from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import quick, service

CTX = personal_context()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
ELEC = {"outlets": 10, "switches": 4, "lights": 6, "gfci": 0}
GFCI_ITEM = {"id": "gfci", "description": "GFCI protection in bathrooms, kitchens, garage, laundry, outdoors",
             "code_ref": "210.8", "status": "missing", "note": "no GFCI outlets priced",
             "suggested_action": {"price_key": "el_gfci_ea", "quantity": 2, "unit": "ea",
                                  "description": "GFCI outlets"}}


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
        raise AssertionError("the inspection review must use ask, not ask_vision")

    def cost(self, model, usage):
        return round((usage["input"] * 2 + usage["output"] * 10) / 1_000_000, 5)


@pytest.fixture
def approved_estimate(db):
    """An approved electrical estimate with a zip in the address."""
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0258', '-80.9270',"
               " 'Volusia County', '12127', '2026-12-06T10:00:00+00:00')")
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", labor_burden_pct="0",
                         tax_pct="0.07", taxable_kinds=("material",), tax_base="cost",
                         minimum_charge_cents=1000)
    e = service.create_estimate(db, CTX, "Electrical test", address=ADDR)
    e = quick.answer(db, CTX, e["id"], "electrical", ELEC, e["rev"])
    service.set_status(db, CTX, e["id"], e["rev"], "approved")
    db.commit()
    return e["id"]


def test_the_page_warns_without_a_key(page, db, approved_estimate, monkeypatch):
    """IN-B02 (2026-12-31): an AI on the PC is on and no API key is in use: the estimate says so; with a key it doesn't."""
    import open_model
    monkeypatch.setattr(open_model, "estimating_note", lambda: ("An API key model is highly recommended.", False))
    page.goto(page.base + f"#/estimates/{approved_estimate}")
    page.wait_for_selector("#estimate-ai-warning")
    assert "highly recommended" in page.inner_text("#estimate-ai-warning")
    monkeypatch.setattr(open_model, "estimating_note", lambda: ("fine", True))
    page.reload()
    page.wait_for_selector("#inspection-run-electrical, #inspector-off-hint, #estimate-message", state="attached")
    assert page.query_selector("#estimate-ai-warning") is None


def test_run_button_works_on_an_approved_estimate(page, db, approved_estimate):
    """IN-B01: the Run button is enabled on an approved estimate, shows it is
    working ON THE BUTTON while the review runs, and the review renders when it
    is done - with no Add to estimate button, because the estimate is approved."""
    fake = SlowFakeTextProvider()
    fake.replies["claude_api"] = [json.dumps({"checklist": [GFCI_ITEM]})]
    roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
    providers.set_provider(fake)
    try:
        page.goto(page.base + f"#/estimates/{approved_estimate}")
        page.wait_for_selector("#inspection-run-electrical")
        dismiss_tour(page)
        assert page.is_enabled("#inspection-run-electrical")
        page.click("#inspection-run-electrical")
        # the button itself shows it is working: label, disabled, aria-busy, class
        assert page.inner_text("#inspection-run-electrical") == "\u23f3 Reviewing\u2026"
        assert page.is_disabled("#inspection-run-electrical")
        assert page.get_attribute("#inspection-run-electrical", "aria-busy") == "true"
        assert "bp-auto-run-busy" in (page.get_attribute("#inspection-run-electrical", "class") or "")
        assert "checking the code" in page.inner_text("#inspection-status-electrical")
        page.wait_for_selector("#inspection-checklist-electrical")
        assert "Volusia County" in page.inner_text("#inspection-jurisdiction-electrical")
        assert page.inner_text("#inspection-run-electrical") == "Run the review again"
        assert page.query_selector("[data-inspection-add]") is None
    finally:
        providers.set_provider(None)
