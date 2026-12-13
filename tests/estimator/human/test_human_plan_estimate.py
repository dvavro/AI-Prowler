"""§8 step 8 — 📐 Estimate from the plans (#/plan-estimate/<id>, 2026-12-11, David: "we need buttons ... to run
estimates using the plans, not just quick estimates"): a project quoting framing and roofing on the Smith house
(fixtures/smith_set_A.pdf, A-101 floor plan), walked the way a person would - the framing card lists the sheets and
marks A-101 as the one the wall-and-room model uses, then 🏠 Measure (Yes), ✅ Approve (Yes) and 💲 Price (Yes) take
framing to "Priced from the plans", and its numbers match the API. Roofing has no model button (the AI reads it).
"""
import pytest

from human import Walk

from estimator.context import personal_context
from estimator.director import engine
from estimator.estimating import service
from estimator.modules import get_registry
from test_human_fixtures import FIX

CTX = personal_context()
READ = ("() => document.querySelector('#plan-say') && "
        "document.querySelector('#plan-say').innerText.startsWith('Read:')")


@pytest.fixture
def smith(db):
    pytest.importorskip("shapely")
    est = service.create_estimate(db, CTX, "Smith residence")
    engine.adopt(db, CTX, est["id"], registry=get_registry())
    engine.set_project_trades(db, CTX, est["id"], ["framing", "roofing"], registry=get_registry())
    db.commit()
    return est["id"]


def _api(page, est_id):
    origin = page.base.split("/estimator", 1)[0]
    r = page.request.get(f"{origin}/estimator-api/estimates/{est_id}/plan-trades")
    assert r.ok, r.text()
    return r.json()


def _yes(w, page, prefix, what):
    page.wait_for_selector(f"#{prefix}-confirm")
    w.click(f"#{prefix}-confirm", None, f"press Yes ({what})", "Estimate from the plans")


def test_human_estimate_framing_from_the_plans(page, db, smith):
    w = Walk(page, "plan_estimate", "Estimate from the plans", "feature", "price a trade from the plans")
    w.goto(f"#/projects/{smith}", "#plan-file", "open the project")
    page.set_input_files("#plan-file", str(FIX / "smith_set_A.pdf"))
    w.clicks += 2
    w.click("#plan-upload", "#plans tbody tr", "press 📖 Upload and read", "Project, upload plans")
    ps = int(page.locator("#plans tbody tr").first.locator("td").first.inner_text())
    w.click(f"#plans tbody tr[data-id='{ps}'] a[href='#/plan-sets/{ps}'], #plans a[href='#/plan-sets/{ps}']",
            "#plan-say", "open the plan set", "Project, plans")
    page.wait_for_function(READ, timeout=120000)

    # The project page's button opens it.
    w.goto(f"#/projects/{smith}", "#project-plan-estimate", "back to the project")
    w.click("#project-plan-estimate", "#pe-trade-framing", "press 📐 Estimate from the plans", "Project")
    card = page.locator("#pe-trade-framing")
    assert page.locator("#pe-trade-roofing").count() == 1
    assert page.locator("#pe-trade-roofing [data-model]").count() == 0          # the model doesn't measure roofing
    b = _api(page, smith)
    fr = next(t for t in b["trades"] if t["module_id"] == "framing")
    a101 = next(s for s in fr["sheets"] if s["sheet_no"] == "A-101")
    assert a101["model_uses"] and a101["on"]
    row = card.locator(f"tr[data-sheet='{a101['id']}']")
    assert "wall-and-room model" in row.inner_text()                           # which sheet is used, on screen

    # 2 · measure from the model, 3 · approve, 4 · price - each asks first.
    w.click("#pe-trade-framing [data-model=framing]", None, "press 🏠 Measure Framing from the wall-and-room model", "Framing")
    _yes(w, page, "pe-model-framing", "measure")
    page.wait_for_selector("#pe-trade-framing [data-approve=framing]", timeout=30000)
    waiting = _api(page, smith)
    n = next(t for t in waiting["trades"] if t["module_id"] == "framing")["measurements"]["proposed"]
    assert n > 0 and f"Approve the {n} waiting" in page.inner_text("#pe-trade-framing [data-approve=framing]")
    w.click("#pe-trade-framing [data-approve=framing]", None, "press ✅ Approve the waiting", "Framing")
    _yes(w, page, "pe-approve-framing", "approve")
    page.wait_for_selector("#pe-trade-framing [data-price=framing]", timeout=30000)
    w.click("#pe-trade-framing [data-price=framing]", None, "press 💲 Price Framing", "Framing")
    _yes(w, page, "pe-price-framing", "price")
    page.wait_for_function("() => (document.querySelector('#pe-trade-framing h3') || {}).innerText"
                           " && document.querySelector('#pe-trade-framing h3').innerText.includes('Priced from the plans')",
                           timeout=30000)
    done = next(t for t in _api(page, smith)["trades"] if t["module_id"] == "framing")
    assert done["next"] == "done" and done["priced"]["lines"] > 0 and done["measurements"]["approved"] == n
    w.reached("framing priced from the plans")
