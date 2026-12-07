"""§5.3 Symbols (build step 5): a person checks the symbols the engine counted, approves the sure ones in one go, and
teaches it a symbol it missed.

* Smith power plan (fixtures/smith_set_E.pdf, E-101): Reviews shows 12 receptacles, 3 GFCI and 1 thermostat - the
  design's numbers; "Approve all at or above 80%" approves the sure ones (asks first); on the plan, right-click a
  receptacle → Count all like this finds no more (none counted twice);
* a low-voltage plan with three data outlets and no legend: the engine misses them; the person marks one with the
  Symbol tool, Find similar finds the other two, and they're approved - 3 in all.
"""
import importlib.util

import pytest

from human import Walk

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()


def _plans():
    spec = importlib.util.spec_from_file_location("smith_plans", FIX / "plans.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PLANS = _plans()
DATA_OUTLETS = [(6, 3), (20, 3), (34, 25)]           # feet from the house's top-left corner


def _job(db, title, pdf):
    est = service.create_estimate(db, CTX, title)
    service.add_trade(db, CTX, est["id"], "electrical", service.get_estimate(db, CTX, est["id"])["rev"])
    ps = store.upload(db, CTX, est["id"], str(pdf), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheets = {s["sheet_no"]: s["id"] for s in store.sheets(db, CTX, ps)["sheets"]}
    return {"estimate_id": est["id"], "plan_set_id": ps, "sheets": sheets}


@pytest.fixture
def power(db, monkeypatch):
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    return _job(db, "Smith residence - power", FIX / "smith_set_E.pdf")


@pytest.fixture
def low_voltage(db, monkeypatch, tmp_path):
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    lines = [seg for (x, y) in DATA_OUTLETS for seg in PLANS.shape("tri", *PLANS.at(x, y))]
    pdf = PLANS.make_pdf(tmp_path / "low_voltage.pdf", [PLANS.floor_plan("E-103", "LOW VOLTAGE PLAN", extra_lines=lines)])
    return _job(db, "Smith residence - data", pdf)


def tile(page, item_type):
    loc = page.locator(f"#symrev-types [data-type={item_type}] .num")
    return int(loc.inner_text()) if loc.count() else 0


def screen_xy(page, x_in, y_in):
    """Where a sheet point is on the screen, after dragging the plan so it's in the middle of the view (a person
    scrolls to what they want to click)."""
    page.evaluate("([x, y]) => { const v = RV.viewer, r = v.box.getBoundingClientRect();"
                  " v.tx = r.width / 2 - x * v.z; v.ty = r.height / 2 - y * v.z; v.render(); }", [x_in, y_in])
    page.wait_for_timeout(200)
    return page.evaluate("([x, y]) => { const v = RV.viewer, r = v.box.getBoundingClientRect();"
                         " return [r.left + v.tx + x * v.z, r.top + v.ty + y * v.z]; }", [x_in, y_in])


def open_sheet(w, est, sheet_id):
    page = w.page
    w.goto(f"#/takeoffs/{est}", "#bp-tools", "open 📏 Measure")
    page.wait_for_function("() => typeof RV !== 'undefined' && RV.viewer")
    if page.evaluate("() => RV.sheetId") != sheet_id:
        page.select_option("#review-sheet", str(sheet_id))
        w.clicks += 2
        page.wait_for_function(f"() => RV.sheetId === {sheet_id} && RV.viewer")
    page.wait_for_timeout(400)
    # The plan is on screen when Measure opens (2026-12-05: the open Director card pushed it below the window).
    top = page.evaluate("() => RV.viewer.box.getBoundingClientRect().top")
    assert top < page.viewport_size["height"] * 0.7, f"the plan starts at {top:.0f} px of a {page.viewport_size['height']} px window"
    page.evaluate("() => RV.viewer.box.scrollIntoView({block: 'center'})")    # a person scrolls down to the plan
    page.wait_for_timeout(200)


def _symbols(db, ps, item_type):
    db.rollback()
    return [{"status": r["status"], "confidence": float(r["confidence"] or 0)} for r in db.execute(
        "SELECT d.status, d.confidence FROM symbol_detections d JOIN sheets s ON s.id = d.sheet_id"
        " WHERE s.plan_set_id = ? AND d.item_type = ? AND d.status != 'rejected'", (ps, item_type))]


def test_human_check_the_counted_symbols(page, db, power):
    want = PLANS.DESIGN["electrical"]
    ps, est = power["plan_set_id"], power["estimate_id"]
    w = Walk(page, "symbols", "Symbols", "feature", "counts, approve ≥80%, count all like this")
    w.goto(f"#/reviews/{ps}", "#symrev-types", "open ✅ Reviews for the power plan")
    for item_type in ("duplex_receptacle", "duplex_receptacle_gfci", "thermostat"):
        assert tile(page, item_type) == want[item_type], (item_type, page.inner_text("#symrev-types"))

    # Approve the sure ones in one go: it asks first and says how many.
    sure = [d for d in _symbols(db, ps, "duplex_receptacle") if d["status"] == "proposed" and (d["confidence"] or 0) >= 0.8]
    w.click("#symrev-approve-above", "#symrev-confirm-box, #symrev-above-none", "press ✓ Approve all at or above 80%",
            "Reviews")
    if sure:
        w.click("#symrev-confirm", None, "press Yes", "Reviews, approve the sure ones")
        page.wait_for_function("() => !document.querySelector('#symrev-confirm-box')", timeout=20000)
    left = [d for d in _symbols(db, ps, "duplex_receptacle") if d["status"] == "proposed" and (d["confidence"] or 0) >= 0.8]
    assert not left, left
    assert len(_symbols(db, ps, "duplex_receptacle")) == want["duplex_receptacle"]

    # On the plan: right-click a receptacle, Count all like this - this sheet. Every one is counted already.
    open_sheet(w, est, power["sheets"]["E-101"])
    x, y = screen_xy(page, *PLANS.at(4, 2))
    page.mouse.click(x, y, button="right")
    w.clicks += 1
    page.wait_for_selector("#bp-count-menu")
    w.click("#bp-count-sheet", "#bp-count-all-none, #bp-count-all-box, #bp-count-all-done",
            "choose 🔁 Count all like this — this sheet", "Measure, symbol menu")
    assert page.locator("#bp-count-all-none").count() == 1, page.inner_text("#review-message")
    assert len(_symbols(db, ps, "duplex_receptacle")) == want["duplex_receptacle"]          # none counted twice
    w.reached("counts match the plan")


def test_human_teach_a_missed_symbol(page, db, low_voltage):
    ps, est = low_voltage["plan_set_id"], low_voltage["estimate_id"]
    assert not _symbols(db, ps, "data_outlet")                                   # the engine doesn't know them
    w = Walk(page, "symbols", "Symbols", "feature", "mark a missed one, find similar")
    open_sheet(w, est, low_voltage["sheets"]["E-103"])
    w.click("#bp-tools [data-tool=symbol]", None, "pick the Symbol tool", "Measure")
    x, y = screen_xy(page, *PLANS.at(*DATA_OUTLETS[0]))
    page.keyboard.down("Alt")
    page.mouse.click(x, y)
    page.keyboard.up("Alt")
    w.clicks += 1
    page.wait_for_selector("#bp-symbol-form")
    w.type("#bp-symbol-type", "data outlet")
    yes = "#bp-sym-confirm, #bp-sym-yes"
    w.click("#bp-symbol-add", yes, "press Add…", "Measure, symbol")
    w.click(yes, None, "press Yes", "Measure, symbol")
    page.wait_for_function("() => !document.querySelector('#bp-sym-confirm, #bp-sym-yes')", timeout=20000)
    assert len(_symbols(db, ps, "data_outlet")) == 1

    # Reviews: Find similar finds the other two; then approve them.
    w.goto(f"#/reviews/{ps}?type=data_outlet", "#symrev-grid .sym-card", "open ✅ Reviews")
    w.click("#symrev-grid .sym-card", None, "pick the one I marked", "Reviews")
    w.click("#symrev-similar", "#symrev-confirm-box", "press Find similar…", "Reviews")
    assert "2 more" in page.inner_text("#symrev-confirm-box"), page.inner_text("#symrev-confirm-box")
    w.click("#symrev-confirm", None, "press Yes", "Reviews, find similar")
    page.wait_for_function("() => document.querySelectorAll('#symrev-grid .sym-card').length === 3", timeout=20000)
    w.click("#symrev-all", None, "press Select all", "Reviews")
    w.click("#symrev-approve", "#symrev-confirm-box", "press ✓ Approve", "Reviews")
    w.click("#symrev-confirm", None, "press Yes", "Reviews, approve")
    page.wait_for_function("() => document.querySelectorAll('#symrev-grid .sym-card[data-status=approved]').length === 3",
                           timeout=20000)
    got = _symbols(db, ps, "data_outlet")
    assert len(got) == 3 and all(d["status"] == "approved" for d in got), got
    w.reached("3 data outlets, approved")
