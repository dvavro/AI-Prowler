"""§5.3 Measure (takeoff) (build step 5): on the Smith house floor plan (fixtures/smith_set_A.pdf, A-101 at
1/4" = 1'-0"), a person measures the way they would in PlanSwift - from the keyboard - and checks the numbers.

* L (Length): the north wall, corner to corner, Enter to finish → 40 ft, saved to Framing's wall length;
* R (Rectangle): the living room, two corners → 24 x 18 = 432 sq ft, saved to Flooring's floor area and approved;
* A (Area) then Esc: a shape started by mistake is dropped;
* the approved area is what the Flooring trade prices from (approved answers), the unapproved length isn't yet.
"""
import pytest

from human import Walk

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service
from estimator.takeoff import measurements as ms
from test_human_fixtures import FIX

CTX = personal_context()
X0, Y0, FT = 3.0, 4.0, 0.25                     # fixtures/plans.py: the house's top-left corner, inches per foot


def at(x_ft, y_ft):
    return X0 + x_ft * FT, Y0 + y_ft * FT


@pytest.fixture
def smith(db, monkeypatch):
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    est = service.create_estimate(db, CTX, "Smith residence")
    for t in ("flooring", "framing"):
        service.add_trade(db, CTX, est["id"], t, service.get_estimate(db, CTX, est["id"])["rev"])
    ps = store.upload(db, CTX, est["id"], str(FIX / "smith_set_A.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheet = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = 'A-101'", (ps,)).fetchone()["id"]
    return {"estimate_id": est["id"], "sheet_id": sheet}


def click_at(page, x_ft, y_ft):
    """Click the plan at a point of the house (feet from its top-left corner), Alt held so it isn't snapped."""
    x, y = at(x_ft, y_ft)
    cx, cy = page.evaluate("([x, y]) => { const v = RV.viewer, r = v.box.getBoundingClientRect();"
                           " return [r.left + v.tx + x * v.z, r.top + v.ty + y * v.z]; }", [x, y])
    page.keyboard.down("Alt")
    page.mouse.click(cx, cy)
    page.keyboard.up("Alt")
    page.wait_for_timeout(350)                 # two quick clicks would be a double-click (finish)


def save_measurement(w, trade, approve=False):
    page = w.page
    page.wait_for_selector("#bp-save-box")
    w.choose("#bp-trade", trade)
    if approve:
        w.tick("#bp-approve")
    w.click("#bp-save", None, "press Save…", "Measure, save")
    page.wait_for_timeout(300)
    if page.locator("#bp-save-yes").count():
        w.click("#bp-save-yes", None, "press Yes (save)", "Measure, save")
    page.wait_for_selector("#bp-save-box", state="detached")


def _measured(db, est):
    db.rollback()
    return {(r["module_id"], r["feeds"]): (float(r["qty"]), r["status"]) for r in db.execute(
        "SELECT module_id, feeds, qty, status FROM measurements WHERE estimate_id = ?", (est,))}


def test_human_measure_from_the_keyboard(page, db, smith):
    est = smith["estimate_id"]
    w = Walk(page, "takeoff", "Measure (takeoff)", "feature", "length, rectangle, cancel, approve")
    w.goto(f"#/takeoffs/{est}", "#bp-tools", "open 📏 Measure")
    page.wait_for_function("() => typeof RV !== 'undefined' && RV.viewer")
    if page.evaluate("() => RV.sheetId") != smith["sheet_id"]:
        page.select_option("#review-sheet", str(smith["sheet_id"]))
        w.clicks += 2
        page.wait_for_function(f"() => RV.sheetId === {smith['sheet_id']} && RV.viewer")
    page.click("#bp-viewer", position={"x": 5, "y": 5})                      # focus the sheet, not a box

    # L: the north wall, corner to corner, Enter to finish.
    page.keyboard.press("l")
    w.keys += 1
    assert page.get_attribute("#bp-tools .bp-tool.active", "data-tool") == "length"
    click_at(page, 0, 0)
    click_at(page, 40, 0)
    w.clicks += 2
    page.keyboard.press("Enter")
    save_measurement(w, "Framing")
    raw = [ln for ln in page.inner_text("#main").splitlines() if "wall_lf" in ln]
    assert not raw, raw                                    # the question by its name, never its internal id
    got = _measured(db, est)
    assert got[("framing", "wall_lf")][0] == pytest.approx(40, abs=0.5) and got[("framing", "wall_lf")][1] == "proposed"

    # R: the living room, two opposite corners, approved straight away.
    page.keyboard.press("r")
    w.keys += 1
    click_at(page, 0, 0)
    click_at(page, 24, 18)
    w.clicks += 2
    save_measurement(w, "Flooring", approve=True)
    got = _measured(db, est)
    assert got[("flooring", "area_sqft")][0] == pytest.approx(432, abs=2) and got[("flooring", "area_sqft")][1] == "approved"

    # A then Esc: a shape started by mistake is dropped, nothing saved.
    page.keyboard.press("a")
    click_at(page, 24, 0)
    click_at(page, 40, 0)
    page.keyboard.press("Escape")
    w.keys += 2
    assert page.locator("#bp-draft").count() == 0
    assert len(_measured(db, est)) == 2

    # What the trades price from: the approved area; the length waits for approval.
    db.rollback()
    approved = ms.approved_answers(db, CTX, est)
    assert approved.get("flooring", {}).get("area_sqft") == pytest.approx(432, abs=2)
    assert "wall_lf" not in approved.get("framing", {})
    w.reached("measured and approved")

    # 📊 Reports → Measurements report: the same totals, by name (R2, 2026-12-05).
    w.goto(f"#/reports?tab=takeoff&estimate={est}", "#tr-tiles", "open the Measurements report")
    floor = page.inner_text("#report-body [data-trade=flooring]")
    frame = page.inner_text("#report-body [data-trade=framing]")
    reg = __import__("estimator.modules", fromlist=["get_registry"]).get_registry()
    area = next(q.label for q in reg.get("flooring").questions if q.id == "area_sqft")
    wall = next(q.label for q in reg.get("framing").questions if q.id == "wall_lf")
    assert floor.startswith("Flooring — 1 approved, 0 waiting") and area in floor and "432" in floor, floor
    assert frame.startswith("Framing — 0 approved, 1 waiting") and wall in frame, frame
    for raw in ("area sqft", "wall lf", "area_sqft", "wall_lf", "manual"):
        assert raw not in floor + frame, raw
