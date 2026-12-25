"""Calibrating one drawing of a sheet with several (2026-12-23, David, sheet 75: "it should show both before I hit Yes", "I was only
calibrating D2 drawing", "sub drawing with its own scale would get a box around it").

    run_tests_estimator.bat browser -k calibrate_one [--human]
"""
import os

import pytest
from PIL import Image

from e2e_helpers import CTX, _pdf
from estimator import config
from estimator.drawing_model import sheet_names, store
from estimator.estimating import service

SHOT = os.environ.get("ESTIMATOR_SHOT", "")


@pytest.fixture
def job(db, tmp_path):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    ps = store.upload(db, CTX, est, _pdf(tmp_path / "p75.pdf", 1, "75"), confirm=True)["plan_set_id"]
    lines = [{"kind": "polyline", "source": "vector", "geometry": {"type": "polyline", "points": p}} for p in ([[4, 4], [9, 5]], [[5, 16], [10, 15]], [[22, 16], [28, 15]])]
    store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": "75", "title": "STORM SEWER PROFILE - LINE D1, D2", "discipline": "civil", "units": "paper_in",
                                                 "width": 36, "height": 24, "viewports": [{"key": "p", "bbox": [0.25, 0.25, 35.75, 23.75]}],
                                                 "objects": [{**o, "viewport": "p"} for o in lines]}]}, "fake")
    db.commit()
    return {"est": est, "sheet": db.execute("SELECT id FROM sheets").fetchone()[0], "whole": db.execute("SELECT id FROM viewports").fetchone()[0]}


def shot(page, name):
    if SHOT:
        page.wait_for_timeout(300)
        page.screenshot(path=f"{SHOT}/{name}.png")


def at(page, x, y):
    """Click a point of the sheet, in paper inches (Alt: no snapping)."""
    page.eval_on_selector("#bp-viewer", "v => { const r = v.getBoundingClientRect(); if (r.top < 0 || r.bottom > innerHeight) v.scrollIntoView({block: 'start'}); }")
    p = page.evaluate("([x, y]) => { const v = RV.viewer, r = v.box.getBoundingClientRect(); return [r.left + v.tx + x * v.z, r.top + v.ty + y * v.z]; }", [x, y])
    page.keyboard.down("Alt")
    page.mouse.click(*p)
    page.keyboard.up("Alt")


def open_measure(page, job):
    page.goto(page.base + f"#/takeoffs/{job['est']}?sheet={job['sheet']}")
    page.wait_for_selector("#bp-tools [data-tool=viewbox]")
    page.wait_for_selector("#bp-sheet-note")
    if page.locator("#tour-skip").count():
        page.click("#tour-skip")


def scales(db):
    return [tuple(r) for r in db.execute("SELECT label, scale_ratio, scale_ratio_v FROM viewports ORDER BY id")]


def test_box_one_drawing_then_both_ways_then_yes(page, db, job):
    open_measure(page, job)
    page.click("#bp-tools [data-tool=calibrate]")
    at(page, 4, 18)
    at(page, 9, 18)
    page.wait_for_selector("#bp-cal-whole")                                          # it's the whole sheet, and says so
    assert "the whole sheet" in page.inner_text("#bp-cal-whole")
    shot(page, "cal_whole")
    page.click("#bp-cal-boxit")
    at(page, 2.6, 12.5)
    at(page, 16.2, 22.4)
    page.fill("#bp-box-name", "LINE D2 PROFILE")
    page.click("#bp-box-save")
    page.click("#bp-box-yes")
    page.wait_for_selector("#bp-box-next")
    page.wait_for_selector(".bp-viewbox.unscaled")
    assert page.get_attribute("#bp-tools .bp-tool.active", "data-tool") == "calibrate"

    at(page, 10, 21)                                                                # 1+00 to 2+00
    at(page, 15, 21)
    assert page.input_value("#bp-cal-axis") == "h" and page.locator("#bp-cal-whole").count() == 0
    page.fill("#bp-cal-distance", "100'")
    assert page.inner_text("#bp-cal-set") == "Keep it, then do ↕ up and down"
    page.click("#bp-cal-set")
    page.wait_for_selector("#bp-cal-next")
    assert scales(db)[1] == ("LINE D2 PROFILE", None, None)                          # nothing set yet
    shot(page, "cal_next")
    at(page, 3.5, 15)                                                               # 936 to 934
    at(page, 3.5, 16)
    assert page.input_value("#bp-cal-axis") == "v" and "across: 5.00″ is 100' ✓" in page.inner_text("#bp-cal-box")
    page.fill("#bp-cal-distance", "2'")
    assert page.inner_text("#bp-cal-set") == "Set both scales…"
    page.click("#bp-cal-set")
    page.wait_for_selector("#bp-cal-yes")
    q = page.inner_text("#bp-cal-question")
    assert "LINE D2 PROFILE on sheet 75" in q and "across (horizontal) and" in q and "up and down (vertical)" in q and "re-measure its 1 object(s)" in q
    assert "the other drawings keep their own scale" in q
    shot(page, "cal_both")
    page.click("#bp-cal-yes")
    page.wait_for_selector(".bp-viewbox:not(.unscaled)")
    whole, d2 = scales(db)
    assert whole == (None, None, None) and abs(float(d2[1]) - 240) < 6 and abs(float(d2[2]) - 24) < 2
    assert "LINE D2 PROFILE · ↔ 1″ = " in page.text_content(".bp-viewbox-label")
    shot(page, "cal_done")
    page.click("#bp-boxes")                                                         # the switch
    assert page.locator(".bp-viewbox").count() == 0 and page.inner_text("#bp-boxes").endswith("off")
    page.reload()
    page.wait_for_selector("#bp-boxes")
    assert page.inner_text("#bp-boxes").endswith("off")
    page.click("#bp-boxes")
    page.wait_for_selector(".bp-viewbox")


def test_box_it_and_type_the_printed_scale(page, db, job):
    open_measure(page, job)
    page.keyboard.press("b")
    if page.get_attribute("#bp-tools .bp-tool.active", "data-tool") != "viewbox":
        page.click("#bp-tools [data-tool=viewbox]")
    at(page, 16.2, 22.4)                                                            # any two opposite corners
    at(page, 2.6, 12.5)
    page.fill("#bp-box-name", "LINE D2")
    page.fill("#bp-box-scale", "HORIZONTAL/VERTICAL = 20'/2'")
    page.click("#bp-box-save")
    page.click("#bp-box-yes")
    page.wait_for_selector(".bp-viewbox:not(.unscaled)")
    assert scales(db) == [(None, None, None), ("LINE D2", "240", "24")]


def test_start_over_and_another_tool_forget_the_first_way(page, db, job):
    open_measure(page, job)
    for leave in ("#bp-cal-again", "#bp-tools [data-tool=length]"):
        page.click("#bp-tools [data-tool=calibrate]")
        at(page, 10, 21)
        at(page, 15, 21)
        page.fill("#bp-cal-distance", "100'")
        page.click("#bp-cal-set")
        page.wait_for_selector("#bp-cal-next")
        if leave == "#bp-cal-again":
            at(page, 3.5, 15)
            at(page, 3.5, 16)
        page.click(leave)
        page.click("#bp-tools [data-tool=calibrate]")
        at(page, 3.5, 15)
        at(page, 3.5, 16)
        assert page.inner_text("#bp-cal-set") == "Keep it, then do ↔ across" and page.locator(".cal-kept").count() == 0
    assert scales(db) == [(None, None, None)]


def test_read_the_printed_scales_from_here(page, db, job, monkeypatch):
    two = "HORIZONTAL/VERTICAL = 20'/2'"
    monkeypatch.setattr(sheet_names, "read_scales", lambda conn, ctx, sid, ai=False: {"sheet_id": sid, "how": "picture", "sure": True, "views": [
        {"title": "LINE D1 PROFILE", "bbox": [2.6, 0.3, 11.8, 11.2], "scale": two, "sure": True}, {"title": "LINE D2 PROFILE", "bbox": [2.6, 12.6, 16.2, 22.4], "scale": two, "sure": True}]})
    open_measure(page, job)
    page.click("#bp-read-scales")
    page.wait_for_selector("#bp-scales-use")
    assert "LINE D2 PROFILE: " + two in page.inner_text("#bp-scales-list") and len(scales(db)) == 1
    page.click("#bp-scales-use")
    page.click("#bp-scales-yes")
    page.wait_for_function("() => document.querySelectorAll('.bp-viewbox').length === 2")
    assert [s for s in scales(db) if s[0]] == [("LINE D1 PROFILE", "240", "24"), ("LINE D2 PROFILE", "240", "24")]
    assert page.locator("#bp-read-scales").count() == 0


def test_on_the_sheets_own_page_too(page, db, job):
    pic = config.data_dir() / "pictures" / "s.png"
    pic.parent.mkdir(parents=True, exist_ok=True)
    Image.new("RGB", (1800, 1200), "white").save(pic)
    db.execute("UPDATE sheets SET image_path = ?", (str(pic),))
    db.commit()
    page.goto(page.base + f"#/sheets/{job['sheet']}")

    def click(x, y):
        b = page.locator("#sheet-image").bounding_box()
        page.mouse.click(b["x"] + b["width"] * x / 36, b["y"] + b["height"] * y / 24)
    page.wait_for_function("() => { const i = document.querySelector('#sheet-image'); return i && i.complete && i.naturalWidth; }")
    page.click("[data-calibrate]")
    page.locator("#sheet-image").scroll_into_view_if_needed()
    click(10, 5)
    click(15, 5)
    page.fill("#cal-distance", "100'")
    page.click("#cal-set")
    page.wait_for_function("() => document.querySelector('#cal-help')?.innerText.includes('up and down')")
    click(4, 3)
    click(4, 5)
    page.fill("#cal-distance", "4'")
    page.click("#cal-set")
    page.wait_for_selector("#cal-confirm-box")
    q = page.inner_text("#cal-confirm-box")
    assert "across (horizontal)" in q and "up and down (vertical)" in q and "every drawing on this sheet" in q
    page.click("#cal-confirm-box button.primary")
    page.wait_for_function("() => document.querySelector('#viewports')?.innerText.includes('↕')")
