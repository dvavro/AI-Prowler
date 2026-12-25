"""📏 The distance between two points (2026-12-24, David: "you click the start point then the end point and it computes the distance ... even if the
2 points are not horizontal or have slope ... shown the length at the end point near the cursor").

    run_tests_estimator.bat browser -k distance [--human]
"""
import math
import os
import re

import pytest
from test_browser_ruler import job  # noqa: F401 - sheet 75: LINE D2 at 20'/2' and LINE G2 at 30'/3'

from e2e_helpers import CTX
from estimator.takeoff import measurements as ms

SHOT = os.environ.get("ESTIMATOR_SHOT", "")


def at(page, x, y, box=".bp-stage, .bp-viewer .stage"):
    """Where the sheet's point (x, y) is on the screen."""
    return page.evaluate("""([x, y]) => { const t = document.querySelector('.tape-svg'), r = t.getBoundingClientRect(), v = t.viewBox.baseVal;
        return [r.left + x / v.width * r.width, r.top + y / v.height * r.height]; }""", [x, y])


def click(page, x, y, **k):
    page.mouse.click(*at(page, x, y), **k)


def feet(page):
    return float(re.sub("[′,]", "", page.inner_text("#tape-length")))


def test_a_sloped_distance_on_a_stretched_profile(page, db, job):  # noqa: F811
    page.goto(page.base + f"#/takeoffs/{job['est']}")
    page.wait_for_selector("#bp-tools")
    page.wait_for_timeout(600)
    page.click("[data-tool=distance]")
    page.locator("#bp-viewer").evaluate("e => e.scrollIntoView({ block: 'end' })")               # the bottom of the sheet can be below the window
    assert page.locator("#tape-tag").is_hidden()
    click(page, 5, 20)
    for i in (1, 2, 3):
        page.mouse.move(*at(page, 5 + i, 20 - i * .3))
    page.wait_for_selector("#tape-length")                                                       # it follows the cursor before the second click
    assert abs(feet(page) - math.hypot(60, 1.8)) < 1.5
    end = at(page, 9, 18.5)
    page.mouse.click(*end)
    assert abs(feet(page) - math.hypot(80, 3)) < 1.2                                             # 4 in across at 20', 1.5 in up at 2'
    said = page.inner_text("#tape-parts")
    assert "↔ 8" in said or "↔ 79" in said or "↔ 80" in said
    assert "slope 3" in said                                                                     # the real slope, not the drawn one
    tag = page.locator("#tape-tag").bounding_box()
    assert min(abs(tag["x"] - end[0]), abs(tag["x"] + tag["width"] - end[0])) < 30 and min(abs(tag["y"] - end[1]), abs(tag["y"] + tag["height"] - end[1])) < 35      # by the end point
    if SHOT:
        page.screenshot(path=f"{SHOT}/distance.png")
    was = feet(page)
    page.evaluate("RV.viewer.showTape(true)")                                                    # the same sheet drawn again (a live change): the points stay
    page.click("#bp-zoom-in")
    assert feet(page) == was and page.locator("#tape-tag").is_visible()                          # stays put when zooming
    assert db.execute("SELECT COUNT(*) FROM measurements").fetchone()[0] == 0 and page.locator("#review-message form, #bp-form").count() == 0      # nothing to save
    page.keyboard.press("Escape")
    assert page.locator("#tape-tag").is_hidden()
    page.click("#bp-fit")
    click(page, 20, 20)
    page.keyboard.down("Shift")
    click(page, 24, 19.5)
    page.keyboard.up("Shift")
    assert abs(feet(page) - 120) < 1.2 and page.locator("#tape-parts").count() == 0              # the other drawing's own scale, straight across
    page.click("[data-tool=select]")
    assert page.locator(".tape-svg").count() == 0


def test_dragging_moves_the_sheet_and_the_picked_pipe_is_compared(page, db, job):  # noqa: F811
    vp = db.execute("SELECT id FROM viewports WHERE label = 'LINE D2'").fetchone()[0]
    ms.manual(db, CTX, job["est"], "civil", feeds="storm_12_lf", viewport_id=vp, geometry={"type": "line", "points": [[5, 20], [8.7, 20]]}, confirm=True)
    db.commit()
    page.goto(page.base + f"#/takeoffs/{job['est']}")
    page.click("#bp-rows [data-mid]")
    page.wait_for_timeout(500)
    page.keyboard.press("Escape")
    page.click("[data-tool=distance]")
    page.click("#bp-fit")
    x, y = at(page, 14, 10)
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + 40, y + 20, steps=4)
    page.mouse.up()
    assert page.locator("#tape-tag").is_hidden() and abs(at(page, 14, 10)[0] - x - 40) < 3       # moved, and no point set
    click(page, 5, 20)
    click(page, 9, 20)
    assert "In the list: 74′" in page.inner_text("#tape-compare") and "less than you measured" in page.inner_text("#tape-compare")


def test_in_the_drawing_viewer_too(page, db, job):  # noqa: F811
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.click("#drawing-gallery .dg-open")
    page.wait_for_selector("#drawing-viewer[data-ready]:not([data-ready=''])")
    page.click("#dv-tape")
    click(page, 5, 20)
    click(page, 9, 20)
    assert abs(feet(page) - 80) < 1.2
    page.keyboard.press("Escape")                                                                # clears it first, then closes the drawing
    assert page.locator("#tape-tag").is_hidden() and page.locator("#drawing-viewer").count() == 1
    page.keyboard.press("Escape")
    page.wait_for_selector("#drawing-viewer", state="detached")


def test_a_tap_and_a_tap_on_a_phone(phone, db, job):  # noqa: F811
    phone.goto(phone.base + f"#/sheets/{job['sheet']}")
    phone.wait_for_selector("#sheet-tape")
    phone.wait_for_timeout(500)
    phone.click("#sheet-tape")
    phone.locator(".tape-svg").evaluate("e => e.closest('.sheet-viewer').scrollIntoView({ block: 'center' })")
    for x in (5, 9):
        phone.touchscreen.tap(*at(phone, x, 20))
    assert abs(feet(phone) - 80) < 2.5
    tag, view = phone.locator("#tape-tag").bounding_box(), phone.locator(".sheet-viewer").bounding_box()
    assert tag["x"] >= view["x"] and tag["x"] + tag["width"] <= view["x"] + view["width"] + 1
    if SHOT:
        phone.screenshot(path=f"{SHOT}/distance_phone.png")
