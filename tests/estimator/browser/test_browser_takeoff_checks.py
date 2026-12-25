"""Marking the report's checks OK (2026-12-24, David).

    run_tests_estimator.bat browser -k takeoff_checks [--human]
"""
import os

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "webapp"))
from test_web_takeoff_checks import job  # noqa: F401,E402

SHOT = os.environ.get("ESTIMATOR_SHOT", "")


def test_look_ok_it_and_take_it_back(page, db, job):  # noqa: F811
    page.goto(page.base + f"#/reports?tab=takeoff&estimate={job}")
    page.wait_for_selector("#trc-count")
    was = page.inner_text("#trc-count")
    assert "to check" in was and "Line D adds up to 708 ft" in page.inner_text("#trc-card")
    row = page.locator("#trc-card li", has_text="Line D adds up to 708 ft")
    row.locator("[data-ok]").click()
    row.locator(".trc-why").fill("36 ft added by hand")
    if SHOT:
        page.locator("#trc-card").screenshot(path=f"{SHOT}/checks.png")
    row.locator("button.primary").click()
    page.wait_for_selector("#trc-ok")
    assert "1 marked OK" in page.inner_text("#trc-count") and page.locator("#trc-card ul[data-group] li", has_text="Line D adds up").count() == 0
    page.click("#trc-ok summary")
    assert "36 ft added by hand" in page.inner_text("#trc-ok")
    if SHOT:
        page.locator("#trc-card").screenshot(path=f"{SHOT}/checks_ok.png")
    page.reload()
    page.wait_for_selector("#trc-ok")                                                         # kept
    page.click("#trc-ok summary")
    page.click("[data-undo]")
    page.wait_for_function("t => document.querySelector('#trc-count').innerText === t", arg=was)
    for g in page.locator(".trc-head [data-ok]").all():                                       # a whole group at once
        g.click()
        page.locator(".trc-form button.primary").click()
        break
    page.wait_for_selector("#trc-ok")
    assert page.is_checked("#trr-checks")


def test_on_a_phone(phone, db, job):  # noqa: F811
    phone.goto(phone.base + f"#/reports?tab=takeoff&estimate={job}")
    phone.wait_for_selector("#trc-count")
    phone.locator("#trc-card li [data-ok]").first.click()
    assert phone.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    if SHOT:
        phone.locator("#trc-card").screenshot(path=f"{SHOT}/checks_phone.png")
