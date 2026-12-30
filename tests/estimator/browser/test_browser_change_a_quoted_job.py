"""A service quote changed after it was priced (2026-12-29, the owner, with pictures of his second pressure washing quote): new highlights, a voided quote,
"1 trade" for a service, and one more service from the Edit box.

Watch it: run_tests_estimator.bat browser -k change_a_quoted_job --human"""
import base64
import io
import os

import pytest
from e2e_helpers import dismiss_tour
from PIL import Image

from estimator.bids import service as bids
from estimator.context import personal_context
from estimator.director import engine
from estimator.estimating import job_pictures, service

CTX = personal_context()
OLD, NEW = 12208, 10982
SHOT = os.environ.get("EST_SHOT")


def shot(page, name):
    if SHOT:
        page.screenshot(path=os.path.join(SHOT, name + ".png"), full_page=True)


def picture():
    out = io.BytesIO()
    Image.new("RGB", (300, 200), (90, 140, 80)).save(out, "PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


def highlight(db, eid, size, pid=None):
    pid = pid or job_pictures.add(db, CTX, eid, picture(), source="satellite")["id"]
    job_pictures.mark(db, CTX, eid, pid, marked=picture(), marks=[{"t": "strip"}], info={"totals": [
        {"key": "pressure_washing.driveway_sqft", "id": "driveway_sqft", "module": "pressure_washing", "label": "Driveway / flatwork area", "unit": "sqft", "value": size}]})
    db.commit()
    return pid


@pytest.fixture
def quoted(db):
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": OLD})
    job, eid = r["job"]["id"], r["job"]["estimate_id"]
    pid = highlight(db, eid, OLD)
    engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    db.commit()
    return {"job": job, "eid": eid, "pid": pid, "bid": bids.latest_for_estimate(db, CTX, eid)}


def now(db, eid):
    db.commit()
    e = service.get_estimate(db, CTX, eid)
    return e["status"], [s["module_id"] for s in e["sections"]], int(e["sections"][0]["answers"].get("driveway_sqft") or 0)


def go(page, where):
    page.goto("about:blank")
    page.goto(page.base + where)


def test_new_highlights_are_offered_everywhere_and_priced_again(page, db, quoted):
    eid = quoted["eid"]
    highlight(db, eid, NEW, quoted["pid"])
    for i, where in enumerate((f"#/estimates/{eid}", f"#/bids/{quoted['bid']['id']}", f"#/jobs/{quoted['job']}", f"#/projects/{eid}")):
        go(page, where)
        page.wait_for_selector("#sizes-reprice")
        if not i:
            dismiss_tour(page)
        assert "12,208 \u2192 10,982 sq ft" in page.inner_text("#sizes-changed")
        assert page.locator("#sizes-reprice").count() == 1
    page.wait_for_selector("#job-to-reprice")                                    # the pictures' card leads there
    assert page.locator("#job-send, #director-ready:enabled").count() == 0       # the old price can't go out from the Director meanwhile
    assert "Send the quote" not in page.inner_text("#director-panel")
    shot(page, "sizes")
    page.click("#sizes-reprice")
    page.wait_for_function("() => /goes back to draft first/.test(document.getElementById('sizes-message').textContent)")
    assert now(db, eid)[0] == "approved"
    page.click("#sizes-confirm")
    page.wait_for_selector("#sizes-changed", state="detached")
    page.wait_for_function("() => /draft/i.test(document.getElementById('app') ? document.getElementById('app').textContent : document.body.textContent)")
    assert now(db, eid) == ("draft", ["pressure_washing"], NEW) and bids.latest_for_estimate(db, CTX, eid) is None


def test_the_price_can_stay(page, db, quoted):
    highlight(db, quoted["eid"], NEW, quoted["pid"])
    go(page, f"#/projects/{quoted['eid']}")
    page.wait_for_selector("#sizes-keep")
    dismiss_tour(page)
    page.click("#sizes-keep")
    page.wait_for_selector("#sizes-changed", state="detached")
    page.wait_for_selector("#director-say")
    assert now(db, quoted["eid"])[0] == "approved" and page.locator("#sizes-changed, #job-to-reprice").count() == 0


def test_a_voided_quote_asks_what_now(page, db, quoted):
    eid = quoted["eid"]
    page.on("dialog", lambda d: d.accept())
    bids.set_status(db, CTX, quoted["bid"]["id"], "void")
    db.commit()
    go(page, f"#/bids/{quoted['bid']['id']}")
    page.wait_for_selector("#bid-void-next")
    dismiss_tour(page)
    page.click("#bid-void-next")
    page.wait_for_selector("#job-voided")
    assert "was voided" in page.inner_text("#director-say") and page.locator("text=Send the quote").count() == 0
    assert bids.latest_for_estimate(db, CTX, eid) is None
    shot(page, "voided")
    page.click("#job-new-quote")
    page.wait_for_selector("#job-voided", state="detached")
    db.commit()
    assert bids.latest_for_estimate(db, CTX, eid)["total_cents"] == quoted["bid"]["total_cents"]


def test_voided_then_changed(page, db, quoted):
    bids.set_status(db, CTX, quoted["bid"]["id"], "void")
    db.commit()
    go(page, f"#/projects/{quoted['eid']}")
    page.wait_for_selector("#job-voided")
    dismiss_tour(page)
    page.click("#job-voided button:has-text('Change it and price it again')")
    page.wait_for_timeout(600)
    shot(page, "voided_change")
    assert page.locator("text=back to draft").count() >= 1 or now(db, quoted["eid"])[0] == "draft"


def test_the_pictures_go_in_the_quote_when_ticked(page, db):
    """2026-12-29: "an option when generating the quote that the attached pictures can be included in the quote as a reference"."""
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": OLD})
    job, eid = r["job"]["id"], r["job"]["estimate_id"]
    highlight(db, eid, OLD)
    highlight(db, eid, 0)
    go(page, f"#/projects/{eid}")
    page.wait_for_selector("#quote-pictures [data-quote-picture]")
    dismiss_tour(page)
    page.wait_for_selector("#quote-pictures img[src]")
    assert page.locator("#quote-pictures input:checked").count() == 0            # the customer sees none by itself
    shot(page, "quote_pictures")
    if page.locator("#job-samples").count():
        page.check("#job-samples")
    page.locator("[data-quote-picture]").first.check()
    page.click("#job-approve")                                                   # at once: the tick is waited for
    page.wait_for_selector("#job-send")
    db.commit()
    bid = bids.latest_for_estimate(db, CTX, eid)
    assert len(bid["snapshot"]["job_pictures"]) == 1
    # on the quote itself: the other one too, and the quote on the page follows
    go(page, f"#/bids/{bid['id']}")
    page.wait_for_selector("#quote-pictures [data-quote-picture]")
    assert page.frame_locator("#bid-frame").locator("figure img").count() == 1
    page.click("#quote-pictures-all")
    page.wait_for_function("() => /2 pictures go in the quote/.test(document.getElementById('quote-pictures-say').textContent)")
    page.frame_locator("#bid-frame").locator("figure").nth(1).wait_for()
    shot(page, "quote_with_pictures")
    db.commit()
    assert bids.latest_for_estimate(db, CTX, eid)["number"] == bid["number"]


def test_window_cleaning_added_with_edit(page, db, quoted):
    """"what if the business does pressure washing and window cleaning"."""
    eid = quoted["eid"]
    go(page, f"#/projects/{eid}")
    page.wait_for_selector("#tile-trades")
    dismiss_tour(page)
    assert " ".join(page.inner_text("#tile-trades").split()).lower() == "1 service"
    page.click("#proj-edit-top")
    page.wait_for_selector("#proj-edit-work input[data-trade='window_cleaning']")
    assert page.is_checked("#proj-edit-work input[data-trade='pressure_washing']")
    page.click("#proj-work-save")
    assert "Nothing changed yet" in page.inner_text("#proj-work-message")
    page.check("#proj-edit-work input[data-trade='window_cleaning']")
    shot(page, "edit_work")
    page.click("#proj-work-save")
    page.wait_for_function("() => /Add Window Cleaning/.test(document.getElementById('proj-work-message').textContent)")
    page.click("#work-confirm")
    page.wait_for_selector("#director-todo li[data-key='price_window_cleaning']")
    assert " ".join(page.inner_text("#tile-trades").split()).lower() == "2 services (1 priced)"
    shot(page, "two_services")
    assert now(db, eid) == ("draft", ["pressure_washing"], OLD)
    page.click("#director-todo li[data-key='price_window_cleaning'] a")
    page.wait_for_selector("#quick-price")
    page.fill("#q-windows", "20")
    page.click("#quick-price")
    page.wait_for_selector("#quick-total")
    go(page, f"#/projects/{eid}")
    page.wait_for_function("() => { const t = document.getElementById('tile-trades'); return t && /^2\\s*services$/i.test(t.innerText.trim()); }")
    assert now(db, eid)[1] == ["pressure_washing", "window_cleaning"]
    go(page, f"#/estimates/{eid}")
    page.wait_for_selector("#tile-est-trades")
    assert " ".join(page.inner_text("#tile-est-trades").split()).lower() == "2 services"
    page.click("#estimate-add-work")                                             # from the estimate too: the same box, open
    page.wait_for_selector("#proj-edit-work input[data-trade='window_cleaning']:checked")
