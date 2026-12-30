"""Service jobs by picture (2026-12-28, the owner: a satellite map to highlight the sidewalks on, Ctrl+V that shows, pictures that stay with the
estimate, and no plan upload on a service job). The map and the AI are stand-ins: nothing goes out.

Watch it: run_tests_estimator.bat browser -k job_pictures --human"""
import base64
import io
import json
import math
import os
import random
import re
import urllib.parse

import pytest
from e2e_helpers import dismiss_tour
from PIL import Image

from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import aerial, job_pictures, naip, service

CTX = personal_context()
SHOT = os.environ.get("EST_SHOT")
LAT, LON = 29.1231584, -81.0067604
FT = math.cos(math.radians(LAT)) * 3.280839895                                   # feet in one map metre there


def ground(w, h):
    rnd, im = random.Random(1), Image.new("RGB", (w // 8 + 1, h // 8 + 1))
    im.putdata([(90 + rnd.randrange(50), 110 + rnd.randrange(50), 80 + rnd.randrange(40)) for _ in range(im.width * im.height)])
    out = io.BytesIO()
    im.resize((w, h), Image.NEAREST).save(out, "JPEG")
    return out.getvalue()


@pytest.fixture
def world(monkeypatch):
    asked = []

    def fetch(url, timeout=20):
        asked.append(url)
        if "nominatim" in url:
            return "application/json", json.dumps([] if "nowhere" in url else [{"lat": str(LAT), "lon": str(LON), "display_name": "941 Village Trail"}]).encode()
        if "census" in url:
            return "application/json", b'{"result": {"addressMatches": []}}'
        w, h = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["size"][0].split(",")
        return "image/jpeg", ground(int(w), int(h))
    monkeypatch.setattr(aerial, "fetch", fetch)
    monkeypatch.setattr(naip, "AHEAD", False)
    monkeypatch.setattr(naip, "picture", lambda x0, y0, x1, y1, w, h: (asked.append("photo file"), (ground(w, h), "2025-10-31"))[1])
    return asked


@pytest.fixture
def ai(db):
    class AI:
        replies, calls = [], []

        def ready(self, p):
            return True, ""

        def model_for(self, p):
            return "claude-sonnet-5-5"

        def ask_vision(self, p, system, user, images, model=""):
            self.calls.append((user, images))
            return self.replies.pop(0), {"input": 10, "output": 10}

        def ask(self, p, system, user, model=""):
            return self.ask_vision(p, system, user, [], model)

        def cost(self, m, u):
            return 0.01
    a = AI()
    a.replies, a.calls = [], []
    providers.set_provider(a)
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    db.commit()
    yield a
    providers.set_provider(None)


def quick(page, module="pressure_washing", more=""):
    page.goto(page.base + f"#/quick{more}?module={module}")
    page.wait_for_selector("#quick-drawing-box")
    dismiss_tour(page)


def open_map(page):
    page.click("#job-map")
    page.fill("#jm-address", "941 Village Trail, Port Orange, FL")
    page.click("#jm-find")
    page.wait_for_function("() => !document.getElementById('jm-done').disabled")
    page.wait_for_selector(".jm-busy", state="hidden")
    page.wait_for_timeout(100)
    return page.locator("#jm-canvas").bounding_box()


def drag(page, *pts):
    page.mouse.move(*pts[0])
    page.mouse.down()
    for p in pts[1:]:
        page.mouse.move(*p, steps=12)
    page.mouse.up()


def summed(page):
    return int(re.sub(r"\D", "", page.inner_text("#jm-total strong").split("sq")[0]))


def shot(page, name):
    if SHOT:
        page.screenshot(path=os.path.join(SHOT, name + ".png"))


def test_highlight_on_the_map_price_it_and_the_picture_stays(page, db, world):
    quick(page)
    b = open_map(page)
    ft = 190 / b["width"] * FT                                                   # feet in one pixel as it opens
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    drag(page, (x - 300, y), (x + 300, y))
    one = 600 * ft * 5
    assert summed(page) == pytest.approx(one, rel=0.02)
    drag(page, (x, y - 200), (x, y + 200))                                       # crosses it: the crossing counts once
    two = one + 400 * ft * 5 - 25
    assert summed(page) == pytest.approx(two, rel=0.02)
    drag(page, (x - 300, y), (x + 300, y))                                       # over it again: nothing more
    assert summed(page) == pytest.approx(two, rel=0.02)
    page.click("[data-tool=area]")
    for p in ((x + 100, y + 50), (x + 200, y + 50), (x + 200, y + 150), (x + 100, y + 150), (x + 100, y + 50)):
        page.mouse.click(*p)
    three = two + (100 * ft) ** 2
    assert summed(page) == pytest.approx(three, rel=0.02)
    page.click("[data-tool=cut]")
    for p in ((x + 120, y + 70), (x + 160, y + 70), (x + 160, y + 110), (x + 120, y + 110), (x + 120, y + 70)):
        page.mouse.click(*p)
    four = three - (40 * ft) ** 2
    assert summed(page) == pytest.approx(four, rel=0.02)
    asked = len(world)
    page.click("[data-tool=move]")
    drag(page, (x, y), (x + 40, y))                                              # a bit to the side: the picture that's here will do
    drag(page, (x + 40, y), (x, y))
    page.wait_for_timeout(400)
    assert len(world) == asked == 3                                              # the address, the rough one, the sharp one
    page.click("#jm-in")                                                         # zooming changes nothing about it
    page.wait_for_timeout(500)
    assert summed(page) == pytest.approx(four, rel=0.01)
    assert page.get_attribute("#jm-google", "href").startswith("https://www.google.com/maps/@?api=1&map_action=map&center=29.12")
    shot(page, "map")
    total = summed(page)
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    assert int(page.input_value("#q-driveway_sqft")) == total and page.input_value("#quick-address") == "941 Village Trail, Port Orange, FL"
    assert "Measured: Driveway / flatwork area" in page.inner_text("#job-measured")
    shot(page, "quick")
    page.click("#quick-price")
    page.wait_for_selector("#quick-total")
    eid = service.list_estimates(db, CTX)["estimates"][0]["id"]
    for _ in range(40):
        pics = job_pictures.listing(db, CTX, eid)
        if pics and pics[0]["has_marked"]:
            break
        page.wait_for_timeout(100)
    assert len(pics) == 1 and pics[0]["source"] == "satellite" and pics[0]["info"]["totals"][0]["value"] == total and len(pics[0]["marks"]) == 5
    # the project page: the picture is there, and nothing about plans
    page.goto(page.base + f"#/projects/{eid}")
    page.wait_for_selector(".jp-one img[src]")
    assert page.locator("#plan-file, #project-plans, #ai-plans, #tile-plan-sets").count() == 0
    page.wait_for_selector("#nav [data-step=estimate]")
    assert page.locator("#nav [data-step=plans], #nav [data-step=measure]").count() == 0
    page.locator("#job-pictures-card").scroll_into_view_if_needed()
    shot(page, "project")
    # look at it big, then change it from here
    page.click(".jp-one img")
    page.wait_for_selector("#quick-drawing-viewer img")
    page.click("#quick-drawing-close")
    page.click("[data-mark='0']")
    page.wait_for_selector("#jm-canvas")
    page.wait_for_function("() => /sq ft/.test(document.getElementById('jm-total').textContent)")
    assert summed(page) == total                                                 # as it was left
    page.click("#jm-undo")
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    for _ in range(40):
        got = job_pictures.listing(db, CTX, eid)[0]
        if len(got["marks"]) == 4:
            break
        page.wait_for_timeout(100)
    assert len(got["marks"]) == 4 and got["info"]["totals"][0]["value"] > total
    assert all(u == "photo file" or "nominatim" in u or "nationalmap.gov" in u for u in world)


def measured(page):
    return float(re.search(r"Measured: ([\d.,]+) ft", page.inner_text("#jm-hint")).group(1).replace(",", ""))


def test_measure_how_wide_it_is_at_any_zoom(page, db, world):
    """2026-12-29 (the owner): "add a measure tool ... that's corrected for the zoom so a user can measure how wide for example a sidewalk is"."""
    quick(page)
    b = open_map(page)
    ft = 190 / b["width"] * FT
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    page.click("[data-tool=measure]")
    drag(page, (x - 100, y), (x + 100, y))
    wide = measured(page)
    assert wide == pytest.approx(200 * ft, abs=0.3)
    page.click("#jm-in")                                                         # 1.5 times closer: the same line is as long, a new one of 200 pixels is shorter
    page.wait_for_timeout(500)
    assert measured(page) == wide
    drag(page, (x - 100, y + 60), (x + 100, y + 60))
    assert measured(page) == pytest.approx(200 * ft / 1.5, abs=0.3)
    page.click("#jm-in")
    page.click("#jm-in")
    page.wait_for_timeout(500)
    px = ft / 1.5 ** 3                                                           # as narrow as a walk, with two clicks
    n = round(5.2 / px)
    page.mouse.click(x, y - 90)
    assert "other side" in page.inner_text("#jm-hint")
    page.mouse.click(x, y - 90 + n)
    assert measured(page) == pytest.approx(5.2, abs=0.1)
    shot(page, "measure")
    drag(page, (x, y - 90 + n), (x, y - 90 + round(8 / px)))                     # an end is dragged to where it belongs
    assert measured(page) == pytest.approx(8, abs=0.15)
    assert "Nothing highlighted" in page.inner_text("#jm-total")                 # it's no highlight, and adds nothing
    assert page.inner_text("#jm-use-width") == "🖍 Highlight a walk 8 ft wide"
    page.click("#jm-use-width")
    assert page.input_value("#jm-width") == "8" and page.locator("[data-tool=strip].on").count() == 1 and page.is_hidden("#jm-use-width")
    drag(page, (x - 200, y + 150), (x + 200, y + 150))
    assert summed(page) == pytest.approx(400 * px * 8, rel=0.03)
    total = summed(page)
    page.click("[data-tool=measure]")
    page.click("#jm-undo")                                                       # takes off the last measuring, not the highlight
    assert summed(page) == total and measured(page) == pytest.approx(200 * ft / 1.5, abs=0.3)
    page.click("[data-tool=erase]")
    page.click("#jm-out")
    page.click("#jm-out")
    page.mouse.click(x + 5, y + 60)                                              # and the eraser takes one off
    page.click("[data-tool=measure]")
    assert measured(page) == wide
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    assert int(page.input_value("#q-driveway_sqft")) == total
    page.click("[data-mark='0']")
    page.wait_for_selector("#jm-canvas")
    page.click("[data-tool=measure]")
    assert "Measured" not in page.inner_text("#jm-hint")                         # not kept with the picture


def test_measure_on_a_photo_needs_its_size_first(page, db):
    quick(page)
    page.evaluate(PASTE, png())
    page.wait_for_selector(".jp-one img[src]")
    page.click("[data-mark='0']")
    page.wait_for_selector("#jm-canvas")
    page.click("[data-tool=measure]")
    b = page.locator("#jm-canvas").bounding_box()
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    drag(page, (x - 50, y), (x + 50, y))
    assert "Set the size" in page.inner_text("#jm-hint") and page.is_hidden("#jm-use-width")
    page.click("[data-tool=scale]")
    drag(page, (x - 60, y), (x + 60, y))
    page.fill("#jm-long", "15")
    page.click("#jm-long-ok")
    page.click("[data-tool=measure]")
    drag(page, (x - 24, y + 40), (x + 24, y + 40))
    assert measured(page) == pytest.approx(6, abs=0.15)


def test_a_size_changed_on_the_project_page_gets_to_the_price(page, db, world):
    """2026-12-28: highlighted on the project page, then "Answer the questions and price it": the size has to be there."""
    est = service.create_estimate(db, CTX, "Walks")
    est = service.add_trade(db, CTX, est["id"], "pressure_washing", est["rev"])
    db.commit()
    page.goto(page.base + f"#/projects/{est['id']}")
    page.wait_for_selector("#job-map")
    dismiss_tour(page)

    def on_project(dy):
        b = open_map(page)
        x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2 + dy
        drag(page, (x - 200, y), (x + 200, y))
        n = summed(page)
        page.click("#jm-done")
        page.wait_for_selector("#jm", state="detached")
        page.wait_for_function("() => { const f = [...document.querySelectorAll('.jp-one')]; return f.length && f.every(e => e.textContent.includes('Saved with the estimate')); }")
        for _ in range(40):
            if all(p["has_marked"] for p in job_pictures.listing(db, CTX, est["id"])):
                break
            page.wait_for_timeout(100)
        return n
    one = on_project(0)
    page.click("#job-price")
    page.wait_for_function("n => (document.querySelector('#q-driveway_sqft') || {}).value === String(n)", arg=one)      # nothing was answered yet: filled in
    page.click("#quick-price")
    page.wait_for_selector("#quick-total")
    page.goto(page.base + f"#/projects/{est['id']}")
    page.wait_for_selector(".jp-one img[src]")
    two = on_project(60)
    page.click("#job-price")
    page.wait_for_selector("#job-use-measured")
    assert page.input_value("#q-driveway_sqft") == str(one)                      # asked, not changed
    page.click("#job-use-measured")
    assert page.input_value("#q-driveway_sqft") == str(one + two) and page.locator("#job-differs").count() == 0


def test_a_highlight_added_after_the_quote_was_made(page, db, world):
    """2026-12-29 (the owner): "I made changes to the markup drawing ... the director did not sense that". Nothing is loaded again: the page says it by itself."""
    from estimator.bids import service as bids
    from estimator.director import engine
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": 900})
    job, eid = r["job"]["id"], r["job"]["estimate_id"]
    engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    db.commit()
    page.goto(page.base + f"#/projects/{eid}")
    page.wait_for_selector("#job-map")
    dismiss_tour(page)
    b = open_map(page)
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    drag(page, (x - 200, y), (x + 200, y))
    n = summed(page)
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    page.wait_for_selector("#sizes-reprice")
    assert f"900 \u2192 {n:,} sq ft" in page.inner_text("#sizes-changed")
    page.click("#job-to-reprice")
    page.click("#sizes-reprice")
    page.click("#sizes-confirm")
    page.wait_for_selector("#sizes-changed", state="detached")
    db.commit()
    est = service.get_estimate(db, CTX, eid)
    assert est["status"] == "draft" and int(est["sections"][0]["answers"]["driveway_sqft"]) == n
    assert bids.latest_for_estimate(db, CTX, eid) is None


def test_the_date_and_the_other_photo(page, db, world):
    quick(page)
    open_map(page)
    page.wait_for_function("() => /Photo taken October 2025/.test(document.getElementById('jm-hint').textContent)")
    n = len(world)
    page.click("#jm-other")
    page.wait_for_function("() => !/Photo taken/.test(document.getElementById('jm-hint').textContent)")
    page.wait_for_selector(".jm-busy", state="hidden")
    page.wait_for_timeout(100)
    assert any("NAIPPlus" in u for u in world[n:]) and "photo file" not in world[n:]
    page.click("#jm-other")
    page.wait_for_function("() => /Photo taken October 2025/.test(document.getElementById('jm-hint').textContent)")


def test_price_it_says_it_is_busy_and_goes_to_the_price(page, db):
    """2026-12-28 (the owner): a busy indicator on Price it, and the page scrolls to the price when it's there."""
    quick(page)
    page.fill("#q-driveway_sqft", "1000")
    held = []
    page.route("**/estimator-api/quick", lambda r: held.append(r))
    page.click("#quick-price")
    page.wait_for_selector("#quick-busy .spin")
    assert "Pricing" in page.inner_text("#quick-price") and page.is_disabled("#quick-price")
    shot(page, "busy")
    inside = "s => { const r = document.querySelector(s).getBoundingClientRect(); return r.top >= 40 && r.bottom <= innerHeight + 1; }"
    page.wait_for_function(inside, arg="#quick-busy")
    held[0].continue_()
    page.wait_for_selector("#quick-total")
    page.wait_for_function("() => { const r = document.querySelector('#quick-total').getBoundingClientRect(); return r.top > 40 && r.top < innerHeight / 2 || r.bottom <= innerHeight; }")
    page.wait_for_timeout(500)
    shot(page, "priced")
    assert page.inner_text("#quick-price") == "Price it" and page.is_enabled("#quick-price") and page.locator("#quick-busy").count() == 0
    # an answer that can't be priced is shown too, and the button is ready again
    page.unroute("**/estimator-api/quick")
    page.route("**/estimator-api/quick", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": False, "message": "not this one"})))
    page.click("#quick-price")
    page.wait_for_selector("#quick-result .error")
    page.wait_for_function(inside, arg="#quick-result .error")
    assert page.is_enabled("#quick-price") and page.locator("#quick-busy").count() == 0


def test_the_sharp_picture_does_not_come(page, db, world):
    """The government's server is slow or drops the line now and then: the rough one is there, it says so, and the job can go on."""
    quick(page)
    page.route("**/aerial/picture**", lambda r: r.continue_() if "rough=1" in r.request.url else r.fulfill(
        status=503, content_type="application/json", body=json.dumps({"ok": False, "error": "not_available", "message": "the aerial picture didn't come through"})))
    b = open_map(page)
    page.wait_for_selector("#jm-say .error")
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    drag(page, (x - 100, y), (x + 100, y))
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    assert int(page.input_value("#q-driveway_sqft")) > 0 and page.locator(".jp-one").count() == 1
    assert page.problems and all("503" in p for p in page.problems)
    page.problems.clear()


def test_an_address_that_is_not_there_says_so(page, db, world):
    quick(page)
    page.click("#job-map")
    page.fill("#jm-address", "nowhere at all")
    page.route("**/aerial/find**", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": False, "message": "that address wasn't found on the map"})))
    page.click("#jm-find")
    page.wait_for_selector("#jm-say .error")
    assert page.is_disabled("#jm-done")
    page.click("#jm-cancel")
    assert page.locator("#jm, .jp-one").count() == 0


PASTE = """d => { const b = Uint8Array.from(atob(d), c => c.charCodeAt(0)), t = new DataTransfer(); t.items.add(new File([b], 'image.png', {type: 'image/png'}));
  document.activeElement.dispatchEvent(new ClipboardEvent('paste', {clipboardData: t, bubbles: true, cancelable: true})); }"""


def png(w=400, h=300):
    out = io.BytesIO()
    Image.new("RGB", (w, h), (120, 150, 110)).save(out, "PNG")
    return base64.b64encode(out.getvalue()).decode()


def test_ctrl_v_shows_the_picture_and_the_ai_gets_it(page, db, ai):
    ai.replies = [json.dumps({"summary": "Yellow sidewalks around a building.", "answers": {"driveway_sqft": {"value": 10500, "why": "estimated from the parked cars"}}})]
    quick(page)
    page.click("h2")                                                             # not in any box: it works all the same
    page.evaluate(PASTE, png())
    page.wait_for_selector(".jp-one img[src]")
    assert "Screenshot" in page.inner_text(".jp-one")
    page.fill("#quick-drawing-note", "Pressure wash the sidewalk highlighted in yellow")
    page.click("#quick-drawing-go")
    page.wait_for_function("() => document.querySelector('#q-driveway_sqft').value === '10500'")
    assert page.locator(".jp-one").count() == 1                                  # still to be seen afterwards
    user, images = ai.calls[0]
    assert len(images) == 1 and "highlighted in yellow" in user
    page.click("#quick-price")
    page.wait_for_selector("#quick-total")
    eid = service.list_estimates(db, CTX)["estimates"][0]["id"]
    for _ in range(40):
        if job_pictures.listing(db, CTX, eid):
            break
        page.wait_for_timeout(100)
    # on the project, another one, kept at once; then the words from the project page to the AI
    page.goto(page.base + f"#/projects/{eid}")
    page.wait_for_selector(".jp-one img[src]")
    page.evaluate(PASTE, png(300, 200))
    page.wait_for_function("() => [...document.querySelectorAll('.jp-one')].filter(e => e.textContent.includes('Saved with the estimate')).length === 2")
    assert len(job_pictures.listing(db, CTX, eid)) == 2
    ai.replies = [json.dumps({"summary": "The same.", "answers": {"condition": {"value": "heavy", "why": "black streaks"}}})]
    page.fill("#job-note", "Very dirty")
    page.click("#job-ai")
    page.wait_for_function("() => document.querySelector('#q-condition') && document.querySelector('#q-condition').value === 'heavy'")
    assert "Very dirty" in ai.calls[1][0] and len(ai.calls[1][1]) == 2 and page.input_value("#q-driveway_sqft") == "10500"
    # removing asks first
    page.goto(page.base + f"#/projects/{eid}")
    page.click("[data-remove='0']")
    page.click("text=Remove it?")
    page.wait_for_function("() => document.querySelectorAll('.jp-one').length === 1")
    assert len(job_pictures.listing(db, CTX, eid)) == 1


def test_words_alone_will_do(page, db, ai):
    ai.replies = [json.dumps({"summary": "A driveway.", "answers": {"driveway_sqft": {"value": 600, "why": "you said 20 x 30"}}})]
    quick(page)
    page.click("#quick-drawing-go")
    assert "Say what the job is" in page.inner_text("#quick-drawing-status") and not ai.calls
    page.fill("#quick-drawing-note", "Wash a 20 x 30 ft driveway")
    page.click("#quick-drawing-go")
    page.wait_for_function("() => document.querySelector('#q-driveway_sqft').value === '600'")


def test_a_photo_is_measured_from_something_known_and_windows_are_counted(page, db):
    quick(page)
    page.set_input_files("#quick-drawing", {"name": "yard.png", "mimeType": "image/png", "buffer": base64.b64decode(png(1000, 600))})
    page.click("[data-mark='0']")
    page.wait_for_function("() => !document.getElementById('jm-done').disabled")
    b = page.locator("#jm-canvas").bounding_box()
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    drag(page, (x - 200, y), (x + 200, y))
    assert "size not known yet" in page.inner_text("#jm-total")
    page.click("[data-tool=scale]")
    drag(page, (x - 50, y + 80), (x + 50, y + 80))
    page.wait_for_selector("#jm-ask")
    page.fill("#jm-long", "20")                                                  # 100 pixels are 20 ft
    page.click("#jm-long-ok")
    assert summed(page) == pytest.approx(400 / 5 * 5, rel=0.03)
    page.click("[data-tool=count]")
    page.select_option("#jm-target", "pressure_washing.windows")
    for n in range(3):
        page.mouse.click(x - 100 + 60 * n, y - 90)
    shot(page, "photo")
    page.click("#jm-done")
    page.wait_for_selector("#jm", state="detached")
    assert page.input_value("#q-driveway_sqft") == "400" or abs(int(page.input_value("#q-driveway_sqft")) - 400) < 13
    assert page.input_value("#q-windows") == "3"


def test_on_a_phone(phone, db, world):
    quick(phone)
    b = open_map(phone)
    assert b["height"] > 380 and phone.evaluate("() => document.documentElement.scrollWidth <= innerWidth + 1")
    x, y = b["x"] + b["width"] / 2, b["y"] + b["height"] / 2
    for p in ((x - 100, y), (x + 100, y)):
        phone.touchscreen.tap(*p)
    phone.click("#jm-finish")
    assert summed(phone) == pytest.approx(200 * 190 / b["width"] * FT * 5, rel=0.03)
    shot(phone, "phone")
    phone.click("#jm-done")
    phone.wait_for_selector("#jm", state="detached")
    assert int(phone.input_value("#q-driveway_sqft")) > 0


def test_a_construction_job_keeps_its_plans(page, db):
    est = service.create_estimate(db, CTX, "Fence job")
    est = service.add_trade(db, CTX, est["id"], "fencing", est["rev"])
    db.commit()
    page.goto(page.base + f"#/projects/{est['id']}")
    page.wait_for_selector("#plan-file")
    dismiss_tour(page)
    assert page.locator("#ai-plans").count() == 1 and page.locator("#job-pictures-card").count() == 0
    page.wait_for_selector("#nav [data-step=measure]")
