"""The marked-up maps and photos of a job, looked at on a phone from its project (2026-12-29, the owner: "check if the pictures maps with markups are
available to pull up on the phone in the project to view")."""
import base64
import io

import pytest
from e2e_helpers import dismiss_tour
from PIL import Image, ImageDraw
from test_browser_job_pictures import CTX, shot
from test_browser_sign_in import OWNER, _open, _signed_in, away  # noqa: F401

from estimator.api import auth
from estimator.estimating import job_pictures, service

SEEN = "() => { const i = document.querySelector('#quick-drawing-viewer img'); return {src: i.src, w: i.getBoundingClientRect().width, near: !!i.style.transform}; }"


def _url(color, line=False):
    im = Image.new("RGB", (1200, 800), color)
    if line:
        ImageDraw.Draw(im).line((100, 400, 1100, 400), fill=(255, 230, 0), width=40)
    f = io.BytesIO()
    im.save(f, "JPEG")
    return "data:image/jpeg;base64," + base64.b64encode(f.getvalue()).decode()


@pytest.fixture
def job(db):
    est = service.create_estimate(db, CTX, "Sidewalks")
    est = service.add_trade(db, CTX, est["id"], "pressure_washing", est["rev"])
    one = job_pictures.add(db, CTX, est["id"], _url((80, 120, 80)), name="Satellite map", source="satellite")
    job_pictures.mark(db, CTX, est["id"], one["id"], marked=_url((80, 120, 80), True), marks=[{"kind": "strip"}], info={})
    job_pictures.add(db, CTX, est["id"], _url((60, 60, 160)), name="Front", source="photo")
    db.commit()
    return est["id"]


def _yellow(page):
    """Is the highlight in the picture that's shown?"""
    return page.evaluate("""async () => { const i = document.querySelector('#quick-drawing-viewer img'); await i.decode(); const c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight;
      const g = c.getContext('2d'); g.drawImage(i, 0, 0); const p = g.getImageData(c.width / 2, c.height / 2, 1, 1).data; return p[0] > 200 && p[1] > 180 && p[2] < 90; }""")


def _touch(phone, *steps):
    c = phone.context.new_cdp_session(phone)
    for kind, pts in steps:
        c.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [{"x": x, "y": y, "id": i} for i, (x, y) in enumerate(pts)]})
        phone.wait_for_timeout(25)


def _look(phone, job):
    phone.goto(phone.base + f"#/projects/{job}")
    phone.wait_for_selector("#job-picture-list img[src]")
    dismiss_tour(phone)


def test_from_the_project_to_the_map_with_its_highlights(phone, db, job):
    _look(phone, job)
    phone.click("#project-see-pictures")                                        # near the top, so nobody has to look for them
    phone.wait_for_timeout(1200)
    box = phone.locator("#project-pictures").bounding_box()
    assert 0 <= box["y"] < 500
    phone.locator("#job-picture-list img").first.tap()
    phone.wait_for_selector("#quick-drawing-viewer")
    assert _yellow(phone)
    shot(phone, "view_phone")
    assert phone.evaluate(SEEN)["w"] > 360                                       # as wide as the phone
    b = phone.locator("#quick-drawing-close").bounding_box()
    assert b["y"] + b["height"] <= 844 and b["x"] + b["width"] <= 390


def test_closer_with_two_fingers_a_double_tap_and_the_buttons(phone, db, job):
    _look(phone, job)
    phone.locator("#job-picture-list img").first.tap()
    phone.wait_for_selector("#quick-drawing-viewer")
    phone.wait_for_timeout(300)
    was = phone.evaluate(SEEN)["w"]
    _touch(phone, ("touchStart", [(180, 380), (210, 380)]), *[("touchMove", [(180 - i * 10, 380), (210 + i * 10, 380)]) for i in range(1, 9)], ("touchEnd", []))
    big = phone.evaluate(SEEN)["w"]
    assert big > 3 * was
    shot(phone, "view_phone_near")
    x = phone.evaluate("() => document.querySelector('#quick-drawing-viewer img').getBoundingClientRect().left")
    _touch(phone, ("touchStart", [(300, 380)]), *[("touchMove", [(300 - i * 15, 380)]) for i in range(1, 9)], ("touchEnd", []))
    assert phone.evaluate("() => document.querySelector('#quick-drawing-viewer img').getBoundingClientRect().left") < x - 80       # one finger moves it
    phone.touchscreen.tap(195, 380)
    phone.touchscreen.tap(195, 380)
    assert phone.evaluate(SEEN)["w"] == pytest.approx(was, abs=2)                # back to all of it
    phone.wait_for_timeout(500)
    phone.touchscreen.tap(195, 380)
    phone.wait_for_timeout(500)
    assert phone.is_visible("#quick-drawing-viewer") and not phone.evaluate(SEEN)["near"]                                         # one tap does nothing
    phone.touchscreen.tap(195, 380)
    phone.touchscreen.tap(195, 380)
    assert phone.evaluate(SEEN)["w"] == pytest.approx(2.5 * was, rel=0.02)
    phone.tap("#quick-drawing-out"); phone.tap("#quick-drawing-out")
    assert phone.evaluate(SEEN)["w"] == pytest.approx(was, abs=2)
    phone.tap("#quick-drawing-in")
    assert phone.evaluate(SEEN)["w"] == pytest.approx(1.6 * was, rel=0.02)


def test_a_swipe_goes_to_the_next_picture_and_beside_it_closes(phone, db, job):
    _look(phone, job)
    phone.locator("#job-picture-list img").first.tap()
    phone.wait_for_selector("#quick-drawing-viewer")
    first = phone.evaluate(SEEN)["src"]
    _touch(phone, ("touchStart", [(300, 380)]), *[("touchMove", [(300 - i * 20, 380)]) for i in range(1, 9)], ("touchEnd", []))
    assert phone.evaluate(SEEN)["src"] != first and not _yellow(phone)
    phone.wait_for_timeout(400)
    phone.touchscreen.tap(195, 60)
    phone.wait_for_selector("#quick-drawing-viewer", state="detached")


def test_field_crew_can_look_and_not_change(away, db, job, monkeypatch):      # noqa: F811
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    db.execute("UPDATE estimates SET company_id = 'local'")
    company = db.execute("SELECT company_id FROM estimates WHERE id = ?", (job,)).fetchone()[0]
    db.execute("UPDATE job_pictures SET company_id = ?", (company,))
    db.commit()
    auth.set_app_token_resolver(lambda t: {**OWNER, "user_id": "cris", "name": "Cris", "role": "field", "company_id": company} if t == "crew" else None)
    away.set_viewport_size({"width": 390, "height": 844})
    _signed_in(away, "ap_auth", mode="server", access_token="crew", userName="Cris")
    _open(away)
    away.wait_for_selector("#app", state="visible")
    away.evaluate("id => { location.hash = '#/projects/' + id; }", job)
    away.wait_for_selector("#job-picture-list img[src]")
    dismiss_tour(away)
    assert away.locator("[data-remove], [data-mark]").count() == 0 and not away.is_visible("#job-map")
    away.locator("#job-picture-list img").first.click()
    away.wait_for_selector("#quick-drawing-viewer")
    assert _yellow(away)
