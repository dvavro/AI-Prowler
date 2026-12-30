"""Asking Lexi "What do I do next?" on the real Estimator pages (2026-12-23, David). Her own panel and answers, the real Director;
nothing leaves this test: throwaway data, no AI, printed mode.

    run_tests_estimator.bat browser -k lexi_next [--human]
"""
import json
import os
from urllib.parse import urlparse

import pytest

from e2e_helpers import CTX, _pdf
from estimator.director import engine
from estimator.drawing_model import store
from estimator.estimating import service

pytest.importorskip("lexi.page_help")
SHOT = os.environ.get("ESTIMATOR_SHOT", "")


@pytest.fixture
def job(db, tmp_path):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    engine.set_project_trades(db, CTX, est, ["civil"])
    for n, scale in ((1, None), (2, 360)):
        ps = store.upload(db, CTX, est, _pdf(tmp_path / f"p{n}.pdf", 1, str(n)), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": str(n), "title": "PLAN", "discipline": "civil", "units": "paper_in", "width": 36, "height": 24,
                                                     "viewports": [{"key": "p", "label": "PLAN", "scale_ratio": scale}], "objects": []}]}, "fake")
    db.commit()
    return est


@pytest.fixture
def with_lexi(tmp_path, monkeypatch):
    """Lexi answering inside the Estimator page, as AI-Prowler serves her."""
    for k in ("SETTINGS_PATH", "AUDIT_PATH", "DEBUG_PATH", "SETUP_FLOW_PATH", "SETUP_PROGRESS_PATH", "JOBS_DB", "TICKETS_DB", "ESTIMATOR_DB", "HR_DB", "BRIEFING_STATE_PATH",
              "GUI_QUEUE_PATH", "VOICE_PACK_CONFIG", "FACE_PACK_CONFIG", "ASSISTANT_KEYS"):
        monkeypatch.setenv("LEXI_" + k, str(tmp_path / ("lexi_" + k.lower())))
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "0")
    from lexi import actions, panel, session
    from lexi.settings import SettingsStore
    from lexi.setup_engine import SetupEngine
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: pytest.fail("this never needs the AI"))
    monkeypatch.setattr(SetupEngine, "offer_result", lambda self, uid: None)
    monkeypatch.setattr(session._audit_store, "path", tmp_path / "audit.jsonl")
    session.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    settings = SettingsStore(tmp_path / "lexi_settings.json")
    who = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
    for device in ("browser", "phone"):
        settings.update("owner", device, {"mode": "printed", "enabled": True, "avatar_on": False})

    def add(page):
        page.unroute("**/lexi/**")

        def files(route):
            status, data, ctype, _ = panel.static_response(urlparse(route.request.url).path[len("/lexi/"):])
            route.fulfill(status=200, body=data if status == 200 else b"", content_type=ctype if status == 200 else "image/png")

        def api(route):
            u = urlparse(route.request.url)
            status, obj = panel.api_response(u.path, route.request.method, route.request.post_data_buffer or b"", who, store=settings, query=u.query, content_type="application/json")
            route.fulfill(status=status, body=json.dumps(obj), content_type="application/json")
        page.route("**/lexi/**", files)
        page.route("**/lexi-api/**", api)
        page.add_init_script("localStorage.setItem('lexi_auth', JSON.stringify({token: 't', name: 'Owner', role: 'owner'}))")
    yield add
    session.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()


def shot(page, name):
    if SHOT:
        page.screenshot(path=f"{SHOT}/{name}.png")


def ask(page, words=None):
    page.wait_for_selector("#lexiWidget .lx-bubble")
    if not page.locator("#lexiWidget .lx-whatnext").is_visible():
        page.click("#lexiWidget .lx-bubble")
    if words:
        page.fill("#lexiWidget .lx-bar textarea", words)
        page.click("#lexiWidget .lx-send")
    else:
        page.click("#lexiWidget .lx-whatnext")


def pointed(page, node):
    """Lexi's own ring (lexi/web/tour.js, since 2026-12-26) is around this button, and the button is in view."""
    page.wait_for_function("""id => { const r = document.querySelector('.lt-ring'), b = document.getElementById(id);
      if (!r || !b || !r.classList.contains('lt-on')) return false;
      const x = r.getBoundingClientRect(), y = b.getBoundingClientRect();
      return Math.abs(x.left + 4 - y.left) < 3 && Math.abs(x.top + 4 - y.top) < 3 && y.top >= 0 && y.top < innerHeight; }""", arg=node)


def test_ask_on_the_plans_page_then_show_me(page, db, job, with_lexi):
    with_lexi(page)
    page.goto(page.base + f"#/projects/{job}/plans")
    page.wait_for_selector("#scales-start")
    ask(page)
    page.wait_for_selector(".lx-next")
    said = page.locator("#lexiWidget .lx-turn.lx-lexi").last.inner_text()
    assert "You're on Plans & drawings for School drainage" in said and "Set the scale on 1 sheet" in said and "Read the scales" in said
    first = page.locator(".lx-next").first
    assert "lx-next-here" in first.get_attribute("class") and "Show me" in first.locator("button").inner_text()
    shot(page, "lexi_next_plans")
    first.locator("button").click()
    pointed(page, "scales-start")
    box, h = page.locator("#scales-start").bounding_box(), page.viewport_size["height"]
    assert 0 <= box["y"] < h
    page.wait_for_timeout(700)
    shot(page, "lexi_next_show_me")
    page.locator(".lx-next").nth(1).locator("button").click()                      # the step after: its own page
    page.wait_for_url(f"**/#/takeoffs/{job}")


def test_she_follows_the_page_that_is_open(page, db, job, with_lexi):
    with_lexi(page)
    page.goto(page.base + f"#/takeoffs/{job}")
    page.wait_for_selector("#bp-tools")
    page.wait_for_timeout(500)
    ask(page, "I'm confused, what are the next steps?")
    page.wait_for_function("() => document.querySelector('#lexiWidget .lx-turns').innerText.includes(\"You're on Measure\")")
    said = page.locator("#lexiWidget .lx-turn.lx-lexi").last.inner_text()
    assert "First, on Plans & drawings: Set the scale on 1 sheet." in said and "Then, here:" in said and "🤖 AI Auto Measure/Count" in said
    page.goto(page.base + "#/dashboard")
    page.wait_for_timeout(500)
    ask(page)
    page.wait_for_function("() => document.querySelector('#lexiWidget .lx-turns').innerText.includes(\"You're on the Dashboard\")")
    page.locator("#lexiWidget .lx-card button", has_text="Open School drainage").click()
    page.wait_for_url(f"**/#/projects/{job}")


def test_on_a_phone_the_panel_steps_aside(phone, db, job, with_lexi):
    with_lexi(phone)
    phone.goto(phone.base + f"#/projects/{job}/plans")
    phone.wait_for_selector("#scales-start")
    ask(phone)
    phone.wait_for_selector(".lx-next")
    shot(phone, "lexi_next_phone")
    phone.locator(".lx-next button").first.click()
    pointed(phone, "scales-start")
    assert not phone.locator("#lexiWidget .lx-whatnext").is_visible()


def lit(page, node):
    page.wait_for_selector(f"#{node}.show-me")
    box, h = page.locator(f"#{node}").bounding_box(), page.viewport_size["height"]
    assert 0 <= box["y"] < h


def test_the_directors_link_goes_where_lexi_points(page, db, job, with_lexi):
    """David: the Director's "Set the scale" opened the upload box and lit nothing; Lexi was right."""
    with_lexi(page)
    home, plans = page.base + f"#/projects/{job}", f"**/#/projects/{job}/plans"
    page.goto(home)
    page.wait_for_selector("#director-show-me")
    assert "Read the scales" in page.inner_text("#director-how")
    shot(page, "director_show")
    page.click("#director-show-me")
    page.wait_for_url(plans)
    lit(page, "scales-start")
    shot(page, "director_lit")
    page.goto(home)
    page.click("#director-todo li[data-key=scale] a")                              # the line in the list too
    page.wait_for_url(plans)
    lit(page, "scales-start")
    page.goto(home)
    page.click("#director-todo li[data-key=measure] a")
    page.wait_for_url(f"**/#/takeoffs/{job}")
    lit(page, "bp-auto-run")
    page.goto(home)                                                                # and Lexi, asked on another page
    page.wait_for_selector("#director-show-me")
    page.goto(page.base + f"#/estimates/{job}")
    page.wait_for_timeout(500)
    ask(page)
    page.wait_for_selector(".lx-next button")
    page.locator(".lx-next button").first.click()
    page.wait_for_url(plans)
    pointed(page, "scales-start")
