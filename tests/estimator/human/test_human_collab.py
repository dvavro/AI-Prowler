"""§5.3 Collaboration (build step 5): a manager and a staff member on one sheet, and field crew.

* Maria and Ed (a manager and a staff member, two browsers) open A-101 of the Smith plans: Ed's page says Maria is there;
* Maria pins a comment; it shows in Ed's browser on its own within a few seconds; Ed resolves it and it leaves
  Maria's list too;
* on the project page, "What changed since I left?" gives a summary (the app's own, with no AI);
* Pat (field crew) sees the Plans screen, opens the sheet, comments - and sees no price anywhere; asking for
  the price book is refused (403).
"""
import json

import pytest

from human import Walk

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()
PEOPLE = {"maria": "manager", "ed": "staff", "pat": "field"}
# 2026-12-05: their display names differ from their login ids, so the walk shows the name is what's on the screen
NAMES = {"maria": "Maria Lopez", "ed": "Ed Shaw", "pat": "Pat Kim"}


@pytest.fixture
def smith(db, monkeypatch):
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    est = service.create_estimate(db, CTX, "Smith residence")
    ps = store.upload(db, CTX, est["id"], str(FIX / "smith_set_A.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheet = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = 'A-101'", (ps,)).fetchone()["id"]
    return {"estimate_id": est["id"], "sheet_id": sheet}


@pytest.fixture
def people():
    """Jobs-app style tokens for named people (the same mechanism as e2e_helpers.sign_in_as, one token per person)."""
    from e2e_helpers import _TOKEN_MAP, _resolver
    from estimator.api import auth
    for who, role in PEOPLE.items():
        _TOKEN_MAP[f"e2e-{who}-token"] = {"user_id": who, "role": role, "name": NAMES[who], "company_id": CTX.company_id}
    auth.set_app_token_resolver(_resolver)
    yield
    auth.set_app_token_resolver(None)


def _as(pg, who):
    pg.add_init_script("localStorage.setItem('ap_auth', " + json.dumps(json.dumps(
        {"mode": "personal", "token": f"e2e-{who}-token"})) + ")")


@pytest.fixture
def second(browser, page):
    ctx = browser.new_context(viewport={"width": 1400, "height": 950})
    pg = ctx.new_page()
    pg.base = page.base
    yield pg
    ctx.close()


def test_human_manager_staff_and_field_crew(page, second, people, db, smith):
    maria, ed = page, second
    _as(maria, "maria")
    _as(ed, "ed")
    sheet, est = smith["sheet_id"], smith["estimate_id"]
    w = Walk(maria, "collab", "Collaboration", "feature", "presence, comments, since I left, field crew")
    w.goto(f"#/sheets/{sheet}", "#sheet-comments", "Maria opens A-101")
    maria.wait_for_timeout(500)                                   # her heartbeat lands first
    ed.goto(ed.base + f"#/sheets/{sheet}")
    ed.wait_for_selector("#sheet-comments")
    try:
        ed.wait_for_function("() => /Maria Lopez/.test(document.querySelector('#presence-line')?.textContent || '')", timeout=8000)
    except Exception:
        raise AssertionError(("presence", ed.inner_text("#presence-line"), ed.evaluate(
            f"() => api('GET', '/estimates/{est}/presence').then(r => JSON.stringify(r))")))

    # Maria pins a comment; Ed sees it without reloading.
    w.type("#comment-text", "Check the kitchen wall length against the elevation")
    w.click("#comment-add", None, "press Add comment", "Sheet, comments")
    maria.wait_for_function("() => /kitchen wall/.test(document.querySelector('#comment-list').innerText)")
    ed.wait_for_function("() => /kitchen wall/.test(document.querySelector('#comment-list').innerText)", timeout=6000)
    assert "Maria Lopez" in ed.inner_text("#comment-list")                  # her name, not her login id
    # Ed resolves it; it leaves Maria's list too.
    ed.click("#comment-list [data-resolve]")
    ed.wait_for_function("() => !/kitchen wall/.test(document.querySelector('#comment-list').innerText)")
    maria.wait_for_function("() => !/kitchen wall/.test(document.querySelector('#comment-list').innerText)", timeout=6000)

    # What changed since I left? - the app's own summary when no AI is on.
    w.goto(f"#/projects/{est}", "#change-feed", "open the project")
    w.click("#change-feed summary", "#since-i-left", "open 🔔 Changes by the team", "Project")
    w.click("#since-i-left", "#change-summary p", "press What changed since I left?", "Project")
    maria.wait_for_function("() => !/Reading the changes/.test(document.querySelector('#change-summary').innerText)")
    summary = maria.inner_text("#change-summary")
    assert len(summary.strip()) > 20 and "Summary by" in summary, summary
    assert maria.locator("#change-summary .error").count() == 0
    w.reached("worked together")

    # Pat, field crew: the Plans screen, comments only, no prices.
    ed.context.clear_cookies()
    ed.evaluate("() => localStorage.clear()")
    pat = ed
    _as(pat, "pat")
    pat.goto(pat.base + "#/plans")
    pat.reload()
    pat.wait_for_selector("#plan-sets")
    menu = pat.evaluate("() => [...document.querySelectorAll('#nav a[data-screen]')].map(a => a.dataset.screen)")
    assert menu == ["dashboard", "jobs", "projects", "plans", "reviews", "estimates", "help"], menu
    pat.click("#plan-sets tr[data-id]")
    pat.wait_for_selector("#sheets")
    pat.click("#sheets a >> text=A-101")
    pat.wait_for_selector("#sheet-comments")
    pat.fill("#comment-text", "Door swing looks wrong in the hall")
    pat.click("#comment-add")
    pat.wait_for_function("() => /Door swing/.test(document.querySelector('#comment-list').innerText)")
    assert "$" not in pat.inner_text("body")
    status = pat.evaluate("() => api('GET', '/price-book').then(() => 200).catch(e => e.status)")
    assert status == 403, status
    detail = pat.evaluate("id => api('GET', '/estimates/' + id).then(r => JSON.stringify(r))", est)
    assert "unit_cost_cents" not in detail and "cost_cents" not in detail
