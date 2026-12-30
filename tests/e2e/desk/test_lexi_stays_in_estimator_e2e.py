"""From Lexi's own app to the Estimator, on a company server (2026-12-29, the owner: "it goes to the estimator app but lexi flashes for a sec but does not
stay on the top"). In the real running app, signed in the way people do it, with what may be lying about on a phone: an old sign-in of the Jobs app,
the Estimator's own sign-in, or both."""
import json

import pytest

from conftest import TOKEN_OF
from test_enter_signs_in_e2e import IPHONE
from test_lexi_every_page_e2e import _tokens, team  # noqa: F401

pytestmark = pytest.mark.e2e
WATCH = """(() => { if (location.pathname.startsWith('/lexi/')) { if (window.__icon) Object.defineProperty(navigator, 'standalone', {get: () => true}); return; }
  window.__seen = []; let last = ''; const t0 = Date.now(), on = e => !!e && getComputedStyle(e).display !== 'none' && e.getClientRects().length > 0;
  setInterval(() => { const now = (on(document.querySelector('#lexiWidget .lx-bubble')) ? 'lexi' : 'none') + (on(document.querySelector('#lexiWidget .lx-panel')) ? '+popup' : '');
    if (getComputedStyle(document.querySelector('#lexiWidget') || document.body).visibility === 'hidden') return;
    if (now !== last) { __seen.push([Date.now() - t0, now]); last = now; } }, 30); })()"""
OLD = {"mode": "server", "token": "gone", "access_token": "gone-long-ago", "userName": "Olive Owner", "userRole": "owner"}


def signed_in_to_lexi(browser, team, kind):
    ctx = browser.new_context(user_agent=IPHONE, has_touch=True, viewport={"width": 390, "height": 844}) if kind != "pc" else browser.new_context()
    ctx.add_init_script(f"window.__icon = {json.dumps(kind == 'icon')};" + WATCH)
    page = ctx.new_page()
    page.goto(f"{team.base}/lexi/")
    page.fill("#loginName", "Olive Owner")
    page.fill("#loginToken", TOKEN_OF["Olive Owner"])
    page.press("#loginToken", "Enter")
    page.wait_for_selector("#textInput", state="visible", timeout=30000)
    if page.locator("#modeCard").is_visible():
        page.click("#modeCard button >> text=Printed")
    return ctx, page


def own_sign_in(page, team):
    """Signed in to the Estimator itself: its own cookie."""
    r = page.request.post(f"{team.base}/estimator/api/auth/login", data={"username": "Olive Owner", "password": TOKEN_OF["Olive Owner"]}, headers={"X-Estimator-Request": "1"})
    assert r.ok, r.text()


def to_the_estimator(ctx, page):
    before = len(ctx.pages)
    page.wait_for_timeout(800)
    page.fill("#textInput", "open the estimator app")
    page.press("#textInput", "Enter")
    for _ in range(80):
        page.wait_for_timeout(150)
        est = next((p for p in ctx.pages if "/estimator/" in p.url), None)
        if est:
            break
    assert est, [p.url for p in ctx.pages]
    est.wait_for_selector("#app", state="visible", timeout=20000)
    est.wait_for_timeout(9000)                                             # longer than her own looks at who is signed in
    return est, len(ctx.pages) - before


def stays(est):
    seen = est.evaluate("() => __seen")
    shown = [s for s in seen if s[1].startswith("lexi")]
    assert shown and seen[-1][1].startswith("lexi"), seen
    assert "none" not in [s[1] for s in seen[seen.index(shown[0]):]], seen              # once there, she stays there
    assert est.evaluate("() => { const r = document.querySelector('#lexiWidget .lx-bubble').getBoundingClientRect(); "
                        "const e = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return !!e.closest('#lexiWidget'); }")          # nothing over her
    return seen


@pytest.mark.parametrize("kind", ["icon", "phone", "pc"])
@pytest.mark.parametrize("lying_about", ["nothing", "old_jobs", "own", "own_and_old_jobs"])
def test_she_comes_along_and_stays(team, browser, kind, lying_about):      # noqa: F811
    ctx, page = signed_in_to_lexi(browser, team, kind)
    try:
        if "old_jobs" in lying_about:
            page.evaluate("s => { localStorage.setItem('ap_auth', s); localStorage.setItem('crm_auth', s); }", json.dumps(OLD))
        if "own" in lying_about:
            own_sign_in(page, team)
        est, _new = to_the_estimator(ctx, page)
        print(kind, lying_about, stays(est))
    finally:
        ctx.close()


@pytest.mark.parametrize("lying_about", ["old_jobs", "own_and_old_jobs"])
def test_also_when_the_phone_doesnt_tell_that_she_came_from_lexi(team, browser, lying_about):      # noqa: F811
    """An iPhone's window over a home-screen app doesn't share what a tab keeps, so the Estimator tries the Jobs sign-in first."""
    ctx, page = signed_in_to_lexi(browser, team, "phone")
    try:
        page.evaluate("s => { localStorage.setItem('ap_auth', s); localStorage.setItem('crm_auth', s); }", json.dumps(OLD))
        if "own" in lying_about:
            own_sign_in(page, team)
        est = ctx.new_page()
        est.goto(f"{team.base}/estimator/?lexi_one=1")
        est.wait_for_selector("#app", state="visible", timeout=20000)
        est.wait_for_timeout(9000)
        print(lying_about, stays(est))
    finally:
        ctx.close()


# ---- the HR employee app (the owner, a little later: "I also saw the same thing when I went to the HR app. It seems to be not consistently landing on top") ----
def _hr(browser, team, session_id, kept):
    ctx, page = signed_in_to_lexi(browser, team, "icon")
    page.evaluate("([id, kept]) => { localStorage.setItem('hr_portal_session', JSON.stringify({name: 'x', session: {employee_id: 'EMP-1', name: 'x', email: 'aiprowler:' + id, sig: 's'}}));"
                  " if (kept) localStorage.setItem('hr_portal_lexi', kept); }", [session_id, kept])
    page.goto(f"{team.base}/hr_portal/?lexi_one=1")
    page.wait_for_timeout(9000)
    return ctx, page


def _user_id(name):
    return name.lower().replace(" ", "-")                                  # as the server makes it from the name


@pytest.mark.parametrize("kept", ["forgotten-since-the-restart", ""])
def test_the_hr_app_after_ai_prowler_was_started_again(team, browser, kept):      # noqa: F811
    """The HR app stays signed in over a restart, what it kept for Lexi doesn't: she came up and was gone."""
    ctx, page = _hr(browser, team, _user_id("Olive Owner"), kept)
    try:
        seen = page.evaluate("() => __seen")
        assert seen[-1][1].startswith("lexi") and [s[1] for s in seen].count("none") <= 1, seen
    finally:
        ctx.close()


def test_the_hr_app_of_someone_else_never_gets_this_lexi(team, browser):      # noqa: F811
    ctx, page = _hr(browser, team, _user_id("Cris Crew"), "forgotten-since-the-restart")
    try:
        assert not [s for s in page.evaluate("() => __seen") if s[1].startswith("lexi")]
    finally:
        ctx.close()
