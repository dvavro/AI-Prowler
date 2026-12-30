"""The Estimator's sign-in away from the PC (2026-12-24, David: opened from Lexi on a personal AI-Prowler "it asked for your username and
password ... because there's only one user it just goes directly to asking for your password"). Personal: the password only. Server: the
name and the password. Signed in to Lexi, the Jobs app or the CRM: not asked again."""
import json
import os
from pathlib import Path

import pytest

from estimator.api import auth

OWNER = {"user_id": "owner", "role": "owner", "name": "Dana"}


@pytest.fixture
def away(page, monkeypatch):
    """The page as a phone sees it, through Remote Access: never "the same PC"."""
    page.set_extra_http_headers({"cf-connecting-ip": "203.0.113.9"})
    monkeypatch.setattr(auth, "_owner_password", lambda: "the-owner-password")
    yield page
    auth.set_app_token_resolver(None)
    auth.set_verifier(None)
    page.problems[:] = [p for p in page.problems if "401" not in p]            # "sign in first" is what these pages are about


def _signed_in(page, app, **s):
    page.add_init_script(f"localStorage.setItem({json.dumps(app)}, {json.dumps(json.dumps(s))})")


def _open(page):
    page.goto(page.base)


def test_personal_asks_only_for_the_password(away):
    _open(away)
    away.wait_for_selector("#login-pass", state="visible")
    assert not away.is_visible("#login-user") and "your personal AI-Prowler" in away.inner_text("#login") and "Bearer Token" in away.inner_text("#login")
    away.fill("#login-pass", "wrong")
    away.click("#login-btn")
    away.wait_for_function("() => document.querySelector('#login-error').textContent.includes('password is wrong')")
    assert "user name" not in away.inner_text("#login").lower() and not away.is_visible("#login-user")
    away.fill("#login-pass", "the-owner-password")
    away.click("#login-btn")
    away.wait_for_selector("#app", state="visible")
    away.click("#logout")
    away.wait_for_selector("#login-pass", state="visible")
    assert not away.is_visible("#login-user")


def test_server_asks_who_you_are(away, monkeypatch):
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_verifier(lambda u, p: {**OWNER, "user_id": "maria", "name": "Maria"} if (u, p) == ("Maria", "her-token") else None)
    _open(away)
    away.wait_for_selector("#login-user", state="visible")
    assert "company's AI-Prowler Server" in away.inner_text("#login")
    away.fill("#login-user", "Maria")
    away.fill("#login-pass", "her-token")
    away.click("#login-btn")
    away.wait_for_selector("#app", state="visible")


@pytest.mark.parametrize("mode", ["personal", "server"])
def test_signed_in_to_lexi_is_enough(away, monkeypatch, mode):
    monkeypatch.setenv("ESTIMATOR_MODE", mode)
    auth.set_app_token_resolver(lambda t: OWNER if t == "lexi-token" else None)
    _signed_in(away, "lexi_auth", token="lexi-token", name="Dana", role="owner")
    _open(away)
    away.wait_for_selector("#app", state="visible")
    assert not away.is_visible("#login")


def test_an_old_jobs_sign_in_doesnt_hide_a_good_one(away):
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _signed_in(away, "ap_auth", mode="personal", token="expired")
    _signed_in(away, "lexi_auth", mode="personal", token="also-expired")
    _signed_in(away, "crm_auth", mode="personal", token="good")
    _open(away)
    away.wait_for_selector("#app", state="visible")


def test_none_that_works_asks_once(away):
    auth.set_app_token_resolver(lambda t: None)
    _signed_in(away, "ap_auth", mode="personal", token="expired")
    _signed_in(away, "lexi_auth", token="also-expired")
    _open(away)
    away.wait_for_selector("#login-pass", state="visible")
    away.fill("#login-pass", "the-owner-password")
    away.click("#login-btn")
    away.wait_for_selector("#app", state="visible")


@pytest.mark.parametrize("from_lexi,who", [(False, "Cris"), (True, "Dana")])
def test_a_shared_phone_opens_as_the_right_person(away, monkeypatch, from_lexi, who):
    """Server: Cris is signed in to Jobs, Dana to Lexi. Opened from Lexi it's Dana's; otherwise Cris's."""
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_app_token_resolver(lambda t: {"cris-t": {"user_id": "cris", "role": "staff", "name": "Cris"}, "dana-t": OWNER}.get(t))
    _signed_in(away, "ap_auth", mode="server", access_token="cris-t", userName="Cris")
    _signed_in(away, "lexi_auth", mode="server", token="dana-t", name="Dana")
    if from_lexi:
        away.add_init_script("sessionStorage.setItem('lexi_left', String(Date.now()))")
    _open(away)
    away.wait_for_selector("#app", state="visible")
    assert away.evaluate("() => estimatorWho().name") == who


def _sign_in_elsewhere(page, value):
    page.evaluate("t => { localStorage.setItem('lexi_auth', JSON.stringify({token: t, name: 'Owner', role: 'owner', mode: 'personal'})); }", value)
    page.evaluate("() => { window.dispatchEvent(new Event('focus')); }")


def test_a_sign_in_screen_left_open_goes_away_after_signing_in_to_lexi(away):
    """David, 2026-12-26: closed Lexi and found the Estimator's sign-in screen under her."""
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _open(away)
    away.wait_for_selector("#login-pass", state="visible")
    away.fill("#login-pass", "half")
    _sign_in_elsewhere(away, "good")
    away.wait_for_timeout(500)
    assert away.input_value("#login-pass") == "half"                            # never while someone is typing
    away.fill("#login-pass", "")
    _sign_in_elsewhere(away, "good")
    away.wait_for_selector("#app", state="visible")


def test_a_sign_in_that_doesnt_work_is_tried_once(away):
    auth.set_app_token_resolver(lambda t: None)
    _open(away)
    away.wait_for_selector("#login-pass", state="visible")
    loads = []
    away.on("load", lambda _: loads.append(1))
    for _ in range(3):
        _sign_in_elsewhere(away, "bad")
        away.wait_for_timeout(800)
    assert len(loads) == 1 and away.is_visible("#login-pass")


def test_signed_out_here_stays_signed_out(away):
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _open(away)
    away.wait_for_selector("#login-pass", state="visible")
    away.fill("#login-pass", "the-owner-password")
    away.click("#login-btn")
    away.wait_for_selector("#app", state="visible")
    away.evaluate("() => localStorage.setItem('lexi_auth', JSON.stringify({token: 'good', name: 'Owner', role: 'owner', mode: 'personal'}))")
    away.click("#logout")
    away.wait_for_selector("#login-pass", state="visible")
    away.evaluate("() => { window.dispatchEvent(new Event('focus')); }")
    away.wait_for_timeout(800)
    assert away.is_visible("#login-pass")


WIDGET = Path(__file__).resolve().parents[3] / "lexi" / "web" / "widget.js"


def _lexi(page, good, drops=0):
    """The real floating Lexi with a stand-in for her server, which knows only the sign-ins in good. Returns who asked, in turn."""
    asked, left = [], [drops]
    page.route("**/lexi/widget.js*", lambda r: r.fulfill(content_type="text/javascript", body=WIDGET.read_text(encoding="utf-8")))

    def api(route):
        tok = (route.request.headers.get("authorization") or "")[7:]
        asked.append(tok)
        if left[0]:
            left[0] -= 1
            return route.abort()
        body = {"ok": True, "surface_id": "s1", "session_id": "x", "events": [], "settings": {"enabled": True, "mode": "printed"},
                "snapshot": {"can_speak": False, "turns": []}} if tok in good else {"ok": False, "error": "unauthorized"}
        route.fulfill(content_type="application/json", body=json.dumps(body))
    page.route("**/lexi-api/**", api)
    page.route("**/lexi-login", lambda r: r.fulfill(content_type="application/json", body=json.dumps(
        {"ok": True, "access_token": "lexi-for-" + r.request.post_data_json["name"], "name": r.request.post_data_json["name"]})))
    page.route("**/lexi-logout", lambda r: (asked.append("out:" + r.request.headers["authorization"][7:]), r.fulfill(content_type="application/json", body="{}"))[1])
    return asked


def _sign_in(page, who, password):
    page.wait_for_selector("#login-pass", state="visible")
    if who:
        page.fill("#login-user", who)
    page.fill("#login-pass", password)
    page.click("#login-btn")
    page.wait_for_selector("#app", state="visible")


def test_lexi_is_there_after_the_estimators_own_sign_in(away):
    """2026-12-29, the owner, from the icon on his phone: nothing but the Estimator was ever signed in there."""
    asked = _lexi(away, {"the-owner-password"})
    _open(away)
    away.wait_for_timeout(1500)
    assert away.locator("#lexiWidget").count() == 0 and not asked                # nobody signed in: she isn't there
    _sign_in(away, "", "the-owner-password")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    away.reload()                                                                # opened again from the icon, still signed in
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    away.click("#logout")
    away.wait_for_selector("#lexiWidget", state="hidden")
    assert away.evaluate("() => localStorage.getItem('estimator_lexi')") is None


def test_lexi_on_a_server_is_the_person_who_signed_in(away, monkeypatch):
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_verifier(lambda u, p: {**OWNER, "user_id": u.lower(), "name": u} if p == u + "-token" else None)
    asked = _lexi(away, {"lexi-for-Maria", "lexi-for-Cris"})
    _open(away)
    _sign_in(away, "Maria", "Maria-token")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    assert set(asked) == {"lexi-for-Maria"} and "Maria-token" not in away.evaluate("() => JSON.stringify(localStorage)")   # her password isn't kept
    away.click("#logout")
    away.wait_for_function("() => !localStorage.getItem('estimator_lexi')")
    away.wait_for_selector("#lexiWidget", state="hidden", timeout=1500)          # not Maria's Lexi over the next one's sign-in
    _sign_in(away, "Cris", "Cris-token")
    away.wait_for_function("() => (localStorage.getItem('estimator_lexi') || '').includes('lexi-for-Cris')")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    away.wait_for_timeout(500)                                                   # and then only Cris's
    assert "out:lexi-for-Maria" in asked and asked[-1] == "lexi-for-Cris"


def test_lexi_comes_when_the_connection_was_late(away):
    asked = _lexi(away, {"the-owner-password"}, drops=1)
    _open(away)
    _sign_in(away, "", "the-owner-password")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    assert len(asked) >= 2
    away.problems[:] = [p for p in away.problems if "ERR_FAILED" not in p]


def test_someone_elses_sign_in_is_never_used_instead(away, monkeypatch):
    """Cris's Jobs sign-in ran out: ask who it is, don't open as the owner who used Lexi here before."""
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_app_token_resolver(lambda t: OWNER if t == "dana-t" else None)
    _signed_in(away, "ap_auth", mode="server", access_token="ran-out", userName="Cris")
    _signed_in(away, "lexi_auth", mode="server", token="dana-t", name="Dana")
    _open(away)
    away.wait_for_selector("#login-user", state="visible")
    assert away.evaluate("() => estimatorWho()") is None


# ---- 2026-12-29, the owner on his phone, from Lexi: "I don't see log out in the right top corner and so I have just been swiping the app up" ----
@pytest.mark.parametrize("app", ["lexi_auth", "ap_auth", "crm_auth"])
@pytest.mark.parametrize("wide", [True, False])
def test_sign_out_is_there_with_another_apps_sign_in_and_holds(away, monkeypatch, app, wide):
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_app_token_resolver(lambda t: OWNER if t in ("good", "newer") else None)
    if not wide:
        away.set_viewport_size({"width": 390, "height": 844})
    _open(away)
    put = "([k, t]) => localStorage.setItem(k, JSON.stringify({mode: 'server', token: t, access_token: t, name: 'Dana', userName: 'Dana'}))"
    away.evaluate(put, [app, "good"])
    away.reload()
    away.wait_for_selector("#app", state="visible")
    out = away.locator("#logout")
    box = out.bounding_box()
    assert out.is_visible() and box["x"] + box["width"] <= (1000000 if wide else 390)
    out.click()
    away.wait_for_selector("#login-pass", state="visible")
    away.reload()                                                                # swiped away and opened again
    away.wait_for_selector("#login-pass", state="visible")
    assert away.evaluate("k => localStorage.getItem(k)", app) and "good" not in away.evaluate("() => localStorage.getItem('estimator_signed_out')")
    away.evaluate(put, [app, "newer"])                                           # signed in to that app again since
    away.reload()
    away.wait_for_selector("#app", state="visible")


def test_after_signing_out_lexi_can_open_it_again(away):
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _signed_in(away, "lexi_auth", mode="personal", token="good", name="Owner")
    _open(away)
    away.wait_for_selector("#app", state="visible")
    away.click("#logout")
    away.wait_for_selector("#login-pass", state="visible")
    away.evaluate("() => sessionStorage.setItem('lexi_left', String(Date.now()))")
    away.reload()
    away.wait_for_selector("#app", state="visible")


def test_inside_the_jobs_app_there_is_no_second_sign_out(away):
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _signed_in(away, "ap_auth", mode="personal", token="good")
    away.goto(away.base + "?embed=1")
    away.wait_for_selector("#app", state="visible")
    assert not away.is_visible("#logout")


@pytest.mark.parametrize("width", [360, 390, 430, 1280])
def test_lexi_does_not_cover_sign_out(away, width):
    """She starts at the upper right too: the button must still be there to tap."""
    away.set_viewport_size({"width": width, "height": 800})
    auth.set_app_token_resolver(lambda t: OWNER if t == "good" else None)
    _lexi(away, {"good"})
    _signed_in(away, "lexi_auth", mode="personal", token="good", name="Owner")
    _open(away)
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    away.wait_for_timeout(800)
    if os.environ.get("EST_SHOT"):
        away.screenshot(path=os.path.join(os.environ["EST_SHOT"], f"signout_{width}.png"))
    assert away.evaluate("() => { const r = document.querySelector('#logout').getBoundingClientRect(); return [0.1, 0.5, 0.9].every(f => document.elementFromPoint(r.left + r.width * f, r.top + r.height / 2).id === 'logout'); }")
    away.click("#logout")
    away.wait_for_selector("#login-pass", state="visible")


# ---- 2026-12-29, the owner on the server, from Lexi's app: "it goes to the estimator app but lexi flashes for a sec but does not stay on the top" ----
SEEN = """(() => { window.__seen = []; let last = ''; setInterval(() => { const e = document.querySelector('#lexiWidget'), c = e && getComputedStyle(e);
  const now = e && c.display !== 'none' && c.visibility !== 'hidden' ? 'here' : 'away'; if (now !== last) { __seen.push(now); last = now; } }, 10); })()"""
HERS = "t => localStorage.setItem('estimator_lexi', JSON.stringify({name: 'Dana', mode: 'server', token: t}))"


def _server(away, monkeypatch, good, resolves=()):
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    auth.set_verifier(lambda u, p: {**OWNER, "name": u} if p == u + "-token" else None)
    auth.set_app_token_resolver(lambda t: OWNER if t in resolves else None)
    away.add_init_script(SEEN)
    return _lexi(away, good)


def _own_and_an_old_one_for_her(away):
    """Signed in to the Estimator itself; what it keeps for Lexi was forgotten since."""
    _open(away)
    _sign_in(away, "Dana", "Dana-token")
    away.wait_for_function("() => localStorage.getItem('estimator_lexi')")
    away.evaluate(HERS, "forgotten")


@pytest.mark.parametrize("key,auth_", [("lexi_auth", {"token": "good", "name": "Dana", "role": "owner"}), ("lexi_auth", {"mode": "server", "token": "good", "name": "dana "}),
                                       ("ap_auth", {"mode": "server", "access_token": "good", "userName": "Dana"})])
def test_lexi_goes_on_with_the_same_persons_other_sign_in(away, monkeypatch, key, auth_):
    good = {"lexi-for-Dana"}
    asked = _server(away, monkeypatch, good)
    _own_and_an_old_one_for_her(away)
    good.clear(); good.add("good")
    away.evaluate("([k, v]) => localStorage.setItem(k, JSON.stringify(v))", [key, auth_])
    away.reload()
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=4000)
    away.wait_for_timeout(7000)
    assert away.evaluate("() => __seen") == ["away", "here"] and asked[-1] == "good"


def test_never_with_someone_elses(away, monkeypatch):
    good = {"lexi-for-Dana"}
    asked = _server(away, monkeypatch, good)
    _own_and_an_old_one_for_her(away)
    good.clear(); good.add("cris-t")
    away.evaluate("() => { localStorage.setItem('lexi_auth', JSON.stringify({token: 'cris-t', name: 'Cris'})); localStorage.setItem('ap_auth', JSON.stringify({mode: 'server', access_token: 'cris-t', userName: 'Cris'})); }")
    away.reload()
    away.wait_for_selector("#app", state="visible")
    away.wait_for_timeout(5000)
    assert "cris-t" not in asked and away.evaluate("() => __seen") == ["away"]                 # and no flash either


def test_forgotten_while_she_is_there_she_stays_open(away, monkeypatch):
    """AI-Prowler started again: her sign-in is forgotten while she is on screen, with her popup open."""
    good = {"lexi-for-Dana"}
    _server(away, monkeypatch, good)
    _open(away)
    _sign_in(away, "Dana", "Dana-token")
    away.click("#lexiWidget .lx-bubble")
    away.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    away.evaluate("() => { __seen.length = 0; localStorage.setItem('lexi_auth', JSON.stringify({token: 'newer', name: 'Dana'})); }")
    good.clear(); good.add("newer")
    away.wait_for_function("() => new Promise(r => setTimeout(() => r(true), 9000))")
    assert away.evaluate("() => __seen") == [] and away.is_visible("#lexiWidget .lx-panel")


def test_the_connection_drops_as_she_changes_over(away, monkeypatch):
    """One try used to be all: a dropped connection just then and she was gone until the page was opened again."""
    down = [0]
    asked = _server(away, monkeypatch, {"lexi-for-Maria", "lexi-for-Dana"})
    _open(away)
    _sign_in(away, "Maria", "Maria-token")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    away.click("#logout")
    away.wait_for_selector("#lexiWidget", state="hidden")

    def flaky(route):
        if route.request.headers.get("authorization", "").endswith("lexi-for-Dana") and down[0] < 2:
            down[0] += 1
            return route.abort()
        return route.fallback()
    away.route("**/lexi-api/surface", flaky)
    _sign_in(away, "Dana", "Dana-token")
    away.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=15000)
    assert down[0] == 2 and asked[-1] == "lexi-for-Dana"
    away.problems[:] = [p for p in away.problems if "ERR_FAILED" not in p]
