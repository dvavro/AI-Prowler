"""Lexi from her icon on a phone (2026-12-29, the owner: asked for another app, "I get the Lexi app that opens ... the HR app never opens. Then when I go
back to the phone it goes back to the estimator app with Lexi and an older transcript"). A home-screen app has no tabs: she goes on in the same window,
Back returns, and the conversation there is the newest one. The iPhone here is Chromium that says it is one, started from an icon."""
import pytest
from test_lexi_browser import _open_panel
from test_lexi_one_window import PHONE
from test_lexi_open_tab_browser import POP, say
from test_lexi_own_tab_browser import ready
from test_lexi_side_transcript import _open_widget

ICON = """Object.defineProperty(navigator, 'userAgent', {get: () => '%s'});
if (location.pathname.startsWith('%s')) Object.defineProperty(navigator, 'standalone', {get: () => true});
window.__opened = 0; const real = window.open; window.open = function () { window.__opened++; return real.apply(window, arguments); };"""
OLD = "() => localStorage.setItem('lexi_open_pages', JSON.stringify({x: {app: 'estimator', at: Date.now()}, y: {app: 'crm', at: Date.now()}}))"
TURNS = "s => document.querySelector(s).textContent"


@pytest.fixture(autouse=True)
def _icon(page):
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))


def from_icon(page, app):
    page.context.add_init_script(ICON % (PHONE, app))


def ask_her(page, text):
    page.fill("#textInput", text)
    page.click("#sendBtn")


def test_from_her_icon_to_an_app_to_the_next_app_and_back(page):
    from_icon(page, "/lexi/")                                     # the window an iPhone shows the apps in doesn't say it came from an icon
    _open_panel(page)
    page.evaluate(OLD)                                            # apps swiped away earlier are still in the list
    ask_her(page, "Open the Estimator")
    ready(page, "estimator")
    assert "lexi_one" not in page.url and page.evaluate("() => sessionStorage.getItem('lexi_one_window')") == "1"
    if not page.evaluate(POP):
        page.click("#lexiWidget .lx-bubble")
    say(page, "Go to the CRM")
    ready(page, "crm")
    assert len(page.context.pages) == 1 and page.evaluate("() => window.__opened") == 0 and "lexi_one" not in page.url
    page.go_back()
    ready(page, "estimator")
    page.wait_for_function("() => /Opening CRM/.test(document.querySelector('#lexiWidget .lx-turns').textContent)")     # what was said last is there


def test_from_the_apps_own_icon(page):
    from_icon(page, "/crm/")
    _open_widget(page)
    page.evaluate(OLD)
    say(page, "Go to the estimator app")
    ready(page, "estimator")
    page.wait_for_function(POP)                                   # her popup goes along
    assert len(page.context.pages) == 1


def test_a_browser_tab_on_a_phone_keeps_its_tabs(page):
    page.context.add_init_script("Object.defineProperty(navigator, 'userAgent', {get: () => '%s'})" % PHONE)
    _open_widget(page)
    with page.context.expect_page(timeout=15000) as got:
        say(page, "Go to the estimator app")
    ready(got.value, "estimator")
    assert "/crm/" in page.url


SLEEP = "() => { Object.defineProperty(document, 'visibilityState', {get: () => window.__away ? 'hidden' : 'visible', configurable: true}); window.__away = true; document.dispatchEvent(new Event('visibilitychange')); }"
WAKE = "() => { window.__away = false; document.dispatchEvent(new Event('visibilitychange')); }"


@pytest.mark.parametrize("where", ["widget", "page"])
@pytest.mark.parametrize("how", ["asleep_half_way", "too_much_missed", "nothing_wrong"])
def test_back_on_the_phone_the_newest_conversation_is_there(page, where, how):
    page.context.add_init_script("""(() => { const real = window.fetch; window.fetch = function (u) {
        if (window.__hang && String(u).includes('/lexi-api/events')) { window.__hang = false; window.__hung = true; return new Promise(() => {}); }
        return real.apply(window, arguments); }; })()""")
    box = "#lexiWidget .lx-turns" if where == "widget" else "#transcript"
    if where == "widget":
        _open_widget(page)
        say(page, "What time is it?")
    else:
        _open_panel(page)
        ask_her(page, "What time is it?")
    page.wait_for_function("s => /What time is it/.test(document.querySelector(s).textContent)", arg=box)
    page.wait_for_timeout(1500)
    if how == "asleep_half_way":                                  # the phone froze the page while it was asking: that answer never comes
        page.evaluate("() => { window.__hang = true; }")
        page.wait_for_function("() => window.__hung")
    page.evaluate(SLEEP)
    page.evaluate("""async (many) => {
        const auth = JSON.parse(localStorage.getItem('lexi_auth') || localStorage.getItem('ap_auth') || localStorage.getItem('crm_auth') || '{}');
        const h = {'Content-Type': 'application/json', Authorization: 'Bearer ' + (auth.access_token || auth.token)};
        const post = (p, b) => fetch(p, {method: 'POST', headers: h, body: JSON.stringify(b)}).then(r => r.json());
        const s = await post('/lexi-api/surface', {action: 'register', kind: 'widget', app: 'jobs', client_surface_id: 'elsewhere', visible: true, focused: true});
        for (let i = 0; i < many; i++) await post('/lexi-api/message', {text: 'help ' + i, surface_id: s.surface_id, session_id: s.session_id, client_msg_id: 'm' + i});
        const last = await post('/lexi-api/message', {text: 'open the service desk', surface_id: s.surface_id, session_id: s.session_id, client_msg_id: 'last'});
        if (!last.ok) throw new Error(JSON.stringify(last)); }""", 3)
    if how == "too_much_missed":                                  # the server no longer has the events, only the conversation
        page.route("**/lexi-api/events", lambda r: _no_events(r))
    before = page.evaluate(TURNS, box)
    assert "Opening Service Desk" not in before
    page.evaluate(WAKE)
    page.wait_for_function("s => /Opening Service Desk/.test(document.querySelector(s).textContent)", arg=box, timeout=6000)
    page.wait_for_timeout(2500)
    now = page.evaluate(TURNS, box)
    assert now.count("Opening Service Desk") == 1 and now.count("What time is it?") == 1
    assert len(page.context.pages) == 1                           # shown, not followed: it was asked somewhere else


def _no_events(route):
    got = route.fetch()
    route.fulfill(response=got, json={**got.json(), "events": [], "truncated": False})
