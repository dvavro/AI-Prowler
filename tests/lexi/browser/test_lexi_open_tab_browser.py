"""An app that is open already is gone back to (2026-12-27). The Windows part has a stand-in here, except in the last two tests: those move real tabs of
a throwaway Chromium on the screen (LEXI_BROWSER_HUMAN=1), with names no real page of the owner's has."""
import os
import sys

import pytest
from helpers import wait
from test_lexi_side_transcript import _open_widget
from test_lexi_window_page_browser import ROOT, _signed_in

from lexi import open_tab

BOX, POP = ROOT + ".lx-bar textarea", "() => !!document.querySelector('#lexiWidget .lx-panel').getClientRects().length"
CATCH = "() => { window.__opened = []; window.open = (u, t) => { window.__opened.push(u); return window; }; }"
REAL = pytest.mark.skipif(os.environ.get("LEXI_BROWSER_HUMAN") != "1" or sys.platform != "win32", reason="moves real tabs: LEXI_BROWSER_HUMAN=1")


@pytest.fixture
def pc(monkeypatch):
    """What Windows would do: `is_open` apps come to the front."""
    class PC:
        is_open, asked, says = set(), [], None

        def bring(self, app, mark, beside):
            self.asked.append((app, mark, beside))
            return self.says or ("front" if app in self.is_open else "")
    p = PC()
    p.asked, p.is_open = [], set()
    monkeypatch.setattr(open_tab, "bring", p.bring)
    monkeypatch.setattr(open_tab, "open_new", lambda *a: p.asked.append(("new",) + a) or True)
    return p


def say(page, text):
    page.fill(BOX, text)
    page.press(BOX, "Enter")


def wait_asked(page, pc, n=1):
    for _ in range(80):
        if len(pc.asked) >= n:
            return
        page.wait_for_timeout(100)
    pytest.fail("not looked for")


@pytest.fixture(autouse=True)
def _icon(page):
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))          # asked for only on the screen


def app_page(page, app):
    t = page.context.new_page()
    t.goto(page.base + f"/{app}/")
    t.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    t.evaluate("() => { document.body.insertAdjacentHTML('beforeend', '<input id=mine>'); document.getElementById('mine').value = 'half typed'; }")
    return t


def test_from_the_window_back_to_the_open_estimator(page, monkeypatch, tmp_path, pc):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate(CATCH)
    est = page.context.new_page()
    est.add_init_script("localStorage.setItem('lexi_auth', JSON.stringify({token: 'test-token', name: 'Owner', role: 'owner', mode: 'personal'}))")
    est.goto(page.base + "/estimator/")
    est.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    est.evaluate("() => { window.__same = 1; }")
    pc.is_open.add("estimator")
    say(page, "Go to the estimator app")
    wait_asked(page, pc)
    page.wait_for_timeout(2500)
    est.wait_for_function(POP)                                                # her popup was open in the window: open here too
    assert pc.asked == [("estimator", "", True)] and page.evaluate("() => window.__opened") == [] and len(page.context.pages) == 2
    assert est.evaluate("() => window.__same") == 1                          # the page as it was left, not loaded again


def test_from_the_window_a_new_one_when_none_is_open(page, monkeypatch, tmp_path, pc):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate(CATCH)
    say(page, "Go to the estimator app")
    wait(page, "() => window.__opened.length")
    page.wait_for_timeout(500)
    assert page.evaluate("() => window.__opened") == ["/estimator/?lexi_pop=1"]


def test_blocked_by_the_browser_ai_prowler_opens_it(page, monkeypatch, tmp_path, pc):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate("() => { window.open = () => null; }")
    say(page, "Go to the estimator app")
    for _ in range(50):
        if len(pc.asked) == 2:
            break
        page.wait_for_timeout(100)
    assert pc.asked[1][:3] == ("new", "estimator", "/estimator/?lexi_pop=1")


def test_from_app_to_app_both_pages_stay_as_they_are(page, pc):
    _open_widget(page)                                                        # the CRM
    est = app_page(page, "estimator")
    pc.is_open.add("estimator")
    say(page, "Go to the estimator app")
    wait_asked(page, pc)
    page.wait_for_timeout(2500)
    est.wait_for_function(POP)
    assert est.input_value("#mine") == "half typed" and "/crm/" in page.url and len(page.context.pages) == 2
    app, mark, beside = pc.asked[0]
    assert app == "estimator" and mark.startswith("Lexi ") and not beside
    wait(page, "() => document.title.indexOf('Lexi ') !== 0")                 # its own title again


def test_the_rest_of_the_sentence_is_done_there(page, pc):
    _open_widget(page)
    est = app_page(page, "estimator")
    pc.is_open.add("estimator")
    say(page, "Go to the estimator and tell me what's pending")
    est.wait_for_function("() => /pending/i.test(document.querySelector('#lexiWidget .lx-turns').textContent)", timeout=15000)
    assert "/crm/" in page.url and est.input_value("#mine") == "half typed"


def in_a_new_tab(page):
    with page.context.expect_page(timeout=15000) as got:
        say(page, "Go to the estimator app")
    got.value.wait_for_url("**/estimator/**")
    assert "/crm/" in page.url


def test_not_open_anywhere_it_gets_a_new_tab_and_nothing_is_asked(page, pc):
    _open_widget(page)
    in_a_new_tab(page)
    assert pc.asked == []


def test_a_closed_page_is_forgotten(page, pc):
    _open_widget(page)
    app_page(page, "estimator").close(run_before_unload=False)
    page.wait_for_timeout(300)
    in_a_new_tab(page)
    assert pc.asked == []


def test_at_another_pc_it_gets_a_new_tab_and_is_not_tried_again(page, pc):
    _open_widget(page)
    app_page(page, "estimator")
    pc.says = "elsewhere"
    in_a_new_tab(page)
    say(page, "Go to the estimator app")
    page.wait_for_timeout(3000)
    assert len(page.context.pages) == 3                                       # the one opened from here is gone back to
    assert len(pc.asked) == 1 and page.evaluate("() => sessionStorage.getItem('lexi_other_pc')") == "1"


# ---- real tabs ----
@pytest.fixture
def real(monkeypatch):
    monkeypatch.setattr(open_tab, "allowed", lambda: True)
    monkeypatch.setattr(open_tab, "TITLES", {a: f"{a} (Lexi E2E fake app)" for a in open_tab.TITLES})
    monkeypatch.setattr(open_tab, "open_new", lambda *a: False)


def in_front(name):
    """Over every other window (but those that are always on top)."""
    w, seen = open_tab.Screen().w, []

    def look(h, _):
        r = w.box(h)
        if w.u.IsWindowVisible(h) and not w.u.IsIconic(h) and not w.on_top(h) and w.title(h) and r[2] - r[0] > 200:
            seen.append(w.title(h))
        return True
    w.u.EnumWindows(w.proc(look), 0)
    return bool(seen) and open_tab.is_on(seen[0], name)


def soon(page, ok):
    for _ in range(80):
        if ok():
            return True
        page.wait_for_timeout(100)
    return False


@REAL
def test_real_tabs_from_app_to_app(page, real, monkeypatch):
    got, bring = [], open_tab.bring
    monkeypatch.setattr(open_tab, "bring", lambda *a: got.append(bring(*a)) or got[-1])
    _open_widget(page)
    est = app_page(page, "estimator")
    app_page(page, "jobs")
    page.bring_to_front()
    say(page, "Go to the estimator app")
    assert soon(page, lambda: in_front("estimator (Lexi E2E fake app)")), (got, page.url, [t for _, t in open_tab.Screen().browsers() if "Lexi" in t])
    est.wait_for_function(POP)
    assert est.input_value("#mine") == "half typed" and "/crm/" in page.url and len(page.context.pages) == 3


@REAL
def test_real_tabs_from_the_window_also_minimized(page, monkeypatch, tmp_path, real):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate(CATCH)
    for a in ("estimator", "jobs"):
        t = page.context.new_page()
        t.goto(page.base + f"/{a}/")
    s = open_tab.Screen()
    assert soon(page, lambda: [h for h, t in s.browsers() if open_tab.is_on(t, "jobs (Lexi E2E fake app)")])
    h = [h for h, t in s.browsers() if open_tab.is_on(t, "jobs (Lexi E2E fake app)")][0]
    s.w.u.ShowWindow(h, 6)
    say(page, "Go to the estimator app")
    assert soon(page, lambda: in_front("estimator (Lexi E2E fake app)") and not s.w.u.IsIconic(h))
    assert page.evaluate("() => window.__opened") == []
