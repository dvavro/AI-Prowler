"""Every app in its own browser tab (2026-12-28, the owner: "a new web page browser tab is created/opened for the estimator app leaving the jobs app
still open ... if a web page of the estimator app is already open ... just jump to that open web page and not create a new second one"), on a PC and
on a phone. Here Windows never helps (open_tab.allowed() is off in a sandbox), as on a phone or another PC."""
import pytest
from test_lexi_browser import _open_panel
from test_lexi_one_window import PHONE
from test_lexi_open_tab_browser import BOX, POP, REAL, say, soon
from test_lexi_side_transcript import _open_widget

from lexi import open_tab

BLOCK = "() => { window.__open = window.open; window.open = () => null; }"
FREE = "() => { window.open = window.__open; }"
MINE = "() => { document.body.insertAdjacentHTML('beforeend', '<input id=mine>'); document.getElementById('mine').value = 'half typed'; }"


@pytest.fixture(autouse=True)
def _icon(page):
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))


@pytest.fixture(params=["pc", "phone"])
def device(request, page):
    if request.param == "phone":
        page.context.add_init_script("Object.defineProperty(navigator, 'userAgent', {get: () => '%s'})" % PHONE)
    return request.param


def opens(page, text, app):
    with page.context.expect_page(timeout=15000) as got:
        say(page, text)
    return ready(got.value, app)


def ready(tab, app):
    tab.wait_for_url(f"**/{app}/**", timeout=15000)
    tab.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    return tab


def test_a_new_tab_and_this_app_stays(page, device):
    _open_widget(page)
    page.evaluate(MINE)
    est = opens(page, "Go to the estimator app", "estimator")
    est.wait_for_function(POP)                                                 # her popup was open here: open there too
    assert "/crm/" in page.url and page.input_value("#mine") == "half typed" and page.evaluate(POP)
    assert len(page.context.pages) == 2 and "lexi_pop" not in est.url


def test_the_open_one_is_gone_back_to_as_it_was_left(page, device):
    _open_widget(page)
    est = opens(page, "Go to the estimator app", "estimator")
    est.evaluate(MINE)
    say(page, "Go to the estimator app")
    page.wait_for_timeout(4000)
    assert len(page.context.pages) == 2 and est.input_value("#mine") == "half typed" and "/crm/" in page.url


def test_and_back_to_the_first_one(page, device):
    _open_widget(page)
    page.evaluate(MINE)
    est = opens(page, "Go to the estimator app", "estimator")
    est.wait_for_function(POP)
    say(est, "Go to the CRM")
    est.wait_for_timeout(4000)
    assert len(page.context.pages) == 2 and page.input_value("#mine") == "half typed" and "/estimator/" in est.url


def test_the_rest_of_the_sentence_is_done_in_the_open_tab(page, device):
    _open_widget(page)
    est = opens(page, "Go to the estimator app", "estimator")
    est.evaluate(MINE)
    say(page, "Go to the estimator and tell me what's pending")
    est.wait_for_function("() => /pending/i.test(document.querySelector('#lexiWidget .lx-turns').textContent)", timeout=15000)
    assert len(page.context.pages) == 2 and est.input_value("#mine") == "half typed" and "/crm/" in page.url


def test_a_third_app_gets_a_third_tab_with_its_own_name_at_the_server(page):
    _open_widget(page)
    est = opens(page, "Go to the estimator app", "estimator")
    est.wait_for_function(POP)
    jobs = opens(est, "Go to the jobs app", "jobs")
    ids = "() => Object.keys(sessionStorage).filter(k => k.startsWith('lexi_surface_'))"
    assert len(page.context.pages) == 3
    assert [t.evaluate(ids) for t in (page, est, jobs)] == [["lexi_surface_crm"], ["lexi_surface_estimator"], ["lexi_surface_jobs"]]


def test_a_closed_tab_is_opened_again(page, device):
    _open_widget(page)
    opens(page, "Go to the estimator app", "estimator").close(run_before_unload=False)
    page.wait_for_timeout(300)
    opens(page, "Go to the estimator app", "estimator")
    assert len(page.context.pages) == 2


def test_one_she_did_not_open_and_cannot_reach_gives_a_page_not_an_empty_one(page):
    _open_widget(page)
    page.evaluate("() => localStorage.setItem('lexi_open_pages', JSON.stringify({x: {app: 'estimator', at: Date.now()}}))")
    opens(page, "Go to the estimator app", "estimator")


def test_blocked_there_is_a_button_and_this_page_stays(page, device):
    _open_widget(page)
    page.evaluate(BLOCK)
    say(page, "Go to the estimator app")
    b = page.locator("#lexiWidget .lx-open-tab button")
    b.wait_for(state="visible", timeout=15000)
    assert b.inner_text() == "Open Estimator" and "/crm/" in page.url and not page.title().startswith("Lexi ")
    page.evaluate(FREE)
    with page.context.expect_page() as got:
        b.click()
    ready(got.value, "estimator")
    assert "/crm/" in page.url and page.locator("#lexiWidget .lx-open-tab").count() == 0


def test_blocked_on_this_pc_ai_prowler_opens_it(page, monkeypatch):
    opened, marks = [], []
    monkeypatch.setattr(open_tab, "allowed", lambda: True)
    monkeypatch.setattr(open_tab, "bring", lambda *a: "")
    monkeypatch.setattr(open_tab, "is_here", lambda mark: marks.append(mark) or 1)
    monkeypatch.setattr(open_tab, "open_new", lambda *a: opened.append(a) or True)
    _open_widget(page)
    page.evaluate(BLOCK)
    say(page, "Go to the estimator app")
    assert soon(page, lambda: opened)
    page.wait_for_timeout(500)
    app, route, port, host = opened[0]
    assert (app, route) == ("estimator", "/estimator/?lexi_pop=1") and page.base.endswith(f"{host}:{port}") and marks[0].startswith("Lexi ")
    assert page.locator("#lexiWidget .lx-open-tab").count() == 0 and not page.title().startswith("Lexi ") and "/crm/" in page.url


def test_from_her_own_page(page, device):
    _open_panel(page)

    def ask():
        page.fill("#textInput", "Open the Estimator")
        page.click("#sendBtn")
    with page.context.expect_page(timeout=15000) as got:
        ask()
    est = ready(got.value, "estimator")
    est.evaluate(MINE)
    assert est.evaluate("() => !!sessionStorage.getItem('lexi_left')")          # the Estimator opens as the person she talks to
    ask()
    page.wait_for_timeout(4000)
    assert len(page.context.pages) == 2 and est.input_value("#mine") == "half typed" and page.url.endswith("/lexi/")


def test_from_her_own_page_blocked(page, device):
    _open_panel(page)
    page.evaluate(BLOCK)
    page.fill("#textInput", "Open the Estimator")
    page.click("#sendBtn")
    b = page.locator(".openTab button")
    b.wait_for(state="visible", timeout=15000)
    page.evaluate(FREE)
    with page.context.expect_page() as got:
        b.click()
    ready(got.value, "estimator")
    assert page.url.endswith("/lexi/")


def test_only_a_page_on_this_pc_is_opened_for(monkeypatch):
    class Nobody:
        def browsers(self):
            return [(7, "Lexi abcdefgh12340000 - Edge")]
    assert open_tab.is_here("Lexi abcdefgh12340000", Nobody()) == 7
    assert open_tab.is_here("Lexi zzzzzzzz12340000", Nobody()) is None and open_tab.is_here("anything", Nobody()) is None
    went = []
    monkeypatch.setattr(open_tab, "allowed", lambda: True)
    monkeypatch.setattr("webbrowser.open", lambda u: went.append(u) or True)
    monkeypatch.setattr("lexi.app_address.base", lambda: "https://mine.example.test")
    open_tab.open_new("estimator", "/estimator/", 8123, "127.0.0.1")
    open_tab.open_new("estimator", "/estimator/", 8123, "evil.example.test")
    assert went == ["http://127.0.0.1:8123/estimator/", "https://mine.example.test/estimator/"]


@REAL
def test_real_tab_comes_to_the_front_without_windows(page, monkeypatch):
    monkeypatch.setattr(open_tab, "TITLES", {a: f"{a} (Lexi E2E fake app)" for a in open_tab.TITLES})
    _open_widget(page)
    est = opens(page, "Go to the estimator app", "estimator")

    def on_top(app):                                                           # the tab that shows in the test browser's window
        return any(open_tab.is_on(x, f"{app} (Lexi E2E fake app)") for _, x in open_tab.Screen().browsers())
    assert soon(page, lambda: on_top("estimator"))
    page.bring_to_front()
    page.click(BOX)
    assert soon(page, lambda: on_top("crm") and not on_top("estimator"))
    say(page, "Go to the estimator app")
    assert soon(page, lambda: on_top("estimator") and not on_top("crm")) and len(page.context.pages) == 2 and "/estimator/" in est.url
