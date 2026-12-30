"""Her small window beside the AI-Prowler window (2026-12-25): the page opened with desk=1, in a real browser."""
import json

from helpers import ask, cards_text, open_panel, wait

from lexi import gui_bridge


def _open(page, monkeypatch, tmp_path, tab="settings"):
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "gui_q.json"))
    gui_bridge.report_tab(tab)
    page.set_viewport_size({"width": 470, "height": 820})
    # by another name than 127.0.0.1 she signs in the way every other test does (a company server)
    page.goto(page.base.replace("127.0.0.1", "localhost") + "/lexi/?desk=1&tab=" + tab)
    wait(page, "() => !!surfaceId")


def test_show_me_reaches_the_ai_prowler_window(page, monkeypatch, tmp_path):
    _open(page, monkeypatch, tmp_path)
    assert page.title() == "Lexi for AI-Prowler"                # how the program finds this window again
    ask(page, "What do I do next?", expect="Settings tab")
    wait(page, "() => [...document.querySelectorAll('#transcript .card button')].some(b => b.textContent.includes('Show me'))")
    gui_bridge.claim()
    page.locator("#transcript .card button", has_text="Show me").first.click()
    wait(page, "() => document.querySelector('#transcript').innerText.includes('orange frame')")
    got = gui_bridge.claim()
    assert len(got) == 1 and got[0]["tab"] == "settings" and got[0]["show"] == "@email"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")          # fits the small window


def test_an_app_opens_in_the_ordinary_browser_and_she_stays(page, monkeypatch, tmp_path):
    _open(page, monkeypatch, tmp_path)
    page.evaluate("() => { window.__opened = []; window.open = (u, t) => { window.__opened.push([u, t]); return null; }; }")
    ask(page, "Open the CRM", expect="CRM")
    wait(page, "() => window.__opened.length")
    assert page.evaluate("window.__opened[0]") == ["/crm/?lexi_pop=1", "_blank"] and "/lexi/" in page.url
    link = page.locator("#transcript .card a", has_text="Open now").last
    page.evaluate("document.addEventListener('click', e => e.preventDefault())")
    link.click()
    assert link.get_attribute("target") == "_blank"


def test_the_ordinary_page_has_none_of_this(page, monkeypatch, tmp_path):
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "gui_q.json"))
    open_panel(page)
    page.goto(page.url.split("?")[0] + "?tab=settings")
    wait(page, "() => !!surfaceId")
    ask(page, "What do I do next?", expect="Settings tab")
    assert "Show me" not in cards_text(page) and page.title() != "Lexi for AI-Prowler"
    assert json.loads(page.evaluate("JSON.stringify(LEXI_PLACE)"))["follow"] is False


# ---- on this PC: a one-time code instead of a sign-in, and no internet needed ---------------------------------------------
def _local(page, answers):
    """The way in is the real program's (tests/lexi/test_lexi_local_only_server.py); here a stand-in that swaps the code for the key."""
    asked = []

    def swap(route):
        asked.append(json.loads(route.request.post_data)["code"])
        ok = answers.pop(0)
        route.fulfill(content_type="application/json", body=json.dumps({"ok": bool(ok), "key": ok}))
    page.route("**/lexi-local", swap)
    page.add_init_script("localStorage.removeItem('lexi_auth')")
    return asked


def test_beside_the_window_she_opens_without_a_sign_in(page, monkeypatch, tmp_path):
    from conftest import TOKEN
    asked = _local(page, [TOKEN])
    page.goto(page.base + "/lexi/?desk=1&tab=home#k=abc-123_x")
    wait(page, "() => !!surfaceId")
    assert asked == ["abc-123_x"] and "#" not in page.url                          # used, and gone from the address
    assert page.locator("#loginCard").is_hidden()
    assert page.evaluate("localStorage.getItem('lexi_auth')") is None              # the key stays in this window
    page.reload()                                                                  # F5: still signed in, no second code
    wait(page, "() => !!surfaceId")
    assert len(asked) == 1
    page.evaluate("window.dispatchEvent(new Event('offline'))")                    # the internet is gone: she isn't
    assert "offline" not in (page.text_content("#offlineNote") or "").lower()
    ask(page, "What do I do next?", expect="Home tab")


def test_a_window_that_lost_ai_prowler_says_what_to_do(page):
    _local(page, [None])
    page.goto(page.base + "/lexi/?desk=1&tab=home#k=old")
    wait(page, "() => !document.querySelector('#loginCard').classList.contains('hidden')")
    assert "click Lexi in the AI-Prowler window again" in page.inner_text("#loginCard")
    assert page.locator("#loginToken").is_hidden() and page.locator("#loginBtn").is_hidden()
