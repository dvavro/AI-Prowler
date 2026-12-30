"""2026-12-26: beside the AI-Prowler window, an app opens at the address the Small Business tab shows (both of her pages)."""
import pytest
from helpers import ask, wait
from test_lexi_beside_window_browser import _open as _open_full
from test_lexi_window_page_browser import ROOT, _signed_in

CATCH = "() => { window.__opened = []; window.open = (u, t) => { window.__opened.push([u, t]); return null; }; }"


@pytest.fixture
def address(monkeypatch):
    from lexi import app_address
    now = ["https://shop.example.com"]
    monkeypatch.setattr(app_address, "base", lambda: now[0])
    return now


def test_her_window_opens_the_shared_address(page, monkeypatch, tmp_path, address):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate(CATCH)
    page.fill(ROOT + "textarea", "Open the service desk")
    page.press(ROOT + "textarea", "Enter")
    wait(page, "() => window.__opened.length")
    assert page.evaluate("() => window.__opened[0]") == ["https://shop.example.com/desk/?lexi_pop=1", "_blank"]      # with her popup as it is here
    page.locator(ROOT + "a", has_text="Open now").last.click()
    assert page.evaluate("() => window.__opened.pop()") == ["https://shop.example.com/desk/?lexi_pop=1", "_blank"]
    page.click(ROOT + ".lx-menu")                                     # her own page stays on this PC: no second sign-in
    page.locator(ROOT + "a", has_text="Open full Lexi").click()
    assert page.evaluate("() => window.__opened.pop()") == ["/lexi/?desk=1&tab=settings", "_blank"]


def test_her_full_page_opens_the_shared_address(page, monkeypatch, tmp_path, address):
    _open_full(page, monkeypatch, tmp_path)
    page.evaluate(CATCH)
    ask(page, "Open the service desk", expect="Service Desk")
    wait(page, "() => window.__opened.length")
    assert page.evaluate("() => window.__opened[0]") == ["https://shop.example.com/desk/?lexi_pop=1", "_blank"]
    page.evaluate("document.addEventListener('click', e => e.preventDefault())")
    link = page.locator("#transcript .card a", has_text="Open now").last
    link.click()
    assert link.get_attribute("href") == "https://shop.example.com/desk/"
    page.evaluate("appsAt = ''")                                      # the internet went away: this PC's own again
    link.click()
    assert link.get_attribute("href") == "/desk/"


def test_an_ordinary_page_keeps_its_own_address(page, address):
    from helpers import open_panel
    open_panel(page)
    assert page.evaluate("[appsAt, appUrl('/desk/')]") == ["https://shop.example.com", "/desk/"]
