"""From an app to Lexi's own page by asking her (2026-12-29): on a phone in the same window, on a computer in her one tab."""
import pytest
from test_lexi_one_window import PHONE
from test_lexi_open_tab_browser import say
from test_lexi_phone_icon_browser import ICON
from test_lexi_side_transcript import _open_widget

HERE = "() => /Opening the Lexi app/.test(document.querySelector('#transcript').textContent)"


@pytest.fixture(autouse=True)
def _icon(page):
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))


@pytest.mark.parametrize("icon", [True, False], ids=["from an icon", "in the browser"])
def test_on_a_phone(page, icon):
    page.context.add_init_script(ICON % (PHONE, "/crm/" if icon else "/nowhere/"))
    _open_widget(page)
    say(page, "Go to the Lexi app")
    page.wait_for_url("**/lexi/", timeout=15000)                      # and the address is clean again
    page.wait_for_function(HERE)                                      # the same conversation
    page.wait_for_timeout(1500)
    assert len(page.context.pages) == 1 and page.evaluate("() => window.__opened") == 0
    page.go_back()
    page.wait_for_url("**/crm/**")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")


def test_on_a_computer_her_one_tab_and_the_rest_is_done_there(page):
    _open_widget(page)
    with page.context.expect_page(timeout=15000) as got:
        say(page, "Go to the Lexi app and tell me what's pending")
    tab = got.value
    tab.wait_for_url("**/lexi/", timeout=15000)
    tab.wait_for_function("() => /pending/i.test([...document.querySelectorAll('#transcript .turn.lexi')].map(e => e.textContent).join(' '))", timeout=15000)
    assert "/crm/" in page.url
    say(page, "Go to the Lexi app")
    page.wait_for_timeout(3000)
    assert len(page.context.pages) == 2


def test_blocked_there_is_a_button(page):
    _open_widget(page)
    page.evaluate("() => { window.__open = window.open; window.open = () => null; }")
    say(page, "Go to the Lexi app")
    b = page.locator("#lexiWidget .lx-open-tab button")
    b.wait_for(state="visible", timeout=15000)
    assert b.inner_text() == "Open Lexi" and "/crm/" in page.url
    page.evaluate("() => { window.open = window.__open; }")
    with page.context.expect_page() as got:
        b.click()
    got.value.wait_for_url("**/lexi/", timeout=15000)
