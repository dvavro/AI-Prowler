"""New tabs with the rule browsers have for them: only a few seconds after the last key or tap (2026-12-28). The test browser never blocks one itself,
so the rule is put in front of window.open; whether the last tap still counts is the browser's own answer (navigator.userActivation)."""
import pytest
from test_lexi_open_tab_browser import say
from test_lexi_own_tab_browser import _icon, ready  # noqa: F401
from test_lexi_side_transcript import _open_widget

RULE = """(() => { const o = window.open; window.open = (...a) => navigator.userActivation.isActive ? o.apply(window, a) : null; })()"""
SLOW = """(() => { const f = window.fetch; window.fetch = (u, o) => /lexi-api.message/.test(u) ? new Promise(r => setTimeout(() => r(f(u, o)), 6500)) : f(u, o); })()"""


@pytest.fixture(autouse=True)
def _rule(page):
    page.context.add_init_script(RULE)


def test_a_typed_request_is_soon_enough(page):
    _open_widget(page)
    for n in (2, 2):                                             # a new one, then back to it
        say(page, "Go to the estimator app")
        page.wait_for_timeout(4000)
        assert len(page.context.pages) == n and page.locator("#lexiWidget .lx-open-tab").count() == 0
    ready(page.context.pages[1], "estimator")
    assert "/crm/" in page.url


def test_too_long_after_it_there_is_the_button_and_a_tap_opens_it(page):
    page.context.add_init_script(SLOW)                           # as with a spoken request
    _open_widget(page)
    say(page, "Go to the estimator app")
    b = page.locator("#lexiWidget .lx-open-tab button")
    page.wait_for_timeout(10000)                                 # not wait_for: its looks at the page count as taps
    assert b.is_visible()
    assert len(page.context.pages) == 1 and "/crm/" in page.url
    with page.context.expect_page() as got:
        b.click()
    ready(got.value, "estimator")
    assert "/crm/" in page.url
