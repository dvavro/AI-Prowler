"""One Lexi, one app, one window on a phone (David, 2026-12-26: "when I opened Lexi and then closed Lexi, I noticed that the estimator App
sign in screen showed ... if so thats a bug")."""
import pytest

from test_lexi_browser import _open_panel
from test_lexi_side_transcript import _open_widget

PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"


def _apps(page):
    page.context.route("**/estimator/**", lambda r: r.fulfill(body="<title>Estimator</title>", content_type="text/html"))
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))


def test_lexi_opens_an_app_once(page):
    _open_panel(page)
    _apps(page)
    opened = []
    page.context.on("request", lambda r: "/estimator/" in r.url and r.is_navigation_request() and opened.append(r.url))
    page.fill("#textInput", "Open the Estimator")
    with page.context.expect_page():                                   # its own tab, and she stays open (2026-12-28)
        page.click("#sendBtn")
    page.wait_for_timeout(4000)                                        # her check-ins don't open it again
    assert len(opened) == 1 and len(page.context.pages) == 2 and page.url.endswith("/lexi/")


@pytest.mark.parametrize("phone", [True, False])
def test_open_full_lexi_never_piles_up(page, phone):
    if phone:
        page.add_init_script("Object.defineProperty(navigator, 'userAgent', {get: () => '%s'})" % PHONE)
    _open_widget(page)
    full = "() => document.querySelector('#lexiWidget .lx-full').click()"
    if phone:
        page.evaluate(full)
        page.wait_for_url("**/lexi/")
        assert len(page.context.pages) == 1
    else:
        for _ in range(3):
            page.evaluate(full)
            page.wait_for_timeout(600)
        assert len(page.context.pages) == 2                            # the app, and one tab for her


@pytest.mark.parametrize("said,app", [("How about opening the jobs app?", "jobs"), ("what about opening the CRM", "crm"), ("How do I add an opening in jobs?", None)])
def test_how_about_opening_is_asking_to_open(said, app):
    from lexi import navigation
    got = navigation.parse_open_command(said)
    assert (got and got["app"]) == app
