"""Google's font site doesn't answer: every app's page is there all the same (2026-12-29: HR Admin stayed blank for over 15 seconds)."""
import pytest
from test_lexi_every_page_e2e import _person, own, team      # noqa: F401

pytestmark = pytest.mark.e2e


@pytest.mark.parametrize("app", ["hr_admin", "hr_portal", "jobs", "crm"])
def test_the_page_is_there_when_the_font_is_not(own, team, people, app):      # noqa: F811
    p = _person(people, team if app.startswith("hr_") else own)
    asked = []
    p.ctx.route("**://fonts.googleapis.com/**", lambda r: asked.append(r.request.url))      # never answered
    p.page.goto(f"{p.server.base}/{app}/", wait_until="load", timeout=10000)
    assert p.page.evaluate("() => document.readyState === 'complete' && document.body.getClientRects().length > 0")
    p.page.wait_for_timeout(300)
    assert len(asked) == 1                                     # asked for once, after the page
