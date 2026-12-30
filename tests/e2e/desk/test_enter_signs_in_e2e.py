"""Enter in the password box signs in, in every app (2026-12-28, the owner: "when the user types the password in and hits enter the login is attempted
currently you have to manually hit the sign in button"). The Jobs app and Lexi's own page only had the button. In the real running apps, on a personal
AI-Prowler and on a company server; the same throwaway ones as test_lexi_every_page_e2e.py."""
import pytest

from test_lexi_every_page_e2e import own, team  # noqa: F401

pytestmark = pytest.mark.e2e
BOXES = {"jobs": ("#authName", "#authCode"), "crm": ("#authName", "#authCode"), "desk": ("#lgName", "#lgTok"), "estimator": ("#login-user", "#login-pass"),
         "remote": (None, "#authInput"), "lexi": ("#loginName", "#loginToken"), "hr_admin": ("#auth-name", "#auth-token"),
         "hr_portal": ("#login-name", "#login-pass")}


IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"


def signs_in(browser, server, app, named, check=False):
    """check: not Enter but the check mark above an iPhone's keyboard, which only takes the cursor out of the box (2026-12-29)."""
    ctx = browser.new_context(user_agent=IPHONE, has_touch=True, viewport={"width": 390, "height": 844}) if check else browser.new_context()
    try:
        page = ctx.new_page()
        page.goto(f"{server.base}/{app}/")
        name, box = BOXES[app]
        page.wait_for_selector(box, state="visible", timeout=30000)
        sent = []
        page.on("request", lambda r: sent.append((r.method, r.url, r.post_data or "", r.headers.get("authorization", ""))))
        if named:
            page.wait_for_selector(name, state="visible", timeout=10000)
            page.click(name)
            page.keyboard.type("Olive Owner")
            page.keyboard.press("Enter")                                       # on to the password, nothing sent yet
            if app != "estimator":                                             # there the browser asks for the missing password itself
                page.wait_for_function("s => document.activeElement === document.querySelector(s)", arg=box, timeout=3000)
            page.click(box)
        else:
            page.click(box)
        page.keyboard.type("not-the-password-77")
        page.wait_for_timeout(300)
        tried = [s for s in sent if "not-the-password-77" in s[2] + s[3]]
        assert tried == [], tried
        if check:
            page.mouse.click(5, 5)                                             # a tap beside the box closes the keyboard too: nothing is sent
            page.wait_for_timeout(700)
            assert [s for s in sent if "not-the-password-77" in s[2] + s[3]] == []
            page.click(box)
            page.wait_for_timeout(1000)
            page.evaluate("() => document.activeElement.blur()")
        else:
            page.keyboard.press("Enter")
        for _ in range(50):
            tried = [s for s in sent if "not-the-password-77" in s[2] + s[3]]
            if tried:
                break
            page.wait_for_timeout(100)
        page.wait_for_timeout(500)
        tried = [s for s in sent if "not-the-password-77" in s[2] + s[3]]
        assert tried, (app, sent)
        assert len({(m, u) for m, u, _, _ in tried}) == len(tried), tried      # once, not twice
        assert page.locator(box).is_visible()                                  # wrong, so still here to try again
    finally:
        ctx.close()


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "remote", "lexi"])
def test_personal(own, browser, app):      # noqa: F811
    signs_in(browser, own, app, named=False)


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "estimator", "lexi", "hr_admin", "hr_portal"])
def test_company_server(team, browser, app):      # noqa: F811
    signs_in(browser, team, app, named=True)


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "remote", "lexi"])
def test_the_check_mark_on_an_iphone_personal(own, browser, app):      # noqa: F811
    signs_in(browser, own, app, named=False, check=True)


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "estimator", "lexi", "hr_admin", "hr_portal"])
def test_the_check_mark_on_an_iphone_server(team, browser, app):      # noqa: F811
    signs_in(browser, team, app, named=True, check=True)


def test_the_right_password_opens_the_app(own, browser):      # noqa: F811
    from conftest import SOLO_TOKEN
    ctx = browser.new_context()
    page = ctx.new_page()
    page.goto(f"{own.base}/jobs/")
    page.fill("#authCode", SOLO_TOKEN)
    page.press("#authCode", "Enter")
    page.wait_for_selector("#authScreen", state="hidden", timeout=20000)
    ctx.close()
