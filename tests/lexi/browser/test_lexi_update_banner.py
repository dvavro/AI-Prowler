"""New-version banner for the Lexi app (David, 2026-12-21): like the CRM and
Jobs apps, the Lexi app saved to a phone or desktop says when AI-Prowler has
a newer Lexi, so it is one tap to refresh instead of removing and re-adding
the app. The server stamps sw.js with a hash of Lexi's page files; the page
compares the stamp it started with against what the server serves now."""
from test_lexi_browser import _open_panel, _wait

SW = "const CACHE = '%s';\nself.addEventListener('fetch', function () {});\n"


def _serve_stamp(page, holder):
    def sw(route):
        route.fulfill(status=200, content_type="application/javascript",
                      body=SW % holder["stamp"])
    page.route("**/lexi/sw.js", sw)


def _banner_shown(page):
    return page.evaluate(
        "() => document.getElementById('updateBanner').classList.contains('show')")


def test_banner_appears_when_lexi_changes_and_later_hides_it(page):
    holder = {"stamp": "build-a"}
    _serve_stamp(page, holder)
    _open_panel(page)
    _wait(page, "() => swBaseline === 'build-a'")
    assert not _banner_shown(page)                    # same version: no banner
    page.evaluate("() => checkLexiBuild(true)")
    page.wait_for_timeout(300)
    assert not _banner_shown(page)

    holder["stamp"] = "build-b"                       # AI-Prowler updated
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    _wait(page, "() => document.getElementById('updateBanner').classList.contains('show')")
    assert "new version of Lexi" in page.inner_text("#updateBanner")

    page.click("#updateLater")                        # Later: hidden for this version
    assert not _banner_shown(page)
    page.evaluate("() => checkLexiBuild(true)")
    page.wait_for_timeout(300)
    assert not _banner_shown(page)

    holder["stamp"] = "build-c"                       # yet another update: shown again
    page.evaluate("() => checkLexiBuild(true)")
    _wait(page, "() => document.getElementById('updateBanner').classList.contains('show')")


def test_refresh_now_reloads_the_page(page):
    holder = {"stamp": "build-a"}
    _serve_stamp(page, holder)
    _open_panel(page)
    _wait(page, "() => swBaseline === 'build-a'")
    holder["stamp"] = "build-b"
    page.evaluate("() => { window.__beforeReload = 1; checkLexiBuild(true); }")
    _wait(page, "() => document.getElementById('updateBanner').classList.contains('show')")
    with page.expect_navigation():
        page.click("#updateRefresh")
    _wait(page, "() => typeof checkLexiBuild === 'function'")
    assert page.evaluate("() => window.__beforeReload") is None   # a fresh page
    _wait(page, "() => swBaseline === 'build-b'")
    assert not _banner_shown(page)                    # the new version starts clean


def test_dev_copy_without_stamp_never_shows_banner(page):
    holder = {"stamp": "auto"}
    _serve_stamp(page, holder)
    _open_panel(page)
    page.evaluate("() => checkLexiBuild(true)")
    page.wait_for_timeout(400)
    assert page.evaluate("() => swBaseline") is None and not _banner_shown(page)
