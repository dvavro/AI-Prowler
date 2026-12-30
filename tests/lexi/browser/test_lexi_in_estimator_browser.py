"""Floating Lexi inside the Estimator, under the Estimator's real security rules (David's screenshot, 2026-12-23: she was bare text
"LexiIdle" at the bottom of the page). conftest.py serves /estimator with the real app's headers."""
import pytest
from test_lexi_browser import _open_panel


@pytest.mark.parametrize("app", ["estimator", "crm"])
def test_floating_lexi_is_a_bubble_not_bare_text(page, app):
    page.add_init_script("window.__csp = []; document.addEventListener('securitypolicyviolation', e => "
                         "window.__csp.push(e.effectiveDirective + ' ' + e.blockedURI));")
    _open_panel(page)                                                        # signs in
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.goto(page.base + f"/{app}/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    look = page.evaluate("""() => { const w = getComputedStyle(document.getElementById('lexiWidget'));
      const b = document.querySelector('#lexiWidget .lx-bubble').getBoundingClientRect();
      return [w.position, Math.round(b.width), Math.round(b.height)]; }""")
    assert look == ["fixed", 64, 64]
    assert not page.is_visible("#lexiWidget .lx-panel")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    ok = page.evaluate("""() => new Promise(done => { const n = 800, b = new ArrayBuffer(44 + n * 2), d = new DataView(b);
      const s = (o, t) => [...t].forEach((c, i) => d.setUint8(o + i, c.charCodeAt(0)));
      s(0, 'RIFF'); d.setUint32(4, 36 + n * 2, true); s(8, 'WAVEfmt '); d.setUint32(16, 16, true); d.setUint16(20, 1, true);
      d.setUint16(22, 1, true); d.setUint32(24, 16000, true); d.setUint32(28, 32000, true); d.setUint16(32, 2, true);
      d.setUint16(34, 16, true); s(36, 'data'); d.setUint32(40, n * 2, true);
      const a = new Audio(); a.oncanplaythrough = () => done(true); a.onerror = () => done(false);
      a.src = URL.createObjectURL(new Blob([b], {type: 'audio/wav'})); a.load(); })""")
    assert ok, "her own voice can't play here"
    assert page.evaluate("() => window.__csp") == []


def _box(page, sel):
    return page.evaluate("s => { const r = document.querySelector(s).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; }", sel)


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal", "remote"])
def test_she_starts_at_the_upper_right_in_every_app(page, app):
    """David, 2026-12-23: "by default on top upper right in the window of all windows in all apps"."""
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.goto(page.base + f"/{app}/")
    page.evaluate("a => localStorage.setItem('lexi_widget_pos_' + a + '_me', '{\"x\": 5, \"y\": 500}')", app)      # her old place
    page.reload()
    for w, h in ((1100, 850), (390, 844), (1400, 700)):                       # follows the corner as the window changes
        page.set_viewport_size({"width": w, "height": h})
        page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
        page.wait_for_function("w => Math.abs(document.querySelector('#lexiWidget .lx-bubble').getBoundingClientRect().right - (w - 8)) < 12", arg=w)
        assert 56 <= _box(page, "#lexiWidget .lx-bubble")[1] <= 66
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    b, p = _box(page, "#lexiWidget .lx-bubble"), _box(page, "#lexiWidget .lx-panel")
    assert p[1] >= b[3] and p[0] >= 0 and p[2] <= 1400 and p[3] <= 700, (b, p)                                  # opens under her


def test_dragged_she_stays_there_and_opens_upward_near_the_bottom(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    b = _box(page, "#lexiWidget .lx-bubble")
    page.mouse.move(b[0] + 30, b[1] + 30)
    page.mouse.down()
    page.mouse.move(400, 700, steps=5)
    page.mouse.up()
    page.reload()
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    page.wait_for_function("() => Math.abs(document.querySelector('#lexiWidget .lx-bubble').getBoundingClientRect().left - 370) < 6")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    b, p = _box(page, "#lexiWidget .lx-bubble"), _box(page, "#lexiWidget .lx-panel")
    assert p[3] <= b[1] and p[1] >= 0, (b, p)


def _in_window(page, w, h):
    b, p = _box(page, "#lexiWidget .lx-bubble"), _box(page, "#lexiWidget .lx-panel")
    for x in (b, p):
        assert x[0] >= 0 and x[1] >= 0 and x[2] <= w and x[3] <= h, (b, p)
    assert p[1] >= b[3] or p[3] <= b[1] or p[2] <= b[0] or p[0] >= b[2], ("the panel covers her", b, p)
    return b, p


@pytest.mark.parametrize("app", ["estimator", "crm"])
def test_her_size_1x_to_4x(page, app):
    """David, 2026-12-24: "a selection on Lexi to make her larger 2X, 3X, 4X"."""
    import os
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.set_viewport_size({"width": 1400, "height": 850})
    page.goto(page.base + f"/{app}/")
    page.click("#lexiWidget .lx-bubble")
    page.click("#lexiWidget .lx-menu")
    page.wait_for_selector("#lexiWidget .lx-sizes", state="visible")
    assert page.get_attribute("#lexiWidget [data-size='1']", "aria-pressed") == "true"
    for n in (2, 3, 4):
        page.click(f"#lexiWidget [data-size='{n}']")
        b, _p = _in_window(page, 1400, 850)
        assert round(b[2] - b[0]) == round(b[3] - b[1]) == 64 * n and abs(b[2] - 1392) < 12
        assert page.locator("#lexiWidget .lx-sizes [aria-pressed='true']").inner_text() == f"{n}X"
        if os.environ.get("LEXI_SHOT") and app == "crm":
            page.wait_for_timeout(700)
            page.screenshot(path=os.path.join(os.environ["LEXI_SHOT"], f"size{n}.jpg"), type="jpeg", quality=60)
    other = "/crm/" if app == "estimator" else "/estimator/"
    page.goto(page.base + other)                                               # the same in every app, and kept
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    b = _box(page, "#lexiWidget .lx-bubble")
    assert round(b[2] - b[0]) == 256
    # her popup was open in the app before, so it is open here (2026-12-26)
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    for w, h in ((1400, 620), (390, 844), (844, 390)):                         # a low window, a phone, a phone on its side
        page.set_viewport_size({"width": w, "height": h})
        page.wait_for_timeout(150)
        _in_window(page, w, h)
        if os.environ.get("LEXI_SHOT") and app == "crm":
            page.screenshot(path=os.path.join(os.environ["LEXI_SHOT"], f"size_{w}.jpg"), type="jpeg", quality=60)
    page.set_viewport_size({"width": 1400, "height": 850})
    page.click("#lexiWidget .lx-menu")
    page.click("#lexiWidget [data-size='1']")
    b = _box(page, "#lexiWidget .lx-bubble")
    assert round(b[2] - b[0]) == 64


def test_dragged_to_a_corner_she_grows_into_the_window(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.set_viewport_size({"width": 1400, "height": 850})
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    b = _box(page, "#lexiWidget .lx-bubble")
    page.mouse.move(b[0] + 30, b[1] + 30)
    page.mouse.down()
    page.mouse.move(1340, 800, steps=5)
    page.mouse.up()
    was = _box(page, "#lexiWidget .lx-bubble")
    page.click("#lexiWidget .lx-bubble")
    page.click("#lexiWidget .lx-menu")
    page.click("#lexiWidget [data-size='4']")
    b, _p = _in_window(page, 1400, 850)
    assert abs(b[2] - was[2]) < 6 and abs(b[3] - was[3]) < 10 and round(b[2] - b[0]) == 256


def test_on_top_of_everything_and_in_full_screen(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    on_top = """() => { const r = document.querySelector('#lexiWidget .lx-bubble').getBoundingClientRect();
      return !!document.elementFromPoint(r.left + 30, r.top + 30).closest('#lexiWidget'); }"""
    page.evaluate("""() => { const d = document.createElement('div'); d.id = 'cover';
      d.style.cssText = 'position:fixed;inset:0;background:#333;z-index:2147483000'; document.body.append(d);
      d.addEventListener('click', () => d.requestFullscreen()); }""")
    assert page.evaluate(on_top)
    page.mouse.click(200, 400)
    page.wait_for_function("() => document.fullscreenElement && document.querySelector('#cover #lexiWidget')")
    page.wait_for_timeout(300)
    assert page.evaluate(on_top)
    page.evaluate("() => document.exitFullscreen()")
    page.wait_for_function("() => document.querySelector('body > #lexiWidget')")


def test_the_estimator_inside_jobs_doesnt_bring_a_second_lexi(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.goto(page.base + "/jobs/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    page.evaluate("() => { const f = document.createElement('iframe'); f.src = '/estimator/?embed=1'; document.body.append(f); }")
    page.wait_for_timeout(2500)
    inside = next(f for f in page.frames if "/estimator/" in f.url)
    assert inside.query_selector("h1") and not inside.query_selector("#lexiWidget")
