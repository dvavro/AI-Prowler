"""Reduced motion switched on and off in the open page and in other windows, and windows that
were in the background catching up (David, 2026-12-22)."""
from test_lexi_browser import _assert_clip_playing, _open_panel, _wait

_MOVING = """() => { const v = [...document.querySelectorAll('%s video')].find(v =>
    (v.getAttribute('src') || '').includes('lexi-idle-loop') && !v.paused && +getComputedStyle(v).opacity > 0.95);
    const home = [...document.querySelectorAll('%s img')].pop();
    return !!v && v.currentTime > 0.1 && +getComputedStyle(home).opacity < 0.05; }"""
_STILL = """() => { const home = [...document.querySelectorAll('%s img')].pop();
    return +getComputedStyle(home).opacity > 0.95 &&
      [...document.querySelectorAll('%s video')].every(v => v.paused); }"""
PANEL, WIDGET = "#avatarBox", "#lexiWidget .lx-stage"


def moving(p, where=PANEL):
    _wait(p, _MOVING % (where, where))


def still(p, where=PANEL):
    _wait(p, _STILL % (where, where))


def _hide(p, hidden):
    p.evaluate("""h => { Object.defineProperty(document, 'visibilityState', {configurable: true,
        get: () => h ? 'hidden' : 'visible'}); document.dispatchEvent(new Event('visibilitychange')); }""", hidden)


def test_reduced_motion_on_then_off_in_the_open_page(page):
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.evaluate("() => document.getElementById('stopBtn').click()")
    moving(page)
    for _ in range(2):
        page.check("#setReduced")
        still(page)
        page.uncheck("#setReduced")
        moving(page)
    page.check("#setReduced")              # quick on-off
    page.uncheck("#setReduced")
    page.wait_for_timeout(1500)
    moving(page)


def test_turning_it_on_lets_a_playing_clip_finish(autoplay_page):
    page = autoplay_page
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    _assert_clip_playing(page)
    page.check("#setReduced")
    page.wait_for_timeout(1200)
    _assert_clip_playing(page)             # she is not cut off
    page.evaluate("""() => { const v = [...document.querySelectorAll('video')].find(v =>
        (v.getAttribute('src') || '').includes('greeting') && !v.paused && !v.muted);
        v.currentTime = v.duration - 0.2; }""")
    still(page)
    assert page.inner_text("#stateLabel").strip() == "Idle"
    page.uncheck("#setReduced")
    moving(page)


def test_other_windows_follow_even_from_the_background(page):
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.evaluate("() => document.getElementById('stopBtn').click()")
    other = page.context.new_page()
    other.goto(page.base + "/crm/")
    other.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    moving(other, WIDGET)
    page.check("#setReduced")
    still(other, WIDGET)
    page.uncheck("#setReduced")
    moving(other, WIDGET)

    _hide(other, True)
    page.check("#setReduced")
    other.wait_for_timeout(6500)           # a heartbeat goes by while hidden
    _hide(other, False)
    still(other, WIDGET)
    other.close()


def test_a_background_window_catches_up_quietly(page):
    """What was asked elsewhere shows when you come back; nothing old is spoken or opened."""
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    page.evaluate("() => document.querySelector('#lexiWidget .lx-stop').click()")
    _hide(page, True)
    page.wait_for_timeout(300)
    sess = page.server.session
    sess.message("where are you")          # as from the phone's voice assistant: no window
    sess._emit("card", card={"type": "navigation", "exact": True, "intent": {"route": "/jobs/"}})
    page.wait_for_timeout(6000)
    said = page.evaluate("() => window.__tts.speak")
    _hide(page, False)
    _wait(page, "() => document.querySelector('#lexiWidget .lx-turns').innerText.includes('where are you')")
    page.wait_for_timeout(2500)
    assert page.evaluate("() => window.__tts.speak") == said
    assert page.url.endswith("/crm/")
    sess.clear_transcript()                # Clear reaches it too
    _wait(page, "() => !document.querySelector('#lexiWidget .lx-turns').children.length")
