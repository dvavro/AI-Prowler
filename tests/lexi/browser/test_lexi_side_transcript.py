"""The greeting video on a slow connection, Clear, and the conversation beside Lexi
(David, 2026-12-22). Set LEXI_LOOK_DIR to also save pictures of the layouts."""
import os
import time

import pytest

from test_lexi_browser import _assert_clip_playing, _open_panel, _wait
from test_lexi_voice_pack_browser import _setup

LOOK = os.environ.get("LEXI_LOOK_DIR")


def _look(page, name):
    if LOOK:
        page.wait_for_timeout(900)
        page.screenshot(path=os.path.join(LOOK, name + ".png"))


def _slow_greeting(page, seconds):
    t0 = []

    def slow(route):
        t0.append(1)
        if len(t0) <= 2:                       # both early requests are late
            time.sleep(seconds)
        route.continue_()
    page.route("**/lexi/media/lexi-greeting.mp4", slow)


def test_late_greeting_video_still_plays_as_video(autoplay_page):
    """Over the tunnel the video needed more than the old 1.5 s, so she said the words over a
    still photo ("her lips don't move")."""
    page = autoplay_page
    calls = _setup(page)
    _slow_greeting(page, 2.5)
    _open_panel(page)
    _wait(page, """() => [...document.querySelectorAll('video')].some(v =>
        (v.getAttribute('src') || '').includes('greeting') && !v.paused && !v.muted
        && v.currentTime > 0.05)""", timeout=20000)
    _assert_clip_playing(page)
    # and it is the picture on screen: shown, with the photo faded away in front of it
    _wait(page, """() => { const v = [...document.querySelectorAll('#avatarBox video')].find(v =>
        (v.getAttribute('src') || '').includes('greeting') && !v.paused && !v.muted);
        const home = [...document.querySelectorAll('#avatarBox img')].pop();
        return v && +getComputedStyle(v).opacity > 0.95 && +getComputedStyle(home).opacity < 0.05; }""")
    assert not any("dispatcher" in c for c in calls), calls
    page.unroute_all(behavior="ignoreErrors")      # no faked reply still on its way at close


def test_video_that_never_comes_is_still_said_after_the_limit(autoplay_page):
    page = autoplay_page
    calls = _setup(page)

    def short_limit(route):
        resp = route.fetch()
        body = resp.text()
        assert "CLIP_WAIT_MS = 12000" in body
        route.fulfill(response=resp, body=body.replace("CLIP_WAIT_MS = 12000", "CLIP_WAIT_MS = 700"))
    page.route("**/lexi/stage.js*", short_limit)
    _slow_greeting(page, 4)
    _open_panel(page)
    _wait(page, "() => window.__audios.length >= 1", timeout=20000)
    assert any("dispatcher" in c for c in calls), calls
    page.unroute_all(behavior="ignoreErrors")


def test_other_clips_wait_for_the_greeting(page):
    _open_panel(page)
    _wait(page, "() => performance.getEntriesByType('resource').some(e => e.name.includes('offline-line'))")
    order = page.evaluate("""() => performance.getEntriesByType('resource')
        .filter(e => e.name.endsWith('.mp4')).map(e => e.name.split('/').pop())""")
    assert order.index("lexi-greeting.mp4") < order.index("lexi-done-sent.mp4"), order


def _ask(page, text, box="#textInput", send="#sendBtn", turns="#transcript"):
    n = page.evaluate("s => document.querySelector(s).children.length", turns)
    page.fill(box, text)
    page.click(send)
    page.wait_for_function("([s, n]) => document.querySelector(s).children.length >= n + 2",
                           arg=[turns, n], timeout=9000)


@pytest.mark.parametrize("w,h", [(1280, 800), (390, 844)], ids=["desktop", "phone"])
def test_the_conversation_fills_the_screen_above_the_bar(page, w, h):
    """Laid out like Claude chat (David, 2026-12-25): the bar never moves and the page itself never scrolls."""
    page.set_viewport_size({"width": w, "height": h})
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    box = lambda s: page.locator(s).bounding_box()
    before = box("#composer")
    for _ in range(9):
        _ask(page, "where are you")
    page.wait_for_timeout(1500)                                        # it glides to a new answer (2026-12-26)
    chat, bar = box("#transcript"), box("#composer")
    assert (bar["x"], bar["y"]) == (before["x"], before["y"]) and h - 60 <= bar["y"] + bar["height"] <= h
    foot = box("#aiFoot")                                              # 2026-12-27: the last thing on the page
    assert "can make mistakes" in page.inner_text("#aiFoot") and bar["y"] + bar["height"] <= foot["y"] and h - 20 <= foot["y"] + foot["height"] <= h
    assert chat["height"] > h * 0.6 and chat["y"] + chat["height"] <= bar["y"] + 1
    assert box("#avatarBox")["y"] < 20 and box("#avatarBox")["width"] == 44
    assert page.evaluate("""() => { const t = document.getElementById('transcript'), d = document.scrollingElement;
        return t.scrollHeight > t.clientHeight && t.scrollTop + t.clientHeight >= t.scrollHeight - 3
               && d.scrollHeight <= innerHeight + 1 && d.scrollWidth <= innerWidth + 1; }""")
    _look(page, "panel_" + ("phone" if w < 500 else "desktop"))


def test_clear_takes_two_taps_and_empties_the_panel(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _ask(page, "CRM pending")
    page.click("#clearBtn")
    assert page.inner_text("#clearBtn") == "Tap again to clear"
    assert page.evaluate("() => document.getElementById('transcript').children.length") > 0
    page.click("#clearBtn")
    _wait(page, "() => !document.getElementById('transcript').children.length")
    assert page.get_attribute("#clearBtn", "aria-label") == "New conversation"
    page.wait_for_timeout(2500)                                        # polls must not bring it back
    assert page.evaluate("() => document.getElementById('transcript').children.length") == 0
    _ask(page, "where are you")
    page.reload()                                                      # the server forgot it too
    _wait(page, "() => document.getElementById('transcript').innerText.includes('where are you')")
    assert "CRM pending" not in page.inner_text("#transcript")


def test_one_tap_on_clear_does_nothing(page):
    _open_panel(page)
    n = page.evaluate("() => document.getElementById('transcript').children.length")
    page.click("#clearBtn")
    _wait(page, "() => !document.getElementById('clearBtn').dataset.armed")
    assert page.evaluate("() => document.getElementById('transcript').children.length") == n > 0


_W = "#lexiWidget "


def _open_widget(page):
    page.goto(page.base + "/crm/")
    page.click(_W + ".lx-bubble")
    page.wait_for_selector(_W + ".lx-panel", state="visible")
    page.evaluate("() => document.querySelector('#lexiWidget .lx-stop').click()")


def _wask(page, text):
    _ask(page, text, _W + "textarea", _W + ".lx-send", _W + ".lx-turns")


def test_widget_conversation_sits_above_the_bar_and_clears(page):
    _open_widget(page)
    _wask(page, "CRM pending")
    js = """() => { const q = s => { const b = document.querySelector('#lexiWidget ' + s).getBoundingClientRect();
        return [b.left, b.top, b.right, b.bottom]; };
        return {type: q('.lx-bar'), turns: q('.lx-scroll'), panel: q('.lx-panel'), bubble: q('.lx-bubble')}; }"""
    r = page.evaluate(js)
    assert r["turns"][3] <= r["type"][1] and r["type"][3] <= r["panel"][3], r            # above the bar
    foot = page.locator(_W + ".lx-foot")
    b = foot.bounding_box()
    assert "can make mistakes" in foot.inner_text() and r["type"][3] <= b["y"] and b["y"] + b["height"] <= r["panel"][3], (r, b)
    for _ in range(5):
        _wask(page, "where are you")
    page.wait_for_timeout(300)
    r2 = page.evaluate(js)
    assert r2["bubble"] == r["bubble"] and r2["turns"][3] <= r2["type"][1] and r2["type"][3] <= r2["panel"][3], (r, r2)
    p = r2["panel"]
    assert p[0] >= 0 and p[2] <= 1100, p
    _look(page, "widget_desktop")
    page.click(_W + ".lx-clear")
    page.click(_W + ".lx-clear")
    _wait(page, "() => !document.querySelector('#lexiWidget .lx-turns').children.length")
    page.wait_for_timeout(2500)
    assert page.evaluate("() => document.querySelector('#lexiWidget .lx-turns').children.length") == 0


def test_widget_panel_stays_inside_the_window_at_the_left_edge_and_on_a_phone(page):
    page.goto(page.base + "/crm/")
    page.evaluate("localStorage.setItem('lexi_widget_pos_crm_me_v2', JSON.stringify({x: 5, y: 700}))")
    _open_widget(page)
    js = "() => { const b = document.querySelector('#lexiWidget .lx-panel').getBoundingClientRect(); return [b.left, b.right]; }"
    left, right = page.evaluate(js)
    assert left >= 0 and right <= 1100
    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(300)
    left, right = page.evaluate(js)
    assert left >= 0 and right <= 390
    _wask(page, "where are you")
    _look(page, "widget_phone")
