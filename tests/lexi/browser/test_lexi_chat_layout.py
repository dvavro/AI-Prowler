"""Lexi's own app works like Claude chat (David, 2026-12-25): one bar at the bottom, cards in the conversation, Talk makes her large,
settings behind the menu. Set LEXI_LOOK_DIR to also save pictures."""
import os

import pytest

from test_lexi_browser import _open_panel, _wait

SIZES = pytest.mark.parametrize("w,h", [(393, 760), (1280, 800)], ids=["phone", "pc"])


def _look(page, name):
    if os.environ.get("LEXI_LOOK_DIR"):
        page.wait_for_timeout(700)
        page.screenshot(path=os.path.join(os.environ["LEXI_LOOK_DIR"], name + ".png"))


def _open(page, w=393, h=760):
    page.set_viewport_size({"width": w, "height": h})
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    return page.server.session


def test_talk_becomes_send_while_typing(page):
    _open(page)
    talk, send = page.locator("#talkBtn"), page.locator("#sendBtn")
    assert talk.is_visible() and not send.is_visible() and not page.locator("#stopBtn").is_visible()
    page.fill("#textInput", "hi")
    assert send.is_visible() and not talk.is_visible()
    page.fill("#textInput", "")
    assert talk.is_visible() and not send.is_visible()
    page.evaluate("() => applySettings(Object.assign({}, settings, {mode: 'printed'}))")
    assert send.is_visible() and not talk.is_visible()                                  # typing only: there is nothing to talk with


@SIZES
def test_talk_makes_her_large_and_listens(page, w, h):
    _open(page, w, h)
    page.click("#talkBtn")
    _wait(page, "() => recording")
    assert page.locator("#avatarBox").bounding_box()["width"] >= min(w, 400) * 0.95
    assert page.inner_text("#talkBtn").strip() == "Done" and page.locator("#micIndicator").is_visible()
    assert "listening" in page.inner_text("#caption").lower()
    assert page.locator("#chatCard").is_visible() == (w > 800)                          # a wide window keeps the conversation beside her
    for b in ("#talkBtn", "#endBtn"):
        r = page.locator(b).bounding_box()
        assert r["width"] >= 60 and 0 <= r["x"] and r["x"] + r["width"] <= w and r["y"] + r["height"] <= h
    _look(page, "talk_%d" % w)


def test_end_throws_the_recording_away(page):
    _open(page)
    n = page.evaluate("() => document.getElementById('transcript').children.length")
    sent = []
    page.on("request", lambda r: "/transcribe" in r.url and sent.append(r.url))
    page.click("#talkBtn")
    _wait(page, "() => recording")
    page.click("#endBtn")
    _wait(page, "() => !recording && !document.body.classList.contains('talking')")
    page.wait_for_timeout(1200)
    assert not sent and page.evaluate("() => document.getElementById('transcript').children.length") == n
    assert page.inner_text("#talkBtn").strip() == "Talk" and page.inner_text("#stateLabel").strip() == "Idle"
    assert not page.locator("#caption").is_visible()


def test_a_blocked_microphone_goes_back_and_says_what_to_do(page):
    page.add_init_script("window.__mic.denied = true;")
    _open(page)
    page.click("#talkBtn")
    page.locator("#transcript").get_by_text("Microphone permission was denied").wait_for()
    assert page.locator("#transcript").is_visible() and not page.evaluate("() => document.body.classList.contains('talking')")


@SIZES
def test_a_card_is_shown_and_answered_while_talking(page, w, h):
    s = _open(page, w, h)
    s.operate_engine.resume = lambda session, approved, surface_id=None: {"text": "Saved it."}
    page.evaluate("() => showTalking(true)")
    s.create_pending(tool="lexi_save_file", summary="Save image.jpg to job JOB-0042.")
    ok = page.locator("#transcript").get_by_role("button", name="Approve")
    ok.wait_for()
    assert page.locator("#avatarBox").is_visible()
    _look(page, "talkcard_%d" % w)
    ok.click()
    _wait(page, "() => !document.body.classList.contains('asking')")
    line = page.locator("#transcript .confirmation_resolved")
    _wait(page, "() => document.querySelectorAll('#transcript .confirmation_resolved').length === 1")
    assert line.text_content() == "Approved. Save image.jpg to job JOB-0042."
    page.wait_for_timeout(2500)
    assert line.count() == 1 and page.locator("#transcript .confirm").count() == 0


def test_the_first_tap_on_approve_counts_while_sound_is_still_blocked(page):
    """That tap also takes Hear Lexi away, above the bar. The card must not move from under the finger."""
    page.set_viewport_size({"width": 393, "height": 760})
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    s, done = page.server.session, []
    s.operate_engine.resume = lambda session, approved, surface_id=None: done.append(approved) or {"text": "Saved it."}
    s.create_pending(tool="lexi_save_file", summary="Save image.jpg to job JOB-0042.")
    ok = page.locator("#transcript").get_by_role("button", name="Approve")
    ok.wait_for()
    page.wait_for_timeout(500)
    b = ok.bounding_box()
    page.mouse.move(b["x"] + 20, b["y"] + 6)
    page.mouse.down()
    page.wait_for_timeout(120)
    page.mouse.up()
    page.locator("#transcript .confirmation_resolved").wait_for()
    assert done == [True]


@SIZES
def test_menu_and_settings(page, w, h):
    _open(page, w, h)
    page.click("#menuBtn")
    assert page.locator("#menu").is_visible() and not page.locator("#settingsCard").is_visible()
    assert page.evaluate("() => document.getElementById('app').inert")
    _look(page, "menu_%d" % w)
    page.locator("#menu").get_by_role("button", name="Printed text").click()
    _wait(page, "() => settings.mode === 'printed'")
    page.locator("#menu").get_by_role("button", name="Text + Voice").click()
    _wait(page, "() => settings.mode === 'both'")
    page.click("#menuSettings")
    assert page.locator("#setEnabled").is_visible() and not page.locator("#menu").is_visible()
    assert page.locator("#micState").is_visible()
    page.click("#settingsBack")
    assert not page.locator("#settingsCard").is_visible() and page.locator("#textInput").is_visible()
    page.click("#menuBtn")
    page.keyboard.press("Escape")
    assert not page.locator("#menu").is_visible()
    page.click("#menuBtn")
    page.click("#menuNew")                                                              # still asks once more before it wipes anything
    assert page.inner_text("#clearBtn") == "Tap again to clear"


def test_the_bar_stays_above_a_phones_keyboard(page):
    _open(page)
    page.evaluate("""() => { const v = window.visualViewport; Object.defineProperty(v, 'height', {configurable: true, get: () => 420});
        v.dispatchEvent(new Event('resize')); }""")
    page.wait_for_timeout(200)
    b = page.locator("#composer").bounding_box()
    assert b["y"] + b["height"] <= 420


def test_her_answers_have_no_bubble_and_say_who_spoke_to_a_screen_reader(page):
    s = _open(page)
    s._emit("transcript", role="user", text="What is on today?")
    s._emit("transcript", role="lexi", text="Three jobs.")
    page.locator("#transcript").get_by_text("Three jobs.").wait_for()
    css = "s => getComputedStyle([...document.querySelectorAll(s)].pop()).backgroundColor"
    assert page.evaluate(css, ".turn.lexi") == "rgba(0, 0, 0, 0)" and page.evaluate(css, ".turn.user") != "rgba(0, 0, 0, 0)"
    assert page.locator(".turn.lexi .who").last.text_content() == "Lexi"
