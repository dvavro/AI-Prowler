"""Lexi fidelity E2E (2026-12-19 silent-open): real Edge, real
autoplay policy, persistent profile, service workers allowed, NO
simulated play() seam.

Why this file exists: the default harness treated a small visible
"Tap to hear Lexi" button as a pass while David's fresh Edge tab sat
silent (Idle, greeting text once, small button, no sound). Bundled
Chromium + service_workers="block" + a simulated rejection seam +
selector clicks that auto-scroll + no viewport assertion could not
see that failure. The 2026-12-19 full-viewport overlay fix was
then removed at David's request (2026-12-20: remove the popup, go
to the greeting). These tests now FAIL unless the blocked greeting
shows the greeting page/stage/transcript immediately with NO
modal/dim, a small inline Hear Lexi button inside the viewport,
and an arbitrary-point click/key plays the real clip; they skip
honestly (with the reason) when Edge is unavailable or this
profile's autoplay policy simply allows sound - allowed autoplay
is correct behaviour, not a silent open, so it is never reported
as a pass for the blocked path.

Run: run_tests_lexi_e2e.bat --fidelity
Sandbox only: tmp profile/settings/DBs, fake identity, no spend.
speechSynthesis is stubbed by the shared INIT_SCRIPT (counting);
the greeting/briefing CLIPS are real and must advance unmuted.
"""
import pytest

import helpers as H

GREETING = "dispatcher here at AI-Prowler"


def _wait(page, js, timeout=15000):
    page.wait_for_function(js, timeout=timeout)


def _open(page):
    page.goto(page.base + "/lexi/")
    _wait(page, "() => document.querySelectorAll('#transcript .turn')"
                ".length > 0")


def _blocked_state(page):
    H.assert_no_modal(page)
    return page.evaluate("""() => {
      const b = document.getElementById('hearBtn');
      const r = b.getBoundingClientRect();
      const stage = document.getElementById('avatarBox')
                      .getBoundingClientRect();
      return {hearHidden: b.classList.contains('hidden'),
              x: r.x, y: r.y, width: r.width, height: r.height,
              vw: window.innerWidth, vh: window.innerHeight,
              inViewport: r.x >= 0 && r.y >= 0 &&
                r.x + r.width <= window.innerWidth + 1 &&
                r.y + r.height <= window.innerHeight + 1,
              label: b.getAttribute('aria-label') || '',
              caption: document.getElementById('caption')
                         .textContent,
              stageVisible: stage.width > 10 && stage.height > 10,
              transcriptVisible: document.getElementById('transcript')
                .getBoundingClientRect().height > 0,
              state: document.getElementById('stateLabel')
                       .textContent.trim(),
              hasBeenActive: !!(navigator.userActivation &&
                navigator.userActivation.hasBeenActive)};
    }""")


def _greeting_playing(page):
    return page.evaluate("""() => Array.from(
        document.querySelectorAll('video')).some(v =>
        (v.getAttribute('src') || '').includes('greeting') &&
        !v.paused && !v.muted && v.currentTime > 0.05)""")


def _require_blocked_no_modal(page):
    """Wait for the silent-open state; skip honestly if this
    profile/policy allowed autoplay instead (greeting already
    playing unmuted with no gesture is correct, not silent)."""
    _wait(page, """() => {
      const b = document.getElementById('hearBtn');
      const playing = Array.from(document.querySelectorAll('video'))
        .some(v => (v.getAttribute('src') || '')
                     .includes('greeting') &&
                   !v.paused && !v.muted && v.currentTime > 0.05);
      return (b && !b.classList.contains('hidden')) || playing;
    }""")
    box = _blocked_state(page)
    if box["hearHidden"] and _greeting_playing(page):
        pytest.skip(
            "autoplay allowed in this Edge profile/policy: greeting "
            "played unmuted with no gesture, so the silent-open "
            "blocked path was not exercised (not a pass)")
    assert not box["hearHidden"], box
    return box


def _assert_no_modal_greeting_visible(box):
    assert box["inViewport"], box
    assert box["label"] == "Hear Lexi speak", box
    assert "dispatcher" in box["caption"], box
    assert box["stageVisible"] and box["transcriptVisible"], box
    assert box["state"] != "Speaking", box


def _assert_clip_advances(page):
    _wait(page, """() => Array.from(document.querySelectorAll('video'))
        .some(v => (v.getAttribute('src') || '')
                     .includes('greeting') &&
                   !v.paused && !v.muted && v.currentTime > 0.05)""")
    first = page.evaluate("""() => Math.max(...Array.from(
        document.querySelectorAll('video'))
        .filter(v => (v.getAttribute('src') || '')
                       .includes('greeting') && !v.muted)
        .map(v => v.currentTime))""")
    page.wait_for_timeout(700)
    second = page.evaluate("""() => Math.max(...Array.from(
        document.querySelectorAll('video'))
        .filter(v => (v.getAttribute('src') || '')
                       .includes('greeting') && !v.muted)
        .map(v => v.currentTime))""")
    assert second > first + 0.2, (first, second)


def _finish_clip(page):
    page.evaluate("""() => { const v = Array.from(
        document.querySelectorAll('video')).find(v =>
        (v.getAttribute('src') || '').includes('greeting') &&
        !v.paused && !v.muted);
      if (v && isFinite(v.duration)) v.currentTime = v.duration - 0.2; }""")
    _wait(page, "() => document.getElementById('stateLabel')"
                ".textContent.trim() === 'Idle'")


def test_fidelity_silent_open_no_modal_arbitrary_click_plays(
        fidelity_page):
    page = fidelity_page
    _open(page)
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    assert page.inner_text("#transcript").count(GREETING) == 1
    # Arbitrary viewport point: no selector, no auto-scroll.
    page.mouse.click(10, 10)
    _assert_clip_advances(page)
    assert _blocked_state(page)["hearHidden"]
    _finish_clip(page)
    assert page.inner_text("#transcript").count(GREETING) == 1


def test_fidelity_keyboard_press_unlocks(fidelity_page):
    page = fidelity_page
    _open(page)
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    page.keyboard.press("x")
    _assert_clip_advances(page)
    assert _blocked_state(page)["hearHidden"]
    _finish_clip(page)


def test_fidelity_esc_dismisses_no_play(fidelity_page):
    page = fidelity_page
    _open(page)
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    page.keyboard.press("Escape")
    page.wait_for_timeout(700)
    assert _blocked_state(page)["hearHidden"]
    assert page.evaluate(
        "() => document.body.classList.contains('minimized')")
    assert not _greeting_playing(page)
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0
    assert "dispatcher" in page.inner_text("#caption")
    assert page.inner_text("#transcript").count(GREETING) == 1


def test_fidelity_service_worker_controller_reload_reoffers(
        fidelity_page):
    page = fidelity_page
    _open(page)
    _require_blocked_no_modal(page)
    # Service worker really registers and activates (not blocked).
    active = page.evaluate(
        "() => navigator.serviceWorker.ready"
        ".then(r => !!(r && r.active))")
    assert active, "service worker never became active"
    page.reload()
    _wait(page, "() => document.querySelectorAll('#transcript .turn')"
                ".length > 0")
    _wait(page, "() => !!navigator.serviceWorker.controller")
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    assert page.inner_text("#transcript").count(GREETING) == 1
    page.mouse.click(10, 10)
    _assert_clip_advances(page)
    _finish_clip(page)


def test_fidelity_has_been_active_honesty(fidelity_page):
    """A fresh persistent profile must start with no user
    activation; if the browser grants it anyway, say so and skip
    rather than pretending the blocked path was tested."""
    page = fidelity_page
    _open(page)
    active = page.evaluate(
        "() => !!(navigator.userActivation &&"
        " navigator.userActivation.hasBeenActive)")
    if active:
        pytest.skip(
            "navigator.userActivation.hasBeenActive is already true "
            "on a fresh fidelity page (browser granted activation); "
            "the no-gesture blocked path cannot be proven here")
    assert active is False


def test_fidelity_phone_no_modal_tap_plays(fidelity_phone_page):
    page = fidelity_phone_page
    _open(page)
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    assert box["vw"] <= 430, box
    page.touchscreen.tap(10, 10)
    _assert_clip_advances(page)
    assert _blocked_state(page)["hearHidden"]
    _finish_clip(page)


def test_fidelity_briefing_due_serial_after_click(fidelity_page):
    """Existing session + briefing due: greeting then briefing,
    serially, once each, after one arbitrary-point click."""
    page = fidelity_page
    page.server.seed_briefing_due("eod")
    _open(page)
    box = _require_blocked_no_modal(page)
    _assert_no_modal_greeting_visible(box)
    page.mouse.click(10, 10)
    _assert_clip_advances(page)
    # Drain: fast-forward clips as they play, wait for Idle with
    # every audio interval closed.
    for _ in range(120):
        page.evaluate("""() => {
          const v = Array.from(document.querySelectorAll('video'))
            .find(v => !v.muted && !v.paused &&
                       isFinite(v.duration) && v.duration > 1 &&
                       v.currentTime < v.duration - 1);
          if (v) v.currentTime = v.duration - 0.15;
        }""")
        settled = page.evaluate("""() => {
          const st = document.getElementById('stateLabel')
                       .textContent.trim();
          const b = document.getElementById('hearBtn');
          return st === 'Idle' &&
                 b.classList.contains('hidden') &&
                 window.__audio.intervals.length >= 2 &&
                 window.__audio.intervals.every(
                   i => i.epochEnd !== null);
        }""")
        if settled:
            break
        page.wait_for_timeout(200)
    else:
        raise AssertionError(
            "briefing batch never drained: " +
            str(page.evaluate("() => window.__audio.intervals")))
    intervals = page.evaluate("() => window.__audio.intervals")
    labels = [("clip:" + iv["label"].replace("lexi-", "")
               .replace(".mp4", "")) if iv["kind"] == "clip"
              else "tts" for iv in intervals]
    assert labels[0] == "clip:greeting", labels
    assert len(labels) >= 2, labels
    for prev, nxt in zip(intervals, intervals[1:]):
        assert nxt["epochStart"] - prev["epochEnd"] >= -25, intervals
