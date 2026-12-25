"""Lexi browser E2E: greeting per fresh open, Hear Lexi, CRM answer,
widget, printed mode, minimized regression (2026-12-19).

Real Chromium, real panel/widget/stage assets, real greeting clip
(currentTime must advance, unmuted). speechSynthesis is stubbed by the
harness (counting) because headless TTS is unreliable; everything else
is the shipped code against a tmp sandbox server. See conftest.py.
"""
import re

import helpers as H

GREETING = "dispatcher here at AI-Prowler"


def _wait(page, js, timeout=9000):
    page.wait_for_function(js, timeout=timeout)


def _greeting_count(page, selector="#transcript"):
    text = page.inner_text(selector)
    return text.count(GREETING)


def _open_panel(page):
    page.goto(page.base + "/lexi/")
    _wait(page, "() => document.querySelectorAll('#transcript .turn').length"
                " > 0 || !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")


def _hear_visible(page):
    # Rect-based: hearBtn is a small inline button in the stage
    # area (2026-12-20: no popup/modal).
    return page.evaluate("""() => { const b =
      document.getElementById('hearBtn');
      if (!b || b.classList.contains('hidden')) return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0 &&
             getComputedStyle(b).display !== 'none'; }""")


def _state(page):
    return page.inner_text("#stateLabel").strip()


_GREETING_VIDEO_JS = """() => {
  const vs = Array.from(document.querySelectorAll('video'))
    .filter(v => (v.getAttribute('src') || '').includes('greeting'));
  vs.sort((a, b) => (a.paused - b.paused) ||
                    (b.currentTime - a.currentTime));
  return vs[0] || null; }"""


def _greeting_video(page):
    return page.evaluate("""() => {
      const vs = Array.from(document.querySelectorAll('video'))
        .filter(v => (v.getAttribute('src') || '').includes('greeting'));
      vs.sort((a, b) => (a.paused - b.paused) ||
                        (b.currentTime - a.currentTime));
      const v = vs[0];
      return v ? {paused: v.paused, muted: v.muted,
                  currentTime: v.currentTime, duration: v.duration,
                  readyState: v.readyState} : null; }""")


def _assert_clip_playing(page):
    _wait(page, """() => Array.from(document.querySelectorAll('video'))
        .some(v => (v.getAttribute('src') || '').includes('greeting') &&
                   !v.paused && !v.muted && v.currentTime > 0.05)""")
    first = _greeting_video(page)
    page.wait_for_timeout(700)
    second = _greeting_video(page)
    assert second and not second["paused"] and not second["muted"], second
    assert second["currentTime"] > first["currentTime"] + 0.2, \
        (first, second)
    return second


def _finish_clip(page):
    page.evaluate("""() => { const vs = Array.from(
        document.querySelectorAll('video'))
        .filter(v => (v.getAttribute('src') || '').includes('greeting')
                     && !v.paused);
      const v = vs[0];
      if (v && isFinite(v.duration)) v.currentTime = v.duration - 0.2; }""")
    _wait(page, "() => document.getElementById('stateLabel')"
                ".textContent.trim() === 'Idle'")


def test_a_fresh_tab_blocked_autoplay_tap_plays_greeting(page):
    """Fresh tab, no gesture: greeting text once, not stuck Speaking,
    Tap visible; clicking it plays the real clip unmuted to Idle."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    assert _hear_visible(page)
    H.assert_no_modal(page)  # greeting page, no popup/dim
    box = H.hear_box(page)
    assert box["inViewport"] and box["label"] == "Hear Lexi speak", box
    assert _greeting_count(page) == 1
    assert _state(page) != "Speaking", _state(page)
    page.click("#hearBtn")
    _assert_clip_playing(page)
    assert _state(page) == "Speaking"
    _finish_clip(page)
    assert _greeting_count(page) == 1
    assert not _hear_visible(page)


def test_b_autoplay_allowed_greeting_plays_without_tap(autoplay_page):
    page = autoplay_page
    _open_panel(page)
    _assert_clip_playing(page)
    assert not _hear_visible(page)
    assert _greeting_count(page) == 1
    _finish_clip(page)
    assert _greeting_count(page) == 1


def test_c_reopen_existing_session_greets_again_transcript_once(page):
    """The 2026-12-19 bug: a fresh tab/reload reattaching to the existing
    session never greeted. It must offer/play the greeting again while
    the transcript greeting stays exactly once."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)
    assert _greeting_count(page) == 1

    page.reload()
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    assert _hear_visible(page), "reopen must offer the greeting again"
    assert _greeting_count(page) == 1, page.inner_text("#transcript")
    assert _state(page) != "Speaking"
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)
    assert _greeting_count(page) == 1


def test_d_crm_pending_answer_once_tts_once(page):
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)
    assert page.evaluate("() => window.__tts.speak") == 0

    page.fill("#textInput", "CRM pending")
    page.click("#sendBtn")
    _wait(page, "() => document.getElementById('transcript')"
                ".innerText.includes('CRM pending')")
    _wait(page, "() => window.__tts.speak >= 1")
    page.wait_for_timeout(800)  # poll cycles must not duplicate it
    text = page.inner_text("#transcript")
    assert text.count("CRM pending:") == 1, text
    assert text.count("Ana Alvarez") >= 1, text
    assert page.evaluate("() => window.__tts.speak") == 1
    assert _greeting_count(page) == 1
    _wait(page, "() => document.getElementById('stateLabel')"
                ".textContent.trim() === 'Idle'")


def test_e_widget_bubble_open_minimize_reopen_answer_once(page):
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    # Bubble picture visible (never a blank bubble).
    assert page.evaluate("""() => { const img =
        document.querySelector('#lexiWidget .lx-bubble img');
      const r = img.getBoundingClientRect();
      return r.width > 10 && r.height > 10 &&
             getComputedStyle(img).display !== 'none'; }""")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    # Opening the widget greets once for this surface (blocked autoplay
    # queues it behind Hear Lexi, or it plays); transcript once.
    _wait(page, "() => document.querySelector('#lexiWidget .lx-turns')"
                ".innerText.includes('dispatcher')")
    assert _greeting_count(page, "#lexiWidget .lx-turns") == 1
    hear = page.evaluate("""() => { const b =
        document.querySelector('#lexiWidget .lx-hear');
      if (!b || b.classList.contains('lx-hidden')) return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0; }""")
    if hear:
        page.click("#lexiWidget .lx-hear")
        _wait(page, """() => { const v = Array.from(
            document.querySelectorAll('#lexiWidget video'))
            .find(v => (v.getAttribute('src') || '')
                         .includes('greeting'));
          return v && !v.paused && !v.muted; }""")
        page.evaluate("""() => { const v = Array.from(
            document.querySelectorAll('#lexiWidget video'))
            .find(v => (v.getAttribute('src') || '')
                         .includes('greeting') && !v.paused);
          if (v && isFinite(v.duration))
            v.currentTime = v.duration - 0.2; }""")
    page.click("#lexiWidget .lx-minimize")
    page.wait_for_selector("#lexiWidget .lx-panel", state="hidden")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    page.wait_for_timeout(600)
    assert _greeting_count(page, "#lexiWidget .lx-turns") == 1

    page.fill('#lexiWidget input[aria-label="Type to Lexi"]',
              "CRM pending")
    page.click("#lexiWidget .lx-send")
    _wait(page, "() => document.querySelector('#lexiWidget .lx-turns')"
                ".innerText.includes('CRM pending:')")
    page.wait_for_timeout(800)
    text = page.inner_text("#lexiWidget .lx-turns")
    assert text.count("CRM pending:") == 1, text
    assert _greeting_count(page, "#lexiWidget .lx-turns") == 1


def test_f_printed_mode_no_speech_no_clip(page):
    page.server.set_settings(mode="printed")
    _open_panel(page)
    _wait(page, "() => document.getElementById('transcript')"
                ".innerText.includes('dispatcher')")
    page.wait_for_timeout(800)
    assert _greeting_count(page) == 1
    assert not _hear_visible(page)
    assert page.evaluate("() => window.__tts.speak") == 0
    greeting_plays = page.evaluate(
        "() => window.__plays.filter(p => p.src.includes('greeting')"
        " && !p.muted).length")
    assert greeting_plays == 0
    assert _state(page) == "Text only"


def test_g_minimized_persisted_blocked_greeting_unminimizes(
        minimized_page):
    """Regression: Tap button inside #chatCard was hidden by the
    persisted minimized state, so the blocked greeting was unreachable."""
    page = minimized_page
    page.goto(page.base + "/lexi/")
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    assert _hear_visible(page), "hearBtn must be reachable, not minimized away"
    assert not page.evaluate(
        "() => document.body.classList.contains('minimized')")
    assert _greeting_count(page) == 1
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)


def test_h_avatar_off_greeting_uses_tts_fallback(page):
    """Avatar off / reduced motion: playClip used to call onEnded with
    no audio at all. The greeting must fall back to TTS, never silence."""
    page.server.set_settings(avatar_on=False)
    _open_panel(page)
    _wait(page, "() => window.__tts.speak >= 1")
    page.wait_for_timeout(500)
    assert page.evaluate("() => window.__tts.speak") == 1
    assert GREETING.split(" here")[0] in \
        page.evaluate("() => window.__tts.texts.join(' ')")
    assert _greeting_count(page) == 1
    assert not _hear_visible(page)


def test_i_textbox_click_plays_greeting_once(page):
    """2026-12-20 popup removal supersedes the overlay/Not now
    behaviour: the greeting page is visible immediately (no
    modal), and clicking into the text box is a genuine first
    interaction - it plays the held greeting serially once and
    never replays it on a second textbox click."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    assert _hear_visible(page)
    H.assert_no_modal(page)
    assert page.evaluate(
        "() => !document.getElementById('hearDismissBtn')")
    page.click("#textInput")
    _assert_clip_playing(page)
    _finish_clip(page)
    assert not _hear_visible(page)
    assert _greeting_count(page) == 1
    page.click("#textInput")
    page.wait_for_timeout(500)
    assert not _hear_visible(page), "textbox click must not replay"
    greetings = [i for i in page.evaluate(
        "() => window.__audio.intervals")
        if "greeting" in i["label"]]
    assert len(greetings) == 1, greetings
    assert _greeting_count(page) == 1


def test_j_widget_greeting_transcript_once_across_reload(page):
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    page.click("#lexiWidget .lx-bubble")
    _wait(page, "() => document.querySelector('#lexiWidget .lx-turns')"
                ".innerText.includes('dispatcher')")
    assert _greeting_count(page, "#lexiWidget .lx-turns") == 1
    page.reload()
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    # Expanded state persists; greeting is offered again on the fresh
    # surface load but the transcript still shows it exactly once.
    _wait(page, "() => document.querySelector('#lexiWidget .lx-turns')"
                ".innerText.includes('dispatcher')")
    page.wait_for_timeout(800)
    assert _greeting_count(page, "#lexiWidget .lx-turns") == 1
    assert re.search(r"Hear Lexi|Speaking|Idle",
                     page.inner_text("#lexiWidget"))

def _blocked_box(page):
    """Blocked-autoplay state (2026-12-20, no popup): greeting,
    stage and transcript visible immediately, inline Hear Lexi
    button in the viewport, no modal/dim, no focus steal."""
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
              focused: document.activeElement &&
                       document.activeElement.id,
              caption: document.getElementById('caption')
                         .textContent,
              stageVisible: stage.width > 10 && stage.height > 10,
              transcriptVisible: document.getElementById('transcript')
                .getBoundingClientRect().height > 0};
    }""")


def test_k_no_modal_greeting_visible_arbitrary_click_plays(page):
    """Popup removal (David, 2026-12-20): blocked greeting goes
    straight to the greeting page - no modal/dim/blocking card,
    stage+caption+transcript visible, small inline Hear Lexi
    button in the viewport - and a click at an arbitrary corner
    point (no selector, no auto-scroll) plays the real greeting
    clip unmuted, once."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    box = _blocked_box(page)
    assert not box["hearHidden"], box
    assert box["inViewport"], box
    assert box["label"] == "Hear Lexi speak", box
    assert box["focused"] != "hearBtn", box  # no focus steal
    assert "dispatcher" in box["caption"], box
    assert box["stageVisible"] and box["transcriptVisible"], box
    assert _state(page) != "Speaking"
    page.mouse.click(10, 10)
    _assert_clip_playing(page)
    assert _blocked_box(page)["hearHidden"]
    _finish_clip(page)
    assert _greeting_count(page) == 1


def test_l_any_key_unlocks(page):
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    page.keyboard.press("x")
    _assert_clip_playing(page)
    _finish_clip(page)
    assert _greeting_count(page) == 1


def test_m_esc_dismisses_minimizes_never_plays(page):
    """Esc dismisses the held queue + minimizes, silently, with
    the caption/transcript left in place (no popup involved)."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    page.keyboard.press("Escape")
    page.wait_for_timeout(600)
    H.assert_no_modal(page)
    assert not _hear_visible(page)
    assert page.evaluate(
        "() => document.body.classList.contains('minimized')")
    assert _state(page) == "Idle", _state(page)
    assert "dispatcher" in page.inner_text("#caption")
    assert _greeting_count(page) == 1
    assert page.evaluate("""() => !Array.from(
        document.querySelectorAll('video')).some(v =>
        (v.getAttribute('src') || '').includes('greeting') &&
        !v.paused && !v.muted)""")
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0


def test_n_edge_tip_in_settings_only_no_popup(page):
    """The Edge Media-autoplay Allow tip is Settings/help text
    only (2026-12-20): no popup tip on the first OR second
    blocked open, and no hearTip/hearPolicy elements at all."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    assert page.evaluate(
        "() => !document.getElementById('hearTip') &&"
        " !document.getElementById('hearPolicy')")
    settings = page.inner_text("#settingsCard")
    assert "Media autoplay" in settings and "Allow" in settings, \
        settings[-1200:]
    assert "cannot bypass" in settings, settings[-1200:]
    page.reload()
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    assert _hear_visible(page)
    assert _greeting_count(page) == 1


def test_o_activation_present_greeting_not_held(autoplay_page):
    """Opened with user activation in this document: the greeting
    attempts playback immediately and is never held behind the
    button. (Autoplay-allowed variant; the desktop Home-card
    click cannot supply this activation - see spec section 23.)"""
    page = autoplay_page
    _open_panel(page)
    _assert_clip_playing(page)
    assert page.evaluate(
        "() => !!(navigator.userActivation &&"
        " navigator.userActivation.hasBeenActive)")
    H.assert_no_modal(page)
    assert not _hear_visible(page)
    _finish_clip(page)


def _open_widget_expanded(page):
    """Widget left expanded across loads: greeting is offered at
    load with no gesture, so it blocks behind the inline Hear
    Lexi button inside the widget panel (no covering overlay)."""
    page.add_init_script(
        "localStorage.setItem('lexi_widget_expanded_crm_me', '1');")
    page.goto(page.base + "/crm/")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    _wait(page, "() => { const b ="
                " document.querySelector('#lexiWidget .lx-hear');"
                " return b && !b.classList.contains('lx-hidden'); }")


def test_p_widget_no_overlay_host_click_no_play_esc_dismisses(page):
    """Widget popup removal: no covering overlay, inline button
    inside the panel and in the viewport, caption/transcript
    visible; a host-app click must NOT start speech; Esc (with
    focus in the widget) dismisses + minimizes, never plays."""
    _open_widget_expanded(page)
    H.assert_no_modal(page)
    box = page.evaluate("""() => {
      const b = document.querySelector('#lexiWidget .lx-hear');
      const p = document.querySelector('#lexiWidget .lx-panel');
      const r = b.getBoundingClientRect();
      const pr = p.getBoundingClientRect();
      return {x: r.x, y: r.y, width: r.width, height: r.height,
              px: pr.x, py: pr.y, pw: pr.width, ph: pr.height,
              vw: window.innerWidth, vh: window.innerHeight,
              label: b.getAttribute('aria-label') || '',
              caption: document.querySelector(
                '#lexiWidget .lx-caption').textContent,
              turnsVisible: document.querySelector(
                '#lexiWidget .lx-turns')
                .getBoundingClientRect().height > 0};
    }""")
    assert box["label"] == "Hear Lexi speak", box
    assert box["x"] >= box["px"] - 1 and box["y"] >= box["py"] - 1, box
    assert box["x"] + box["width"] <= box["px"] + box["pw"] + 1, box
    assert box["x"] >= 0 and box["y"] >= 0, box
    assert box["x"] + box["width"] <= box["vw"] + 1, box
    assert box["y"] + box["height"] <= box["vh"] + 1, box
    assert "dispatcher" in box["caption"], box
    assert box["turnsVisible"], box
    # Host-app click (outside the widget): speech must not start.
    page.mouse.click(10, 10)
    page.wait_for_timeout(600)
    assert page.evaluate(
        "() => !document.querySelector('#lexiWidget .lx-hear')"
        ".classList.contains('lx-hidden')"), "host click released queue"
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0
    page.focus("#lexiWidget .lx-hear")
    page.keyboard.press("Escape")
    page.wait_for_timeout(600)
    page.wait_for_selector("#lexiWidget .lx-panel", state="hidden")
    assert page.evaluate("""() => !Array.from(
        document.querySelectorAll('#lexiWidget video')).some(v =>
        (v.getAttribute('src') || '').includes('greeting') &&
        !v.paused && !v.muted)""")
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0


def test_q_widget_key_in_widget_unlocks_host_key_does_not(page):
    _open_widget_expanded(page)
    H.assert_no_modal(page)
    # Key press with focus in the host app: must not release.
    # (expand() focuses the widget minimize button on load, so
    # blur first - that focused state IS widget interaction.)
    page.evaluate("() => document.activeElement &&"
                  " document.activeElement.blur()")
    page.keyboard.press("x")
    page.wait_for_timeout(500)
    assert page.evaluate(
        "() => !document.querySelector('#lexiWidget .lx-hear')"
        ".classList.contains('lx-hidden')"), "host key released queue"
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0
    # Key press inside the widget: plays the greeting.
    page.focus("#lexiWidget .lx-hear")
    page.keyboard.press("x")
    _wait(page, """() => Array.from(
        document.querySelectorAll('#lexiWidget video'))
        .some(v => (v.getAttribute('src') || '')
                     .includes('greeting') &&
                   !v.paused && !v.muted && v.currentTime > 0.05)""")
    H.assert_no_modal(page)
    assert page.evaluate(
        "() => document.querySelector('#lexiWidget .lx-hear')"
        ".classList.contains('lx-hidden')")


def test_r_typing_no_trigger_send_supersedes_greeting(page):
    """Typing a question must not blast the held greeting, and
    Send supersedes it: the answer speaks, the stale greeting
    clip never plays (2026-12-20 interaction rules)."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    page.focus("#textInput")  # keyboard focus, no pointerdown
    page.keyboard.type("CRM pending")
    page.wait_for_timeout(500)
    assert _hear_visible(page), "typing released the greeting"
    assert page.evaluate(
        "() => window.__audio.intervals.length") == 0
    page.keyboard.press("Enter")  # Send
    _wait(page, "() => document.getElementById('transcript')"
                ".innerText.includes('CRM pending:')")
    _wait(page, "() => window.__tts.speak >= 1")
    page.wait_for_timeout(600)
    assert not _hear_visible(page)
    greetings = [i for i in page.evaluate(
        "() => window.__audio.intervals")
        if "greeting" in i["label"]]
    assert greetings == [], greetings
    assert _greeting_count(page) == 1


def test_s_stage_click_plays_greeting_once(page):
    """Clicking Lexi's stage/picture is a genuine first
    interaction: greeting plays once; a second stage click
    after it settles does not replay it."""
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn')"
                ".classList.contains('hidden')")
    H.assert_no_modal(page)
    box = page.evaluate("""() => { const r = document
        .getElementById('avatarBox').getBoundingClientRect();
      return {x: r.x + r.width / 2, y: r.y + r.height / 2}; }""")
    page.mouse.click(box["x"], box["y"])
    _assert_clip_playing(page)
    _finish_clip(page)
    page.mouse.click(box["x"], box["y"])
    page.wait_for_timeout(600)
    greetings = [i for i in page.evaluate(
        "() => window.__audio.intervals")
        if "greeting" in i["label"]]
    assert len(greetings) == 1, greetings
    assert _greeting_count(page) == 1
