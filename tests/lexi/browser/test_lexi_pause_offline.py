"""Browser E2E (2026-12-20): pause gating, read-the-transcript,
offline picture, and slow-request != Offline.

Stub TTS (conftest) fires onstart/onend; boundary events are driven
manually here with a long TTS pause, exactly the shape that used to
let the predicted track run ahead into the next words.
"""
import io
import time

import pytest

import helpers as H


@pytest.mark.lexi_lipsync
def test_pause_gate_holds_mouth_closed_until_boundary(page):
    H.open_panel(page)
    page.wait_for_function("() => !!window.LexiStage", timeout=15000)
    info = page.evaluate("""() => {
      const d = document.createElement('div');
      d.id = 'pauseProbe';
      d.style.cssText = 'position:fixed;left:0;top:0;width:270px;' +
        'height:480px;z-index:99999;background:#dfe9ec';
      document.body.appendChild(d);
      window._pauseRig = LexiStage.createStage(d, {});
      const text = 'Hello world. Next sentence, please wait... ' +
                   'then we go on together now.';
      const built = LexiStage.visemesForText(text, {rate: 1});
      window._pauseBuilt = built;
      window._pauseRig.speakText(text, 1);
      window._pauseRig.utteranceStarted();
      // Boundaries for the first sentence only; TTS then pauses
      // far longer than predicted before "Next".
      window._pauseRig.wordBoundary(0, 0.01);
      window._pauseRig.wordBoundary(6, 0.35);
      const p = built.track.find(e => e.pause);
      return {pauseStart: p.start, pauseEnd: p.end,
              nextChar: text.indexOf('Next')};
    }""")
    # Mid-pause: mouth closed, sil weight dominant.
    time.sleep(max(0.05, info["pauseStart"] + 0.15))
    mid = page.evaluate("() => window._pauseRig._debug()")
    assert mid["pause"] is True, mid
    assert mid["open"] < 0.05, mid
    assert mid["silWeight"] is None or mid["silWeight"] > 0.7, mid
    # Well past the PREDICTED pause end, still no boundary for
    # "Next": gate holds, lips do not move ahead into next words.
    # Wait until the rig's own clock is really past the predicted end (a
    # fixed 0.45 s sleep landed within 1-3 ms of the line, 2026-12-21).
    deadline = time.time() + 3.0
    while True:
        time.sleep(0.05)
        held = page.evaluate("() => window._pauseRig._debug()")
        if held["rawTime"] > info["pauseEnd"] + 0.25 or time.time() > deadline:
            break
    assert held["pause"] is True, held
    assert held["open"] < 0.05, held
    assert held["trackTime"] <= info["pauseEnd"] + 0.01, held
    assert held["rawTime"] > info["pauseEnd"] + 0.2, held
    # Boundary for "Next" releases the gate; mouth reopens.
    page.evaluate("""(nextChar) => {
      const d = window._pauseRig._debug();
      window._pauseRig.wordBoundary(nextChar, d.rawTime);
    }""", info["nextChar"])
    time.sleep(0.35)
    after = page.evaluate("() => window._pauseRig._debug()")
    assert after["pause"] is False, after
    page.evaluate("() => window._pauseRig.endVisemes()")


def test_read_transcript_exact_phrase_no_model_stop(page, lexi_server):
    H.open_panel(page)
    # Seed a prior exchange through the deterministic help path.
    H.ask(page, "how can you help me", expect="Phase 1",
          scenario="help-transcript-seed")
    prov_before = len(lexi_server.provider.seen)
    exec_before = len(lexi_server.executor.calls)
    page.evaluate("() => { window.__tts.delayMs = 700; "
                  "window.__tts.texts = []; }")
    page.fill("#textInput", "read the full transcript to me")
    page.click("#sendBtn")
    page.wait_for_function(
        "() => window.__tts.texts.length >= 1", timeout=10000)
    first = page.evaluate("() => window.__tts.texts.slice()")
    assert "full transcript" in first[0], first
    # Stop mid-way: remaining chunks must never speak.
    page.evaluate("() => document.getElementById('stopBtn').click()")
    count_at_stop = page.evaluate("() => window.__tts.texts.length")
    page.wait_for_timeout(1600)
    texts = page.evaluate("() => window.__tts.texts.slice()")
    assert len(texts) <= count_at_stop + 0, texts
    # Zero provider / tool calls for the exact phrase.
    assert len(lexi_server.provider.seen) == prov_before
    assert len(lexi_server.executor.calls) == exec_before
    body = H.transcript(page)
    assert "You said:" in body and "I said:" in body
    assert "[OUTSIDER" not in body and "ERROR calling" not in body
    assert "voice_calls" not in body


def test_read_transcript_speaks_turns_in_order(page, lexi_server):
    H.open_panel(page)
    H.ask(page, "how can you help me", expect="Phase 1",
          scenario="help-transcript-order")
    page.evaluate("() => { window.__tts.delayMs = 40; "
                  "window.__tts.texts = []; }")
    page.fill("#textInput", "read the transcript")
    page.click("#sendBtn")
    page.wait_for_function(
        "() => window.__tts.texts.some(t => t.startsWith('I said:'))"
        " && window.__tts.texts.some(t => t.includes('You said:'))",
        timeout=15000)
    texts = page.evaluate("() => window.__tts.texts.slice()")
    joined = " | ".join(texts)
    assert "full transcript" in texts[0], texts
    # Greeting (Lexi) precedes the user's help ask in the session.
    assert joined.index("I said:") < joined.index("You said:"), texts
    assert "how can you help me" in joined


def test_slow_request_fetch_failure_is_not_offline(page):
    """Message fetch dies (tunnel timeout shape) but the health
    check answers: plain slow line, input restored, NOT Offline."""
    H.open_panel(page)
    # Tunnel 502 shape: non-JSON body, fetch json() rejects.
    page.route("**/lexi-api/message",
               lambda route: route.fulfill(
                   status=200, content_type="text/html",
                   body="Bad Gateway"))
    page.fill("#textInput", "how is the weather")
    page.click("#sendBtn")
    page.wait_for_function(
        "() => document.getElementById('caption').textContent"
        ".includes('took too long')", timeout=15000)
    assert H.state(page) != "Offline"
    assert page.input_value("#textInput") == "how is the weather"
    note = page.inner_text("#offlineNote")
    assert "Offline" not in note


def test_offline_shows_home_pose_not_black(page):
    H.open_panel(page)
    # Real offline: API unreachable too, so poll/heartbeat cannot
    # "recover" the badge while the offline clip plays.
    page.route("**/lexi-api/**",
               lambda route: route.fulfill(
                   status=200, content_type="text/html",
                   body="offline"))
    page.evaluate("() => window.dispatchEvent(new Event('offline'))")
    page.wait_for_function(
        "() => document.getElementById('stateLabel').textContent"
        " === 'Offline'", timeout=20000)
    page.wait_for_timeout(900)  # morph to still home pose
    sample = H.stage_sample(page)
    assert sample["homePresent"], sample
    assert sample["maxOpacity"] > 0.3, sample
    note = page.inner_text("#offlineNote")
    assert "offline" in note.lower()
    # Pixel check: avatar box is a picture, not a black rectangle.
    shot = page.locator("#avatarBox").screenshot()
    from PIL import Image
    img = Image.open(io.BytesIO(shot)).convert("RGB")
    px = list(img.getdata())
    mean = sum(sum(p) / 3 for p in px) / len(px)
    dark = sum(1 for p in px if sum(p) / 3 < 25) / len(px)
    assert mean > 60, (mean, dark)
    assert dark < 0.35, (mean, dark)
    # Recovery: online clears the badge and returns to Idle.
    page.unroute("**/lexi-api/**")
    page.evaluate("() => window.dispatchEvent(new Event('online'))")
    page.wait_for_function(
        "() => document.getElementById('offlineNote').textContent"
        " === ''", timeout=10000)
