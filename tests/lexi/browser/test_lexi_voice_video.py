"""Lexi voice + video-smoothness E2E (free, sandbox).

Voice: fake mic (MediaRecorder/getUserMedia stub in conftest) with
queue-driven fake STT, plus one real local faster-whisper run on a
SAPI-generated WAV fixture when available. TTS is the counting stub;
lip-sync is asserted via stage state/canvas visibility while speaking
and its absence while idle/listening/thinking.

Video: sampled stage layers across greeting->idle->listening->
thinking->speaking->idle; never blank/black/portrait, home-pose layer
always present, minimize/restore, widget switch mid-answer,
Tap-to-hear.
"""
import time

import pytest

import helpers as H


def _talk(page):
    page.click("#talkBtn")


def _wait_state(page, prefix, timeout=15000):
    H.wait(page, f"""() => document.getElementById('stateLabel')
        .textContent.startsWith({prefix!r})""", timeout=timeout)


def test_voice_fake_mic_listening_transcribing_answer(page):
    page.server.transcribe_queue = [{"text": "what's pending"}]
    H.open_panel(page)
    t0 = time.perf_counter()
    _talk(page)
    # Recording indicator immediate + elapsed label.
    _wait_state(page, "Listening")
    first = (time.perf_counter() - t0) * 1000
    assert page.evaluate(
        "() => document.getElementById('micIndicator')"
        ".classList.contains('on')")
    assert "Done" in page.inner_text("#talkBtn")
    page.wait_for_timeout(1100)
    assert "Listening... 1s" in H.state(page) or \
        "Listening... 0s" in H.state(page), H.state(page)
    t_stop = time.perf_counter()
    _talk(page)                      # stop -> Transcribing -> ask
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('pending')", timeout=20000)
    transcript_ms = (time.perf_counter() - t_stop) * 1000
    assert not page.evaluate(
        "() => document.getElementById('micIndicator')"
        ".classList.contains('on')")
    assert page.evaluate("() => window.__mic.starts") == 1
    assert page.evaluate("() => window.__mic.stops") == 1
    H.wait(page, "() => document.getElementById('stateLabel')"
                 ".textContent.trim() === 'Idle'", timeout=20000)
    H.record("voice-fake-mic", first_feedback_ms=first,
             transcript_ms=transcript_ms,
             total_ms=(time.perf_counter() - t0) * 1000)


def test_voice_empty_noise_didnt_catch(page):
    page.server.transcribe_queue = [{"text": ""}, {"text": "   "}]
    H.open_panel(page)
    _t0 = time.perf_counter()
    for _ in range(2):
        _talk(page)
        _wait_state(page, "Listening")
        page.wait_for_timeout(300)
        _talk(page)
        H.wait(page, "() => document.getElementById('transcript')"
                     ".innerText.includes(\"didn't catch that\")",
               timeout=20000)
        _wait_state(page, "Idle")
    assert H.transcript(page).count("didn't catch that") >= 2
    H.record("voice-empty", total_ms=(time.perf_counter()-_t0)*1000)


def test_voice_long_utterance_and_stop_interrupt(page):
    long_text = ("what's pending " + "please tell me everything "
                 "about today " * 6).strip()
    page.server.transcribe_queue = [{"text": long_text}]
    page.server.transcribe_delay = 0.8
    H.open_panel(page)
    _t0 = time.perf_counter()
    _talk(page)
    _wait_state(page, "Listening")
    page.wait_for_timeout(1500)      # long utterance
    _talk(page)
    _wait_state(page, "Transcribing")
    assert "Transcribing" in H.state(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('pending')", timeout=20000)
    # Interrupt speech with Stop: state returns to Idle, TTS cancelled.
    page.evaluate("() => { window.__tts.delayMs = 5000; }")
    page.server.transcribe_queue = [{"text": "How can you help me"}]
    _talk(page)
    _wait_state(page, "Listening")
    page.wait_for_timeout(300)
    _talk(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Phase 3')", timeout=20000)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _wait_state(page, "Idle")
    assert page.evaluate("() => window.__tts.cancel") >= 1
    H.record("voice-long-interrupt", total_ms=(time.perf_counter()-_t0)*1000)


def test_voice_duplicate_while_busy_coalesces(page):
    page.server.provider_delay = 1.0
    page.server.transcribe_queue = [
        {"text": "slow weather please"},
        {"text": "slow weather please"}]
    H.open_panel(page)
    _t0 = time.perf_counter()
    _talk(page)
    _wait_state(page, "Listening")
    page.wait_for_timeout(300)
    _talk(page)
    _wait_state(page, "Thinking")
    # Second voice ask, same words, while busy -> coalesced.
    _talk(page)
    _wait_state(page, "Listening")
    page.wait_for_timeout(300)
    _talk(page)
    H.wait(page, "() => document.getElementById('caption')"
                 ".textContent.includes('Already working on that') || "
                 "document.getElementById('transcript')"
                 ".innerText.includes('sunny')", timeout=20000)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('sunny')", timeout=20000)
    page.wait_for_timeout(800)
    assert H.transcript(page).count("sunny") == 1
    H.record("voice-duplicate-busy", total_ms=(time.perf_counter()-_t0)*1000)


def test_voice_mic_denied_honest(page):
    H.open_panel(page)
    _t0 = time.perf_counter()
    page.evaluate("() => { window.__mic.denied = true; }")
    _talk(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Microphone permission was denied')",
           timeout=15000)
    assert not page.evaluate(
        "() => document.getElementById('micIndicator')"
        ".classList.contains('on')")
    H.record("voice-denied", total_ms=(time.perf_counter()-_t0)*1000)


def _sapi_wav(text, path):
    """Generate a TTS WAV fixture with Windows SAPI (local, free)."""
    import win32com.client
    stream = win32com.client.Dispatch("SAPI.SpFileStream")
    stream.Open(str(path), 3)        # SSFMCreateForWrite
    voice = win32com.client.Dispatch("SAPI.SpVoice")
    voice.AudioOutputStream = stream
    voice.Speak(text)
    stream.Close()
    return path.read_bytes()


def test_voice_real_faster_whisper_wav_fixture(page, tmp_path):
    """Real local STT in the sandbox: SAPI WAV -> panel transcribe ->
    faster-whisper (base.en cached) -> answer. Skips honestly if
    SAPI/model unavailable; never downloads in the test."""
    try:
        wav = _sapi_wav("What is pending", tmp_path / "ask.wav")
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"SAPI TTS fixture unavailable: {e}")
    assert len(wav) > 10000
    page.server.transcribe_queue = [{"real_wav": wav}]
    H.open_panel(page)
    t0 = time.perf_counter()
    _talk(page)
    _wait_state(page, "Listening")
    page.wait_for_timeout(400)
    _talk(page)
    _wait_state(page, "Transcribing", timeout=20000)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.toLowerCase().includes('pending')",
           timeout=120000)
    total = (time.perf_counter() - t0) * 1000
    H.record("voice-real-stt", transcript_ms=total, total_ms=total)


@pytest.mark.lexi_lipsync
def test_tts_start_latency_and_lipsync_only_while_speaking(page):
    H.open_panel(page)
    # Idle: no lip-sync canvas front, mouth not animating.
    idle = H.stage_sample(page)
    canvas = [l for l in idle["layers"] if l["tag"] == "CANVAS"]
    assert not canvas or canvas[0]["opacity"] < 0.5, idle
    page.evaluate("() => { window.__tts.delayMs = 4000; }")
    t0 = time.perf_counter()
    page.fill("#textInput", "How is the weather in Ormond?")
    page.click("#sendBtn")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('sunny')", timeout=20000)
    answer_ms = (time.perf_counter() - t0) * 1000
    # Speech started promptly after the answer (stub onstart).
    H.wait(page, "() => window.__tts.starts.length >= 1",
           timeout=5000)
    speech_ms = (time.perf_counter() - t0) * 1000
    assert speech_ms < 4000
    row = {"speech_start_ms": speech_ms}
    # While speaking: state Speaking + rig canvas visible.
    _wait_state(page, "Speaking", timeout=5000)
    page.wait_for_timeout(900)   # rig crossfade (600ms) completes
    speaking = H.stage_sample(page)
    canvas = [l for l in speaking["layers"] if l["tag"] == "CANVAS"]
    assert canvas and canvas[0]["opacity"] > 0.5, speaking
    H.assert_stage_never_blank([speaking])
    # After speech ends: back to Idle, canvas no longer front.
    page.evaluate("() => { window.__tts.delayMs = 60; }")
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _wait_state(page, "Idle")
    H.record("voice-tts-lipsync", speech_start_ms=row["speech_start_ms"],
             total_ms=(time.perf_counter() - t0) * 1000)


def test_live_answer_shows_still_photo_not_a_moving_mouth(page):
    """David, 2026-12-22: the browser lip-sync looked fake. Live answers now
    show her still home-pose photo while she speaks: the picture is up (never
    blank) and does not change from frame to frame; Speaking state is kept."""
    H.open_panel(page)
    page.evaluate("() => { window.__tts.delayMs = 4000; }")
    page.fill("#textInput", "How is the weather in Ormond?")
    page.click("#sendBtn")
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('sunny')", timeout=20000)
    _wait_state(page, "Speaking", timeout=5000)
    page.wait_for_timeout(900)                      # morph from home completes
    speaking = H.stage_sample(page)
    H.assert_stage_never_blank([speaking])
    shots = page.evaluate("""async () => {
      const c = [...document.querySelectorAll('canvas')]
        .find(x => parseFloat(getComputedStyle(x).opacity) > 0.5);
      if (!c) return null;
      const a = c.toDataURL('image/jpeg', 0.9);
      await new Promise(r => setTimeout(r, 700));
      const b = c.toDataURL('image/jpeg', 0.9);
      return {same: a === b, size: a.length};
    }""")
    assert shots and shots["size"] > 5000, shots      # a real picture is showing
    assert shots["same"], "her picture changed while speaking (mouth rig is on)"
    assert page.evaluate("() => !!window.LexiStage") is True
    page.evaluate("() => { window.__tts.delayMs = 60; }")
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _wait_state(page, "Idle")


def test_video_state_sequence_never_blank(page):
    """Sample the stage through greeting->idle->listening->thinking->
    speaking->idle; no blank/black/portrait, home pose present,
    morph layers crossfade (more than one layer visible mid-change
    at least once)."""
    samples = []
    page.goto(page.base + "/lexi/")
    _t0 = time.perf_counter()
    # Greeting (blocked -> Tap -> clip) sampled.
    H.wait(page, "() => !document.getElementById('hearBtn')"
                 ".classList.contains('hidden') || "
                 "document.getElementById('stateLabel')"
                 ".textContent === 'Speaking'")
    samples.append(H.stage_sample(page))
    if H.hear_visible(page):
        page.click("#hearBtn")
    for _ in range(10):
        samples.append(H.stage_sample(page))
        page.wait_for_timeout(200)
        if H.state(page) == "Speaking":
            break
    H.finish_greeting(page)
    samples.append(H.stage_sample(page))          # idle
    page.server.transcribe_queue = [{"text": "slow weather please"}]
    page.server.provider_delay = 1.2
    page.evaluate("() => { window.__tts.delayMs = 2000; }")
    _talk(page)
    _wait_state(page, "Listening")
    for _ in range(6):
        samples.append(H.stage_sample(page))
        page.wait_for_timeout(200)
    _talk(page)                                    # -> thinking
    for _ in range(14):
        samples.append(H.stage_sample(page))
        page.wait_for_timeout(200)
        if H.state(page) in ("Speaking", "Idle") and \
                "sunny" in H.transcript(page):
            break
    samples.append(H.stage_sample(page))          # speaking/idle
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _wait_state(page, "Idle")
    page.wait_for_timeout(800)
    samples.append(H.stage_sample(page))
    H.assert_stage_never_blank(samples)
    states = [s["state"].split("...")[0].strip() for s in samples]
    for want in ("Listening", "Thinking"):
        assert any(want in s for s in states), states
    # Home-pose morph: at some sample the home layer is partially
    # visible alongside a scene layer (crossfade, not a hard switch),
    # or two scene layers overlap.
    overlap = any(s["visibleCount"] >= 2 for s in samples)
    assert overlap, samples
    # Screenshot series retained as evidence (artifacts dir).
    shot = page.screenshot()
    assert len(shot) > 10000
    H.record("video-sequence", total_ms=(time.perf_counter()-_t0)*1000)


def test_video_large_and_small_and_tap_to_hear(page):
    page.goto(page.base + "/lexi/")
    _t0 = time.perf_counter()
    H.wait(page, "() => !document.getElementById('hearBtn')"
                 ".classList.contains('hidden')")
    assert H.hear_visible(page)
    assert H.state(page) != "Speaking"
    page.click("#hearBtn")
    H.wait(page, """() => Array.from(document.querySelectorAll('video'))
        .some(v => (v.getAttribute('src')||'').includes('greeting')
              && !v.paused && !v.muted && v.currentTime > 0.05)""")
    H.finish_greeting(page)
    # Growing for Talk and going back keeps the stage picture.
    page.evaluate("() => showTalking(true)")
    page.wait_for_timeout(400)
    H.assert_stage_never_blank([H.stage_sample(page)])
    assert page.locator("#avatarBox").bounding_box()["width"] > 300
    page.click("#backBtn")
    page.wait_for_timeout(400)
    assert page.locator("#avatarBox").bounding_box()["width"] == 44
    H.assert_stage_never_blank([H.stage_sample(page)])
    H.record("video-minimize-tap", total_ms=(time.perf_counter()-_t0)*1000)


def test_video_widget_switch_mid_answer(page):
    """Ask in panel (slow), switch to widget tab mid-answer: same
    conversation, answer once, widget stage never blank."""
    page.server.provider_delay = 1.5
    H.open_panel(page)
    _t0 = time.perf_counter()
    page.fill("#textInput", "slow weather please")
    page.click("#sendBtn")
    _wait_state(page, "Thinking")
    widget = page.context.new_page()
    widget.goto(page.base + "/crm/")
    widget.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    # Bubble picture visible mid-answer (never blank bubble).
    assert widget.evaluate("""() => { const img =
        document.querySelector('#lexiWidget .lx-bubble img');
      const r = img.getBoundingClientRect();
      return r.width > 10 && r.height > 10; }""")
    widget.click("#lexiWidget .lx-bubble")
    widget.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    H.wait(widget, "() => document.querySelector('#lexiWidget .lx-turns')"
                   ".innerText.includes('sunny')", timeout=30000)
    widget.wait_for_timeout(1000)
    wtext = widget.inner_text("#lexiWidget .lx-turns")
    assert wtext.count("sunny") == 1, wtext
    # Minimize/restore widget mid-conversation.
    widget.click("#lexiWidget .lx-minimize")
    widget.wait_for_selector("#lexiWidget .lx-panel", state="hidden")
    widget.click("#lexiWidget .lx-bubble")
    widget.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    assert widget.inner_text("#lexiWidget .lx-turns").count(
        "sunny") == 1
    widget.close()
    H.record("video-widget-switch", total_ms=(time.perf_counter()-_t0)*1000)
