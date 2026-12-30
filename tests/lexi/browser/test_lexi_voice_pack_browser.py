"""Lexi voice pack in the real page (2026-12-21).

The server is told (by intercepting /lexi-api/* replies) that her voice pack
is installed, and /lexi-api/tts is faked with a short silent WAV -- no model,
no GPU. Checks: answers play as her audio (not the browser voice), the
browser voice takes over when her voice is unavailable, and Stop silences her.
"""
import io
import json
import time
import wave

import pytest

from test_lexi_browser import _assert_clip_playing, _finish_clip, _open_panel, _wait


def _wav(seconds):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(24000)
        w.writeframes(b"\x00\x00" * int(24000 * seconds))
    return buf.getvalue()


_RECORD_AUDIO = """
window.__audios = [];
const _play = HTMLMediaElement.prototype.play;
HTMLMediaElement.prototype.play = function () {
  if (this.tagName === 'AUDIO' || !this.tagName || this instanceof Audio)
    window.__audios.push(this);
  return _play.apply(this, arguments);
};
"""


TTS_BODIES = []          # every /lexi-api/tts request body the page sent (pitch check)


def _setup(page, tts_status=200, seconds=0.8, times=None):
    calls = []
    TTS_BODIES.clear()

    def inject(route):
        resp = route.fetch()
        try:
            obj = json.loads(resp.body())
        except Exception:
            route.fulfill(response=resp)
            return
        if isinstance(obj, dict):
            obj["voice_pack"] = {"installed": True, "ready": True, "starting": False,
                                 "device": "cuda", "version": "test",
                                 "memory": {"gpu_mb": 3412, "ram_mb": 1840,
                                            "gpu_exact": False}}
        route.fulfill(response=resp, body=json.dumps(obj),
                      headers={**resp.headers, "content-type": "application/json"})

    def tts(route):
        body = json.loads(route.request.post_data or "{}")
        TTS_BODIES.append(body)
        text = body.get("text", "")
        calls.append(text)
        if times is not None:
            times.append(time.time())
        if tts_status == 200:
            # every word "heard" evenly across the clip (real times come from the voice pack)
            ws = [w for w in text.split() if w.strip()]
            step = seconds / max(1, len(ws))
            words = [[w, round(i * step, 3), round((i + 0.8) * step, 3)] for i, w in enumerate(ws)]
            route.fulfill(status=200, body=_wav(seconds),
                          headers={"Content-Type": "audio/wav",
                                   "X-Lexi-Duration": f"{seconds:.3f}",
                                   "X-Lexi-Words": json.dumps(words)})
        else:
            route.fulfill(status=503, content_type="application/json",
                          body=json.dumps({"ok": False, "fallback": True,
                                           "error": "voice pack is starting"}))

    page.add_init_script(_RECORD_AUDIO)
    page.route("**/lexi-api/**", inject)
    page.route("**/lexi-api/tts", tts)        # registered last = matched first
    return calls


def _greet_then_ask(page):
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    page.click("#hearBtn")
    _assert_clip_playing(page)          # greeting stays her real video clip
    _finish_clip(page)
    page.fill("#textInput", "CRM pending")
    page.click("#sendBtn")
    _wait(page, "() => document.getElementById('transcript').innerText.includes('CRM pending')")


def test_answer_plays_in_her_voice_not_browser_voice(page):
    calls = _setup(page)
    _greet_then_ask(page)
    _wait(page, "() => window.__audios.some(a => a.currentTime > 0 || a.ended)")
    assert calls and any("CRM pending" in c or "Ana Alvarez" in c for c in calls), calls
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    assert page.evaluate("() => window.__tts.speak") == 0   # browser voice never used
    assert not any("dispatcher here" in c for c in calls)   # greeting not re-voiced


def test_voice_unavailable_falls_back_to_browser_voice(page):
    calls = _setup(page, tts_status=503)
    _greet_then_ask(page)
    _wait(page, "() => window.__tts.speak >= 1")
    assert len(calls) >= 1
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    n = len(calls)
    page.fill("#textInput", "CRM pending")      # within the back-off: no new /tts tries
    page.click("#sendBtn")
    _wait(page, "() => window.__tts.speak >= 2")
    assert len(calls) == n, calls
    assert page.inner_text("#transcript").count("CRM pending:") == 2
    # Chrome logs its own "Failed to load resource ... 503" for the faked
    # unavailable reply; that one is expected here. Any other error still fails.
    expected = [p for p in page.problems if "status of 503" in p]
    assert 1 <= len(expected) <= len(calls), page.problems
    page.problems[:] = [p for p in page.problems if p not in expected]


_SPY_ALIGN = """() => { const S = window.LexiStage, f = S.alignTrackToWords;
  window.__aligned = 0;
  S.alignTrackToWords = function () { const r = f.apply(this, arguments);
    if (r) window.__aligned++; return r; }; }"""


@pytest.mark.lexi_lipsync
def test_next_lines_are_made_while_she_speaks_and_mouth_uses_real_times(page):
    """David 12:12: 5-8 s silence before each "Phase N" line, mouth drifting.
    Every queued line must be asked for right away (not when the one
    before it ends), and the mouth must be built from the real word times."""
    times = []
    calls = _setup(page, seconds=3.0, times=times)
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)
    page.evaluate(_SPY_ALIGN)
    page.evaluate("""() => {
      speak("Phase 1, setup: say help me set up.", null, null, {target: true});
      speak("Phase 2, pending summaries: ask what's pending.", null, null, {target: true});
      speak("Phase 3, operate AI-Prowler for you.", null, null, {target: true}); }""")
    _wait(page, "() => window.__audios.some(a => !a.paused && a.currentTime > 0.1)")
    page.wait_for_timeout(600)
    # all three asked for while line 1 (3 s) is still playing
    assert len(calls) == 3, calls
    assert times[2] - times[0] < 2.5, [round(t - times[0], 2) for t in times]
    assert page.evaluate("() => window.__audios.filter(a => !a.paused).length") == 1
    _wait(page, "() => window.__aligned >= 1")
    _wait(page, "() => window.__audios.length >= 3", timeout=15000)
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'",
          timeout=15000)
    assert page.evaluate("() => window.__aligned") >= 3
    assert page.evaluate("() => window.__tts.speak") == 0
    assert len(calls) == 3                       # nothing asked for twice


def test_stop_drops_lines_not_yet_made(page):
    calls = _setup(page, seconds=3.0)
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    page.click("#hearBtn")
    _assert_clip_playing(page)
    _finish_clip(page)
    page.route("**/lexi-api/tts", lambda r: (time.sleep(1.5), r.fallback()))   # slow maker
    page.evaluate("""() => { for (let i = 1; i <= 4; i++)
      speak("Line number " + i + " is here.", null, null, {target: true}); }""")
    _wait(page, "() => window.__audios.some(a => !a.paused && a.currentTime > 0.1)", timeout=15000)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    n = len(calls)
    page.wait_for_timeout(4000)
    assert len(calls) <= n + 1, calls            # at most the one already in flight
    assert page.evaluate("() => window.__audios.every(a => a.paused)")


def test_iphone_one_audio_element_started_by_the_tap(page):
    """iPhone silent (David, 2026-12-21): iOS plays page sound only on an
    element started during a tap. On iOS the tap plays a split second of
    silence on Lexi's ONE audio element (and wakes the speech engine), her
    answer then plays on that same element, and the phone reports what
    happened to the PC's Lexi debug log."""
    page.add_init_script("window.__lexiForceIOS = true;")
    calls = _setup(page, seconds=1.0)
    logs = []

    def client_log(route):
        logs.append(json.loads(route.request.post_data or "{}"))
        route.fulfill(status=200, content_type="application/json", body='{"ok":true}')

    page.route("**/lexi-api/client-log", client_log)
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    page.click("#hearBtn")
    # Greeting on iPhone: her real clip's SOUND on the tapped audio element,
    # the video muted for her lips (iOS blocks a late unmuted video).
    _wait(page, """() => { const a = lexiAudioEl; return a && !a.paused &&
        (a.src || '').includes('lexi-greeting.mp4') && a.currentTime > 0.05; }""")
    assert page.evaluate("""() => Array.from(document.querySelectorAll('video'))
        .some(v => (v.getAttribute('src') || '').includes('greeting') && !v.paused && v.muted)""")
    page.evaluate("() => { const a = lexiAudioEl; a.currentTime = a.duration - 0.2; }")
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    page.fill("#textInput", "CRM pending")
    page.click("#sendBtn")
    _wait(page, "() => document.getElementById('transcript').innerText.includes('CRM pending')")
    _wait(page, "() => window.__audios.length >= 2")
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    info = page.evaluate("""() => ({
      unique: new Set(window.__audios.filter(a => a.tagName === 'AUDIO' || a instanceof Audio)).size,
      primed: audioPrimed, speechPrimed: speechPrimed })""")
    assert info["unique"] == 1, info            # every line on the one tapped element
    assert info["primed"] and info["speechPrimed"], info
    assert calls, "her voice was not requested"
    page.wait_for_timeout(1800)                # the report is batched (1.5 s)
    kinds = [e["kind"] for b in logs for e in b["events"]]
    assert "voice_play_ok" in kinds, kinds
    assert all("text" not in e for b in logs for e in b["events"])   # codes only


def test_iphone_widget_tap_starts_sound_and_reuses_one_element(page):
    """The Lexi bubble inside the CRM/Jobs apps on an iPhone: a tap inside
    the widget plays a split second of silence on its one audio element, and
    her answer then plays on that same element."""
    page.add_init_script("window.__lexiForceIOS = true;")
    calls = _setup(page, seconds=0.8)
    page.goto(page.base + "/crm/")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    page.click("#lexiWidget .lx-turns")
    _wait(page, "() => window.__audios.length >= 1")
    # started inside the tap: a moment of silence, or (same tap) her greeting clip's sound
    assert page.evaluate("""() => { const s = window.__audios[0].src || '';
        return s.startsWith('blob:') || s.includes('lexi-greeting.mp4'); }""")
    page.fill("#lexiWidget .lx-bar textarea", "CRM pending")
    page.click("#lexiWidget .lx-send")
    _wait(page, "() => window.__audios.length >= 2")
    _wait(page, "() => window.__audios.some(a => a.currentTime > 0.2 || a.ended)")
    assert calls, "her voice was not requested"
    assert page.evaluate("() => new Set(window.__audios).size") == 1


def test_iphone_slow_greeting_still_plays_her_real_recording(page):
    """David, 2026-12-21: on the iPhone "What's on today?" sounded different
    from the web. iPhone Safari loads only a paused clip's metadata, so the
    old 1.5 s "first frame loaded" wait always ran out, and the backup said the
    greeting in her CLONED voice instead of her real recording. On iPhone a
    clip that is merely slow now still plays as her real recording."""
    page.add_init_script("window.__lexiForceIOS = true;")
    calls = _setup(page, seconds=0.6)
    page.route("**/lexi/media/lexi-greeting.mp4",
               lambda r: (time.sleep(2.2), r.fallback()))      # slower than 1.5 s
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')",
          timeout=20000)
    page.click("#hearBtn")
    _wait(page, """() => { const a = lexiAudioEl; return a && !a.paused &&
        (a.src || '').includes('lexi-greeting.mp4') && a.currentTime > 0.05; }""",
          timeout=20000)
    assert not any("dispatcher" in c for c in calls), calls   # not the cloned voice


def test_clip_file_that_will_not_load_never_blocks_her_answers(page):
    """On the phone the greeting file would not load (no byte ranges), the
    queue held for Hear Lexi forever and every answer behind it stayed
    silent. A clip that cannot LOAD is now said in her voice instead."""
    calls = _setup(page, seconds=0.6)
    page.route("**/lexi/media/lexi-greeting.mp4",
               lambda r: r.fulfill(status=404, body="gone"))
    _open_panel(page)
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')")
    page.click("#hearBtn")
    _wait(page, "() => window.__audios.length >= 1")          # greeting words, her voice
    assert any("dispatcher" in c for c in calls), calls
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'",
          timeout=15000)
    page.fill("#textInput", "CRM pending")
    page.click("#sendBtn")
    for _ in range(60):                                       # the answer is not stuck
        if any("CRM pending" in c or "Ana Alvarez" in c for c in calls):
            break
        page.wait_for_timeout(200)
    assert any("CRM pending" in c or "Ana Alvarez" in c for c in calls), calls
    # Chrome's own console lines for this test's deliberate missing clip (404 and the
    # autoplay refusal before the tap) are expected; anything else still fails.
    page.problems[:] = [p for p in page.problems if not (
        "status of 404" in p or "didn't interact with the document" in p or
        "ERR_FILE_NOT_FOUND" in p)]


def test_speech_speed_controls_her_own_voice(page):
    """David, 2026-12-21: the speech-rate setting did nothing on the web
    (it only reached the browser voice) and the thin slider was hard to use
    on an iPhone. Now big -/+ buttons with a % readout set the speed, and her
    own voice plays at that speed, same tone, mouth moving with it."""
    calls = _setup(page, seconds=0.8)
    _greet_then_ask(page)
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    assert page.evaluate("() => document.getElementById('rateLabel').textContent") == "100%"
    for _ in range(5):                                  # 100% -> 150%, 10% a tap
        page.evaluate("() => document.getElementById('rateUp').click()")
    assert page.inner_text("#rateLabel") == "150%"
    _wait(page, "() => Math.abs(settings.speech_rate - 1.5) < 1e-6")   # saved
    assert page.evaluate("() => parseFloat(document.getElementById('setRate').value)") == 1.5
    page.evaluate("() => document.getElementById('rateDown').click()")
    assert page.inner_text("#rateLabel") == "140%"
    _wait(page, "() => Math.abs(settings.speech_rate - 1.4) < 1e-6")
    n = len(calls)
    page.fill("#textInput", "CRM pending")
    page.click("#sendBtn")
    _wait(page, """() => { const a = window.__audios[window.__audios.length - 1];
        return a && (a.src || '').startsWith('blob:') && Math.abs(a.playbackRate - 1.4) < 1e-6; }""")
    assert len(calls) > n
    assert page.evaluate("() => { const a = window.__audios[window.__audios.length - 1];"
                         " return a.preservesPitch !== false; }")          # same tone
    # limits: never below 50% or above 200%
    for _ in range(20):
        page.evaluate("() => document.getElementById('rateDown').click()")
    assert page.inner_text("#rateLabel") == "50%"
    for _ in range(25):
        page.evaluate("() => document.getElementById('rateUp').click()")
    assert page.inner_text("#rateLabel") == "200%"


def test_voice_test_button_plays_greeting_words_at_chosen_speed(page):
    """David, 2026-12-21: a Test voice button next to speed/pitch, to hear
    the setting on her greeting words. With her own voice ready it is her
    voice at the chosen speed (not the recorded clip, which never changes
    speed)."""
    calls = _setup(page, seconds=0.8)
    _greet_then_ask(page)
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    for _ in range(2):                                   # 120%
        page.evaluate("() => document.getElementById('rateUp').click()")
    n = len(calls)
    page.evaluate("() => document.getElementById('voiceTestBtn').click()")
    _wait(page, """() => { const a = window.__audios[window.__audios.length - 1];
        return a && (a.src || '').startsWith('blob:') && !a.paused &&
               Math.abs(a.playbackRate - 1.2) < 1e-6; }""")
    assert any("dispatcher" in c for c in calls[n:]), calls[n:]
    assert "speed and pitch" in page.inner_text("#voiceTestHint")
    assert page.evaluate("() => window.__tts.speak") == 0          # not the device voice


def test_voice_pitch_reaches_her_own_voice_at_once(page):
    """David, 2026-12-22: the pitch control did nothing on her own voice, and
    "(device voice only)" meant nothing to him. Now the label is plain, and a
    Test voice right after tapping + asks her voice for the new pitch (no wait
    for the save)."""
    calls = _setup(page, seconds=0.8)
    _greet_then_ask(page)
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    assert page.text_content("#pitchTitle").strip() == "Voice pitch"
    card = page.text_content("#settingsCard").lower()
    assert "device voice only" not in card and "pitch is for the device voice" not in card
    page.evaluate("() => document.getElementById('pitchUp').click()")      # 110%
    assert page.text_content("#pitchLabel") == "110%"
    n = len(TTS_BODIES)
    page.evaluate("() => document.getElementById('voiceTestBtn').click()")
    _wait(page, """() => { const a = window.__audios[window.__audios.length - 1];
        return a && (a.src || '').startsWith('blob:') && !a.paused; }""")
    sent = [b for b in TTS_BODIES[n:] if "dispatcher" in b.get("text", "")]
    assert sent and abs(float(sent[0]["pitch"]) - 1.1) < 1e-6, TTS_BODIES[n:]
    assert any("dispatcher" in c for c in calls[n:])


def test_voice_test_button_device_voice_uses_speed_and_pitch(page):
    """Without her own voice the test speaks with the device voice, using
    both speed and pitch."""
    _setup(page, tts_status=503)
    _greet_then_ask(page)
    _wait(page, "() => window.__tts.speak >= 1")
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    page.evaluate("""() => { window.__rp = []; const s = window.speechSynthesis,
        orig = s.speak.bind(s);
        s.speak = function (u) { window.__rp.push([u.rate, u.pitch, u.text]); return orig(u); }; }""")
    page.evaluate("() => { document.getElementById('rateDown').click();"
                  " document.getElementById('pitchUp').click();"
                  " document.getElementById('pitchUp').click(); }")
    page.evaluate("() => document.getElementById('voiceTestBtn').click()")
    _wait(page, "() => window.__rp.some(r => r[2].includes('dispatcher'))")
    rate, pitch, _ = page.evaluate(
        "() => window.__rp.find(r => r[2].includes('dispatcher'))")
    assert abs(rate - 0.9) < 1e-6 and abs(pitch - 1.2) < 1e-6
    assert "speed and pitch" in page.inner_text("#voiceTestHint")
    expected = [p for p in page.problems if "status of 503" in p]
    page.problems[:] = [p for p in page.problems if p not in expected]


def test_voice_test_button_in_printed_mode_says_how(page):
    _setup(page)
    _open_panel(page)
    page.evaluate("() => { settings.mode = 'printed'; }")
    page.evaluate("() => document.getElementById('voiceTestBtn').click()")
    assert "Choose Voice or Text + Voice" in page.inner_text("#voiceTestHint")
    page.wait_for_timeout(400)
    assert page.evaluate("() => window.__tts.speak") == 0


@pytest.mark.lexi_lipsync
def test_mouth_follows_speed_and_clips_stay_normal_speed(page):
    """Her mouth track is squeezed/stretched with the speed, so lips stay on
    the faster/slower audio; her recorded clips always play at normal speed
    (their video is fixed), even on the shared iPhone audio element."""
    _setup(page)
    _open_panel(page)
    _wait(page, "() => !!window.LexiStage")
    ends = page.evaluate("""() => {
      const v = {dur: 2.0, words: []};
      const end = t => t[t.length - 1].end;
      return [end(lexiVoiceTrack('Three jobs are pending today.', v, 1)),
              end(lexiVoiceTrack('Three jobs are pending today.', v, 2)),
              end(lexiVoiceTrack('Three jobs are pending today.', v, 0.5))]; }""")
    assert abs(ends[0] - 2.0) < 0.05
    assert abs(ends[1] - 1.0) < 0.05 and abs(ends[2] - 4.0) < 0.1
    # a clip on the iPhone path resets the shared element to 1x
    page.evaluate("""() => { const a = lexiAudio(); a.defaultPlaybackRate = 1.7;
      a.playbackRate = 1.7; ensureStage().playClip(window.LexiStage.CLIPS.greeting,
        null, null, {audio: a}); }""")
    _wait(page, "() => lexiAudio().defaultPlaybackRate === 1 && lexiAudio().playbackRate === 1")
    page.evaluate("() => ensureStage().stopClip()")


def test_desktop_is_unchanged_no_priming_no_reports(page):
    calls = _setup(page, seconds=0.6)
    _greet_then_ask(page)
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'")
    assert page.evaluate("() => [audioPrimed, speechPrimed]") == [False, False]
    assert page.evaluate("() => window.__tts.speak") == 0


def test_settings_show_her_voice_and_its_memory(page):
    _setup(page)
    _open_panel(page)
    _wait(page, "() => document.getElementById('voicePackLine').textContent.length > 0")
    line = page.inner_text("#voicePackLine")
    assert "about 3.4 GB of GPU memory" in line and "1.8 GB of RAM" in line, line
    assert "Close Lexi and this memory is free again" in line, line
    assert page.is_checked("#setLexiVoice")
    # text only: the line says it uses no memory once her voice is unloaded
    page.evaluate("""() => { voicePack = {installed: true, ready: false, starting: false};
      settings.mode = 'printed'; renderVoicePackLine(); }""")
    assert "uses no memory" in page.inner_text("#voicePackLine")


def test_stop_silences_her_voice(page):
    _setup(page, seconds=8.0)
    _greet_then_ask(page)
    _wait(page, "() => window.__audios.some(a => !a.paused && a.currentTime > 0.1)")
    page.evaluate("() => document.getElementById('stopBtn').click()")
    _wait(page, "() => window.__audios.every(a => a.paused)")
    page.wait_for_timeout(500)
    assert page.evaluate("() => window.__audios.every(a => a.paused)")
    assert page.inner_text("#stateLabel").strip() != "Speaking"
