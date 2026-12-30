"""On a phone without Lexi's own voice (an AI-Prowler server): Test voice and picking a voice work every time, the iPhone's play
button goes away when she is done, and "open Jobs" opens it only in the window that asked (David, 2026-12-23).
"""
from test_lexi_browser import _open_panel, _wait

IOS = "window.__lexiForceIOS = true;"
SPY = """() => { window.__log = []; const s = window.speechSynthesis, sp = s.speak, ca = s.cancel;
  s.speak = u => { window.__log.push(['speak', performance.now(), u.text]); sp(u); };
  s.cancel = () => { window.__log.push(['cancel', performance.now()]); ca(); };
  clearPendingSpeech(); }"""


def test_test_voice_again_while_she_is_talking(page):
    """A line given to an iPhone right after a stop is dropped, so the second press used to be silent."""
    page.add_init_script(IOS)
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.evaluate(SPY)
    page.evaluate("() => { window.__tts.delayMs = 5000; }")
    page.click("#voiceTestBtn")
    _wait(page, "() => window.__log.some(x => x[0] === 'speak' && x[2].startsWith('Hi'))")
    page.wait_for_timeout(300)
    page.click("#voiceTestBtn")
    _wait(page, "() => window.__log.filter(x => x[0] === 'speak' && x[2].startsWith('Hi')).length === 2")
    log = page.evaluate("() => window.__log")
    stop = [x[1] for x in log if x[0] == "cancel"][-1]
    assert [x[1] for x in log if x[0] == "speak"][-1] - stop >= 330, log


def test_a_picked_voice_is_used_at_once(page):
    """Picked, then Test voice before the server answered: she still spoke in the old voice. And "Eddy" is there twice."""
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.evaluate("""() => { const v = [{name: 'Samantha', lang: 'en-US'}, {name: 'Eddy', lang: 'en-US'}, {name: 'Eddy', lang: 'en-GB'},
      {name: 'Anna', lang: 'de-DE'}]; window.speechSynthesis.getVoices = () => v; fillVoiceList();
      window.__tests = 0; testVoice = () => { window.__tests++; }; }""")
    assert page.eval_on_selector_all("#setVoice option", "o => o.map(x => x.textContent)")[1:] == ["Samantha", "Eddy (en-US)", "Eddy (en-GB)"]
    page.route("**/lexi-api/settings", lambda r: (page.wait_for_timeout(10), r.continue_()))
    with page.expect_response("**/lexi-api/settings"):
        page.evaluate("""() => { const s = document.getElementById('setVoice'); s.value = 'Eddy|en-GB'; s.dispatchEvent(new Event('change')); 
          window.__now = pickVoice().lang; }""")
        assert page.evaluate("() => [window.__now, window.__tests]") == ["en-GB", 1]  # before any answer from the server
    page.wait_for_timeout(300)
    _wait(page, "() => settings.voice_name === 'Eddy|en-GB' && document.getElementById('setVoice').value === 'Eddy|en-GB'")
    page.evaluate("() => { settings.voice_name = 'Samantha'; fillVoiceList(); }")      # a name saved before today still counts
    assert page.input_value("#setVoice") == "Samantha"


def test_a_lost_ending_doesnt_silence_everything_after_it(page):
    page.add_init_script(IOS)
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.evaluate("""() => { clearPendingSpeech(); canSpeak = true; speechPrimed = true; window.__said = [];
      window.speechSynthesis.speak = u => { window.__said.push(u.text); setTimeout(() => u.onstart && u.onstart({}), 10); };
      speak('First line.', null, null, {target: true}); speak('Second line.', null, null, {target: true}); }""")
    _wait(page, "() => window.__said.length === 2", timeout=9000)


def test_the_play_button_goes_away_when_she_is_done(page):
    page.add_init_script(IOS)
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    page.evaluate("""() => { clearPendingSpeech(); currentAudio = null; const a = lexiAudio(); a.src = silentWavUrl(); a.load();
      nowPlaying().talking(); }""")
    assert page.evaluate("() => navigator.mediaSession.metadata.title") == "Lexi"
    page.evaluate("() => nowPlaying().done()")
    _wait(page, "() => !lexiAudioEl.getAttribute('src') && navigator.mediaSession.metadata === null")
    page.evaluate("() => { const a = lexiAudio(); a.src = silentWavUrl(); currentAudio = a; nowPlaying().done(); }")
    page.wait_for_timeout(1600)
    assert page.evaluate("() => !!lexiAudioEl.getAttribute('src')")                    # never while she is talking


def test_open_jobs_opens_only_where_it_was_asked(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    other = page.context.new_page()                                                    # the other device: Lexi in the CRM
    other.goto(page.base + "/crm/")
    other.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    page.bring_to_front()
    page.fill("#textInput", "open jobs")
    with page.context.expect_page(timeout=15000) as jobs:
        page.click("#sendBtn")
    jobs.value.wait_for_url("**/jobs/**", timeout=15000)
    other.wait_for_timeout(4500)                                                       # it polls about every 1.5 s
    assert other.url.endswith("/crm/") and len(page.context.pages) == 3
    other.close()


def test_floating_lexi_asks_and_the_panel_stays(page):
    _open_panel(page)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    other = page.context.new_page()
    other.goto(page.base + "/crm/")
    other.click("#lexiWidget .lx-bubble")
    other.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    other.fill("#lexiWidget textarea", "open jobs")
    with page.context.expect_page(timeout=15000) as jobs:
        other.click("#lexiWidget .lx-send")
    jobs.value.wait_for_url("**/jobs/**", timeout=15000)
    page.wait_for_timeout(4000)
    assert other.url.endswith("/crm/") and len(page.context.pages) == 3
    assert page.url.rstrip("/").endswith("/lexi")
    other.close()
