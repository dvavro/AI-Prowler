"""The microphone status and button, and the phone's own voice (David, 2026-12-23): "when I tried to speak through the mic ...
it said the use of the mic was denied, can you add a button that can re-request the mic and indicate the mic enabled/disabled",
"the voice did not play on my phone app for the server", and why the voice list differs between the PC and the iPhone.
"""
import pytest

from test_lexi_browser import _open_panel, _wait

MICHELLE = "Microsoft Michelle Online (Natural) - English (United States)"


def _mic(page, state, sel="#micState"):
    _wait(page, "() => { const m = document.querySelector('%s'); return m && m.dataset.mic === '%s'; }" % (sel, state))


def test_microphone_status_and_asking_again(page):
    page.add_init_script("window.__mic.denied = true;")
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    _mic(page, "blocked")
    assert "off (blocked)" in page.inner_text("#micState")
    assert "left of the web address" in page.inner_text("#micHelp")
    assert page.inner_text("#micAllowBtn") == "Try again"
    assert page.evaluate("() => window.__mic.asked") == 0                      # looking at the status never opens the microphone
    page.evaluate("() => { window.__mic.denied = false; }")                    # allowed in the browser meanwhile
    page.click("#micAllowBtn")
    _mic(page, "on")
    assert page.evaluate("() => window.__mic.asked") == 1
    assert page.inner_text("#micState").endswith("Microphone: on")
    assert not page.locator("#micIndicator").is_visible()                      # asking isn't recording


def test_not_asked_yet_offers_allow(page):
    page.add_init_script("window.__mic.perm = 'prompt';")
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    _mic(page, "ask")
    assert page.inner_text("#micAllowBtn") == "Allow microphone"
    page.evaluate("() => { window.__mic.error = 'NotAllowedError'; }")         # the question was closed without an answer
    page.click("#micAllowBtn")
    _mic(page, "ask")


def test_no_microphone_is_not_called_denied(page):
    """The server PC over remote desktop: there is no microphone, nobody denied anything."""
    _open_panel(page)
    page.evaluate("() => { window.__mic.error = 'NotFoundError'; }")
    page.click("#talkBtn")
    _mic(page, "none")
    said = page.inner_text("#transcript")
    assert "can't find a microphone" in said and "denied" not in said and "remote desktop" in said.lower()
    assert page.inner_text("#stateLabel").strip() == "Idle"
    assert not page.locator("#micIndicator").is_visible()


def test_typing_only_shows_no_microphone_row(page):
    _open_panel(page)
    page.evaluate("() => applySettings(Object.assign({}, settings, {mode: 'printed'}))")
    assert not page.locator("#micRow").is_visible()


def test_floating_lexi_has_the_same_status_and_button(page):
    page.add_init_script("window.__mic.denied = true;")
    page.goto(page.base + "/crm/")
    page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector("#lexiWidget .lx-panel", state="visible")
    _mic(page, "blocked", "#lexiWidget .lx-mic-state")
    page.evaluate("() => { window.__mic.denied = false; }")
    page.click("#lexiWidget .lx-menu")
    page.click("#lexiWidget .lx-mic-allow")
    _mic(page, "on", "#lexiWidget .lx-mic-state")


def test_iphone_own_voice_is_started_by_the_tap_and_not_cancelled(page):
    """A server without Lexi's own voice: the iPhone's voice says her answers. The tap's silent start used to be cancelled by
    the same tap (Send, Test voice) and still counted as done, so the phone stayed silent."""
    page.add_init_script("window.__lexiForceIOS = true;")
    _open_panel(page)
    page.evaluate("() => openOver('settingsCard')")          # behind the menu
    page.evaluate("""() => { window.__log = []; const s = window.speechSynthesis, sp = s.speak, ca = s.cancel;
      s.speak = u => { window.__log.push('speak:' + u.text.trim().slice(0, 12)); sp(u); };
      s.cancel = () => { window.__log.push('cancel'); ca(); }; speechPrimed = false; primeUtterance = null;
      clearPendingSpeech(); window.__log.length = 0; }""")
    page.evaluate("() => { document.dispatchEvent(new Event('click')); clearPendingSpeech(); stopSpeechHardware(); }")
    assert page.evaluate("() => window.__log") == ["speak:"]                   # started, and left alone
    _wait(page, "() => speechPrimed === true")
    page.click("#voiceTestBtn")
    _wait(page, "() => window.__log.some(x => x.startsWith('speak:Hi'))")
    log = page.evaluate("() => window.__log")
    assert "cancel" not in log[:log.index(next(x for x in log if x.startswith("speak:Hi")))], log
    assert "Silent mode" in page.inner_text("#voiceTestHint")


def test_a_voice_that_never_starts_waits_behind_hear_lexi(page):
    page.add_init_script("window.__lexiForceIOS = true;")
    _open_panel(page)
    page.evaluate("""() => { clearPendingSpeech(); window.speechSynthesis.speak = () => { window.speechSynthesis.speaking = true; };
      canSpeak = true; speechPrimed = true; speak('Two jobs today.', null, null, {target: true}); }""")
    _wait(page, "() => !document.getElementById('hearBtn').classList.contains('hidden')", timeout=14000)   # tried twice


@pytest.mark.parametrize("saved,has,expect", [
    (MICHELLE, False, "isn't on this device"), (MICHELLE, True, "sent to Microsoft"), ("", False, "another browser or your phone")])
def test_the_page_says_why_the_voices_differ(page, saved, has, expect):
    _open_panel(page)
    page.evaluate("""([saved, has, m]) => { const v = [{name: 'Samantha', lang: 'en-US'}]; if (has) v.push({name: m, lang: 'en-US'});
      window.speechSynthesis.getVoices = () => v; settings.voice_name = saved; fillVoiceList(); }""", [saved, has, MICHELLE])
    t = page.inner_text("#voiceWhere")
    assert expect in t and "kept for computers" in t, t
    if saved and not has:
        assert "Lexi uses Samantha" in t


def test_own_voice_switch_is_off_limits_when_not_installed(page):
    _open_panel(page)
    page.evaluate("() => { voicePack = {installed: false}; installMode = 'server'; renderVoicePackLine(); }")
    assert page.is_disabled("#setLexiVoice")
    assert "isn't installed on this AI-Prowler server" in page.inner_text("#voicePackLine")
    page.evaluate("() => { voicePack = {installed: true, ready: true, memory: {}}; renderVoicePackLine(); }")
    assert not page.is_disabled("#setLexiVoice")
