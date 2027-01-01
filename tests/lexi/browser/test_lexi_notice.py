"""Why her voice changed shows in the chat by itself, once, and isn't read out (lexi/room.py, 2026-12-31)."""
import helpers as H

SPY = """() => { window.__said = []; if ('speechSynthesis' in window) {
  const real = window.speechSynthesis.speak.bind(window.speechSynthesis);
  window.speechSynthesis.speak = u => { window.__said.push(u.text); real(u); }; } }"""


def test_the_notice_shows_and_isnt_spoken(page):
    from lexi import panel, room
    from lexi import session as ls
    H.open_panel(page)
    page.evaluate(SPY)
    H.ask(page, "How can you help me", expect="Phase 3", scenario="notice")
    words = room.WHY["card"]
    for _ in range(3):
        ls.tell_about_voice("aside 1", words, room.BACK, lambda s: True)
    page.wait_for_function("t => document.body.innerText.includes(t)", arg="low on graphics memory", timeout=8000)
    page.wait_for_timeout(3500)                                      # two more looks for news
    shown = page.evaluate("t => document.body.innerText.split(t).length - 1", "low on graphics memory")
    assert shown == 1 and not any("graphics memory" in t for t in page.evaluate("window.__said"))
    ls.tell_about_voice("", "", room.BACK, lambda s: True)
    page.wait_for_function("t => document.body.innerText.includes(t)", arg="my own voice is coming back", timeout=8000)
    assert panel.voice_wanted({"mode": "both"})
