"""Lexi Home-open E2E simulation (Slice C, 2026-12-19).

Plain fact this closes: prior E2E opened /lexi/ directly and never
pressed the desktop Home card's "Open Lexi" button. David's real path
is rag_gui Home -> lexi.gui_card.build_lexi_card -> ttk.Button
"Open Lexi", command=lambda: webbrowser.open(lexi_url()) -> a fresh
browser tab with NO user activation in the new document (the Tk click
does not transfer) -> greeting page visible immediately, held
behind the small inline Hear Lexi button (NO popup, 2026-12-20)
-> ask.

These tests simulate that exact handler (fake Tk recording the real
button command, webbrowser.open captured, tunnel domain faked), then
open the captured URL's path fresh in the sandbox panel and drive it
like David: click the stage, ask "How can you help me to do?", and
ask an operate question while list_tools hangs.

Sandbox only: conftest fake provider/executor, tmp DBs/settings, no
paid API, no live tools, no real browser launch from webbrowser.open.
"""
import sys
import threading
import time
import types
from urllib.parse import urlparse

import helpers as H


# ---- fake Tk: record the real Home-card widgets + commands ---------

class _Var:
    def __init__(self, value=None):
        self._value = value

    def get(self):
        return self._value

    def set(self, value):
        self._value = value


class _Widget:
    def __init__(self, parent=None, **kw):
        self.parent = parent
        self.kw = kw
        self.text = kw.get("text", "")
        self.command = kw.get("command")

    def pack(self, **kw):
        return self

    def config(self, **kw):
        self.kw.update(kw)

    configure = config


class _FakeStore:
    def get(self, user_id, surface):
        return {"enabled": True, "mode": "both"}

    def update(self, user_id, surface, patch):
        return patch


def _press_home_button(monkeypatch, button_text, tunnel_domain="",
                       setup_complete=True):
    """Build the real Home Lexi card against fake Tk and press the
    named button exactly as David's click would. Returns the list of
    URLs webbrowser.open was called with."""
    from lexi import gui_card

    buttons = []

    class _Button(_Widget):
        def __init__(self, parent=None, **kw):
            super().__init__(parent, **kw)
            buttons.append(self)

    ttk = types.SimpleNamespace(
        LabelFrame=_Widget, Frame=_Widget, Label=_Widget,
        Checkbutton=_Widget, Radiobutton=_Widget, Button=_Button)
    tk = types.SimpleNamespace(
        StringVar=lambda value=None: _Var(value),
        BooleanVar=lambda value=None: _Var(value), ttk=ttk)
    monkeypatch.setitem(sys.modules, "tkinter", tk)
    monkeypatch.setitem(sys.modules, "tkinter.ttk", ttk)
    # Tunnel lookup faked: never read David's real Remote Access setup.
    sw = types.SimpleNamespace(
        tunnel_domain=lambda: tunnel_domain)
    monkeypatch.setitem(sys.modules, "setup_wizard", sw)
    monkeypatch.setattr(gui_card, "SettingsStore", lambda *a, **k:
                        _FakeStore())
    monkeypatch.setattr(gui_card, "setup_status", lambda: {
        "available": True, "complete": setup_complete,
        "done": 1 if setup_complete else 0, "total": 1})
    monkeypatch.setattr(gui_card, "provider_status", lambda: {
        "ready": False})
    opened = []
    monkeypatch.setattr(gui_card.webbrowser, "open",
                        lambda url, *a, **k: opened.append(url) or True)

    frame = gui_card.build_lexi_card(object())
    assert frame is not None, "Home Lexi card failed to build"
    labels = [b.text for b in buttons]
    assert button_text in labels, f"Home card buttons: {labels}"
    button = next(b for b in buttons if b.text == button_text)
    assert callable(button.command), button_text
    button.command()          # <-- David's click
    return opened


def test_home_open_lexi_click_opens_panel_url(monkeypatch):
    """Home 'Open Lexi' -> webbrowser.open(lexi_url()): tunnel URL
    when Remote Access is set up, this-PC server otherwise; the
    'Help me set up' sibling carries ?intent=setup."""
    opened = _press_home_button(
        monkeypatch, "Open Lexi",
        tunnel_domain="ap-example.ai-prowler.com")
    assert opened == ["https://ap-example.ai-prowler.com/lexi/"], opened

    opened = _press_home_button(monkeypatch, "Open Lexi",
                                tunnel_domain="")
    assert opened == ["http://127.0.0.1:8000/lexi/"], opened

    opened = _press_home_button(monkeypatch, "Help me set up",
                                tunnel_domain="",
                                setup_complete=False)
    assert opened == ["http://127.0.0.1:8000/lexi/?intent=setup"], opened


def _open_like_home_click(page, monkeypatch):
    """Press Home 'Open Lexi' (handler simulation), then open the
    captured URL fresh in the sandbox browser: same path/query, host
    swapped to the sandbox server. No click/key in the page first,
    so the greeting must arrive held behind Hear Lexi, with no
    modal popup covering the greeting page."""
    opened = _press_home_button(monkeypatch, "Open Lexi",
                                tunnel_domain="")
    assert len(opened) == 1, opened
    parts = urlparse(opened[0])
    assert parts.path == "/lexi/", opened
    target = page.base + parts.path
    if parts.query:
        target += "?" + parts.query
    page.goto(target)
    return opened[0]


def _blocked_state(page):
    """No-popup blocked state: greeting/stage/transcript visible,
    inline Hear Lexi button in the viewport, no modal/dim."""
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
                .getBoundingClientRect().height > 0};
    }""")


def _turns(page):
    return page.evaluate("""() => Array.from(
      document.querySelectorAll('#transcript .turn')).map(
        t => t.innerText)""")


def _send(page, text):
    page.fill("#textInput", text)
    t0 = time.perf_counter()
    page.click("#sendBtn")
    return t0


def _assert_input_cleared(page, timeout=3.0):
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if page.input_value("#textInput") == "":
            return
        page.wait_for_timeout(50)
    assert page.input_value("#textInput") == "", \
        "composer input was not cleared after Send"


def test_home_open_fresh_greet_no_popup_then_help(page, monkeypatch):
    """David's exact first minute (2026-12-20 popup removal):
    Home Open Lexi -> fresh tab -> greeting page/stage/transcript
    visible immediately, NO modal/dim, greeting held behind the
    inline Hear Lexi button (never stuck Speaking, shown once)
    -> click the stage -> greeting plays once -> ask 'How can
    you help me to do?' -> instant deterministic help, user turn
    before the answer, input cleared, no timeout/unverified
    card, no model."""
    _open_like_home_click(page, monkeypatch)

    # Blocked greeting on the fresh open, before any interaction.
    H.wait(page, "() => { const b = document.getElementById('hearBtn');"
                 " return b && !b.classList.contains('hidden'); }",
           timeout=9000)
    box = _blocked_state(page)
    assert not box["hearHidden"], box
    assert box["inViewport"], box
    assert box["label"] == "Hear Lexi speak", box
    assert "dispatcher" in box["caption"], box
    assert box["stageVisible"] and box["transcriptVisible"], box
    assert H.state(page) != "Speaking", H.state(page)
    turns = _turns(page)
    greetings = [t for t in turns if "dispatcher" in t]
    assert len(greetings) == 1, turns

    # Click Lexi's stage, like a person; greeting plays, settles.
    stage = page.evaluate("""() => { const r = document
        .getElementById('avatarBox').getBoundingClientRect();
      return {x: r.x + r.width / 2, y: r.y + r.height / 2}; }""")
    page.mouse.click(stage["x"], stage["y"])
    H.finish_greeting(page)
    assert _blocked_state(page)["hearHidden"]
    assert H.state(page) in ("Idle", "Text only"), H.state(page)

    question = "How can you help me to do?"
    t0 = _send(page, question)
    _assert_input_cleared(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('Phase 4')", timeout=10000)
    H.wait(page, "() => ['Idle','Text only'].includes("
                 "document.getElementById('stateLabel')"
                 ".textContent.trim())", timeout=10000)
    total_ms = (time.perf_counter() - t0) * 1000
    # Deterministic help budget (helpers.BUDGETS['help']): a model
    # round-trip or an operate timeout in this path blows it.
    H.record("help-home-open", total_ms=total_ms)

    transcript = H.transcript(page)
    assert "Phase 1" in transcript and "Phase 4" in transcript, \
        transcript[-1500:]
    assert "what's pending" in transcript, transcript[-1500:]
    assert "open CRM" in transcript, transcript[-1500:]
    # User turn rendered before Lexi's answer, exactly once.
    assert transcript.count(question) == 1, transcript[-1500:]
    assert transcript.index(question) < transcript.index("Phase 1"), \
        transcript[-1500:]
    low = transcript.lower()
    for bad in ("not registered", "unverified", "timed out",
                "timeout", "no source checked"):
        assert bad not in low, (bad, transcript[-1500:])
    assert "unverified" not in H.cards_text(page).lower()
    _assert_input_cleared(page)
    # Instant deterministic: provider/executor never touched.
    assert page.server.provider.seen == [], page.server.provider.seen
    assert page.server.executor.calls == [], page.server.executor.calls


def test_home_open_operate_slow_list_tools_bounded(page, monkeypatch):
    """Operate question while list_tools hangs: the panel must show
    bounded progress and settle with an honest outcome well inside
    the 75s operate deadline -- never a silent 75s hang. The fake
    list_tools blocks until released (60s cap); a correct bounded
    implementation settles on its own before we release it."""
    _open_like_home_click(page, monkeypatch)
    H.finish_greeting(page)

    release = threading.Event()
    real_list_tools = page.server.executor.list_tools
    calls = []

    def hanging_list_tools():
        calls.append(time.perf_counter())
        release.wait(timeout=60)
        return real_list_tools()

    page.server.executor.list_tools = hanging_list_tools
    question = "How is the weather in Ormond?"
    settled_ms = None
    progress = []
    try:
        t0 = _send(page, question)
        _assert_input_cleared(page)
        deadline = t0 + 20.0       # bounded: << 75s operate deadline
        while time.perf_counter() < deadline:
            snap = page.evaluate("""() => ({
              state: (document.getElementById('stateLabel') || {})
                       .textContent || '',
              caption: (document.getElementById('caption') || {})
                         .textContent || '',
              transcript: (document.getElementById('transcript') || {})
                            .innerText || ''})""")
            if snap["state"].strip().startswith("Thinking") or \
                    "Thinking" in snap["caption"] or \
                    "connecting" in snap["caption"].lower() or \
                    "working" in snap["caption"].lower():
                progress.append((snap["state"], snap["caption"]))
            answered = any(s in snap["transcript"] for s in (
                "sunny", "timed out", "timeout", "try again",
                "couldn't", "could not", "unverified"))
            if answered and snap["state"].strip() in (
                    "Idle", "Text only", "Needs you", "Offline"):
                settled_ms = (time.perf_counter() - t0) * 1000
                break
            page.wait_for_timeout(100)
    finally:
        # Always unblock the fake so the sandbox server thread and
        # fixture teardown are never poisoned by this test.
        release.set()
        page.server.executor.list_tools = real_list_tools

    assert calls, "operate path never called list_tools"
    assert progress, "no Thinking/progress feedback while list_tools hung"
    assert settled_ms is not None, (
        "operate ask did not settle within 20s while list_tools hung "
        f"(state={H.state(page)!r}); bounded progress/timeout missing "
        "-- this is the 75s-hang shape")
    H.record("operate-home-open-slow-list-tools", total_ms=settled_ms)

    # Let any late completion land, then check transcript order.
    H.wait(page, "() => ['Idle','Text only','Needs you','Offline']"
                 ".includes(document.getElementById('stateLabel')"
                 ".textContent.trim())", timeout=15000)
    transcript = H.transcript(page)
    assert transcript.count(question) == 1, transcript[-1500:]
    assert "not registered" not in transcript.lower(), transcript[-1500:]
    _assert_input_cleared(page)


def test_home_open_spanish_english_only_then_english_manual(
        page, monkeypatch):
    """Exact David path (2026-12-20 English-only): Home Open Lexi
    -> fresh panel -> greeting -> Spanish ask gets the visible
    English-only reply with zero model/tool spend -> the exact
    English estimator question still answers from the manual,
    cited, with the English prompt pin captured."""
    _open_like_home_click(page, monkeypatch)
    H.finish_greeting(page)
    assert _blocked_state(page)["hearHidden"]

    question = "¿Cómo creo un trabajo nuevo?"
    _send(page, question)
    _assert_input_cleared(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('only support English for now')",
           timeout=10000)
    transcript = H.transcript(page)
    assert transcript.count(question) == 1, transcript[-1500:]
    assert transcript.index(question) < transcript.index(
        "only support English for now"), transcript[-1500:]
    assert "Fuente" not in transcript
    assert page.server.provider.seen == [], page.server.provider.seen
    assert page.server.executor.calls == [], page.server.executor.calls

    _send(page, "How does the estimator app work?")
    _assert_input_cleared(page)
    H.wait(page, "() => document.getElementById('transcript')"
                 ".innerText.includes('COMPLETE_USER_GUIDE.md')",
           timeout=15000)
    transcript = H.transcript(page)
    assert "Estimator" in transcript, transcript[-1500:]
    systems = [s for s, _u in page.server.provider.seen]
    assert any("Always reply in English only" in s
               for s in systems), systems
    assert not any("same language the user used" in s
                   for s in systems), systems
