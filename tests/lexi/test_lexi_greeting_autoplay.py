"""Silent greeting regression (2026-12-19): panel showed the greeting
and state Speaking but never spoke. Root cause: fresh tab, no user
gesture, browser rejected unmuted clip autoplay and stage.js
swallowed the rejection, so onEnded never fired. Fix: blocked lines
queue behind the inline Hear Lexi button (2026-12-20: David had
the 2026-12-19 full modal overlay removed - no popup, greeting
page visible immediately), state returns to Idle, first genuine
interaction replays once; a freshly opened panel/phone claims the
voice lease so a stale widget cannot silently hold it."""
import os
from lexi.session import LexiSession

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

def _sess(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_SETTINGS_PATH", str(tmp_path / "s.json"))
    s = LexiSession({"id": "owner", "role": "owner"})
    s.mode = "both"
    return s

def test_fresh_panel_claims_voice_over_stale_widget(tmp_path, monkeypatch):
    s = _sess(tmp_path, monkeypatch)
    w = s.register_surface(kind="widget", app="crm", visible=True,
                           focused=True, client_surface_id="w1")
    assert s.voice_holder() == w["surface_id"]
    # Panel opens; document.hasFocus() may race false on load.
    p = s.register_surface(kind="panel", app="lexi_panel", visible=True,
                           focused=False, client_surface_id="p1")
    assert s.voice_holder() == p["surface_id"]
    assert s.can_speak(p["surface_id"])
    assert not s.can_speak(w["surface_id"])
    # A background widget loading must not steal voice back.
    s.register_surface(kind="widget", app="jobs", visible=True,
                       focused=False, client_surface_id="w2")
    assert s.voice_holder() == p["surface_id"]
    # Phone PWA opening also claims.
    ph = s.register_surface(kind="phone_pwa", app="lexi_panel",
                            visible=True, focused=False,
                            client_surface_id="ph1")
    assert s.voice_holder() == ph["surface_id"]

def test_greeting_emitted_once(tmp_path, monkeypatch):
    s = _sess(tmp_path, monkeypatch)
    p = s.register_surface(kind="panel", app="lexi_panel", visible=True,
                           focused=True, client_surface_id="p1")
    evs = s.message("hi", surface_id=p["surface_id"],
                    client_msg_id="greet-1")
    greet = [e for e in evs if e.get("type") == "transcript"
             and e.get("role") == "lexi"
             and e.get("clip") == "greeting"]
    assert len(greet) == 1
    assert greet[0].get("clip") == "greeting"
    again = s.message("hi", surface_id=p["surface_id"],
                      client_msg_id="greet-1")
    assert again == evs
    greet_turns = [t for t in s.turns if t["role"] == "lexi"
                   and "dispatcher" in t["text"]]
    assert len(greet_turns) == 1  # setup offer may follow, greeting once

def test_clients_handle_blocked_autoplay():
    stage = open(os.path.join(ROOT, r"lexi\web\stage.js"),
                 encoding="utf-8").read()
    # opts (2026-12-21): optional {audio} element for iPhone clip sound
    assert "function playClip(src, onEnded, onBlocked, opts)" in stage
    assert "onBlocked(err)" in stage
    assert 'onBlocked("load")' in stage
    # Clip play() rejection is handled, not swallowed (muted loops
    # elsewhere may still ignore their play() promise).
    assert ".catch(function (err)" in stage
    # morphFromHome increments morphToken; the blocked-clip handler
    # must key on the clip generation or it swallows the rejection
    # (stuck Speaking, no Tap button - 2026-12-19 E2E reproduction).
    assert "clipGen" in stage
    assert "myGen !== clipGen" in stage
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        t = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        assert "Hear Lexi" in t, rel
        assert 'aria-label="Hear Lexi speak"' in t, rel
        assert "queueBlockedSpeech" in t, rel
        assert "unlockAudio" in t, rel
        assert "delete spokenSeq[seq]" in t, rel
        assert "not-allowed" in t, rel
        # No lease on this surface: caption + Idle for other surfaces'
        # lines, but a line targeted at this surface queues behind
        # Hear Lexi (replay claims the lease) - never consumed
        # silently, never stuck Speaking.
        assert "queueBlockedSpeech(text, clip, seq)" in t, rel
        assert "pendingQueue" in t, rel
        assert "greetOnOpen" in t, rel
        assert "/lexi-api/greet" in t, rel
        assert "greeting_replay" in t, rel
        # Avatar off / reduced motion falls back to TTS, not silent
        # playClip onEnded.
        assert "avatar_on !== false" in t, rel
        # Popup removal (2026-12-20): NO modal/dim/blocking card
        # on either client, inline button only, Esc dismisses
        # without playing, Send/Talk/Stop supersede, typing does
        # not trigger, honest activation check.
        for token in ("setHearButton", "dismissHeldSpeech",
                      "hasUserActivation", "Escape"):
            assert token in t, (rel, token)
        for banned in ("hearOverlay", "lx-hear-overlay",
                       "aria-modal", "Tap anywhere to hear Lexi",
                       "Not now", "hearDismiss", "hearTip",
                       "hearPolicy", "lexi_blocked_opens",
                       "noteBlockedOpen"):
            assert banned not in t, (rel, banned)
    # Edge Media-autoplay Allow tip: panel Settings/help text
    # only, never a popup and never in the widget.
    panel = open(os.path.join(ROOT, r"lexi\web\index.html"),
                 encoding="utf-8").read()
    widget = open(os.path.join(ROOT, r"lexi\web\widget.js"),
                  encoding="utf-8").read()
    assert "Media autoplay" in panel
    assert "set this site to Allow" in panel
    assert "Media autoplay" not in widget


def test_settings_default_path_honors_env(tmp_path, monkeypatch):
    from lexi.settings import default_path
    monkeypatch.setenv("LEXI_SETTINGS_PATH", str(tmp_path / "s.json"))
    assert default_path() == tmp_path / "s.json"


def test_greet_once_per_open_transcript_once(tmp_path, monkeypatch):
    """Fresh tab/reload reattaching to the existing session greets
    again (per-load open_id), transcript greeting stays once, and a
    retried open_id returns the original events."""
    s = _sess(tmp_path, monkeypatch)
    p = s.register_surface(kind="panel", app="lexi_panel", visible=True,
                           focused=True, client_surface_id="p1")
    evs = s.greet(surface_id=p["surface_id"], open_id="open-1")
    greet = [e for e in evs if e.get("type") == "transcript"
             and e.get("clip") == "greeting"]
    assert len(greet) == 1
    assert greet[0].get("greeting_replay") is False
    assert greet[0].get("target_surface_id") == p["surface_id"]
    # Retry of the same open: original events, nothing new recorded.
    assert s.greet(surface_id=p["surface_id"], open_id="open-1") == evs
    # Fresh open (reload / new tab): greeting replayed to that surface.
    evs2 = s.greet(surface_id=p["surface_id"], open_id="open-2")
    greet2 = [e for e in evs2 if e.get("type") == "transcript"
              and e.get("clip") == "greeting"]
    assert len(greet2) == 1
    assert greet2[0].get("greeting_replay") is True
    assert greet2[0].get("target_surface_id") == p["surface_id"]
    greet_turns = [t for t in s.turns if t["role"] == "lexi"
                   and "dispatcher" in t["text"]]
    assert len(greet_turns) == 1
    assert not [t for t in s.turns if t["role"] == "user"]


def test_greet_no_mode_asks_for_it_first(tmp_path, monkeypatch):
    """Her very first hello (2026-12-27): it was an empty popup. No recording plays before voice was chosen."""
    monkeypatch.setenv("LEXI_SETTINGS_PATH", str(tmp_path / "s.json"))
    s = LexiSession({"id": "owner", "role": "owner"})
    evs = s.greet(open_id="open-1")
    assert any((e.get("card") or {}).get("type") == "mode_choice" for e in evs)
    assert not [e for e in evs if e.get("clip")]


def test_panel_greet_endpoint(tmp_path, monkeypatch):
    import json as _json
    from lexi import panel as web
    from lexi import session as lexi_session
    from lexi.settings import SettingsStore
    lexi_session.reset_sessions_for_tests()
    web.reset_rate_limits_for_tests()
    store = SettingsStore(tmp_path / "settings.json")
    store.update("owner", "browser", {"mode": "both", "enabled": True})
    owner = {"id": "owner", "name": "Owner", "role": "owner"}
    status, obj = web.api_response(
        "/lexi-api/session", "POST",
        _json.dumps({"device_class": "browser",
                     "surface": {"kind": "panel", "app": "lexi_panel",
                                 "client_surface_id": "p1",
                                 "visible": True,
                                 "focused": True}}).encode(),
        owner, store=store)
    assert status == 200, obj
    sid = obj["surface_id"]
    for open_id, replay in (("open-1", False), ("open-2", True)):
        status, obj = web.api_response(
            "/lexi-api/greet", "POST",
            _json.dumps({"surface_id": sid,
                         "open_id": open_id}).encode(),
            owner, store=store)
        assert status == 200, obj
        greet = [e for e in obj["events"]
                 if e.get("type") == "transcript"
                 and e.get("clip") == "greeting"]
        assert len(greet) == 1
        assert greet[0].get("greeting_replay") is replay
    turns = obj["snapshot"]["turns"]
    assert len([t for t in turns if "dispatcher" in t["text"]]) == 1
    lexi_session.reset_sessions_for_tests()


def test_can_speak_only_lease_holder(tmp_path, monkeypatch):
    """2026-12-19 overlap: holder None used to mean every surface
    could speak. Now only the holder speaks; every speaking path
    (register panel/phone, greet, message, summary) claims first."""
    s = _sess(tmp_path, monkeypatch)
    w = s.register_surface(kind="widget", app="crm", visible=True,
                           focused=False, client_surface_id="w1")
    # Unfocused background widget: no claim, cannot speak.
    assert s.voice_holder() is None
    assert not s.can_speak(w["surface_id"])
    assert not s.can_speak(None)
    # Greet claims for the opening surface.
    s.greet(surface_id=w["surface_id"], open_id="open-w")
    assert s.can_speak(w["surface_id"])
    # Message from another surface claims + targets its lines there.
    p = s.register_surface(kind="panel", app="lexi_panel", visible=True,
                           focused=False, client_surface_id="p1")
    evs = s.message("How can you help me", surface_id=p["surface_id"],
                    client_msg_id="m1")
    assert s.can_speak(p["surface_id"])
    assert not s.can_speak(w["surface_id"])
    spoken = [e for e in evs if e.get("type") == "transcript"
              and e.get("role") == "lexi"]
    assert spoken and all(
        e.get("target_surface_id") == p["surface_id"] for e in spoken)


def test_greet_briefing_batch_targeted_serial(tmp_path, monkeypatch):
    """Greeting + due briefing batch: every spoken line targeted at
    the opening surface so other surfaces stay silent while the
    client queue plays them one at a time."""
    from datetime import datetime, timedelta
    for var in ("LEXI_JOBS_DB", "LEXI_TICKETS_DB", "LEXI_ESTIMATOR_DB",
                "LEXI_HR_DB", "LEXI_BRIEFING_STATE_PATH"):
        monkeypatch.setenv(var, str(tmp_path / (var.lower() + ".tmp")))
    s = _sess(tmp_path, monkeypatch)
    now = datetime.now()
    evening = max(now - timedelta(minutes=5),
                  now.replace(hour=0, minute=1)).strftime("%H:%M")
    s.store.update("owner", "browser", {
        "mode": "both", "enabled": True, "briefing_opt_in": True,
        "briefing_morning_time": "00:00",
        "briefing_evening_time": evening, "quiet_hours": None})
    p = s.register_surface(kind="panel", app="lexi_panel", visible=True,
                           focused=True, client_surface_id="p1")
    evs = s.greet(surface_id=p["surface_id"], open_id="open-brief")
    spoken = [e for e in evs if e.get("type") == "transcript"
              and e.get("role") == "lexi"]
    assert len(spoken) >= 2, spoken  # greeting clip + briefing TTS
    assert spoken[0].get("clip") == "greeting"
    assert all(e.get("target_surface_id") == p["surface_id"]
               for e in spoken)


def test_confirmation_reply_priority_tag(tmp_path, monkeypatch):
    s = _sess(tmp_path, monkeypatch)
    evs = s._reply("Please check this exact action.",
                   card={"type": "confirmation_card"})
    spoken = [e for e in evs if e.get("type") == "transcript"]
    assert spoken[0].get("priority") == "confirmation"
    evs = s._reply("Ordinary line.")
    spoken = [e for e in evs if e.get("type") == "transcript"]
    assert "priority" not in spoken[0]


def test_clients_use_serial_speech_queue():
    stage = open(os.path.join(ROOT, r"lexi\web\stage.js"),
                 encoding="utf-8").read()
    assert "createSpeechQueue" in stage
    assert "myGen !== clipGen" in stage
    assert "old.muted = true" in stage  # crossfade mutes immediately
    for rel in (r"lexi\web\index.html", r"lexi\web\widget.js"):
        t = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        assert "createSpeechQueue" in t, rel
        assert "targetedOther" in t, rel
        assert "priority" in t, rel


def test_fidelity_harness_skips_honestly():
    """Fidelity suite exists, runs in real Edge with no simulated
    seam, and skips honestly when automation grants activation -
    it must never report the blocked path as passed (spec s23).
    Since 2026-12-20 it asserts NO modal popup, greeting visible
    immediately, inline button in the viewport."""
    fid = open(os.path.join(
        ROOT, "tests", "lexi", "browser",
        "test_lexi_fidelity.py"), encoding="utf-8").read()
    for token in ("assert_no_modal", "inViewport", "hasBeenActive",
                  "pytest.skip", "run_tests_lexi_e2e.bat --fidelity",
                  "service workers allowed"):
        assert token in fid, token
    assert "cornerInOverlay" not in fid
    bat = open(os.path.join(ROOT, "run_tests_lexi_e2e.bat"),
               encoding="utf-8").read()
    assert "--fidelity" in bat
    assert "msedge" in bat
    assert "test_lexi_fidelity.py" in bat
