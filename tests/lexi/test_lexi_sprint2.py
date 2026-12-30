"""Lexi Sprint 2: Phase 1 guided setup. Deterministic, sandbox only:
fake Setup Center progress + tmp flow/queue files. David's real config
is never read or written; no provider spend."""
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import gui_bridge, session as lexi_session  # noqa: E402
from lexi import panel as web  # noqa: E402
from lexi.contracts import NavigationIntent, redact  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402
from lexi.setup_engine import SetupEngine, parse_command  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


@pytest.fixture(autouse=True)
def _a_key_is_saved(monkeypatch):
    """Without an AI key that step comes first (2026-12-27, test_lexi_no_key.py)."""
    from lexi import key_help
    monkeypatch.setattr(key_help, "which", lambda cfg=None: "claude")


def _mod(mid, title, detect=None):
    return SimpleNamespace(id=mid, title=title, minutes=3, why="Because.",
                           tab="Settings", info_only=False, detect=detect)


class FakeProgress:
    """Setup Center stand-in: detection truth + saved states."""
    def __init__(self, modules, detected=None):
        self._modules = modules
        self.detected = detected or {}      # id -> True/False/None
        self.states = {}
        self.picked = True

    def plan(self):
        return list(self._modules)

    def state(self, m):
        saved = self.states.get(m.id, "not_started")
        if m.detect is None:
            return saved
        found = self.detected.get(m.id)
        if found:
            return "done"
        return "not_started" if found is not None and saved == "done" else saved

    def light(self, m):
        return {"done": "green", "skipped": "grey"}.get(self.state(m), "red")

    def counts(self):
        plan = self.plan()
        return (sum(1 for m in plan
                    if self.state(m) in ("done", "skipped")), len(plan))

    def all_finished(self):
        d, t = self.counts()
        return t > 0 and d == t

    def overall_light(self):
        return "green" if self.all_finished() else "yellow"

    def set_state(self, mid, state):
        self.states[mid] = state


def _engine(tmp_path, progress):
    return SetupEngine(progress_loader=lambda: progress,
                       flow_path=tmp_path / "flow.json")


def test_the_setup_is_over_when_nothing_is_left(tmp_path):
    """2026-12-28: "0 still to do", and it stayed in progress: "fix that" and "take me there" went on meaning the last setup step."""
    prog = FakeProgress([_mod("index", "Index your first folder", detect=lambda: True)], {"index": True})
    eng = _engine(tmp_path, prog)
    eng._agent_key_step = lambda flow: {"id": "agent_key", "title": "Your AI key", "state": "done"}
    eng._save_flow("owner", {"active": True, "current_id": "index"})
    eng.status = lambda uid: {"complete": True}
    assert "0 still to do" in eng.action("owner", "check")["text"]
    assert eng.flow("owner")["active"] is False and eng.flow("owner")["current_id"] == ""


def test_a_step_that_is_gone_ends_it_too(tmp_path):
    """2026-12-29: at the AI key, which isn't in the list any more once all is done; "repeat" gave the summary and stayed in progress."""
    prog = FakeProgress([_mod("index", "Index your first folder", detect=lambda: True)], {"index": True})
    eng = _engine(tmp_path, prog)
    eng._save_flow("owner", {"active": True, "current_id": "agent_key"})
    assert eng.running("owner") is False and eng.flow("owner")["active"] is False
    eng._save_flow("owner", {"active": True, "current_id": "agent_key"})
    assert "0 still to do" in eng.action("owner", "repeat")["text"] and eng.flow("owner")["active"] is False


def _partial(tmp_path):
    mods = [_mod("index", "Index your first folder", detect=lambda: True),
            _mod("email", "Email", detect=lambda: False),
            _mod("connect_ai", "Connect your AI", detect=None)]
    prog = FakeProgress(mods, {"index": True, "email": False})
    return prog, _engine(tmp_path, prog)


def test_flow_start_step_card_and_detection_advance(tmp_path):
    prog, eng = _partial(tmp_path)
    r = eng.start("owner")
    assert r["card"]["type"] == "setup_step"
    assert r["card"]["step"]["id"] == "email"        # index detected done
    assert r["card"]["step"]["secret"] is True
    assert "never speak or type" in r["text"].lower()
    assert "fallback" in str(r["card"]["step"]) or r["card"]["step"]["fallback"]
    # Done claim alone does not advance while detection says no.
    r = eng.action("owner", "done")
    assert r["card"]["step"]["id"] == "email"
    assert "doesn't look done yet" in r["text"]
    # Detection flips -> advance automatically.
    prog.detected["email"] = True
    r = eng.action("owner", "done")
    assert "is done" in r["text"]
    assert r["card"]["step"]["id"] == "connect_ai"


def test_undetectable_step_needs_explicit_confirm(tmp_path):
    prog, eng = _partial(tmp_path)
    prog.detected["email"] = True
    r = eng.start("owner")                           # -> connect_ai
    assert r["card"]["step"]["id"] == "connect_ai"
    r = eng.action("owner", "done")                  # first: ask confirm
    assert r["card"].get("awaiting_confirm") is True
    assert prog.states.get("connect_ai") != "done"
    r = eng.action("owner", "done")                  # second: confirmed
    assert prog.states["connect_ai"] == "done"
    assert r["card"]["type"] == "setup_summary"
    assert "complete" in r["text"].lower()


def test_skip_back_repeat_stop_resume_persisted(tmp_path):
    prog, eng = _partial(tmp_path)
    eng.start("owner")
    r = eng.action("owner", "skip")
    assert prog.states["email"] == "skipped"
    assert r["card"]["step"]["id"] == "connect_ai"
    r = eng.action("owner", "back")
    assert r["card"]["step"]["id"] == "email"
    r = eng.action("owner", "repeat")
    assert r["card"]["step"]["id"] == "email"
    r = eng.action("owner", "stop")
    assert "Paused" in r["text"]
    # New engine, same flow file: resume at saved place.
    eng2 = _engine(tmp_path, prog)
    assert eng2.flow("owner")["paused"] is True
    r = eng2.action("owner", "resume")
    assert r["card"]["step"]["id"] == "connect_ai"   # email skipped


def test_complete_setup_no_nag_offer_none(tmp_path):
    mods = [_mod("index", "Index", detect=lambda: True)]
    prog = FakeProgress(mods, {"index": True})
    eng = _engine(tmp_path, prog)
    assert eng.status("owner")["complete"] is True
    assert eng.offer_result("owner") is None
    r = eng.start("owner")
    assert r["card"]["type"] == "setup_summary"
    assert "nothing left to nag" in r["text"]
    r = eng.action("owner", "review")                # on request only
    assert r["card"]["type"] == "setup_step"


def test_incomplete_offer_and_commands():
    assert parse_command("skip") == "skip"
    assert parse_command("Take me there!") == "take_me_there"
    assert parse_command("fix that") == "fix"
    assert parse_command("hello") is None


def _session(tmp_path, eng, mode="printed"):
    store = SettingsStore(tmp_path / "settings.json")
    store.update("owner", "browser", {"mode": mode})
    lexi_session.reset_sessions_for_tests()
    sess = lexi_session.create_session(OWNER, "browser", store)
    sess.setup_engine = eng
    return sess


def test_session_greeting_offer_only_when_incomplete(tmp_path):
    prog, eng = _partial(tmp_path)
    sess = _session(tmp_path, eng)
    cards = [e["card"] for e in sess.message("hi") if e["type"] == "card"]
    assert any(c["type"] == "setup_offer" for c in cards)
    mods = [_mod("index", "Index", detect=lambda: True)]
    eng2 = _engine(tmp_path, FakeProgress(mods, {"index": True}))
    sess2 = _session(tmp_path, eng2)
    cards = [e["card"] for e in sess2.message("hi") if e["type"] == "card"]
    assert not any(c["type"] == "setup_offer" for c in cards)


def test_session_mode_parity_and_voice_commands(tmp_path):
    texts = []
    for mode in ("printed", "voice", "both"):
        prog, eng = _partial(tmp_path / mode)
        (tmp_path / mode).mkdir(exist_ok=True)
        sess = _session(tmp_path / mode, eng, mode)
        ev = sess.message("help me set up")
        texts.append(" ".join(e.get("text", "") for e in ev
                              if e["type"] == "transcript"
                              and e.get("role") == "lexi"))
        ev = sess.message("skip")                    # voice command text
        assert any(e.get("card", {}).get("step", {}).get("id") == "connect_ai"
                   for e in ev if e["type"] == "card")
    assert texts[0] == texts[1] == texts[2]          # same flow all modes


def test_secret_never_stored_or_echoed(tmp_path):
    prog, eng = _partial(tmp_path)
    sess = _session(tmp_path, eng)
    secret = "sk-" + "A" * 32
    ev = sess.message(f"my api key is {secret}")
    blob = json.dumps(ev) + json.dumps(sess.turns)
    assert secret not in blob
    assert "redacted" in blob
    assert redact(f"password=hunter2x") == "password=[redacted]"


def test_take_me_there_intent_user_bound_expiring(tmp_path, monkeypatch):
    prog, eng = _partial(tmp_path)
    sess = _session(tmp_path, eng)
    queue = tmp_path / "queue.json"
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(queue))
    sess.message("help me set up")
    ev = sess.setup_action("take_me_there")
    card = [e["card"] for e in ev if e["type"] == "card"][0]
    intent = card["intent"]
    assert intent["target_id"] == "setup.email"
    assert intent["fallback"]                        # manual path always
    assert intent["gui_queued"] is True
    assert sess.claim_intent(intent["intent_id"]) is not None
    assert sess.claim_intent(intent["intent_id"],
                             now=time.time() + 99999) is None  # expired
    # GUI bridge claims once, drops other users / expired.
    cmds = gui_bridge.claim(path=queue)
    assert len(cmds) == 1 and cmds[0]["module_id"] == "email"
    assert gui_bridge.claim(path=queue) == []
    other = NavigationIntent.create(user_id="someone_else",
                                    target_id="setup.email")
    gui_bridge.enqueue(other, path=queue)
    assert gui_bridge.claim(path=queue, user_id="owner") == []


def test_api_setup_endpoint_auth_and_action(tmp_path, monkeypatch):
    status, _ = web.api_response("/lexi-api/setup", "POST", b"{}", None)
    assert status == 401
    prog, eng = _partial(tmp_path)
    store = SettingsStore(tmp_path / "settings.json")
    store.update("owner", "browser", {"mode": "printed"})
    lexi_session.reset_sessions_for_tests()
    sess = lexi_session.get_or_create_session(OWNER, "browser", store)
    sess.setup_engine = eng
    status, obj = web.api_response(
        "/lexi-api/setup", "POST",
        json.dumps({"action": "start"}).encode(), OWNER, store=store)
    assert status == 200 and obj["ok"] is True
    assert any(e.get("card", {}).get("type") == "setup_step"
               for e in obj["events"] if e["type"] == "card")
    status, obj = web.api_response(
        "/lexi-api/setup", "POST",
        json.dumps({"action": "bogus"}).encode(), OWNER, store=store)
    assert status == 400


def test_web_and_deploy_coverage():
    index = (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    widget = (REPO / "lexi/web/widget.js").read_text(encoding="utf-8")
    for src in (index, widget):
        assert "setup_step" in src and "setupAction" in src
        assert "/lexi-api/setup" in src
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(encoding="utf-8")
    rel = (REPO / "scripts/release.py").read_text(encoding="utf-8")
    for name in ("setup_engine.py", "gui_bridge.py"):
        assert name in iss and name in rel
    guide = (REPO / "COMPLETE_USER_GUIDE.md").read_text(encoding="utf-8")
    assert "help me set up" in guide.lower()
