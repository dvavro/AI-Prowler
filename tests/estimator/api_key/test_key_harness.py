"""Set B harness checks (spec section 6): the recordings are current, the
shared fake replays dict replies, an ask-first cancellation exits
non-zero, and live mode turns the five AI roles on to the first saved key.
These lock the harness behaviour the --dry run depends on; they make no AI
call and spend nothing.
"""
import json
import os
from types import SimpleNamespace

import pytest
from _pytest.outcomes import Exit

from tests.estimator.api_key import conftest as key_conftest


def test_recordings_are_current():
    """Every seed recording's stored prompt_hash matches today's template hash
    (and the calibrate PIN hash). A prompt change flags the recording stale
    instead of the dry run trusting an old reply."""
    stale = []
    for feature_dir in sorted(key_conftest.RECORDINGS_DIR.iterdir()):
        if not feature_dir.is_dir():
            continue
        for path in sorted(feature_dir.glob("*.json")):
            trade = path.stem
            if not key_conftest.recording_is_current(feature_dir.name, trade):
                stale.append(f"{feature_dir.name}/{trade}")
            if feature_dir.name == "calibrate":
                rec = key_conftest.load_recording(feature_dir.name, trade)
                if rec.get("pin_prompt_hash") != key_conftest.prompt_hash_for(
                        "calibrate_pin", trade):
                    stale.append(f"{feature_dir.name}/{trade} (pin)")
    assert not stale, f"stale recordings (re-record with --record): {stale}"


def test_fake_provider_replays_dict_reply(fake_provider_for):
    """conftest fake_provider_for accepts STRICT JSON recordings (a dict reply)
    and replays them as JSON text through the provider contract."""
    fake = fake_provider_for("autorun", "plumbing")
    text, usage = fake.ask("claude_api", "system", "user")
    assert isinstance(text, str) and text
    assert json.loads(text) == key_conftest.load_recording(
        "autorun", "plumbing")["reply"]
    assert fake.cost("claude_api", usage) == 0.0


class _FakeConfig:
    """A pytest config stand-in for calling pytest_collection_finish directly:
    a live (non-dry) run with no --yes, so the ask-first question is asked."""

    def __init__(self):
        self.option = SimpleNamespace(collectonly=False)
        self._opts = {
            "api_key_dry": False,
            "api_key_compare": False,
            "api_key_provider": None,
            "api_key_yes": False,
            "api_key_budget": "5.00",
            "api_key_record": False,
        }

    def getoption(self, name):
        if name in self._opts:
            return self._opts[name]
        raise ValueError(f"no option named {name!r}")


def _cancel_session(answer):
    """A fake pytest session for a live run whose ask-first answer is `answer`
    (a string) or raises (EOFError). The key check is mocked to pass."""
    item = SimpleNamespace(
        fspath=os.path.join("tests", "estimator", "api_key",
                            "test_key_autorun.py"),
        nodeid="tests/estimator/api_key/test_key_autorun.py::test_key_autorun")
    session = SimpleNamespace(config=_FakeConfig(), items=[item])
    if isinstance(answer, type) and issubclass(answer, Exception):
        def _ask(prompt):
            raise answer()
    else:
        def _ask(prompt):
            return answer
    return session, _ask


@pytest.mark.parametrize("answer", ["n", "no", ""])
def test_ask_first_cancel_exits_nonzero(monkeypatch, answer):
    """Saying no to the ask-first question cancels the run with a non-zero
    exit code - a cancelled run must not exit 0, or the bat prints PASSED
    for a run that spent nothing."""
    from estimator.agents import providers
    monkeypatch.setattr(providers, "ready", lambda p: (True, ""))
    session, ask = _cancel_session(answer)
    monkeypatch.setattr("builtins.input", ask)
    with pytest.raises(Exit) as excinfo:
        key_conftest.pytest_collection_finish(session)
    assert excinfo.value.returncode == 2


def test_ask_first_no_console_exits_nonzero(monkeypatch):
    """No console to answer from (EOFError) also cancels with a non-zero
    exit code, for the same reason."""
    from estimator.agents import providers
    monkeypatch.setattr(providers, "ready", lambda p: (True, ""))
    session, ask = _cancel_session(EOFError)
    monkeypatch.setattr("builtins.input", ask)
    with pytest.raises(Exit) as excinfo:
        key_conftest.pytest_collection_finish(session)
    assert excinfo.value.returncode == 2


@pytest.mark.parametrize("explicit,dry,ready,expected", [
    ("grok_api", False, {"claude_api": True}, "grok_api"),  # explicit wins
    (None, True, {"claude_api": False}, "claude_api"),  # --dry forces claude_api
    (None, False, {"claude_api": True}, "claude_api"),  # live: first saved key
    (None, False, {"claude_api": False, "grok_api": True}, "grok_api"),
    (None, False, {"claude_api": False, "grok_api": False, "muse_api": True}, "muse_api"),
    (None, False, {}, None),  # no key saved: roles left as-is (key check stops the run)
])
def test_live_roles_provider_picks_the_first_saved_key(monkeypatch, explicit, dry, ready, expected):
    """SB4: live mode with no --provider turns the five AI roles on to the
    first saved Agent API key. Before the fix the live branch left the roles
    Off in a fresh sandbox DB, so every live AI test failed at the role gate
    ("AI measuring is off" / "the Inspector agent is off") while --dry passed
    because it forces the roles to claude_api."""
    from estimator.agents import providers
    monkeypatch.setattr(providers, "ready", lambda p: (ready.get(p, False), ""))
    config = _FakeConfig()
    config._opts["api_key_provider"] = explicit
    config._opts["api_key_dry"] = dry
    assert key_conftest._roles_provider_for_run(config) == expected


def test_api_roles_setup_turns_the_five_roles_on(db):
    """The autouse _api_roles_setup leaves all five AI roles on an API
    provider in the test's sandbox DB, so the app lets the provider answer."""
    for role in key_conftest.AI_ROLES:
        assert key_conftest.resolve_role_provider(db, role) in (
            "claude_api", "grok_api", "muse_api")


def test_sb5_record_passing_replies(tmp_path):
    """SB5: --record writes one recording per passing test from its AI Log
    rows, and nothing for a failed test or a UI-only test. Before the fix
    the flag was a no-op (the api_record fixture existed but nothing read
    it), so the first paid run re-recorded 0 of 48."""
    rows = [
        {"test": "tests/estimator/api_key/test_key_autorun.py::test_key_autorun_trade[concrete]",
         "model": "claude-sonnet-5-5", "purpose": "AI measuring: read the slab dimensions",
         "response_text": "{\"slab_width_ft\": 40}", "parsed_json": "{\"slab_width_ft\": 40}",
         "ok": 1},
        {"test": "tests/estimator/api_key/test_key_text.py::test_key_text_reviewer",
         "model": "claude-haiku-5-5", "purpose": "What changed since I left",
         "response_text": "Maria approved the counts.", "parsed_json": "", "ok": 1},
        {"test": "tests/estimator/api_key/test_key_calibrate.py::test_key_calibrate_ai_dimensions[site]",
         "model": "claude-sonnet-5-5", "purpose": "Auto-calibrate: find the written dimensions in SITE PLAN",
         "response_text": "{\"dimensions\": [{\"text\": \"80'-0\\\"\"}], \"notes\": \"x\"}",
         "parsed_json": "{\"dimensions\": [{\"text\": \"80'-0\\\"\"}], \"notes\": \"x\"}",
         "user_prompt": "This image is 3600 x 2400 pixels",
         "ok": 1},
        {"test": "tests/estimator/api_key/test_key_calibrate.py::test_key_calibrate_ai_dimensions[site]",
         "model": "claude-sonnet-5-5", "purpose": "Auto-calibrate: pin down the first end of the 80'-0\" dimension",
         "response_text": "{}", "parsed_json": "{\"x\": 100, \"y\": 200}", "ok": 1},
        {"test": "tests/estimator/api_key/test_key_inspector.py::test_key_inspector_trade_zip[32168-electrical]",
         "model": "claude-sonnet-5-5", "purpose": "Inspector review",
         "response_text": "{}", "parsed_json": "{\"checklist\": []}", "ok": 1},
    ]
    passed = {
        "tests/estimator/api_key/test_key_autorun.py::test_key_autorun_trade[concrete]",
        "tests/estimator/api_key/test_key_text.py::test_key_text_reviewer",
        "tests/estimator/api_key/test_key_calibrate.py::test_key_calibrate_ai_dimensions[site]",
        "tests/estimator/api_key/test_key_inspector.py::test_key_inspector_ui_electrical[chromium]",
    }
    written = key_conftest.record_passing_replies(rows, passed, "20261206_102653", tmp_path)
    assert written == [("autorun", "concrete"), ("calibrate", "site"), ("text", "reviewer")]
    assert not (tmp_path / "inspector" / "electrical.json").exists()
    concrete = json.loads((tmp_path / "autorun" / "concrete.json").read_text(encoding="utf-8"))
    assert concrete["reply"] == {"slab_width_ft": 40}
    assert concrete["model"] == "claude-sonnet-5-5"
    assert concrete["prompt_hash"] == key_conftest.prompt_hash_for("autorun", "concrete")
    assert "20261206_102653" in concrete["source"]
    reviewer = json.loads((tmp_path / "text" / "reviewer.json").read_text(encoding="utf-8"))
    assert reviewer["reply"] == "Maria approved the counts."
    assert reviewer["model"] == "claude-haiku-5-5"
    site = json.loads((tmp_path / "calibrate" / "site.json").read_text(encoding="utf-8"))
    assert site["reply"]["dimensions"][0]["text"] == "80'-0\""
    assert site["pin_replies"] == [{"x": 100, "y": 200}]
    assert site["pin_prompt_hash"] == key_conftest.prompt_hash_for("calibrate_pin", "site")
    assert key_conftest.record_passing_replies(rows, set(), "20261206_102653", tmp_path) == []
