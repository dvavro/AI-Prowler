"""Lexi unit-test guard (2026-12-20).

A unit test must never reach the live AI-Prowler install on this PC. One
did: an approved "index the guide" card in test_lexi_surface_help fell
through to HttpMCPExecutor, which called the real server's index_path and
added the test's temp COMPLETE_USER_GUIDE.md to the real Update Index
list (and its vectors to the real knowledge base) on every run.

Here HttpMCPExecutor is replaced for every unit test, so any test that
forgets to inject a fake executor fails loudly instead of touching real
data. Browser tests (tests/lexi/browser) run their own sandbox and are
left alone.
"""
import pytest


class _NoLiveInstall:
    def __init__(self, *args, **kwargs):
        pass

    def call_tool(self, name, args=None, *a, **kw):
        raise RuntimeError(
            f"Lexi unit test tried to call the LIVE AI-Prowler tool "
            f"{name!r} -- inject a fake executor instead")

    def list_tools(self, *a, **kw):
        raise RuntimeError("Lexi unit test tried to list the LIVE "
                           "AI-Prowler tools -- inject a fake executor")

    def close(self):
        pass


@pytest.fixture(autouse=True)
def _never_call_live_install(request, monkeypatch):
    # Voice pack (2026-12-21): no Lexi test may start the real voice server
    # or touch the real audio cache -- an empty config means "not installed"
    # unless a test writes its own. Applies to browser tests too.
    tmp_vp = request.getfixturevalue("tmp_path_factory").mktemp("voicepack")
    monkeypatch.setenv("LEXI_VOICE_PACK_CONFIG", str(tmp_vp / "lexi_voice_pack.json"))
    monkeypatch.setenv("LEXI_VOICE_CACHE", str(tmp_vp / "cache"))
    # Live Lexi (2026-12-22): never the real download, program or saved faces.
    monkeypatch.setenv("LEXI_FACE_PACK_CONFIG", str(tmp_vp / "lexi_face_pack.json"))
    monkeypatch.setenv("LEXI_FACE_CACHE", str(tmp_vp / "face_cache"))
    # ...and never the RUNNING programs: with an empty config both fell back to the real
    # default ports, so "unload when unused" in a test shut down David's open Lexi
    # (2026-12-22). Port 1: nothing listens there.
    from lexi import face_pack as _fp
    from lexi import voice_pack as _vp
    monkeypatch.setattr(_vp, "DEFAULT_PORT", 1)
    monkeypatch.setattr(_fp, "DEFAULT_PORT", 1)
    # Ask Lexi phone keys (2026-12-21): never the real key store.
    monkeypatch.setenv("LEXI_ASSISTANT_KEYS", str(tmp_vp / "assistant_keys.json"))
    # One-tap Siri setup link (2026-12-21): never the real saved link.
    monkeypatch.setenv("LEXI_SIRI_SHORTCUT_FILE", str(tmp_vp / "lexi_siri_shortcut.json"))
    monkeypatch.delenv("LEXI_SIRI_SHORTCUT_LINK", raising=False)
    # The shipped master-shortcut link (2026-12-22) is blanked so tests start with
    # "no link"; test_lexi_siri_link checks the shipped value itself.
    from lexi import panel as _panel
    monkeypatch.setattr(_panel, "SIRI_SHORTCUT_LINK", "")
    # 2026-12-28: nor the look every 5 seconds whether she is still open, left over from an earlier test: it unloaded the next
    # test's stand-in voice or face, now and then. A test about it says how often itself.
    monkeypatch.setattr(_panel, "WATCH_EVERY", 3600.0)
    monkeypatch.setattr(_panel, "_watcher", None)
    # 2026-12-26: nor this PC's own Remote Access address (a test about it says its own).
    from lexi import app_address as _aa
    monkeypatch.setattr(_aa, "domain", lambda: "")
    if "browser" in str(request.node.fspath).replace("\\", "/").split("/"):
        yield
        return
    from lexi import actions
    monkeypatch.setattr(actions, "HttpMCPExecutor", _NoLiveInstall)
    # Unit tests wrote fake manual-search rows into the REAL
    # ~/.ai-prowler/lexi_debug.jsonl, which Lexi reads to answer
    # "what went wrong" (found 2026-12-20). Keep them in the test's tmp dir.
    tmp = request.getfixturevalue("tmp_path")
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(tmp / "lexi_debug.jsonl"))
    # ...nor in her activity log: the 50-person test wrote 90 MB of made-up people there (2026-12-26). Her
    # session keeps one store for the whole program, so its own path is set too.
    from lexi import session as _ls
    monkeypatch.setenv("LEXI_AUDIT_PATH", str(tmp / "lexi_audit.jsonl"))
    # ...nor in where the owner is in the setup: a test failed because he was in the middle of it, and wrote there (2026-12-28).
    monkeypatch.setenv("LEXI_SETUP_FLOW_PATH", str(tmp / "lexi_setup_flow.json"))
    monkeypatch.setattr(_ls._audit_store, "path", tmp / "lexi_audit.jsonl")
    # Speech: never look up or download a real Whisper model from a unit
    # test (2026-12-20 small.en change). Tests that care set these.
    from lexi import speech
    monkeypatch.setattr(speech, "_model_cached", lambda name: False)
    monkeypatch.setattr(speech, "_download_in_background",
                        lambda name: None)
    yield


@pytest.fixture(autouse=True)
def _never_the_real_ai_budget(tmp_path, monkeypatch):
    """2026-12-25: Lexi's costs count in the shared budget. No test may write in the real records, read this PC's
    real budget (a used-up month would fail every test) or send the owner a budget message."""
    from lexi import spending
    monkeypatch.setattr(spending, "db_path", lambda: tmp_path / "lexi_costs" / "lexi.db")
    monkeypatch.setattr(spending, "company_budget", lambda: (20.0, 20.0))
    monkeypatch.setattr(spending, "alert_owner", lambda identity: None)
