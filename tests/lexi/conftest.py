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
    if "browser" in str(request.node.fspath).replace("\\", "/").split("/"):
        yield
        return
    from lexi import actions
    monkeypatch.setattr(actions, "HttpMCPExecutor", _NoLiveInstall)
    # Unit tests wrote fake manual-search rows into the REAL
    # ~/.ai-prowler/lexi_debug.jsonl, which Lexi reads to answer
    # "what went wrong" (found 2026-12-20). Keep them in the test's tmp dir.
    if not __import__("os").environ.get("LEXI_DEBUG_PATH"):
        tmp = request.getfixturevalue("tmp_path")
        monkeypatch.setenv("LEXI_DEBUG_PATH", str(tmp / "lexi_debug.jsonl"))
    # Speech: never look up or download a real Whisper model from a unit
    # test (2026-12-20 small.en change). Tests that care set these.
    from lexi import speech
    monkeypatch.setattr(speech, "_model_cached", lambda name: False)
    monkeypatch.setattr(speech, "_download_in_background",
                        lambda name: None)
    yield
