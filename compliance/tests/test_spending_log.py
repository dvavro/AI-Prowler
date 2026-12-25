"""A test's stand-in AI must never write its made-up cost in the real spending log (2026-12-24: 137 such rows were in David's)."""
import sqlite3

from compliance import ai


def _runs(p):
    con = sqlite3.connect(p)
    try:
        return con.execute("SELECT provider, cost_usd FROM agent_runs").fetchall()
    finally:
        con.close()


def test_only_a_real_call_is_logged_in_the_real_log(tmp_path, monkeypatch):
    real, own = tmp_path / "real" / "agent.db", tmp_path / "own.db"
    monkeypatch.setattr(ai, "RUN_DB", None)
    monkeypatch.setattr(ai, "_run_db", lambda: str(ai.RUN_DB or real))
    monkeypatch.setattr(ai, "ASK", lambda *a, **k: None)
    ai.record_run("x", "claude-test", "2026-12-24T00:00:00Z", True, {"input": 1000}, 0.02, "made up")
    assert not real.exists()
    monkeypatch.setattr(ai, "RUN_DB", own)                                    # a test with its own log still can
    ai.record_run("x", "claude-test", "2026-12-24T00:00:00Z", True, {"input": 1000}, 0.02, "made up")
    assert _runs(own) == [("test", 0.02)]
    monkeypatch.setattr(ai, "RUN_DB", None)
    monkeypatch.setattr(ai, "ASK", None)                                      # the real AI is always logged
    monkeypatch.setattr(ai, "provider", lambda: "claude_api")
    ai.record_run("x", "m", "2026-12-24T00:00:00Z", True, {"input": 1000}, 0.15, "real")
    assert _runs(real) == [("claude_api", 0.15)]
