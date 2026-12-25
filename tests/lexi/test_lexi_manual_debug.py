"""Lexi cold manual-RAG gate + debug log units (2026-12-20).

Live shape: first search after startup cold (Chroma/embedding init
under the RAG lock), old path up to 3 sequential unbounded searches,
abandoned workers piling up, repeats queued silently, audit with no
manual duration/tool/error/cost, model never reached.
"""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import debug_log, manual  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.session import LexiSession  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "ownerA", "name": "Owner", "role": "owner",
         "mode": "personal"}
GUIDE_HIT = (
    "[1] COMPLETE_USER_GUIDE.md chunk 3/158 similarity: 0.4\n"
    "[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 3/158 | "
    "modified 2026-12-13]\n"
    "AI-Prowler — Complete User Guide Version 9.7.1\n"
    "## Estimator\nIn Estimator, open the estimate, review the lines, "
    "approve it, then send the quote.\n")


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(tmp_path / "debug.jsonl"))
    monkeypatch.setenv("LEXI_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "0")
    manual.reset_search_state_for_tests()
    monkeypatch.setattr(lexi_session._audit_store, "path",
                        tmp_path / "audit.jsonl")
    yield tmp_path
    manual.reset_search_state_for_tests()


class SlowExecutor:
    def __init__(self, delay=0.0, result=GUIDE_HIT):
        self.delay = delay
        self.result = result
        self.calls = []
        self.release = threading.Event()
        self.block = False

    def call_tool(self, name, args, timeout_sec=None):
        self.calls.append((name, dict(args), timeout_sec))
        if self.block:
            self.release.wait(timeout=10)
        elif self.delay:
            time.sleep(self.delay)
        return self.result

    def close(self):
        pass


def test_identical_concurrent_searches_coalesce_one_worker():
    ex = SlowExecutor(delay=0.6)
    results, errors = [], []

    def ask(i):
        try:
            results.append(manual.run_search(
                ex, "estimator app", 8, timeout=5,
                request_id=f"r{i}", identity_key="personal:ownerA"))
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=ask, args=(i,))
               for i in range(4)]
    [t.start() for t in threads]
    [t.join(5) for t in threads]
    assert not errors and len(results) == 4
    assert len(ex.calls) == 1, ex.calls  # one worker, coalesced
    assert ex.calls[0][2] == manual.WORKER_TIMEOUT_SEC
    stages = [r["stage"] for r in debug_log.entries()]
    assert "search_coalesced" in stages


def test_abandoned_worker_blocks_pileup_and_times_out_initializing():
    ex = SlowExecutor()
    ex.block = True
    progress = []
    with pytest.raises(manual.ManualSearchError) as first:
        manual.run_search(ex, "estimator app", 8, timeout=0.4,
                          request_id="r1", identity_key="k",
                          progress=progress.append)
    assert first.value.kind == "manual_initializing"
    assert len(ex.calls) == 1
    # Repeat while the abandoned worker still holds the lock: queues
    # visibly, spawns NO second worker, plain initializing timeout.
    with pytest.raises(manual.ManualSearchError) as second:
        manual.run_search(ex, "different question", 8, timeout=0.4,
                          request_id="r2", identity_key="k",
                          progress=progress.append)
    assert second.value.kind == "manual_initializing"
    assert len(ex.calls) == 1, ex.calls
    assert "manual_initializing" in progress
    ex.release.set()
    time.sleep(0.3)
    assert manual.search_state()["warm"] is True
    # Warm now: next search runs and is fast.
    t0 = time.perf_counter()
    assert "Estimator" in manual.run_search(
        ex, "estimator app", 8, timeout=5, request_id="r3",
        identity_key="k")
    assert time.perf_counter() - t0 < 1.0
    assert len(ex.calls) == 2


def test_debug_log_redacted_rotation_and_diagnostics(tmp_path,
                                                     monkeypatch):
    monkeypatch.setenv("LEXI_DEBUG_MAX_BYTES", "4096")
    for i in range(60):
        debug_log.log_event(
            "manual_error", f"r{i}", error_kind="manual_initializing",
            duration_ms=25000, search_count=1, tool_count=1,
            cost_usd=0.0, detail="api_key=supersecretvalue " + "x" * 200,
            question="private question body")
    path = debug_log.default_path()
    text = path.read_text(encoding="utf-8")
    assert "supersecretvalue" not in text
    assert "private question" not in text
    assert path.with_name(path.name + ".1").exists()  # rotation cap
    diag = debug_log.last_diagnostics()
    assert "still initializing" in diag["summary"]
    assert "lexi_debug" in diag["summary"] or \
        "debug.jsonl" in diag["summary"]
    assert diag["last"]["error_kind"] == "manual_initializing"


def _session(tmp_path, executor, provider=None):
    from lexi.actions import OperateEngine
    from lexi.audit import AuditStore
    store = SettingsStore(tmp_path / "settings.json")
    store.update("ownerA", "browser",
                 {"mode": "printed", "enabled": True})
    sess = LexiSession(dict(OWNER), "browser", store)
    sess.operate_engine = OperateEngine(
        provider=provider, executor=executor,
        audit=AuditStore(tmp_path / "audit.jsonl"))
    sess.manual_engine = manual.ManualEngine(sess.operate_engine)
    return sess


def test_manual_answer_audit_and_what_went_wrong(tmp_path,
                                                 monkeypatch):
    monkeypatch.setenv("LEXI_MANUAL_SEARCH_TIMEOUT_SEC", "0.4")
    monkeypatch.setenv("LEXI_MANUAL_DEADLINE_SEC", "2")
    ex = SlowExecutor()
    ex.block = True
    sess = _session(tmp_path, ex)
    try:
        events = sess.message("How does the estimator app work?")
        text = " ".join(e.get("text", "") for e in events)
        assert "still starting the manual search" in text
        assert "couldn't reach" not in text
        assert len(ex.calls) == 1  # no second status search
        rows = [json.loads(line) for line in
                (tmp_path / "audit.jsonl").read_text().splitlines()]
        manual_rows = [r for r in rows if r.get("action") == "manual"]
        assert manual_rows, rows
        last = manual_rows[-1]
        assert last["tool"] == "search_documents"
        assert last["error_kind"] == "manual_initializing"
        assert last["duration_ms"] is not None
        assert last["cost_usd"] == 0.0
        assert last["tool_count"] == 1
        # Deterministic diagnostics, no model/executor use.
        calls_before = len(ex.calls)
        events = sess.message("What went wrong?")
        text = " ".join(e.get("text", "") for e in events)
        assert "still initializing" in text
        assert "debug.jsonl" in text
        assert len(ex.calls) == calls_before
        assert sess.capabilities()["diagnostics"]["summary"]
    finally:
        ex.release.set()
        time.sleep(0.3)


def test_prewarm_single_flight_and_warm_answer(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "1")

    class Provider:
        provider = "mock"
        model = "mock-lexi"

        def ready(self):
            return True, ""

        def __call__(self, system, messages, tools):
            return {"text": "1. Open Estimator. 2. Review the lines.",
                    "tool_calls": [], "usage": {"input": 10,
                                                "output": 5},
                    "model": "mock-lexi", "format": "openai"}

    ex = SlowExecutor(delay=0.5)
    sess = _session(tmp_path, ex, provider=Provider())
    first = sess.manual_engine.prewarm(sess, reason="greet")
    second = sess.manual_engine.prewarm(sess, reason="greet")
    assert first["started"] is True
    assert second["started"] is False  # single-flight
    result = sess.manual_engine.answer(
        sess, "How does the estimator app work?", lang="en")
    assert "Open Estimator" in result["text"]
    assert result["diagnostics"]["guide_indexed"] is True
    assert result["diagnostics"]["search_count"] == 1
    # Prewarm + topic only.
    assert len(ex.calls) == 2, ex.calls
    stages = [r["stage"] for r in debug_log.entries()]
    for stage in ("prewarm_start", "search_done", "guide_status",
                  "model_done", "manual_done"):
        assert stage in stages, stages
