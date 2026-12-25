"""Lexi cold manual-RAG E2E (2026-12-20 live failure).

Exact path: desktop Home card "Open Lexi" handler -> fresh panel ->
greeting -> "How does the estimator app work?" while the first
search_documents is cold/slow (Chroma/embedding init shape). The fake
executor delays only its first search; later searches are warm/fast.
No paid API: fake provider/executor, tmp debug/audit logs.

Acceptance: plain initializing progress (never silent), duplicate ask
coalesced visibly, cited Estimator answer inside a bounded time (no
60/120s hang), one prewarm + one topic search (no pile-up), structured
debug entries, audit row with duration/tool/error/cost. A second,
warm ask answers fast. A separate slow search past the explicit
timeout returns the distinct initializing/retry line, spawns no second
status search, and "what went wrong" + Settings diagnostics explain it
deterministically.
"""
import json
import threading
import time

import helpers as H
from test_lexi_home_open import _open_like_home_click, _send, _turns

QUESTION = "How does the estimator app work?"


def _slow_first_search(page, delay):
    """Delay only the first search_documents (cold init); count calls."""
    real = page.server.executor.call_tool
    calls = []
    lock = threading.Lock()

    def call_tool(name, args, timeout_sec=None):
        if name == "search_documents":
            with lock:
                calls.append((time.perf_counter(), dict(args or {}),
                              timeout_sec))
                first = len(calls) == 1
            if first:
                time.sleep(delay)
        try:
            return real(name, args, timeout_sec=timeout_sec)
        except TypeError:
            return real(name, args)

    page.server.executor.call_tool = call_tool
    return calls


def _debug_rows(page):
    path = page.server.debug_path
    if not path or not path.exists():
        return []
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _audit_rows(page):
    path = page.server.audit_path
    if not path.exists():
        return []
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _captions_while(page, predicate_js, timeout=20.0):
    seen = []
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        snap = page.evaluate("""() => ({
          state: (document.getElementById('stateLabel') || {})
                   .textContent || '',
          caption: (document.getElementById('caption') || {})
                     .textContent || '',
          transcript: (document.getElementById('transcript') || {})
                        .innerText || ''})""")
        seen.append(snap)
        if page.evaluate(predicate_js):
            return seen
        page.wait_for_timeout(100)
    return seen


def test_home_open_cold_manual_initializing_then_warm(page, monkeypatch):
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "1")
    monkeypatch.setenv("LEXI_MANUAL_SEARCH_TIMEOUT_SEC", "15")
    monkeypatch.setenv("LEXI_MANUAL_DEADLINE_SEC", "30")
    monkeypatch.setenv("LEXI_MANUAL_PROGRESS_SEC", "0.5")
    calls = _slow_first_search(page, delay=10.0)  # outlasts greeting

    _open_like_home_click(page, monkeypatch)
    H.finish_greeting(page)

    t0 = _send(page, QUESTION)
    # Duplicate ask while busy: coalesced visibly, never parallel.
    page.wait_for_timeout(600)
    page.fill("#textInput", QUESTION)
    page.click("#sendBtn")
    seen = _captions_while(
        page,
        "() => document.getElementById('transcript').innerText"
        ".includes('Open Estimator')",
        timeout=20.0)
    total = time.perf_counter() - t0
    captions = " | ".join(s["caption"] + " " + s["state"] for s in seen)
    assert "initializ" in captions.lower() or \
        "starting the manual" in captions.lower(), captions
    assert "already working" in captions.lower(), captions
    assert total < 20.0, f"cold manual ask took {total:.1f}s"
    H.record("manual-home-open-cold", total_ms=total * 1000)

    transcript = H.transcript(page)
    assert transcript.count(QUESTION) == 1, transcript[-1500:]
    assert "Estimator" in transcript and "COMPLETE_USER_GUIDE" in transcript
    # Prewarm + topic search only: duplicate/coalesce, no pile-up, and
    # no extra status search on the happy path.
    assert len(calls) == 2, calls
    assert all(c[2] for c in calls), f"explicit timeout missing: {calls}"

    rows = _debug_rows(page)
    stages = [r.get("stage") for r in rows]
    for stage in ("prewarm_start", "search_start", "search_done",
                  "model_done", "manual_done"):
        assert stage in stages, (stage, rows)
    assert all(r.get("request_id") for r in rows
               if r.get("stage", "").startswith(("search", "model",
                                                 "manual"))), rows
    manual_rows = [r for r in _audit_rows(page)
                   if r.get("action") == "manual"]
    assert manual_rows, _audit_rows(page)
    last = manual_rows[-1]
    assert last.get("tool") == "search_documents", last
    assert last.get("duration_ms") is not None, last
    assert "error_kind" in last and "cost_usd" in last, last

    # Warm: same question again answers fast, one more search only.
    t0 = _send(page, QUESTION)
    H.wait(page, "() => (document.getElementById('transcript')"
                 ".innerText.match(/Open Estimator/g) || []).length >= 2",
           timeout=10000)
    warm = time.perf_counter() - t0
    assert warm < 5.0, f"warm manual ask took {warm:.1f}s"
    assert len(calls) == 3, calls
    H.record("manual-home-open-warm", total_ms=warm * 1000)


def test_home_open_manual_timeout_plain_retry_and_diagnostics(
        page, monkeypatch):
    monkeypatch.setenv("LEXI_MANUAL_PREWARM", "0")
    monkeypatch.setenv("LEXI_MANUAL_SEARCH_TIMEOUT_SEC", "2")
    monkeypatch.setenv("LEXI_MANUAL_DEADLINE_SEC", "6")
    monkeypatch.setenv("LEXI_MANUAL_PROGRESS_SEC", "0.5")
    calls = _slow_first_search(page, delay=6.0)

    _open_like_home_click(page, monkeypatch)
    H.finish_greeting(page)

    t0 = _send(page, QUESTION)
    seen = _captions_while(
        page,
        "() => document.getElementById('transcript').innerText"
        ".toLowerCase().includes('try again')",
        timeout=12.0)
    total = time.perf_counter() - t0
    assert total < 6.0, f"manual timeout took {total:.1f}s (hang shape)"
    captions = " | ".join(s["caption"] + " " + s["state"] for s in seen)
    assert "initializ" in captions.lower() or \
        "starting the manual" in captions.lower(), captions
    transcript = H.transcript(page).lower()
    assert "still starting" in transcript or \
        "initializ" in transcript, transcript[-1200:]
    assert "couldn't reach" not in transcript, transcript[-1200:]
    # Timed-out search spawns no second status/retry search behind it.
    assert len(calls) == 1, calls
    rows = _debug_rows(page)
    assert any(r.get("error_kind") in ("manual_initializing",
                                       "manual_search_timeout")
               for r in rows), rows

    # Deterministic diagnostics: no model, plain summary + log location.
    provider_seen = list(page.server.provider.seen)
    _send(page, "What went wrong?")
    H.wait(page, "() => document.getElementById('transcript').innerText"
                 ".includes('lexi_debug')", timeout=10000)
    transcript = H.transcript(page)
    assert "manual" in transcript.lower(), transcript[-1500:]
    assert page.server.provider.seen == provider_seen
    diag = page.evaluate(
        "() => (document.getElementById('diagnosticsLine') || {})"
        ".textContent || ''")
    assert "lexi_debug" in diag or "initializ" in diag.lower(), diag
    assert _turns(page), "transcript empty"
