"""Lexi structured debug log (2026-12-20 cold manual-RAG failure).

Append-only JSONL at ~/.ai-prowler/lexi_debug.jsonl
(LEXI_DEBUG_PATH overrides, for tests/sandbox; LEXI_DEBUG_MAX_BYTES
caps size, default 2 MiB, one .1 backup kept). One row per stage:
request_id, stage, timings, intent/guide/search/model/tool facts and
error_kind -- never the question body, never secrets (redacted, secret
keys dropped, strings truncated). Answers "Lexi, what went wrong?"
deterministically from the last manual request, no model call.

Read it with any text editor, or:  Get-Content
$HOME\\.ai-prowler\\lexi_debug.jsonl -Tail 50   (PowerShell)
"""
from __future__ import annotations

import contextvars
import json
import os
import threading
import time
from pathlib import Path

from .contracts import redact

_lock = threading.Lock()
# Whose request is being answered: rows carry it, so on a company server a person's "last
# diagnostics" are their own (2026-12-25).
USER = contextvars.ContextVar("lexi_debug_user", default="")
_last = {}     # (path, user) -> ((mtime_ns, size), result)
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
_SECRET_KEYS = ("key", "password", "secret", "token", "bearer",
                "authorization", "question", "text", "body", "query")


def default_path() -> Path:
    env = os.environ.get("LEXI_DEBUG_PATH")
    return Path(env) if env else Path.home() / ".ai-prowler" / \
        "lexi_debug.jsonl"


def _max_bytes() -> int:
    try:
        return max(4096, int(os.environ.get(
            "LEXI_DEBUG_MAX_BYTES") or DEFAULT_MAX_BYTES))
    except ValueError:
        return DEFAULT_MAX_BYTES


def _clean(value):
    if isinstance(value, str):
        return redact(value)[:300]
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()
                if not any(s in str(k).lower() for s in _SECRET_KEYS)}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value[:20]]
    if isinstance(value, float):
        return round(value, 4)
    return value


def log_event(stage, request_id="", **fields) -> dict:
    """Append one redacted stage row; never raises into the user path."""
    row = {"ts": round(time.time(), 3), "stage": str(stage),
           "request_id": str(request_id or "")}
    if USER.get():
        row["user"] = USER.get()
    row.update(_clean(fields))
    try:
        path = default_path()
        with _lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                if path.exists() and path.stat().st_size > _max_bytes():
                    backup = path.with_name(path.name + ".1")
                    os.replace(path, backup)  # rotation cap: one backup
            except OSError:
                pass
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, default=str) + "\n")
    except OSError:
        pass
    return row


def entries(limit=500) -> list:
    try:
        lines = default_path().read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


_ERROR_PLAIN = {
    "manual_initializing":
        "the manual search was still initializing (first search after "
        "startup) and did not finish inside its time limit, so I "
        "stopped waiting and asked you to try again; the model was "
        "never reached and nothing was changed",
    "manual_search_timeout":
        "the manual search took too long and I stopped waiting; the "
        "model was never reached and nothing was changed",
    "manual_deadline":
        "the whole manual answer ran past its overall time limit, so "
        "I stopped it; nothing was changed",
    "manual_unavailable":
        "the knowledge base search failed before the model was "
        "reached; nothing was changed",
    "model_timeout":
        "the guide search worked, but the reasoning model did not "
        "answer inside the time limit",
    "model_error":
        "the guide search worked, but the reasoning model call failed",
}


def last_diagnostics(user: str = "") -> dict:
    """Last manual request's facts for Settings / 'what went wrong'. user: only that person's
    (company server). Every open Lexi asks every second and a half, so the log is read again
    only when it has grown."""
    try:
        st = default_path().stat()
        stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
        stamp = None
    key = (str(default_path()), user)
    hit = _last.get(key)
    if hit and stamp and hit[0] == stamp:
        return hit[1]
    out = _diagnostics(user, _rows(stamp))
    if stamp:
        _last[key] = (stamp, out)
    return out


_parsed = {"path": "", "stamp": None, "rows": []}     # one copy of the log's end for everyone
_parse_lock = threading.Lock()


def _rows(stamp) -> list:
    with _parse_lock:
        if stamp and _parsed["stamp"] == stamp and _parsed["path"] == str(default_path()):
            return _parsed["rows"]
        rows = entries()
        _parsed.update(path=str(default_path()), stamp=stamp, rows=rows)
        return rows


def _diagnostics(user: str, rows: list) -> dict:
    if user:
        rows = [r for r in rows if str(r.get("user") or "") == user]
    manual = [r for r in rows if str(r.get("stage", "")).startswith(
        ("manual", "search", "model", "prewarm"))]
    if not manual:
        return {"summary": "No manual-search diagnostics recorded yet. "
                           f"Debug log: {default_path()}",
                "log_path": str(default_path()), "last": None}
    # Prefer the most recent finished/failed manual request.
    terminal = [r for r in manual if r.get("stage") in
                ("manual_done", "manual_error")]
    last = terminal[-1] if terminal else manual[-1]
    kind = str(last.get("error_kind") or "")
    if kind:
        what = _ERROR_PLAIN.get(kind, f"it failed ({kind})")
        summary = (f"Last manual question: {what}. "
                   f"Searches: {last.get('search_count', '?')}, "
                   f"duration: {last.get('duration_ms', '?')} ms, "
                   f"cost: ${float(last.get('cost_usd') or 0):.4f}. "
                   f"Debug log: {default_path()}")
    elif last.get("stage") == "manual_done":
        summary = (f"Last manual question answered in "
                   f"{last.get('duration_ms', '?')} ms "
                   f"({last.get('search_count', '?')} guide search(es), "
                   f"guide indexed: {last.get('guide_indexed', '?')}, "
                   f"cost: ${float(last.get('cost_usd') or 0):.4f}). "
                   f"Debug log: {default_path()}")
    else:
        summary = (f"Last manual activity: {last.get('stage')} "
                   f"(request {last.get('request_id') or '?'}). "
                   f"Debug log: {default_path()}")
    return {"summary": summary, "log_path": str(default_path()),
            "last": {k: last.get(k) for k in
                     ("ts", "stage", "request_id", "error_kind",
                      "duration_ms", "search_count", "tool_count",
                      "guide_indexed", "guide_stale", "model",
                      "cost_usd") if k in last}}
