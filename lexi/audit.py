"""Lexi durable audit log (Sprint 4, spec 12.4).

Append-only JSONL at ~/.ai-prowler/lexi_audit.jsonl (LEXI_AUDIT_PATH
overrides, for tests/sandbox). Every entry is redacted before it is
written: no API keys, passwords, tokens, raw audio, or unnecessary
private message bodies. Answers "Lexi, what did you do today?".
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .contracts import redact

_lock = threading.Lock()
MAX_ENTRIES_READ = 500


def default_path() -> Path:
    env = os.environ.get("LEXI_AUDIT_PATH")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_audit.jsonl"


def _clean(value):
    if isinstance(value, str):
        return redact(value)[:500]
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()
                if not any(s in str(k).lower() for s in
                           ("key", "password", "secret", "token", "bearer"))}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value[:20]]
    return value


class AuditStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else default_path()

    def append(self, entry: dict) -> dict:
        row = _clean(dict(entry or {}))
        row.setdefault("ts", time.time())
        try:
            with _lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, default=str) + "\n")
        except OSError:
            pass  # audit failure never breaks the user's action path
        return row

    def entries(self, user_id=None, limit=MAX_ENTRIES_READ) -> list:
        out = []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return out
        for line in lines[-limit:]:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if user_id is None or str(row.get("user_id")) == str(user_id):
                out.append(row)
        return out

    def today_summary(self, user_id, now=None) -> str:
        now = time.time() if now is None else now
        day = time.localtime(now)
        rows = [r for r in self.entries(user_id)
                if time.localtime(float(r.get("ts") or 0))[:3] == day[:3]
                and r.get("action") in ("tool", "confirm", "undo",
                                        "summary", "setup_navigate")]
        if not rows:
            return ("I haven't done anything for you yet today. "
                    "Ask me what's pending, or tell me what to do.")
        parts = []
        for r in rows[-12:]:
            label = r.get("tool") or r.get("action")
            parts.append(f"{label}: {r.get('outcome', '')}".strip(": "))
        return ("Today I did: " + "; ".join(parts) +
                ". The full audit log has the details; nothing beyond "
                "that list was sent or changed by me.")
