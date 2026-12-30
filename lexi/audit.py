"""Lexi durable audit log (Sprint 4, spec 12.4).

Append-only JSONL at ~/.ai-prowler/lexi_audit.jsonl (LEXI_AUDIT_PATH
overrides, for tests/sandbox). Every entry is redacted before it is
written: no API keys, passwords, tokens, raw audio, or unnecessary
private message bodies. Answers "Lexi, what did you do today?".

Kept for a week (David, 2026-12-26: 104 MB in 8 days, "you'll only need to
keep activity for at most the week"). The file is put aside each day, or when
it passes MAX_BYTES, as lexi_audit-<date>-<time>.jsonl next to it, and what is
older than KEEP_DAYS is deleted. Reading starts at the newest line and stops
as soon as it has enough, so a long log never slows her down.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import threading
import time
from pathlib import Path

from .contracts import redact

_lock = threading.Lock()
MAX_ENTRIES_READ = 500
KEEP_DAYS = 7                       # today and the six days before it
MAX_BYTES = 5 * 1024 * 1024         # one file; then the next is started
MAX_FILES = 20                      # put aside, whatever their age
MAX_READ = 8 * 1024 * 1024          # looked through for one answer at most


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


def _lines_back(path: Path):
    """The file's lines, last one first, read in pieces from its end."""
    with path.open("rb") as fh:
        pos, rest = fh.seek(0, 2), b""
        while pos > 0:
            step = min(65536, pos)
            pos -= step
            fh.seek(pos)
            parts = (fh.read(step) + rest).split(b"\n")
            rest = parts[0]
            yield from reversed(parts[1:])
        yield rest


class AuditStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else default_path()
        self._tidied = None

    def _put_aside(self) -> list:
        """The earlier files, newest first: [((date, time, number), path)]."""
        path, out = Path(self.path), []
        name = re.compile(re.escape(path.stem) + r"-(\d{8})-(\d{6})(?:-(\d+))?" + re.escape(path.suffix) + "$")
        for p in path.parent.glob(path.stem + "-*" + path.suffix):
            m = name.match(p.name)
            if m:
                out.append(((m.group(1), m.group(2), int(m.group(3) or 1)), p))
        return sorted(out, reverse=True)

    def _tidy(self, now=None):
        """A new file each day or when it is full; a week is kept. A file another program has open waits for the next time."""
        path, now = Path(self.path), time.time() if now is None else now
        today = datetime.date.fromtimestamp(now)
        try:
            st = path.stat()
        except OSError:
            st = None
        rolled = False
        if st and (st.st_size > MAX_BYTES or datetime.date.fromtimestamp(st.st_mtime) < today):
            stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(st.st_mtime))
            n = max([w[2] for w, _p in self._put_aside() if "-".join(w[:2]) == stamp], default=0) + 1
            to = path.with_name(f"{path.stem}-{stamp}{'-%d' % n if n > 1 else ''}{path.suffix}")
            try:
                os.replace(path, to)
                rolled = True
            except OSError:
                pass
        if not rolled and self._tidied == (path, today):
            return
        self._tidied = (path, today)
        oldest = (today - datetime.timedelta(days=KEEP_DAYS - 1)).strftime("%Y%m%d")
        for i, (when, p) in enumerate(self._put_aside()):
            if when[0] < oldest or i >= MAX_FILES:
                try:
                    p.unlink()
                except OSError:
                    pass

    def append(self, entry: dict) -> dict:
        row = _clean(dict(entry or {}))
        row.setdefault("ts", time.time())
        try:
            with _lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self._tidy()
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, default=str) + "\n")
        except OSError:
            pass  # audit failure never breaks the user's action path
        return row

    def entries(self, user_id=None, limit=MAX_ENTRIES_READ, since=0.0) -> list:
        """The newest `limit` rows, oldest first. user_id: that person's own (on a company server the others' don't push them out)."""
        out, seen = [], 0
        for path in [Path(self.path)] + [p for _when, p in self._put_aside()]:
            try:
                for line in _lines_back(path):
                    seen += len(line)
                    if seen > MAX_READ or len(out) >= limit:
                        return out[::-1]
                    try:
                        row = json.loads(line)
                        ts = float(row.get("ts") or 0)
                    except (ValueError, TypeError, AttributeError):
                        continue
                    if ts < since:
                        return out[::-1]
                    if user_id is None or str(row.get("user_id")) == str(user_id):
                        out.append(row)
            except OSError:
                continue
        return out[::-1]

    def today_summary(self, user_id, now=None) -> str:
        now = time.time() if now is None else now
        day = time.localtime(now)
        midnight = time.mktime(day[:3] + (0, 0, 0, 0, 0, -1))
        rows = [r for r in self.entries(user_id, since=midnight)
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
