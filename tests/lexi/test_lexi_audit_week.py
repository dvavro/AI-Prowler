"""Lexi's activity log keeps a week and never grows without end (David, 2026-12-26: 104 MB, nearly all of it written by the tests)."""
import json
import os
import time
from pathlib import Path

import pytest

from lexi import audit
from lexi.audit import AuditStore

DAY = 86400


@pytest.fixture
def store(tmp_path):
    return AuditStore(tmp_path / "lexi_audit.jsonl")


def _file(store, name, days_ago, *rows):
    """A log file last written that many days ago."""
    p = store.path.with_name(name)
    at = time.time() - days_ago * DAY
    p.write_text("".join(json.dumps({"ts": at, "user_id": "owner", "action": "tool", "tool": r}) + "\n" for r in rows))
    os.utime(p, (at, at))
    return p


def _tools(rows):
    return [r.get("tool") for r in rows]


def _aside(store, days_ago):
    return time.strftime("lexi_audit-%Y%m%d-120000.jsonl", time.localtime(time.time() - days_ago * DAY))


def test_a_new_day_starts_a_new_file_and_yesterday_can_still_be_read(store):
    _file(store, "lexi_audit.jsonl", 1, "a", "b")
    store.append({"user_id": "owner", "action": "tool", "tool": "c"})
    assert len(store.path.read_text().splitlines()) == 1
    assert _tools(store.entries("owner")) == ["a", "b", "c"]


def test_a_week_is_kept(store):
    for d in (1, 6, 7, 30):
        _file(store, _aside(store, d), d, "day%d" % d)
    other = _file(store, "lexi_audit-notes.jsonl", 90, "mine")                   # not one of hers
    store.append({"user_id": "owner", "action": "tool", "tool": "now"})
    assert _tools(store.entries("owner")) == ["day6", "day1", "now"]
    assert other.exists() and not store.path.with_name(_aside(store, 7)).exists()


def test_a_full_file_is_put_aside_and_the_whole_log_has_a_limit(store, monkeypatch):
    monkeypatch.setattr(audit, "MAX_BYTES", 2000)
    monkeypatch.setattr(audit, "MAX_FILES", 4)
    for i in range(400):
        store.append({"user_id": "owner", "action": "tool", "tool": str(i)})
    files = list(store.path.parent.glob("lexi_audit*.jsonl"))
    assert len(files) <= 5 and sum(f.stat().st_size for f in files) < 5 * 2300
    got = [int(t) for t in _tools(store.entries("owner"))]
    assert got == list(range(got[0], 400)) and len(got) > 40                     # the newest, none missing, in order


def test_a_file_in_use_never_stops_her(store, monkeypatch):
    _file(store, "lexi_audit.jsonl", 1, "a")
    def busy(*a):
        raise PermissionError("in use")
    monkeypatch.setattr(audit.os, "replace", busy)
    store.append({"user_id": "owner", "action": "tool", "tool": "b"})
    assert _tools(store.entries("owner")) == ["a", "b"]


def test_on_a_server_a_busy_person_doesnt_push_out_the_others(store):
    store.append({"user_id": "maria", "action": "tool", "tool": "create_job", "outcome": "done"})
    with store.path.open("a") as fh:
        for i in range(3000):
            fh.write(json.dumps({"ts": time.time(), "user_id": "cris", "action": "message", "detail": "x" * 200}) + "\n")
    assert "create_job" in store.today_summary("maria")
    assert len(store.entries("cris")) == audit.MAX_ENTRIES_READ


def test_yesterday_isnt_today(store):
    _file(store, "lexi_audit.jsonl", 1, "old")
    assert "haven't done anything" in store.today_summary("owner")


def test_a_huge_old_log_is_not_read_whole(store):
    row = json.dumps({"ts": time.time(), "user_id": "p7", "action": "message", "detail": "x" * 380}) + "\n"
    store.path.write_text(row * 60000)                                           # about 26 MB
    t = time.perf_counter()
    assert store.entries("owner") == []
    assert time.perf_counter() - t < 2


def test_odd_lines_and_letters(store):
    store.path.write_bytes(b"not json\n[1]\n\n" + json.dumps({"ts": time.time(), "user_id": "owner", "detail": "\u00f1" * 70000}, ensure_ascii=False).encode() + b"\n")
    assert len(store.entries("owner")) == 1


def test_no_test_writes_in_the_real_log():
    from lexi import actions, debug_log, session
    real = Path.home() / ".ai-prowler"
    for p in (session._audit_store.path, audit.default_path(), debug_log.default_path(), actions.AuditStore().path):
        assert real not in Path(p).parents, p
