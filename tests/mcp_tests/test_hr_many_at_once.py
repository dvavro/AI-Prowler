"""Several people in the HR apps at the same moment (2026-12-27): three employees clocking out together lost a clock-out, because Windows
won't replace a file while it's being read. Reading and saving take turns now, and wait a moment for anybody else. Throwaway data."""
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
N = 6


@pytest.fixture
def ap(tmp_path, monkeypatch):
    import ai_prowler_mcp as m
    live = tmp_path / "hr"
    live.mkdir()
    monkeypatch.setattr(m, "_HR_DB_PATH", str(live / "hr_db.json"))
    m._hr_save_db({"config": {"company_name": "ZTEST Co", "setup_complete": True}, "tasks": [{"id": "TASK-1", "employee_id": "EMP-00001", "name": "x"}],
                   "employees": [{"id": f"EMP-0000{i}", "first_name": "ZTEST", "last_name": f"P{i}", "status": "Active"} for i in range(1, N + 1)]})
    return m


def test_clocking_in_and_out_together_while_others_read(ap):
    """Readers don't take the HR lock (a sign-in check, a list): they used to break the saves, and to find people missing."""
    wrong, stop = [], threading.Event()

    def reader():
        while not stop.is_set():
            try:
                db = ap._hr_load_db()
                if len(db["employees"]) != N or db["config"].get("company_name") != "ZTEST Co" or len(db["tasks"]) != 1:
                    wrong.append(("half", len(db["employees"]), dict(db["config"])))
            except Exception as e:  # noqa: BLE001
                wrong.append(("read", repr(e)))

    def person(i):
        me = {"role": "employee", "employee_id": f"EMP-0000{i}"}
        for _ in range(6):
            for way in ("in", "out"):
                try:
                    st, _c, body = ap._hr_api_route("POST", f"/timeclock/{way}", {}, {}, me)
                    if st not in (200, 201):
                        wrong.append((i, way, st, body[:120]))
                except Exception as e:  # noqa: BLE001
                    wrong.append((i, way, repr(e)))
    readers = [threading.Thread(target=reader) for _ in range(4)]
    people = [threading.Thread(target=person, args=(i,)) for i in range(1, N + 1)]
    [x.start() for x in readers + people]
    [x.join(120) for x in people]
    stop.set()
    [x.join(20) for x in readers]
    assert wrong == [], (len(wrong), wrong[:5])
    rows = ap._hr_load_db()["time_entries"]
    assert len(rows) == N * 6 and all(r["clock_out"] for r in rows) and len({r["id"] for r in rows}) == N * 6


@pytest.mark.skipif(os.name != "nt", reason="only Windows keeps an open file from being replaced")
def test_a_save_waits_for_a_file_somebody_has_open(ap):
    """Another AI-Prowler process, a backup or a virus scanner."""
    f = open(Path(ap._hr_company_dir()) / "settings.json", "r", encoding="utf-8")
    threading.Timer(0.4, f.close).start()
    db = ap._hr_load_db()
    db["config"]["company_name"] = "ZTEST New"
    ap._hr_save_db(db)
    assert ap._hr_load_db()["config"]["company_name"] == "ZTEST New"
    assert not list(Path(ap._hr_company_dir()).glob("*.tmp"))


def refusing(ap, monkeypatch, name, times):
    """open() says "access denied" for this file so many times."""
    import builtins
    real, left = builtins.open, [times]

    def opened(path, *a, **k):
        if str(path).endswith(name) and left[0] > 0 and (not a or "r" in a[0]):
            left[0] -= 1
            raise PermissionError(13, "in use", str(path))
        return real(path, *a, **k)
    monkeypatch.setattr(ap, "open", opened, raising=False)
    return left


def test_a_file_in_use_is_read_a_moment_later(ap, monkeypatch):
    left = refusing(ap, monkeypatch, "employee.json", 3)
    assert len(ap._hr_load_db()["employees"]) == N and left == [0]


def test_a_file_that_stays_shut_is_never_taken_for_empty(ap, monkeypatch):
    """It would be saved as empty next: the tasks of everybody, gone."""
    monkeypatch.setattr(ap, "_HR_FILE_TRIES", 3)
    refusing(ap, monkeypatch, "tasks.json", 10 ** 6)
    t0 = time.time()
    with pytest.raises(PermissionError):
        ap._hr_load_db()
    assert time.time() - t0 < 5
    monkeypatch.undo()


def test_what_isnt_there_is_still_just_absent(ap, tmp_path):
    t0 = time.time()
    assert ap._hr_read_json(str(tmp_path / "none.json"), "x", strict=True) == "x"
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    assert ap._hr_read_json(str(tmp_path / "bad.json"), "x") == "x" and ap._hr_read_json(str(tmp_path), "x", strict=True) == "x"
    assert time.time() - t0 < 1
    (tmp_path / "ok.json").write_text(json.dumps({"a": 1}), encoding="utf-8")
    assert ap._hr_read_json(str(tmp_path / "ok.json"), None) == {"a": 1}
