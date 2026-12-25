"""Plans are read one at a time; each says whether it is being read, waits its turn or was cut off (2026-12-23)."""
import os
import threading
import time

import pytest

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.errors import InvalidInput
from estimator.estimating import service

CTX = personal_context()


def _set(db, est, tmp_path, name):
    f = tmp_path / f"{name}.dxf"                                             # never really read: the reader below is a stand-in
    f.write_text(f"0\nSECTION\n2\nHEADER\n999\n{name}\n0\nENDSEC\n0\nEOF\n")
    return store.upload(db, CTX, est, str(f), confirm=True)["plan_set_id"]


@pytest.fixture
def reader(monkeypatch):
    go, seen = threading.Semaphore(0), []

    def read(path, kind, info):
        seen.append(info["original_name"])
        go.acquire(timeout=30)
        return {"page_count": 1, "sheets": [{"page_no": 1, "units": "paper_in", "width": 36, "height": 24}]}
    old = engine._engine
    engine.register_engine("t", read)
    monkeypatch.setattr(engine, "RUN_INLINE", False)
    yield go, seen
    engine._engine = old


def _until(ok, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if ok():
            return
        time.sleep(0.05)
    raise AssertionError("it never happened")


def test_the_line(db, tmp_path, reader):
    from estimator.database.connection import open_database as connect
    go, seen = reader
    est = service.create_estimate(db, CTX, "Many")["id"]
    a, b, c = (_set(db, est, tmp_path, n) for n in "abc")
    db.commit()
    say = lambda i: store.status(db, CTX, i)  # noqa: E731
    for i in (a, b, c):
        engine.start(db, CTX, i, confirm=True, open_conn=connect)
        db.commit()
        if i == a:
            _until(lambda: say(a)["reading"] == "reading")
    assert [say(i)["reading"] for i in (a, b, c)] == ["reading", "waiting", "waiting"] and "Waiting its turn" in say(b)["say"]
    with pytest.raises(InvalidInput, match="already being read"):
        engine.start(db, CTX, b, confirm=True, open_conn=connect)
    last = engine.start.last_thread
    for _ in range(3):
        go.release()
    last.join(20)
    _until(lambda: all(say(i)["status"] == "processed" for i in (a, b, c)))
    assert len(seen) == 3 and not engine._active and not list(engine._beat_file(1).parent.glob("*"))
    assert say(a)["reading"] is None


def test_cut_off_by_a_restart(db, tmp_path, reader):
    go, _ = reader
    est = service.create_estimate(db, CTX, "Cut")["id"]
    a = _set(db, est, tmp_path, "a")
    db.execute("UPDATE plan_sets SET status = 'processing' WHERE id = ?", (a,))
    engine._beat(a, "reading")                                                  # another AI-Prowler program is reading it
    assert store.status(db, CTX, a)["reading"] == "reading"
    with pytest.raises(InvalidInput, match="already being read"):
        engine.start(db, CTX, a, confirm=True)
    old = time.time() - engine.STOPPED_AFTER - 5                                # ... and went away
    os.utime(engine._beat_file(a), (old, old))
    st = store.status(db, CTX, a)
    assert st["reading"] == "stopped" and "closed or restarted" in st["say"]
    go.release()
    assert engine.start(db, CTX, a, confirm=True)["status"] == "processed"


def test_a_long_reading_keeps_saying_so(monkeypatch):
    monkeypatch.setattr(engine, "BEAT_SECONDS", 0.05)
    if engine._beater:
        engine._beater.join(12)
    engine._note(77, "reading")
    old = time.time() - 500
    os.utime(engine._beat_file(77), (old, old))
    _until(lambda: engine.reading_state({"id": 77, "status": "processing"}) == "reading")
    engine._note(77, None)
    assert engine.reading_state({"id": 77, "status": "processing"}) == "stopped"
