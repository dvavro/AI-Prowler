"""2026-12-26: the Estimator backs itself up (the owner: "can you add backups for the Estimator")."""
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta

import pytest

from estimator import config
from estimator.context import personal_context
from estimator.database import auto_backup as ab
from estimator.database import backup, open_database
from estimator.estimating import service
from estimator.ui import model

T = datetime(2026, 12, 26, 9, 0)


def _titles():
    with closing(open_database()) as c:
        return [r[0] for r in c.execute("SELECT title FROM estimates ORDER BY id")]


def test_on_and_daily_by_itself(db):
    assert ab.settings()["enabled"] is True and "No automatic backup yet" in ab.status_line()
    assert ab.run(T) is True and ab.run(T + timedelta(hours=5)) is None
    assert ab.run(T + timedelta(hours=16)) is True                     # past midnight: the next day's
    (_a, newest), _b = ab.made()
    assert backup.integrity_ok(newest) and "2 kept" in ab.status_line()


@pytest.mark.parametrize("often,not_yet,then", [("weekly", datetime(2026, 12, 27), datetime(2026, 12, 28)),
                                                ("monthly", datetime(2026, 12, 31), datetime(2027, 1, 1))])
def test_weekly_and_monthly(db, often, not_yet, then):
    ab.save(frequency=often)
    assert ab.run(T) is True and ab.run(not_yet) is None and ab.run(then) is True


def test_off_makes_none_and_no_database_makes_none(db):
    ab.save(enabled=False)
    assert ab.run(T) is None and ab.made() == [] and "off" in ab.status_line()


def test_nothing_to_copy(estimator_sandbox):
    assert ab.run(T) is None and not config.db_path().exists()


def test_a_failed_one_is_said_and_tried_again_in_an_hour(db, monkeypatch):
    real, tries = backup.backup_database, []

    def full(*a, **k):
        tries.append(1)
        raise OSError("disk full")
    monkeypatch.setattr(backup, "backup_database", full)
    assert ab.run(T) is False and "disk full" in ab.status_line()
    assert ab.run(T + timedelta(minutes=10)) is None and len(tries) == 1
    monkeypatch.setattr(backup, "backup_database", real)
    assert ab.run(T + timedelta(hours=1, minutes=1)) is True and "⚠" not in ab.status_line()


def test_old_automatic_ones_are_thinned_out_and_own_ones_never(db):
    own = backup.backup_database(now=T - timedelta(days=900))
    folder = config.backups_dir()
    for d in range(400):
        (folder / f"estimator_{T - timedelta(days=d):%Y%m%d_%H%M%S}_000000-auto.db").write_bytes(b"x")
    ab.prune()
    days = [(T - at).days for at, _p in ab.made()]
    assert days[:14] == list(range(14)) and len(days) <= 14 + 8 + 12 and max(days) > 300 and own.exists()
    for _ in range(31):
        backup.backup_database()
    autos = len(ab.made())
    backup.prune_backups()                                             # Back up now keeps 30 of its own, not of these
    assert len(ab.made()) == autos and len(backup.list_backups()) == autos + 30


def test_a_failed_copy_leaves_no_half_file(db, monkeypatch):
    monkeypatch.setattr(backup, "integrity_ok", lambda p: False)
    assert ab.run(T) is False and list(config.backups_dir().glob("*")) == []


def test_the_background_thread_makes_it(db, monkeypatch):
    from estimator.director import watch
    done = []
    monkeypatch.setattr(watch, "run_due", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("the watcher has a problem")))
    monkeypatch.setattr(ab, "run", lambda *a: done.append(1) or watch._stop.set())
    watch._stop.clear()
    watch._loop(0.01)
    assert done == [1]


def test_restore_while_the_estimator_is_open_and_nothing_is_lost(db):
    ctx = personal_context()
    service.create_estimate(db, ctx, title="Before")
    ab.run(T)
    (_at, copy), = ab.made()
    service.create_estimate(db, ctx, title="After")
    ok, what = model.backup_details(copy)
    assert ok and what.startswith("1 estimate, ")
    ok, msg = model.restore_backup(copy)
    assert ok, msg
    assert _titles() == ["Before"]
    with closing(sqlite3.connect(str(config.db_path()) + ".before_restore")) as c:
        assert [r[0] for r in c.execute("SELECT title FROM estimates ORDER BY id")] == ["Before", "After"]
    service.create_estimate(db, ctx, title="Later")                    # the open one goes on working
    assert _titles() == ["Before", "Later"]


def test_a_wrong_file_is_not_restored(db, tmp_path):
    other = tmp_path / "other.db"
    with closing(sqlite3.connect(str(other))) as c:
        c.execute("CREATE TABLE t (a)")
        c.commit()
    assert model.restore_backup(other) == (False, "That isn't an Estimator backup.")
    other.write_bytes(b"not a database")
    assert model.restore_backup(other)[0] is False


def test_a_test_never_copies_the_real_estimates(monkeypatch):
    monkeypatch.delenv("ESTIMATOR_DATA_DIR")
    monkeypatch.setattr(ab, "due", lambda now: pytest.fail("looked at the real data"))
    assert ab.run(T) is None
