"""The first page after an update sends several requests at once; each opens the Estimator's database (2026-12-24: one of them got
"table revision_reports already exists" and an error page)."""
import threading

from estimator.database import connect, open_database
from estimator.database import migrations as mig


def _open_at_once(path, n=10):
    start, bad = threading.Barrier(n), []

    def go():
        start.wait()
        try:
            open_database(path).close()
        except Exception as e:  # noqa: BLE001
            bad.append(repr(e))
    ts = [threading.Thread(target=go) for _ in range(n)]
    [t.start() for t in ts]
    [t.join(120) for t in ts]
    return bad


def test_a_new_database_opened_by_many_at_once(tmp_path):
    for i in range(4):
        path = tmp_path / f"{i}.db"
        assert _open_at_once(path) == []
        c = connect(path)
        assert [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")] == [m[0] for m in mig.MIGRATIONS]
        c.close()


def test_an_older_one_too(tmp_path):
    path = tmp_path / "old.db"
    c = connect(path)
    mig.migrate(c, target=40)
    c.close()
    assert _open_at_once(path) == []


def test_steps_someone_else_did_meanwhile_are_left_alone(tmp_path, monkeypatch):
    path = tmp_path / "x.db"
    a = connect(path)
    mig.migrate(a, target=20)
    monkeypatch.setattr(mig, "current_version", lambda conn: 20)              # read just before the other one upgraded it
    b = connect(path)
    assert mig.migrate(b)[0] == 21
    assert mig.migrate(a) == []
    a.close()
    b.close()


def test_switching_a_new_database_to_wal_waits_its_turn(tmp_path, monkeypatch):
    """"database is locked" at once, though the connection is told to wait 30 seconds."""
    import sqlite3

    import pytest
    from estimator.database import connection
    monkeypatch.setattr(connection.time, "sleep", lambda s: None)

    class Busy:
        def __init__(self, times, says="database is locked"):
            self.left, self.says, self.mode = times, says, "delete"

        def execute(self, sql):
            if "= WAL" in sql:
                if self.left:
                    self.left -= 1
                    raise sqlite3.OperationalError(self.says)
                self.mode = "wal"
            return self

        def fetchone(self):
            return (self.mode,)
    b = Busy(5)
    connection._use_wal(b)
    assert b.mode == "wal"
    with pytest.raises(sqlite3.OperationalError):
        connection._use_wal(Busy(10 ** 9), wait_s=0)
    with pytest.raises(sqlite3.OperationalError):
        connection._use_wal(Busy(1, "disk I/O error"))
    c = connection.connect(tmp_path / "n.db")
    assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    c.close()
