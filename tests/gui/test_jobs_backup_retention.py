"""Jobs backups (2026-12-26: 2,535 safety copies, 600 MB, and no automatic backup for two months): thinned out by kind, never a copy
someone made on purpose; daily and on by default; a failed one is tried again."""
import datetime
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import db_backup_ops as ops  # noqa: E402

REAL_SCHEDULED = ops.db_scheduled_backup          # tests/conftest.py switches it off for every test
NOW = datetime.datetime(2026, 12, 26, 12, 0, 0)


def _db(path, jobs=1):
    c = sqlite3.connect(path)
    for t in ops._ALL_TABLES:
        c.execute(f"CREATE TABLE {t} (id TEXT)")
    c.executemany("INSERT INTO jobs VALUES (?)", [(str(i),) for i in range(jobs)])
    c.commit()
    c.close()
    return str(path)


def _file(folder, at, kind=""):
    folder.mkdir(exist_ok=True)
    p = folder / f"AI-Prowler-Backup-{at:%Y%m%d_%H%M%S}{'-' + kind if kind else ''}.db"
    p.write_bytes(b"x")
    return p


def test_automatic_ones_14_days_8_weeks_12_months(tmp_path):
    b = tmp_path / "backup"
    for d in range(500):
        _file(b, NOW - datetime.timedelta(days=d), "auto")
    ops.db_prune_backups(str(b), "auto", NOW)
    left = [at.date() for at, _p in ops.db_list_backups(str(b), "auto")]
    assert left[:14] == [NOW.date() - datetime.timedelta(days=d) for d in range(14)]
    assert 25 <= len(left) <= 34 and len({(d.year, d.month) for d in left}) >= 12
    assert ops.db_prune_backups(str(b), "auto", NOW) == []           # the same ones stay the next time


def test_every_day_for_two_years_still_reaches_back_a_year(tmp_path):
    """Thinned out after every backup, as it really happens, not once at the end."""
    b = tmp_path / "backup"
    for d in range(730, -1, -1):
        at = NOW - datetime.timedelta(days=d)
        _file(b, at, "auto")
        ops.db_prune_backups(str(b), "auto", at)
    left = [at for at, _p in ops.db_list_backups(str(b), "auto")]
    assert len(left) <= 34 and len({(at.year, at.month) for at in left}) == 12


def test_other_files_are_never_touched(tmp_path):
    b = tmp_path / "backup"
    mine = [_file(b, NOW - datetime.timedelta(days=d)) for d in range(100, 200)]     # Backup Now, and older versions
    keep = [b / n for n in ("BEFORE-WIPE-2026-09-25.db", "ai_prowler_jobs_20261002_195059_359232.db", "AI-Prowler-Backup-mine-auto.db",
                            "AI-Prowler-Backup-99999999_999999-auto.db", "AI-Prowler-Backup-20200101_000000-auto.db.txt")]
    for p in keep:
        p.write_bytes(b"x")
    for d in range(60):
        for kind in ("auto", "before-restore"):
            _file(b, NOW - datetime.timedelta(days=100 + d), kind)
    for kind in ("auto", "before-restore"):
        ops.db_prune_backups(str(b), kind, NOW)
    assert all(p.exists() for p in mine + keep)
    assert len(ops.db_list_backups(str(b), "before-restore")) == 1   # the newest always stays


def test_helper_files_go_with_their_backup(tmp_path):
    b = tmp_path / "backup"
    old = [_file(b, NOW - datetime.timedelta(days=60 + d), "before-restore") for d in range(3)]
    for p in old:
        for e in ("-shm", "-wal"):
            Path(str(p) + e).write_bytes(b"")
    ops.db_prune_backups(str(b), "before-restore", NOW)
    assert len(os.listdir(b)) == 3


def test_two_in_the_same_second_are_both_kept(tmp_path):
    db = _db(tmp_path / "ai_prowler_jobs.db")
    paths = {ops.db_backup_database(db, kind="before-restore").splitlines()[0].replace("✅ Backup saved: ", "") for _ in range(4)}
    assert len(paths) == 4 and all(os.path.exists(p) for p in paths)
    assert len(ops.db_list_backups(str(tmp_path / "backup"), "before-restore")) == 4


def test_the_automatic_backup_is_a_real_copy(tmp_path):
    db = _db(tmp_path / "ai_prowler_jobs.db", jobs=7)
    ok, _msg = REAL_SCHEDULED(db)
    (_at, path), = ops.db_list_backups(str(tmp_path / "backup"), "auto")
    assert ok is True and ops.db_business_row_count(path) == 7


def test_nothing_is_made_where_there_are_no_jobs(tmp_path):
    folder = tmp_path / "jobs"
    folder.mkdir()
    assert REAL_SCHEDULED(str(folder / "ai_prowler_jobs.db"))[0] is None and REAL_SCHEDULED("")[0] is None
    assert os.listdir(folder) == []
    assert REAL_SCHEDULED(_db(folder / "empty.db", jobs=0))[0] is None
    assert os.listdir(folder) == ["empty.db"]


def test_a_backup_that_fails_says_so(tmp_path):
    db = _db(tmp_path / "ai_prowler_jobs.db")
    (tmp_path / "backup").write_text("a file where the folder should be")
    ok, msg = REAL_SCHEDULED(db)
    assert ok is False and msg.startswith("❌")


def test_a_restore_keeps_what_was_there(tmp_path):
    db, other = _db(tmp_path / "ai_prowler_jobs.db", jobs=3), _db(tmp_path / "other.db", jobs=9)
    assert ops.db_restore_database(db, other, confirm=True).startswith("✅")
    (_at, path), = ops.db_list_backups(str(tmp_path / "backup"), "before-restore")
    assert ops.db_business_row_count(path) == 3 and ops.db_business_row_count(db) == 9


def test_nothing_but_the_schedule_and_a_restore_makes_a_copy():
    src = Path(ops.__file__).parent
    assert "db_backup_database" not in (src / "db_write_ops.py").read_text(encoding="utf-8")
    calls = [l.strip() for l in (src / "ai_prowler_mcp.py").read_text(encoding="utf-8").splitlines() if "_backup_job_db(" in l and "def " not in l]
    assert calls and all(l.endswith('if backup else ""') for l in calls)         # only when someone asks for it


# ---- when it is due
D = datetime.date(2026, 12, 26)                                       # a Saturday
P = "db_backup_schedule_"


@pytest.mark.parametrize("cfg,due", [
    ({}, True),                                                       # never set up: on, and daily
    ({"last_run": "2026-12-25"}, True),
    ({"last_run": "2026-12-26"}, False),
    ({"enabled": False}, False),                                      # switched off on purpose stays off
    ({"enabled": True, "frequency": "weekly", "day_of_week": 6, "last_run": "2026-12-20"}, False),
    ({"enabled": True, "frequency": "weekly", "day_of_week": 6, "last_run": "2026-12-19"}, True),
    ({"enabled": True, "frequency": "monthly", "last_run": "2026-11-30"}, False),
    ({"last_run": "2027-06-01"}, True),                               # the clock was wrong once
    ({"last_run": "junk", "day_of_week": "x"}, True),
])
def test_when_it_is_due(cfg, due):
    from rag_gui import scheduled_backup_is_due
    assert scheduled_backup_is_due({P + k: v for k, v in cfg.items()}, D) is due


# ---- the real window
@pytest.fixture
def jobs_folder(tmp_path, monkeypatch):
    """A throwaway Jobs database. The window tests can't load the whole server, so a stand-in says where it is."""
    import types
    from db_access import init_db
    folder = tmp_path / "jobs"
    folder.mkdir()
    db = str(folder / "ai_prowler_jobs.db")
    init_db(db)
    server = types.ModuleType("ai_prowler_mcp")
    server._resolve_job_db_path = lambda ctx, path: db
    monkeypatch.setitem(sys.modules, "ai_prowler_mcp", server)
    c = sqlite3.connect(db)
    c.execute("INSERT INTO customers (customer_id) VALUES ('CUST-1')")
    c.commit()
    c.close()
    return folder


def test_the_window_backs_up_once_a_day_and_says_so(jobs_folder, gui, sandbox_state, monkeypatch):
    app, backups = gui.app, str(jobs_folder / "backup")
    assert "No automatic backup yet" in app._jobs_backup_state.get()
    monkeypatch.setattr(ops, "db_scheduled_backup", lambda db: (False, "❌ the disk is full"))
    app._check_jobs_backup()
    assert "the disk is full" in app._jobs_backup_state.get() and "every hour" in app._jobs_backup_state.get()
    monkeypatch.setattr(ops, "db_scheduled_backup", REAL_SCHEDULED)
    app._check_jobs_backup()                                          # tried again, and it works
    app._check_jobs_backup()                                          # not twice in a day
    assert len(ops.db_list_backups(backups, "auto")) == 1
    said = app._jobs_backup_state.get()
    assert "Last automatic backup: today at" in said and "1 kept" in said and "OFF" not in said


def test_the_controls_are_there_and_show_only_what_fits(jobs_folder, gui):
    def walk(w):
        yield w
        for k in w.winfo_children():
            yield from walk(k)
    all_ = list(walk(gui.app.notebook))
    box = next(w for w in all_ if w.winfo_class() == "TLabelframe" and "Automatic Backups" in str(w.cget("text")))
    inside = list(walk(box))
    combos = [w for w in inside if w.winfo_class() == "TCombobox"]
    how = next(w for w in combos if "daily" in w.cget("values"))
    day = next(w for w in combos if "Monday" in w.cget("values"))
    month = next(w for w in combos if "start" in w.cget("values"))
    assert how.get() == "daily" and not day.master.winfo_manager() and not month.master.winfo_manager()
    for pick, a, b in (("weekly", True, False), ("monthly", False, True), ("weekly", True, False), ("daily", False, False)):
        how.set(pick)
        assert (bool(day.master.winfo_manager()), bool(month.master.winfo_manager())) == (a, b), pick
    assert any(w.winfo_class() == "TButton" and "Open backups folder" in str(w.cget("text")) for w in inside)


# ---- each app's backups are with that app
def _walk(w):
    yield w
    for k in w.winfo_children():
        yield from _walk(k)


def _order(app):
    """The titles of the tab's boxes, top to bottom."""
    tab = next(app.root.nametowidget(t) for t in app.notebook.tabs() if "Small Business" in app.notebook.tab(t, "text"))
    return [str(w.cget("text")) for w in _walk(tab) if w.winfo_class() == "TLabelframe" and w.winfo_manager()]


def _at(titles, part):
    found = [i for i, t in enumerate(titles) if part in t]
    assert found, (part, titles)
    return found[0]


def test_the_jobs_backups_are_with_the_jobs_app(jobs_folder, gui):
    t = _order(gui.app)
    jobs, agent, data, auto = _at(t, "Jobs App — Mobile URL"), _at(t, "Jobs"), _at(t, "Jobs App — Data & Backups"), _at(t, "Automatic Backups")
    desk, crm = _at(t, "Service Desk"), _at(t, "CRM — Mobile URL")
    assert jobs <= agent and jobs < data < auto < desk < crm
    assert len([x for x in t if "Data & Backups" in x]) == 1 and not [x for x in t if "Your Business" in x]


def test_the_crm_shows_the_same_backup_and_leads_to_it(jobs_folder, gui):
    app = gui.app
    t = _order(app)
    assert _at(t, "CRM — Backups") > _at(t, "CRM — Mobile URL")
    inside = list(_walk(app._crm_backup_frame))
    assert any(w.winfo_class() == "TLabel" and str(w.cget("textvariable")) == str(app._jobs_backup_state) for w in inside)
    app._go_to_jobs_backups()                                         # nothing to scroll in a hidden window: it must not fail
    assert "one backup covers both" in " ".join(" ".join(str(w.cget("text")).split()) for w in inside if w.winfo_class() == "TLabel")


@pytest.mark.parametrize("server", [False, True])
def test_the_hr_backups_are_with_hr(jobs_folder, sandbox_state, request, server):
    if server:
        sandbox_state.set_config(edition="business", mode="server")
    t = _order(request.getfixturevalue("gui").app)
    if server:
        assert _at(t, "HR Admin") < _at(t, "HR Portal") < _at(t, "HR — Backups") < _at(t, "Online Payment Links")
    else:
        assert not [x for x in t if "HR" in x.split()]
