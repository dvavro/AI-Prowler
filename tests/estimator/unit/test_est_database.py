"""estimator.db: migrations, constraints, backup and restore. Design spec: Data model; Test plan 'Integration'."""
import sqlite3

import pytest

from estimator import config
from estimator.database import (
    MIGRATIONS, backup_database, connect, current_version, integrity_ok, list_backups, migrate, open_database,
    prune_backups, restore_database,
)

NOW = "2026-11-05T00:00:00+00:00"


def _estimate(conn, title="Test"):
    cur = conn.execute(
        "INSERT INTO estimates (company_id, title, created_by, created_at, updated_at) VALUES (?,?,?,?,?)",
        ("co1", title, "jamie", NOW, NOW))
    return cur.lastrowid


def test_data_folder_and_db_created_in_sandbox(estimator_sandbox, db):
    assert config.data_dir() == estimator_sandbox
    assert config.db_path().exists()
    for sub in config.DATA_SUBDIRS:
        assert (estimator_sandbox / sub).is_dir()


def test_migrations_apply_once(db):
    assert current_version(db) == MIGRATIONS[-1][0]
    assert migrate(db) == []                     # second run does nothing
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"estimates", "trade_sections", "line_items", "price_book", "markups", "estimate_events",
            "company_profile", "setup_progress", "schema_migrations"} <= tables


def test_versions_are_unique_and_increasing():
    versions = [v for v, _, _ in MIGRATIONS]
    assert versions == sorted(set(versions))


def test_newer_database_is_refused(db):
    db.execute("INSERT INTO schema_migrations VALUES (9999, 'future', ?)", (NOW,))
    with pytest.raises(RuntimeError, match="newer"):
        migrate(db)


def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    from estimator.database import migrations as mig
    conn = connect(tmp_path / "x.db")
    monkeypatch.setattr(mig, "MIGRATIONS", [(1, "broken", "CREATE TABLE ok_table (a INT); CREATE TABLE ( broken")])
    with pytest.raises(sqlite3.OperationalError):
        mig.migrate(conn)
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "ok_table" not in names and mig.current_version(conn) == 0


def test_v19_price_book_module_id(db):  # price book rows carry their trade (v19)
    cols = {r[1] for r in db.execute("PRAGMA table_info(price_book)")}
    assert "module_id" in cols


def test_v20_auto_runs_table(db):  # concrete agent auto-runs (v20)
    cols = {r[1] for r in db.execute("PRAGMA table_info(auto_runs)")}
    assert {"company_id", "estimate_id", "sheet_id", "viewport_id", "module_id", "status", "step",
            "error", "candidate_id", "candidates_json", "measurement_ids_json", "created_by",
            "created_at", "updated_at"} <= cols
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO auto_runs (company_id, estimate_id, sheet_id, viewport_id, module_id,"
                   " status, created_by, created_at, updated_at) VALUES ('default', 1, 1, 1, 'concrete',"
                   " 'bogus', 'owner', ?, ?)", (NOW, NOW))


def test_v21_sheet_trade_active_table(db):  # per-trade sheet activation for takeoff (v21)
    cols = {r[1] for r in db.execute("PRAGMA table_info(sheet_trade_active)")}
    assert {"company_id", "sheet_id", "module_id", "active", "updated_by", "updated_at"} <= cols
    db.execute("INSERT INTO sheet_trade_active (company_id, sheet_id, module_id, active, updated_at)"
               " VALUES (?, 1, ?, 0, ?)", ("default", "concrete", NOW))
    with pytest.raises(sqlite3.IntegrityError):          # active is 0 or 1 only
        db.execute("INSERT INTO sheet_trade_active (company_id, sheet_id, module_id, active, updated_at)"
                   " VALUES (?, 2, ?, 2, ?)", ("default", "concrete", NOW))
    with pytest.raises(sqlite3.IntegrityError):          # one row per company/sheet/trade
        db.execute("INSERT INTO sheet_trade_active (company_id, sheet_id, module_id, active, updated_at)"
                   " VALUES (?, 1, ?, 1, ?)", ("default", "concrete", NOW))


def test_v27_agent_roles_muse_provider(tmp_path):  # agent roles accept Muse (v27)
    from estimator.database import migrations as mig
    conn = connect(tmp_path / "v26.db")
    mig.migrate(conn, target=26)
    conn.execute("INSERT INTO agent_roles (company_id, role, provider, fallback_provider, updated_at)"
                 " VALUES (?, ?, ?, ?, ?)", ("default", "reviewer", "grok_api", "claude_api", NOW))
    assert mig.migrate(conn) == [27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54]  # v54 (agent tasks claimed while they run), v53 (pictures of a job), v52 (takeoff report checks marked OK), v51 (tax rules to check an estimate, per zip), v50 (a vertical scale for profiles), v49 (spec check), v48 (tax guide per zip and trade), v47 (who pays the sales tax), v46 (photo-plan tools removed), v45 (rebuilt views), v44 (flatten from a known rectangle), v43 (flattened photo sheets), v42 (drawn views, kept scales), v41 (bid packages), v40 (license & permit review), v39 (crop-sending setting dropped), v38 (tax reviews), v37 (collaboration), v36 (company assemblies), v35 (slope on measurements), v28 (inspection reviews), v29 (BOM + per-trade reviews), v30 (keep approved), v31 (AI Auto Run live progress), v32 (pictures), v33 (zip county), v34 (sheet name fixes, takeoff import names) apply too
    row = conn.execute("SELECT provider, fallback_provider FROM agent_roles WHERE role=?", ("reviewer",)).fetchone()
    assert tuple(row) == ("grok_api", "claude_api")       # the rebuild keeps the old rows
    conn.execute("INSERT INTO agent_roles (company_id, role, provider, fallback_provider, updated_at)"
                 " VALUES (?, ?, ?, ?, ?)", ("default", "bid_writer", "muse_api", "muse_api", NOW))
    with pytest.raises(sqlite3.IntegrityError):          # unknown provider still refused
        conn.execute("INSERT INTO agent_roles (company_id, role, provider, updated_at)"
                     " VALUES (?, ?, ?, ?)", ("default", "follow_up", "bogus_api", NOW))
    conn.close()


def test_v28_inspection_reviews_and_zip_cache(db):  # inspection reviews + zip cache (v28)
    cols = {r[1] for r in db.execute("PRAGMA table_info(inspection_reviews)")}
    assert {"company_id", "estimate_id", "zip_code", "jurisdiction_json", "nec_edition",
            "checklist_json", "status", "created_by", "created_at"} <= cols
    cols = {r[1] for r in db.execute("PRAGMA table_info(zip_cache)")}
    assert {"zip_code", "city", "state", "state_abbr", "looked_up_at"} <= cols
    est = _estimate(db)
    db.execute("INSERT INTO inspection_reviews (company_id, estimate_id, zip_code, jurisdiction_json,"
               " nec_edition, checklist_json, status, created_at)"
               " VALUES ('default', ?, '32168', '{}', '2020', '[]', 'complete', ?)", (est, NOW))
    with pytest.raises(sqlite3.IntegrityError):          # a review needs a real estimate
        db.execute("INSERT INTO inspection_reviews (company_id, estimate_id, zip_code, checklist_json,"
                   " created_at) VALUES ('default', 999, '32168', '[]', ?)", (NOW,))
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, looked_up_at)"
               " VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', ?)", (NOW,))
    with pytest.raises(sqlite3.IntegrityError):          # one row per zip
        db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, looked_up_at)"
                   " VALUES ('32168', 'X', 'Florida', 'FL', ?)", (NOW,))


def test_v29_bom_ordered_and_inspection_module_id(db):  # BOM ordered flags + per-trade reviews (v29)
    cols = {r[1] for r in db.execute("PRAGMA table_info(bom_ordered)")}
    assert {"company_id", "estimate_id", "section_id", "item_key", "ordered_by", "ordered_at"} <= cols
    cols = {r[1] for r in db.execute("PRAGMA table_info(inspection_reviews)")}
    assert "module_id" in cols
    est = _estimate(db)
    db.execute("INSERT INTO bom_ordered (company_id, estimate_id, section_id, item_key, ordered_at)"
               " VALUES ('default', ?, 1, 'cc_concrete_cy', ?)", (est, NOW))
    with pytest.raises(sqlite3.IntegrityError):          # one flag per section+item
        db.execute("INSERT INTO bom_ordered (company_id, estimate_id, section_id, item_key, ordered_at)"
                   " VALUES ('default', ?, 1, 'cc_concrete_cy', ?)", (est, NOW))
    with pytest.raises(sqlite3.IntegrityError):          # a flag needs a real estimate
        db.execute("INSERT INTO bom_ordered (company_id, estimate_id, section_id, item_key, ordered_at)"
                   " VALUES ('default', 999, 1, 'x', ?)", (NOW,))
    db.execute("INSERT INTO inspection_reviews (company_id, estimate_id, zip_code, checklist_json, created_at)"
               " VALUES ('default', ?, '32168', '[]', ?)", (est, NOW))
    row = db.execute("SELECT module_id FROM inspection_reviews WHERE estimate_id = ?", (est,)).fetchone()
    assert row[0] == "electrical"                        # the default: v28 rows were electrical


def test_every_business_table_has_company_or_parent(db):
    for table in ("estimates", "price_book", "markups", "estimate_events", "company_profile", "setup_progress"):
        cols = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        assert "company_id" in cols, table


def test_constraints(db):
    est = _estimate(db)
    sec = db.execute("INSERT INTO trade_sections (estimate_id, module_id, created_at) VALUES (?,?,?)",
                     (est, "concrete", NOW)).lastrowid
    with pytest.raises(sqlite3.IntegrityError):          # negative money
        db.execute("INSERT INTO line_items (trade_section_id, kind, quantity, unit, unit_cost_cents, created_at,"
                   " updated_at) VALUES (?,?,?,?,?,?,?)", (sec, "material", "1", "ea", -1, NOW, NOW))
    with pytest.raises(sqlite3.IntegrityError):          # unknown kind
        db.execute("INSERT INTO line_items (trade_section_id, kind, quantity, unit, unit_cost_cents, created_at,"
                   " updated_at) VALUES (?,?,?,?,?,?,?)", (sec, "gold", "1", "ea", 1, NOW, NOW))
    with pytest.raises(sqlite3.IntegrityError):          # bad status
        db.execute("UPDATE estimates SET status='maybe' WHERE id=?", (est,))
    with pytest.raises(sqlite3.IntegrityError):          # foreign key
        db.execute("INSERT INTO trade_sections (estimate_id, module_id, created_at) VALUES (999, 'x', ?)", (NOW,))


def test_deleting_estimate_cascades(db):
    est = _estimate(db)
    sec = db.execute("INSERT INTO trade_sections (estimate_id, module_id, created_at) VALUES (?,?,?)",
                     (est, "roofing", NOW)).lastrowid
    db.execute("INSERT INTO line_items (trade_section_id, kind, quantity, unit, unit_cost_cents, created_at,"
               " updated_at) VALUES (?,?,?,?,?,?,?)", (sec, "material", "10", "sq", 12000, NOW, NOW))
    db.execute("DELETE FROM estimates WHERE id=?", (est,))
    assert db.execute("SELECT COUNT(*) FROM line_items").fetchone()[0] == 0


def test_backup_and_restore(db):
    _estimate(db, "Before backup")
    b = backup_database()
    assert integrity_ok(b) and b in list_backups()
    _estimate(db, "After backup")
    db.close()
    restore_database(b)
    conn = open_database()
    titles = [r[0] for r in conn.execute("SELECT title FROM estimates")]
    conn.close()
    assert titles == ["Before backup"]
    assert config.db_path().with_suffix(".db.before_restore").exists()


def test_prune_keeps_newest(db):
    made = [backup_database() for _ in range(5)]
    removed = prune_backups(keep=2)
    assert removed == made[:3] and list_backups() == made[3:]


def test_v2_director_tables(db):  # S3-B01
    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"director_jobs", "director_steps", "playbook_overrides", "director_settings"} <= names
    for table in ("director_jobs", "director_settings", "playbook_overrides"):
        cols = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        assert "company_id" in cols, table
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO director_settings (company_id, quick_send_limit_cents, updated_at) VALUES ('c', -5, 'now')")


def test_v1_database_upgrades_to_v2(tmp_path):  # S3-B02
    from estimator.database import migrations as mig
    conn = connect(tmp_path / "old.db")
    mig.migrate(conn, target=1)
    conn.execute("INSERT INTO estimates (company_id, title, created_at, updated_at) VALUES ('default', 'old', 'now', 'now')")
    assert mig.migrate(conn) == list(range(2, 55))   # 54: agent tasks claimed while they run (2026-12-31), 53: pictures of a job (2026-12-28), 52: takeoff report checks marked OK (2026-12-24), 51: tax rules to check an estimate, per zip (2026-12-24), 50: a vertical scale for profiles (2026-12-23), 49: spec check (2026-12-23), 48: tax guide per zip and trade (2026-12-16), 47: who pays the sales tax (2026-12-15), 46: photo-plan tools removed (2026-12-12), 45: views rebuilt from written dimensions (2026-12-11), 44: flatten from a known rectangle (2026-12-11), 43: flattened photo sheets (2026-12-11), 42: drawn views and kept scales (2026-12-10), 41: bid packages (2026-12-09), 40: license & permit review (2026-12-09), 39: crop-sending setting dropped (2026-12-07), 38: tax reviews (2026-12-06), 37: collaboration - presence, visits, sheet comments (2026-12-04), 36: company assemblies (2026-12-03), 35: slope on measurements (2026-12-03), 34: sheet name fixes and remembered takeoff import names (2026-12-03), 33: zip codes know their county (2026-12-01), 32: example pictures for price book items and trade choices (2026-11-30), 31: AI Auto Run live progress (2026-11-21), 30: AI Auto Run keeps approved items (2026-11-19), 29: BOM ordered flags and inspection review per trade (2026-11-18), 28: inspection reviews and zip cache (2026-11-18), 27: Muse provider for agent roles (2026-11-17), 26: change orders (2026-11-16), 25: projects received from PCs (2026-11-13), 24: auto calibration result on viewports (2026-11-13), 23: project lane for Director jobs (2026-11-12), 14-15: symbols (Coder 2 Sprints 10-11), 16: revisions and the processing-PC queue, 17: design firm, assembly uses, line overrides, 18: help progress (guided tours, Coder 2 Sprint 18), 19: price book rows carry their trade, 20: concrete agent auto-runs, 21: per-trade sheet activation, 22: AI log (every LLM call, what was sent and what came back)
    assert conn.execute("SELECT title FROM estimates").fetchone()[0] == "old"
    conn.close()


def test_restore_refuses_damaged_backup(tmp_path):
    bad = tmp_path / "estimator_bad.db"
    bad.write_bytes(b"not a database")
    with pytest.raises(RuntimeError, match="damaged"):
        restore_database(bad)

