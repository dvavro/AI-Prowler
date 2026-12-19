import os
import sqlite3

import pytest

import crm_schema


def _tables(path):
    conn = sqlite3.connect(path)
    try:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def test_creates_all_crm_tables(db_path):
    assert set(crm_schema.CRM_TABLES) <= _tables(db_path)


def test_idempotent_and_leaves_existing_tables_alone(db_path):
    before = _tables(db_path)
    result = crm_schema.apply_crm_schema(db_path)
    assert result["changed"] is False
    assert _tables(db_path) == before
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 3
    conn.close()


def test_first_migration_makes_backup(tmp_path):
    path = str(tmp_path / "jobs.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE customers (customer_id TEXT PRIMARY KEY, status TEXT)")
    conn.execute("INSERT INTO customers VALUES ('CUST-1','Active')")
    conn.commit()
    conn.close()
    result = crm_schema.apply_crm_schema(path)
    assert result["changed"] is True
    assert result["backup"] and os.path.exists(result["backup"])
    assert "crm_contacts" not in _tables(result["backup"])
    assert "crm_contacts" in _tables(path)


def test_works_without_the_jobs_app(tmp_path):
    """2026-12-18 (David: the CRM is its own app and must work when the Jobs app isn't used): with no customer list
    yet, the CRM makes AI Prowler's standard database itself - an empty customer list - and its own tables."""
    path = str(tmp_path / "jobs_database" / "ai_prowler_jobs.db")
    os.makedirs(os.path.dirname(path))
    sqlite3.connect(path).close()                                  # an empty file: the Jobs app never ran
    result = crm_schema.apply_crm_schema(path, make_backup=False)
    assert result["version"] == crm_schema.CRM_SCHEMA_VERSION
    assert {"customers", "jobs", "crm_leads", "crm_bids"} <= _tables(path)
    fresh = str(tmp_path / "nothing_yet" / "ai_prowler_jobs.db")  # no file at all
    crm_schema.apply_crm_schema(fresh, make_backup=False)
    assert "customers" in _tables(fresh)


def test_says_so_when_it_cannot_make_the_customer_list(tmp_path, monkeypatch):
    monkeypatch.setattr(crm_schema, "_create_base_database", lambda p: None)
    path = str(tmp_path / "empty.db")
    sqlite3.connect(path).close()
    with pytest.raises(RuntimeError, match="couldn't create"):
        crm_schema.apply_crm_schema(path, make_backup=False)


def test_upgrade_from_version_1(tmp_path):
    path = str(tmp_path / "jobs.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE customers (customer_id TEXT PRIMARY KEY, status TEXT)")
    conn.commit()
    conn.close()
    crm_schema.apply_crm_schema(path, make_backup=False)
    conn = sqlite3.connect(path)
    conn.execute("DROP TABLE crm_unmatched")
    conn.execute("DROP TABLE crm_templates")
    conn.execute("UPDATE crm_meta SET value = '1' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()
    result = crm_schema.apply_crm_schema(path)
    assert result["changed"] and result["version"] == crm_schema.CRM_SCHEMA_VERSION and os.path.exists(result["backup"])
    assert {"crm_unmatched", "crm_templates"} <= _tables(path)


def test_upgrade_adds_satisfaction_at_and_backfills(tmp_path):
    """Schema 7: a database from before satisfaction_at gets the column, and
    existing ratings get the best date we have (resolved_at)."""
    path = str(tmp_path / "jobs.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE customers (customer_id TEXT PRIMARY KEY, status TEXT)")
    conn.execute("INSERT INTO customers VALUES ('CUST-1','Active')")
    conn.commit()
    conn.close()
    crm_schema.apply_crm_schema(path, make_backup=False)
    # Make it look like a schema-6 database: rebuild the table without the new column.
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE crm_service_requests DROP COLUMN satisfaction_at")
    conn.execute("INSERT INTO crm_service_requests (customer_id, title, satisfaction_score, resolved_at, last_edited_at) "
                 "VALUES ('CUST-1', 'Old rating', 2, '2026-01-10T12:00:00.000+00:00', '2026-12-01T12:00:00.000+00:00')")
    conn.execute("INSERT INTO crm_service_requests (customer_id, title) VALUES ('CUST-1', 'No rating')")
    conn.execute("UPDATE crm_meta SET value = '6' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()
    result = crm_schema.apply_crm_schema(path, make_backup=False)
    assert result["changed"] and result["version"] == crm_schema.CRM_SCHEMA_VERSION
    conn = sqlite3.connect(path)
    rows = conn.execute("SELECT title, satisfaction_at FROM crm_service_requests ORDER BY request_id").fetchall()
    conn.close()
    assert rows == [("Old rating", "2026-01-10T12:00:00.000+00:00"), ("No rating", None)]
    # Running it again changes nothing.
    assert crm_schema.apply_crm_schema(path, make_backup=False)["changed"] is False
