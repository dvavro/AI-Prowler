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


def test_refuses_database_without_customers(tmp_path):
    path = str(tmp_path / "empty.db")
    sqlite3.connect(path).close()
    with pytest.raises(RuntimeError):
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
