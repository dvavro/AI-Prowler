import os
import sqlite3
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

# A minimal copy of the AI Prowler tables the CRM reads (from db_schema.py).
BASE_SQL = """
CREATE TABLE customers (
    customer_id TEXT PRIMARY KEY, customer_type TEXT, company_name TEXT,
    first_name TEXT, last_name TEXT, phone TEXT, email TEXT,
    street_address TEXT, city TEXT, state TEXT, zip TEXT,
    status TEXT DEFAULT 'Active', version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE jobs (
    job_id TEXT PRIMARY KEY, customer_id TEXT REFERENCES customers(customer_id),
    service_date TEXT, service_type TEXT, job_status TEXT, quote_amount REAL);
CREATE TABLE quotes (
    quote_id TEXT PRIMARY KEY, customer_id TEXT REFERENCES customers(customer_id),
    quote_date TEXT, service_type TEXT, quote_total REAL, status TEXT DEFAULT 'Open');
CREATE TABLE invoices (
    invoice_id TEXT PRIMARY KEY, customer_id TEXT REFERENCES customers(customer_id),
    invoice_date TEXT, due_date TEXT, total_due REAL, amount_paid REAL DEFAULT 0,
    balance_due REAL GENERATED ALWAYS AS (total_due - amount_paid) STORED,
    payment_status TEXT);
"""


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "ai_prowler_jobs.db")
    conn = sqlite3.connect(path)
    conn.executescript(BASE_SQL)
    conn.executemany(
        "INSERT INTO customers (customer_id, first_name, last_name, company_name, phone, email, city, status) "
        "VALUES (?,?,?,?,?,?,?,?)",
        [
            ("CUST-0001", "Maria", "Torres", None, "(602) 555-0101", "maria@example.com", "Phoenix", "Active"),
            ("CUST-0002", "Mike", "Lee", "Lee Property Mgmt", "602-555-0202", "mike@example.com", "Mesa", "Active"),
            ("CUST-0003", "Old", "Client", None, "6025550303", None, "Tempe", "Inactive"),
        ],
    )
    conn.execute("INSERT INTO jobs VALUES ('JOB-0001','CUST-0001','2026-11-01','Window cleaning','Completed',150)")
    conn.execute("INSERT INTO jobs VALUES ('JOB-0002','CUST-0001','2099-01-15','Window cleaning','Scheduled',150)")
    conn.execute("INSERT INTO quotes VALUES ('QTE-0001','CUST-0001','2026-10-20','Pressure washing',300,'Open')")
    conn.execute("INSERT INTO invoices (invoice_id, customer_id, invoice_date, total_due, amount_paid, payment_status) "
                 "VALUES ('INV-0001','CUST-0001','2026-11-02',150,100,'Partial')")
    conn.commit()
    conn.close()
    monkeypatch.setenv("CRM_DB_PATH", path)
    # Never let tests read the real ~/.ai-prowler message files.
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(state))
    import crm_schema
    crm_schema.apply_crm_schema(path, make_backup=False)
    return path
