"""Read-only look at the live CRM database after a restart: python check_crm_live.py

Prints the CRM schema version and whether the newest tables exist, then asks
the read-only screens (seasonal reminders, due follow-ups) for their data.
Changes nothing.
"""
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crm_schema  # noqa: E402

db = crm_schema.default_db_path()
conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
row = conn.execute("SELECT value FROM crm_meta WHERE key = 'schema_version'").fetchone()
print("Database:", db)
print("CRM schema version:", row[0] if row else "none", "(code expects", crm_schema.CRM_SCHEMA_VERSION, ")")
have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
missing = [t for t in crm_schema.CRM_TABLES if t not in have]
print("Missing CRM tables:", ", ".join(missing) or "none")
conn.close()
if missing:
    sys.exit(1)
import crm_pwa_extras  # noqa: E402
import crm_sales  # noqa: E402
print("Sales setup:", crm_sales.get_setup(db) or "not chosen yet")
print("Seasonal reminders:", len(crm_pwa_extras.seasonal(db)["seasonal"]))
print("Follow-ups due:", len(crm_pwa_extras.follow_up_todo(db)))
print("LIVE CRM OK")
