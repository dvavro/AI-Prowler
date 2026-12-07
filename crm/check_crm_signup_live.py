"""Is the website sign-up form on? Reads the real CRM database only: python check_crm_signup_live.py"""
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crm_schema  # noqa: E402

for label, path in (("default", crm_schema.default_db_path()), ("CRM_DB_PATH", os.environ.get("CRM_DB_PATH", ""))):
    if not path:
        continue
    print(label, path, "exists" if os.path.isfile(path) else "MISSING")
    if os.path.isfile(path):
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        for k in ("signup_form", "sales_setup", "business_name"):
            r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (k,)).fetchone()
            print("  ", k, "=", r[0] if r else None)
        conn.close()
try:
    import crm_gui_links
    print("gui db_path:", crm_gui_links.db_path(None))
except Exception as e:
    print("gui db_path error:", e)
