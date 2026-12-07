"""Screenshots of the desktop CRM tab with SAMPLE customers: python make_crm_screenshots.py

Builds a throwaway database in a temp folder (made-up customers, never your
real data), opens the CRM tab in a window for a few seconds, and saves one PNG
per page to CRM\\screenshots. Nothing real is read or changed.
"""
import datetime as dt
import os
import sqlite3
import sys
import tempfile
import tkinter as tk
from tkinter import ttk

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
from conftest import BASE_SQL  # noqa: E402

tmp = tempfile.mkdtemp(prefix="crm_shots_")
os.environ["AIPROWLER_TEST_STATE_DIR"] = os.path.join(tmp, "state")
os.makedirs(os.environ["AIPROWLER_TEST_STATE_DIR"])
db = os.path.join(tmp, "ai_prowler_jobs.db")

import crm_db  # noqa: E402
import crm_gui  # noqa: E402
import crm_schema  # noqa: E402
import crm_service  # noqa: E402

today = dt.date.today()


def d(days):
    return (today + dt.timedelta(days=days)).isoformat()


conn = sqlite3.connect(db)
conn.executescript(BASE_SQL)
people = [
    ("CUST-0001", "Maria", "Torres", None, "(602) 555-0101", "maria@example.com"),
    ("CUST-0002", "Mike", "Lee", "Lee Property Mgmt", "(602) 555-0202", "mike@example.com"),
    ("CUST-0003", "Dana", "Brooks", None, "(480) 555-0303", "dana@example.com"),
    ("CUST-0004", "Sam", "Patel", "Desert Bloom Cafe", "(623) 555-0404", "sam@example.com"),
    ("CUST-0005", "Luis", "Garcia", None, "(602) 555-0505", None),
    ("CUST-0006", "Karen", "Wu", None, "(480) 555-0606", "karen@example.com"),
]
conn.executemany("INSERT INTO customers (customer_id, first_name, last_name, company_name, phone, email, city) "
                 "VALUES (?,?,?,?,?,?, 'Phoenix')", people)
jobs = [("JOB-0001", "CUST-0001", d(-40), "Window cleaning", "Completed", 180),
        ("JOB-0002", "CUST-0001", d(12), "Window cleaning", "Scheduled", 180),
        ("JOB-0003", "CUST-0002", d(-2), "Pressure washing", "Completed", 650),
        ("JOB-0004", "CUST-0005", d(-500), "Gutter cleaning", "Completed", 240),
        ("JOB-0005", "CUST-0006", d(-420), "Window cleaning", "Completed", 300),
        ("JOB-0006", "CUST-0004", d(-20), "Patio cleaning", "Completed", 420)]
conn.executemany("INSERT INTO jobs VALUES (?,?,?,?,?,?)", jobs)
conn.execute("INSERT INTO quotes VALUES ('QTE-0001','CUST-0003',?,'Solar panel cleaning',350,'Open')", (d(-9),))
conn.execute("INSERT INTO quotes VALUES ('QTE-0002','CUST-0001',?,'Pressure washing',300,'Open')", (d(-3),))
invoices = [("INV-0001", "CUST-0001", d(-39), d(-25), 180, 180, "Paid"),
            ("INV-0002", "CUST-0002", d(-2), d(28), 650, 0, "Unpaid"),
            ("INV-0003", "CUST-0004", d(-80), d(-50), 420, 0, "Unpaid"),
            ("INV-0004", "CUST-0005", d(-499), d(-470), 240, 240, "Paid"),
            ("INV-0005", "CUST-0006", d(-419), d(-390), 300, 300, "Paid")]
conn.executemany("INSERT INTO invoices (invoice_id, customer_id, invoice_date, due_date, total_due, amount_paid, "
                 "payment_status) VALUES (?,?,?,?,?,?,?)", invoices)
conn.commit()
conn.close()
crm_schema.apply_crm_schema(db, make_backup=False)

crm_db.update_profile(db, "CUST-0001", crm_status="Active", tags="vip,residential", preferred_contact="sms",
                      best_time="mornings", notes="Has a dog in the back yard. Gate code 4411.")
crm_db.add_contact(db, "CUST-0002", "Rosa Diaz", role="Tenant", phone="(602) 555-0222")
crm_db.add_interaction(db, "CUST-0001", "call", "Asked about adding pressure washing to the next visit", direction="in")
crm_db.add_interaction(db, "CUST-0001", "sms", "Sent the pressure washing quote", direction="out")
crm_db.add_interaction(db, "CUST-0001", "note", "Prefers the same crew as last time")
crm_service.create_request(db, "CUST-0002", "Crew left the side gate open", priority="Urgent",
                           request_type="complaint", assigned_to="Jamie",
                           now=dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3))
crm_service.create_request(db, "CUST-0001", "Streaks on the upstairs windows", priority="High",
                           request_type="warranty", assigned_to="Sam")
crm_service.create_request(db, "CUST-0003", "Question about the solar panel quote", priority="Normal")
crm_service.schedule_followup(db, "CUST-0003", d(-1), kind="send_quote", note="Follow up on solar quote")
crm_service.schedule_followup(db, "CUST-0001", "today", kind="call_back", note="Confirm pressure washing date")

out = os.path.join(HERE, "screenshots")
os.makedirs(out, exist_ok=True)

root = tk.Tk()
root.title("AI-Prowler (CRM preview with sample data)")
root.geometry("1250x800+40+40")
root.attributes("-topmost", True)


class App:
    pass


app = App()
app.notebook = ttk.Notebook(root)
app.notebook.pack(fill="both", expand=True)
tab = crm_gui.build_crm_tab(app, db_path=db)
tab.run_async = False
tab.refresh_all()
tab.open_customer("CUST-0001", switch=False)
tab.customer_tree.selection_set("CUST-0001")
tab.run_report()

try:
    from PIL import ImageGrab
except ImportError:
    sys.exit("Pillow (PIL) is not installed, so screenshots can't be taken.")

shots = [("1_home", tab.home), ("2_customers", tab.customers), ("3_requests", tab.requests),
         ("4_reports", tab.reports), ("5_settings", tab.settings)]


def take(i=0):
    if i > 0:
        name = shots[i - 1][0]
        x, y = root.winfo_rootx(), root.winfo_rooty()
        img = ImageGrab.grab(bbox=(x, y, x + root.winfo_width(), y + root.winfo_height()), all_screens=True)
        path = os.path.join(out, name + ".png")
        img.save(path)
        print("saved", path)
    if i < len(shots):
        tab.pages.select(shots[i][1])
        root.after(900, take, i + 1)
    else:
        root.destroy()


root.after(1200, take)
root.mainloop()
print("done")
