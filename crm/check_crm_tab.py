"""Try the desktop CRM tab on a COPY of your real job database: python check_crm_tab.py

Copies ~/.ai-prowler/jobs_database/ai_prowler_jobs.db to a temp folder, builds
the CRM tab in a hidden window on that copy, loads every page, and prints what
it found. Your real database and message files are not changed.
"""
import os
import shutil
import sys
import tempfile
import tkinter as tk
from tkinter import ttk

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import crm_gui  # noqa: E402
import crm_schema  # noqa: E402

real = crm_schema.default_db_path()
tmp = tempfile.mkdtemp(prefix="crm_tab_check_")
copy = os.path.join(tmp, "ai_prowler_jobs.db")
if os.path.exists(real):
    shutil.copy2(real, copy)
    print("Using a copy of", real)
else:
    sys.exit(f"No job database at {real}")
# Message files are read from a temp state folder too, so nothing real is touched.
os.environ["AIPROWLER_TEST_STATE_DIR"] = os.path.join(tmp, "state")
os.makedirs(os.environ["AIPROWLER_TEST_STATE_DIR"])

root = tk.Tk()
root.withdraw()


class App:
    pass


app = App()
app.notebook = ttk.Notebook(root)
app.notebook.pack()
tab = crm_gui.build_crm_tab(app, db_path=copy)
if tab is None:
    sys.exit("The CRM tab could not be built.")
tab.run_async = False
tab.refresh_all()
print("Home:", tab.home_summary.cget("text"))
print("Today rows:", len(tab.today_tree.get_children()),
      "| Needs attention:", len(tab.attention_tree.get_children()))
print("Customers listed:", len(tab.customer_tree.get_children()))
first = next(iter(tab.customer_tree.get_children()), None)
if first:
    tab.open_customer(first)
    print("First profile:", tab.profile_title.cget("text"), "|", len(tab.timeline_tree.get_children()),
          "timeline item(s)")
print("Open requests:", len(tab.request_tree.get_children()))
tab.run_report()
print("Report:", tab.report_title.cget("text"))
print("Status line:", tab.status.get() or "(ok)")
root.destroy()
shutil.rmtree(tmp, ignore_errors=True)
print("CRM tab OK")
