"""Try the morning summary and income card on a COPY of the real CRM database: python check_crm_helpers_live.py
Changes nothing in the real database."""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
real = os.path.join(os.path.expanduser("~"), ".ai-prowler", "jobs_database", "ai_prowler_jobs.db")
tmp = os.path.join(tempfile.mkdtemp(), "copy.db")
shutil.copy2(real, tmp)
os.environ["CRM_DB_PATH"] = tmp
import crm_helpers  # noqa: E402
import crm_inbox  # noqa: E402
print(json.dumps(crm_helpers.morning(tmp), indent=1, default=str)[:1500])
print(json.dumps(crm_helpers.income(tmp), default=str)[:600])
print("connections:", crm_inbox.connections(tmp)["connected"], "of", crm_inbox.connections(tmp)["total"])
print("demo:", crm_helpers.demo_status(tmp))
