"""Check the CRM app's screens: python check_crm_phone.py

The CRM is its own app (2026-12-18): its screens live in crm\\crm_screens.html (between the "── CRM (2026-12-05)"
and "── end CRM ──" markers) and the Jobs app has no CRM tab or code. Confirms both, prints a fingerprint of the
block, and syntax-checks its script with node if node is installed. Changes nothing.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "crm_screens.html")
JOBS = os.path.join(os.path.dirname(HERE), "jobs", "index.html")

with open(PAGE, encoding="utf-8") as f:
    html = f.read().replace("\r\n", "\n")
with open(JOBS, encoding="utf-8") as f:
    jobs = f.read()

ok = True
for needle in ('id="navCRM"', 'id="screen-crm"', "crmInit", "crmLoad", "<!-- ── CRM (2026-12-05)"):
    found = jobs.count(needle)
    print(f"{'ok ' if found == 0 else 'BAD'} not in the Jobs app: {needle} x{found}")
    ok &= found == 0

start = html.find("<!-- ── CRM (2026-12-05)")
end = html.find("<!-- ── end CRM ── -->")
if start < 0 or end < 0:
    print("BAD CRM block markers not found")
    sys.exit(1)
block = html[start:end + len("<!-- ── end CRM ── -->")].rstrip("\n")
print("block", hashlib.sha256(block.encode()).hexdigest(), len(block))
# Sales & Marketing screens (2026-12-05) inside the CRM block
for needle in ("<!-- ── CRM Sales & Marketing (2026-12-05)", "<!-- ── end CRM Sales & Marketing ── -->",
               "await crmGrowthLoad(v); return;", "['sales', 'Sales'], ['bids', 'Public bids']",
               "if (kind === 'lead' || kind === 'deal') { crmGrowthForm(kind); return; }", "CRM.opts = opts;",
               # Software sales extras + seasonal reminders (2026-12-05)
               "<!-- ── CRM Software sales & Seasonal (2026-12-05) ── -->", "<!-- ── end CRM Software sales & Seasonal ── -->",
               "if (dl.account && typeof _crgAccount === 'function') h += _crgAccount(dl);",
               "if (typeof _crgOnbCard === 'function') h += _crgOnbCard(d);",
               "if (typeof _crgSeasonCard === 'function') h += _crgSeasonCard(d);",
               "if (typeof _crgProductsCard === 'function') h += _crgProductsCard(d);",
               "if (typeof _crgTrialCard === 'function') h += _crgTrialCard(d);", "function crgTrialSave()"):
    found = block.count(needle)
    print(f"{'ok ' if found == 1 else 'BAD'} {needle} x{found}")
    ok &= found == 1

node = shutil.which("node")
if node:
    js = "\n;\n".join(re.findall(r"<script>(.*?)</script>", block, re.S))
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as t:
        t.write(js)
    r = subprocess.run([node, "--check", t.name], capture_output=True, text=True)
    os.unlink(t.name)
    print("node --check:", "ok" if r.returncode == 0 else r.stderr)
    ok &= r.returncode == 0
else:
    print("node not installed: script syntax not checked")
sys.exit(0 if ok else 1)
