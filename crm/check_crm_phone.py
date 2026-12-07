"""Check the CRM phone screens inside the Jobs app: python check_crm_phone.py

Confirms jobs\index.html has the CRM tab, screen, hooks and the CRM block
(between the "── CRM (2026-12-05)" and "── end CRM ──" markers), prints a
fingerprint of the block, and syntax-checks its script with node if node is
installed. Changes nothing.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(os.path.dirname(HERE), "jobs", "index.html")

with open(PAGE, encoding="utf-8") as f:
    html = f.read().replace("\r\n", "\n")

ok = True
for needle in ('id="navCRM"', 'id="screen-crm"', "if (typeof crmInit === 'function') crmInit();",
               "if (typeof _crmFabSync === 'function') _crmFabSync(name);", "if (name === 'crm') crmLoad();"):
    found = html.count(needle)
    print(f"{'ok ' if found == 1 else 'BAD'} {needle} x{found}")
    ok &= found == 1

start = html.find("<!-- ── CRM (2026-12-05)")
end = html.find("<!-- ── end CRM ── -->")
if start < 0 or end < 0:
    print("BAD CRM block markers not found")
    sys.exit(1)
block = html[start:end + len("<!-- ── end CRM ── -->")].rstrip("\n")
print("block", hashlib.sha256(block.encode()).hexdigest(), len(block))
# Sales & Marketing screens (2026-12-05) inside the CRM block
for needle in ("<!-- ── CRM Sales & Marketing (2026-12-05)", "<!-- ── end CRM Sales & Marketing ── -->",
               "await crmGrowthLoad(v); return;", "['sales', 'Sales'], ['marketing', 'Marketing']",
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
