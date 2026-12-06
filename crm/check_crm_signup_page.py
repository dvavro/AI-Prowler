"""Syntax-check the public sign-up page's script with node (if installed): python check_crm_signup_page.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "signup.html"), encoding="utf-8") as f:
    html = f.read()
scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
print(len(scripts), "script block(s)")
node = shutil.which("node")
if not node:
    print("node not installed - skipped")
    sys.exit(0)
path = os.path.join(tempfile.mkdtemp(), "signup.js")
with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(scripts))
r = subprocess.run([node, "--check", path], capture_output=True, text=True)
print("node --check:", "ok" if r.returncode == 0 else r.stderr)
sys.exit(r.returncode)
