"""Check the CRM app at /crm/: python check_crm_app.py

- crm\\index.html is built and up to date with its sources in this folder (build_crm_app.py --check)
- the app files are there (manifest, service worker, icons)
- AI Prowler's /crm/ handler serves only the app's own files: the page (with
  its version badge filled in), sw.js (cache name filled in), manifest, icons;
  a .py file or a path outside the folder is refused.
- both the personal-mode and server-mode routers send /crm to it.
Imports ai_prowler_mcp in this process (no server is started). Changes nothing.
"""
import asyncio
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)
ok = True


def say(good, text):
    global ok
    ok = ok and good
    print(("OK   " if good else "FAIL ") + text)


r = subprocess.run([sys.executable, os.path.join(HERE, "build_crm_app.py"), "--check"],
                   capture_output=True, text=True)
say(r.returncode == 0, "page: " + (r.stdout.strip() or r.stderr.strip()))
for name in ("index.html", "manifest.json", "sw.js", "icon-192.png", "icon-512.png"):
    say(os.path.isfile(os.path.join(HERE, name)), "file " + name)
with open(os.path.join(HERE, "manifest.json"), encoding="utf-8") as f:
    m = json.load(f)
say(m.get("start_url") == "/crm/" and m.get("scope") == "/crm/", "manifest start_url/scope = /crm/")

sys.path.insert(0, APP)
os.chdir(APP)
import ai_prowler_mcp as M  # noqa: E402


async def get(path, method="", data=b""):
    out = {}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
            out["headers"] = {k.decode().lower(): v.decode() for k, v in msg["headers"]}
        else:
            out["body"] = out.get("body", b"") + msg.get("body", b"")
    if method:
        sent = [False]

        async def receive():
            if sent[0]:
                return {"type": "http.disconnect"}
            sent[0] = True
            return {"type": "http.request", "body": data, "more_body": False}
        await M._crm_app_serve(path, send, {"method": method, "headers": [], "client": ("127.0.0.1", 1)}, receive)
    else:
        await M._crm_app_serve(path, send)
    return out


def fetch(path, method="", data=b""):
    return asyncio.run(get(path, method, data))


p = fetch("/crm/")
body = p.get("body", b"")
say(p["status"] == 200 and b"AI-Prowler CRM" in body and b"crm_app" in body, "/crm/ serves the CRM app page")
say(b"__AIPROWLER_PWA_BUILD__" not in body, "version badge filled in")
say(p["headers"].get("cache-control") == "no-cache", "page is no-cache")
s = fetch("/crm/sw.js")
say(s["status"] == 200 and b"const CACHE = 'auto'" not in s["body"], "sw.js cache name filled in")
say(fetch("/crm/manifest.json")["status"] == 200, "manifest served")
say(fetch("/crm/icon-192.png")["status"] == 200, "icon served")
say(fetch("/crm")["status"] == 301, "/crm redirects to /crm/")
say(fetch("/crm/customers")["status"] == 200, "app address /crm/customers gives the page")
for bad in ("/crm/crm_db.py", "/crm/../ai_prowler_mcp.py", "/crm/tests/test_crm_db.py",
            "/crm/crm_app_shell.html", "/crm/index.html.bak1"):
    say(fetch(bad)["status"] == 404, "refused " + bad)
say(M._crm_app_route("/crm/") and M._crm_app_route("/crm") and not M._crm_app_route("/crmx")
    and not M._crm_app_route("/crm-api"), "route matches /crm only")
# Website sign-up form (2026-12-06). Nothing here saves a sign-up.
f = fetch("/crm/signup")
say(f["status"] == 200 and b"/crm/signup-send" in f.get("body", b"") and b"crm_app" not in f.get("body", b""),
    "/crm/signup serves the sign-up page (no CRM code in it)")
i = fetch("/crm/signup-info")
info = json.loads(i.get("body", b"{}") or b"{}")
say(i["status"] == 200 and set(info) == {"on", "business", "mode", "title", "intro", "button", "page"},
    "/crm/signup-info tells only on/off, business name, form type and the page's words")
say(fetch("/crm/signup-send")["status"] == 405, "sign-up needs a POST")
say(fetch("/crm/signup-send", "POST", b"not json")["status"] == 400, "a broken sign-up is refused")
print("     sign-up form is " + ("ON" if info.get("on") else "OFF (turn it on in the Business tab)"))
with open(os.path.join(APP, "ai_prowler_mcp.py"), encoding="utf-8") as f:
    src = f.read()
say(src.count("if _crm_app_route(path):") == 2, "both routers (personal + server) send /crm to the app")
print("\nAll good." if ok else "\nSomething is wrong (see FAIL above).")
sys.exit(0 if ok else 1)
