"""AI-Prowler Setup Center — the Home-page guide for new users and for adding
services later (SETUP_CENTER_SPEC.md).

Two layers:
  • Plain logic (no Tk) — the module registry, the "What do you want
    AI-Prowler to do?" choices, dependencies, and saved progress. Unit-tested
    in tests\\test_setup_wizard.py.
  • SetupCenterPanel (Tk) — the panel on the Home tab.

Phase 1 (2026-09-30): panel + picker + progress. Each module's Start button
opens the real tab where that thing is set up; the guided Why → Do → Check
screens arrive module by module in Phases 2–6. A module's detect() says
"already set up" by looking at the real settings — never a copy.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

PROGRESS_PATH = Path.home() / ".ai-prowler" / "setup_progress.json"
PROGRESS_VERSION = 1

# states a module can be in (saved); "done" is also reached through detect()
NOT_STARTED, IN_PROGRESS, DONE, SKIPPED = "not_started", "in_progress", "done", "skipped"

SERVER_INFO_URL = "https://ai-prowler.com"          # SETUP_CENTER_SPEC §8 Q2 — confirm with David


# ── detect helpers (real settings only) ─────────────────────────────────────
def _tracked_paths() -> list:
    """The folders/files AI-Prowler indexes. Uses rag_preprocessor's own loader
    when the app has it loaded (it honours the E2E test-state redirect);
    otherwise reads ~/.rag_auto_update_dirs.json ({"directories": [...]})."""
    import sys
    rp = sys.modules.get("rag_preprocessor")
    if rp is not None and hasattr(rp, "load_auto_update_list"):
        try:
            return [d for d in (rp.load_auto_update_list() or []) if str(d).strip()]
        except Exception:
            pass
    p = Path.home() / ".rag_auto_update_dirs.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):                       # tolerate {"directories": [...]}
        data = data.get("directories") or data.get("paths") or []
    return [d for d in data if isinstance(d, str) and d.strip()] if isinstance(data, list) else []


def detect_indexed() -> Optional[bool]:
    return bool(_tracked_paths())


# ── "Keep your index up to date": File Watchdog + nightly Windows task ──────
AUTO_TASK_NAME = "AI Prowler Auto-Update"          # rag_gui.set_schedule's task name
ALL_DAYS = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"]
DEFAULT_NIGHTLY = "02:00"


def schedule_task_exists() -> bool:
    """True if the Schedule tab's Windows task exists (and isn't disabled)."""
    if os.name != "nt":
        return False
    import subprocess
    try:
        r = subprocess.run(f'schtasks /query /tn "{AUTO_TASK_NAME}" /fo list', shell=True,
                           capture_output=True, text=True, timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return False
    return r.returncode == 0 and "Disabled" not in r.stdout


def watchdog_running() -> bool:
    try:
        import file_watchdog
        return bool(file_watchdog.is_running())
    except Exception:
        return False


def detect_auto_index() -> Optional[bool]:
    return watchdog_running() or schedule_task_exists()


def valid_hhmm(t: str) -> bool:
    try:
        h, m = t.strip().split(":")
        return len(m) == 2 and 0 <= int(h) <= 23 and 0 <= int(m) <= 59
    except (ValueError, AttributeError):
        return False


# ── Phase 3: Links & Analysis · Learnings · Email ───────────────────────────
EMAIL_CONFIG_PATH = Path.home() / ".ai-prowler" / "email_config.json"


def detect_links() -> Optional[bool]:
    try:
        import custom_tasks_manager as ctm
        return len(ctm.load_custom_tasks()) > 0
    except Exception:
        return None


def detect_learnings() -> Optional[bool]:
    try:
        import self_learning as sl
        return int(sl.get_learning_stats().get("active", 0)) > 0
    except Exception:
        return None


def email_configured() -> bool:
    """Same test the server uses (check_email_configured): the Settings tab /
    configure_email() write ~/.ai-prowler/email_config.json; SMTP needs a host,
    the Outlook backend needs no password."""
    try:
        cfg = json.loads(EMAIL_CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    return bool(cfg.get("smtp_host")) or str(cfg.get("backend", "")).lower() == "outlook"


def detect_email() -> Optional[bool]:
    return email_configured()


# Where each provider makes the "app password" AI-Prowler needs for SMTP.
APP_PASSWORD_LINKS = [
    ("Gmail", "https://myaccount.google.com/apppasswords"),
    ("Yahoo", "https://login.yahoo.com/account/security"),
    ("iCloud", "https://account.apple.com"),
]


def next_weekday(today, weekday: int):
    """The next date (after today) that falls on weekday (Mon=0…Sun=6)."""
    import datetime as dt
    d = today + dt.timedelta(days=1)
    while d.weekday() != weekday:
        d += dt.timedelta(days=1)
    return d


def first_of_next_month(today):
    import datetime as dt
    return dt.date(today.year + (today.month == 12), today.month % 12 + 1, 1)


# Ready-made scheduled analyses (Links & Analysis). Each becomes a normal custom
# task via custom_tasks_manager.create_task — nothing special about them after.
ANALYSIS_TEMPLATES = [
    {"id": "weekly_docs", "label": "Weekly summary of my new documents",
     "schedule": "weekly", "day": 0, "needs": None,
     "prompt": "Look at the documents added or changed in my indexed folders during the past week. "
               "Summarize the key points of each, and list anything that looks like it needs action "
               "from me, with the file it came from."},
    {"id": "overdue_invoices", "label": "Overdue invoices check",
     "schedule": "weekly", "day": 0, "needs": "business",
     "prompt": "Check my job tracker for invoices that are past due. List each customer, invoice, "
               "amount and days overdue, oldest first, and suggest a short, polite reminder for each."},
    {"id": "monthly_review", "label": "Monthly business review",
     "schedule": "monthly", "day": None, "needs": "business",
     "prompt": "Review last month's jobs, invoices and payments in my job tracker. Summarize revenue, "
               "jobs completed, top customers, anything unpaid, and three things worth doing next month."},
]


def template_task_args(tpl: dict, today, email_on: bool) -> dict:
    """Arguments for custom_tasks_manager.create_task for a template.
    Learnings always on (results land somewhere durable); email only if asked."""
    if tpl["schedule"] == "weekly":
        first = next_weekday(today, tpl["day"])
    else:
        first = first_of_next_month(today)
    args = {"label": tpl["label"], "prompt": tpl["prompt"], "schedule": tpl["schedule"],
            "first_due": first.isoformat(), "output_learnings": True, "output_email": bool(email_on)}
    if tpl.get("day") is not None and tpl["schedule"] in ("weekly", "biweekly", "monthly"):
        args["schedule_day_of_week"] = tpl["day"]
    return args


LEARNING_EXAMPLES = [
    ("My business hours", "We're open Monday–Friday 8 AM to 5 PM, and Saturday 9 AM to noon. Closed Sundays."),
    ("How I like reports", "Keep reports short: a 3-line summary first, then a bulleted list, "
                           "and money totals at the bottom."),
    ("A note about a client", "Blue Wave Cafe prefers text messages over phone calls and pays by check."),
]


# ── Phase 4: phone access (secure link, token, power, start with Windows) ───
POWER_CHECKS = [
    ("sleep", "Sleep while plugged in → Never"),
    ("hibernate", "Hibernate → Off"),
    ("active_hours", "Windows Update active hours → 6 AM to 11 PM"),
    ("no_auto_restart", "Auto-restart for updates → Off"),
]


def power_status() -> dict:
    """The four "keep AI-Prowler reachable" power checks — the ONE copy, used by
    the Settings tab's lights (Check Power Settings) and the Setup Center.
    {key: (ok, detail)}; any check that can't be read counts as not ok."""
    out = {k: (False, "") for k, _ in POWER_CHECKS}
    if os.name != "nt":
        return out
    import subprocess
    import winreg
    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    def powercfg(sub, setting):
        try:
            r = subprocess.run(["powercfg", "/query", "SCHEME_CURRENT", sub, setting],
                               capture_output=True, text=True, creationflags=no_win, timeout=10)
            for line in r.stdout.splitlines():
                if "AC Power Setting Index" in line:
                    return int(line.split(":")[-1].strip(), 16)
        except Exception:
            pass
        return None

    def dword(path, name):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                return int(winreg.QueryValueEx(k, name)[0])
        except Exception:
            return None

    v = powercfg("SUB_SLEEP", "STANDBYIDLE")
    out["sleep"] = (v == 0, f"({v // 60} min)" if v else "")
    hib_off = not os.path.exists(r"C:\hiberfil.sys")
    out["hibernate"] = (hib_off, "" if hib_off else "(hiberfil.sys present)")
    wu = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    s, e = dword(wu, "ActiveHoursStart"), dword(wu, "ActiveHoursEnd")
    out["active_hours"] = ((s is not None and e is not None and s <= 6 and e >= 23),
                           f"({s}:00–{e}:00)" if s is not None and e is not None else "(not set)")
    nr = dword(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoRebootWithLoggedOnUsers")
    out["no_auto_restart"] = (nr == 1, "(not set)" if nr is None else "")
    return out


AUTOSTART_TASK = "AI-Prowler-AutoStart"        # created by the installer (RegisterStartupTask)


def autostart_task_exists() -> bool:
    if os.name != "nt":
        return False
    import subprocess
    try:
        r = subprocess.run(f'schtasks /query /tn "{AUTOSTART_TASK}"', shell=True, capture_output=True,
                           text=True, timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return False
    return r.returncode == 0 and "Disabled" not in r.stdout


def autostart_script(app_dir: Path, username: str) -> str:
    """The same schtasks command the installer's RegisterStartupTask runs:
    at logon, as this user, elevated (so the server can bind its port), after 1 min."""
    launcher = Path(app_dir) / "RAG_RUN.bat"
    return ("@echo off\r\n"
            f'schtasks /Create /F /RU "{username}" /SC ONLOGON /TN "{AUTOSTART_TASK}" '
            f'/TR "\\"{launcher}\\"" /RL HIGHEST /DELAY 0001:00\r\n'
            "del \"%~f0\"\r\n")


def create_autostart_task() -> tuple[bool, str]:
    """Create the AutoStart task through Windows' permission prompt (UAC) —
    /RL HIGHEST needs administrator rights."""
    import ctypes
    import tempfile
    user = os.environ.get("USERNAME", "")
    app_dir = Path(__file__).resolve().parent
    if not (app_dir / "RAG_RUN.bat").exists():
        return False, f"Couldn't find RAG_RUN.bat in {app_dir}."
    tmp = tempfile.NamedTemporaryFile(suffix=".bat", mode="w", delete=False, encoding="utf-8",
                                      prefix="aip_autostart_")
    tmp.write(autostart_script(app_dir, user))
    tmp.close()
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", tmp.name, None, None, 0)
    if ret <= 32:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
        return False, "Windows' permission prompt was cancelled."
    return True, "Approve Windows' permission prompt — then click Check again."


def remote_app_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/remote/" if d else ""


def jobs_app_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/jobs/" if d else ""


# ── Service Desk (David 2026-10-28: "add the helpdesk question to Add a
# service — do you want to file and track tickets") ──────────────────────────
# The switch is the same one as Settings → MCP Tool Configuration → "Service
# Desk (tickets)" (tool_config_store, saved separately for personal and server
# mode). The running server reads it at start-up, so a change needs a restart.
def desk_app_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/desk/" if d else ""


def desk_request_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/support/new" if d else ""


def desk_mode() -> str:
    """'server' or 'personal' — which of the two saved switches applies here."""
    try:
        m = str(json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig")).get("mode", "")).strip().lower()
    except (OSError, ValueError):
        m = ""
    return "server" if m == "server" else "personal"


def desk_switched_on() -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.group_enabled(desk_mode(), "service_desk"))
    except Exception:
        return False


def set_desk_switch(on: bool) -> tuple[bool, str]:
    """Turn Service Desk on or off for this mode. (ok, message)."""
    try:
        import tool_config_store as tcs
        tcs.set_group_enabled(desk_mode(), "service_desk", bool(on))
    except Exception as e:
        return False, f"Couldn't change the Service Desk switch: {e}"
    return True, ("Service Desk is ON" if on else "Service Desk is OFF") + \
        " — restart AI-Prowler to apply it (the app and Claude's ticket tools follow the switch)."


# 2026-11-06 (David): the Jobs app and crew routes are one thing: "Run my service business" is the Job Tracker & Routing
# switch (Settings → MCP Tool Configuration), the same way "File and track tickets" is the Service Desk switch.
JOBS_SERVICES = ("business",)


def jobs_switched_on() -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.group_enabled(desk_mode(), "job_tracker"))
    except Exception:
        return False


def set_jobs_switch(on: bool) -> tuple[bool, str]:
    """Turn Job Tracker & Routing on or off for this mode. (ok, message)."""
    try:
        import tool_config_store as tcs
        tcs.set_group_enabled(desk_mode(), "job_tracker", bool(on))
    except Exception as e:
        return False, f"Couldn't change the Job Tracker switch: {e}"
    return True, "Job Tracker & Routing is " + ("ON" if on else "OFF")


# 2026-12-10 (David): the CRM is a choice too - "Keep in touch with customers and find new work" is the
# "CRM (customers, sales, marketing)" switch in Settings → MCP Tool Configuration (tool_config_store, per mode).
def crm_switched_on() -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.group_enabled(desk_mode(), "crm"))
    except Exception:
        return False


def set_crm_switch(on: bool) -> tuple[bool, str]:
    """Turn the CRM on or off for this mode. (ok, message)."""
    try:
        import tool_config_store as tcs
        tcs.set_group_enabled(desk_mode(), "crm", bool(on))
    except Exception as e:
        return False, f"Couldn't change the CRM switch: {e}"
    return True, ("The CRM is ON" if on else "The CRM is OFF") + \
        " — restart AI-Prowler to apply it (the CRM app and Claude's crm_ tools follow the switch)."


def crm_app_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/crm/" if d else ""


def detect_crm() -> Optional[bool]:
    return crm_switched_on()


# 2026-11-06 (David): the rest of the choices are switches too (tool_config_store.feature_on).
FEATURE_SERVICES = ("analyses", "email", "phone", "estimator")   # 2026-11-07 (Jamie): + the Estimator


def feature_switched_on(sid: str) -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.feature_on(sid))
    except Exception:
        return True


def set_feature_switch(sid: str, on: bool) -> tuple[bool, str]:
    try:
        import tool_config_store as tcs
        tcs.set_feature_on(sid, bool(on))
    except Exception as e:
        return False, f"Couldn't change that choice: {e}"
    return True, ""


def http_wanted() -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.http_server_wanted(desk_mode()))
    except Exception:
        return True


def normalize_choices(chosen) -> list:
    """David 2026-11-06: crew routes are part of the Jobs app. An older saved "routes" choice reads as the Jobs app."""
    chosen = {"business" if s == "routes" else s for s in chosen}
    return [s[0] for s in services() if s[0] in chosen]


GATE_MS = 2000
GATE_NOTE = "(not enabled)  Turn it on in Setup AI-Prowler → Change my choices. Your settings here are kept."


def gate_section(root, frame, is_on, note: str = GATE_NOTE):
    """A section of a tab says (not enabled) and folds up while its feature is off, and follows the switch. Its widgets
    are only hidden, so nothing typed or saved in them is lost."""
    from tkinter import ttk
    label = ttk.Label(frame, text=note, foreground="#6b7280")
    hidden: list = []

    def apply():
        try:
            if not frame.winfo_exists():
                return
            try:
                on = bool(is_on())
            except Exception:
                on = True
            if not on and not hidden:
                for c in frame.winfo_children():
                    mgr = c.winfo_manager()
                    if c is not label and mgr in ("pack", "grid", "place"):
                        hidden.append((c, mgr, getattr(c, mgr + "_info")()))
                        getattr(c, mgr + "_forget")()
                if hidden:
                    label.pack(anchor="w")
            elif on and hidden:
                label.pack_forget()
                for c, mgr, info in hidden:
                    getattr(c, mgr)(**info)
                hidden.clear()
            root.after(GATE_MS, apply)
        except Exception:
            pass                                       # the window is closing
    root.after(1500, apply)                            # once the tab's been built
    return apply


SYNC_SWITCHES = True                               # tests that aren't about this turn it off


def detect_desk() -> Optional[bool]:
    return desk_switched_on()


PHONE_INSTALL_STEPS = ("iPhone: open it in Safari → Share → Add to Home Screen. If the QR opened in another browser, copy the link into Safari first (or set Safari as the default in Settings → Apps).\n"
                       "Android: open it in Chrome and tap the Install button on the page (or ⋮ → Install app).")


def show_qr_window(master, title: str, url: str, caption: str = "") -> bool:
    """A small window with a big QR code for `url`, the link with 📋 Copy, and
    the phone install steps. Shared by the Settings tab (Remote Control URL),
    the Small Business tab (Jobs App URL) and the Setup Center. The code holds
    ONLY the link — never the Bearer Token. False (after saying why) if there's
    no link or no QR library."""
    import tkinter as tk
    from tkinter import messagebox, ttk
    if not url:
        messagebox.showwarning("No link yet", no_link_words("this app") if on_server() else
                               "Set up phone access first — on the Settings tab, activate "
                               "your subscription and click ⚡ Configure Mobile Access.", parent=master)
        return False
    png = qr_png(url, scale=7)
    if not png:
        messagebox.showwarning("QR code unavailable", "The QR code needs the 'segno' package. Use Copy or "
                               f"Email instead:\n\n{url}", parent=master)
        return False
    import base64
    win = tk.Toplevel(master)
    win.title(title)
    win.transient(master.winfo_toplevel())
    win.resizable(False, False)
    body = ttk.Frame(win, padding=16)
    body.pack(fill="both", expand=True)
    ttk.Label(body, text=title, font=("Arial", 12, "bold")).pack()
    img = tk.PhotoImage(master=win, data=base64.b64encode(png).decode("ascii"))
    lbl = ttk.Label(body, image=img)
    lbl.image = img                                    # keep a reference
    lbl.pack(pady=8)
    ttk.Label(body, text="📱 Point your phone's camera at the code, then tap the link.",
              font=("Arial", 10, "bold")).pack()
    row = ttk.Frame(body)
    row.pack(pady=(8, 4))
    ent = ttk.Entry(row, width=46)
    ent.insert(0, url)
    ent.configure(state="readonly")
    ent.pack(side="left")
    note = ttk.Label(body, text="", foreground="#2e7d32")

    def copy():
        win.clipboard_clear()
        win.clipboard_append(url)
        note.config(text="✅ Link copied")
    ttk.Button(row, text="📋 Copy", command=copy).pack(side="left", padx=(6, 0))
    note.pack()
    ttk.Label(body, text=(caption + "\n" if caption else "") + PHONE_INSTALL_STEPS +
              f"\nSign in with {sign_in_words()} — it is never in this code.",
              justify="left", foreground="#555").pack(anchor="w", pady=(6, 0))
    ttk.Button(body, text="Close", command=win.destroy).pack(pady=(10, 0))
    return True


def link_reachable(domain: str | None = None, timeout: int = 15) -> bool:
    """Does the secure link answer from the internet? (the public /pwa-token)"""
    d = tunnel_domain() if domain is None else domain
    if not d:
        return False
    import urllib.request
    try:
        req = urllib.request.Request(f"https://{d}/pwa-token", headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AI-Prowler-SetupCenter"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def detect_remote() -> Optional[bool]:
    """Remote Access set up: a secure-link domain and a Bearer Token (fast —
    no network; the step's own window checks the link really answers)."""
    return bool(tunnel_domain() and bearer_token())


REMOTE_SEEN_PATH = Path.home() / ".ai-prowler" / "remote_app_seen.json"


def remote_seen_on_phone() -> bool:
    """Written by the server when the Remote app is used (ai_prowler_mcp /remote-api)."""
    try:
        return bool(json.loads(REMOTE_SEEN_PATH.read_text(encoding="utf-8")).get("phone_seen"))
    except (OSError, ValueError):
        return False


def detect_remote_pwa() -> Optional[bool]:
    return remote_seen_on_phone()


# ── Phase 5: Jobs app (business details · customers · the app on your phone) ─
def job_db_path() -> Path:
    """ai_prowler_jobs.db — always in AI-Prowler's state folder (~/.ai-prowler,
    or the test sandbox AIPROWLER_TEST_STATE_DIR), same rule as the server."""
    sd = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
    return (Path(sd) if sd else Path.home() / ".ai-prowler") / "ai_prowler_jobs.db"


def read_settings(keys) -> dict:
    """Current values of Settings rows (read-only); missing → ''."""
    out = {k: "" for k in keys}
    p = job_db_path()
    if not p.exists():
        return out
    import sqlite3
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            for k in keys:
                row = con.execute("SELECT value FROM settings WHERE key = ?", (k,)).fetchone()
                if row and row[0] is not None:
                    out[k] = str(row[0]).strip()
        finally:
            con.close()
    except Exception:
        pass
    return out


def customer_count() -> int:
    p = job_db_path()
    if not p.exists():
        return 0
    import sqlite3
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            return int(con.execute("SELECT COUNT(*) FROM customers").fetchone()[0])
        finally:
            con.close()
    except Exception:
        return 0


# (Settings key, label, required) — the keys invoices/receipts already read
# (_read_business_info + Tax Rate).
BUSINESS_FIELDS = [
    ("Business Name", "Business name", True),
    ("Business Phone", "Phone", False),
    ("Business Email", "Email", False),
    ("Business Address", "Address (printed on invoices)", False),
    ("Tax Rate", "Sales tax rate (%)", False),
    ("Website", "Website", False),
    ("License / LLC Number", "License / LLC number", False),
]


def tax_to_store(text: str) -> str:
    """'7' / '7%' / '0.07' → '0.07' (the form invoices read). '' stays ''.
    Raises ValueError for anything that isn't a 0–100 % rate."""
    s = str(text).strip().rstrip("%").strip()
    if not s:
        return ""
    v = float(s)
    v = v if v < 1 else v / 100.0
    if not 0 <= v < 1:
        raise ValueError("tax rate must be between 0 and 100 %")
    return f"{v:.4f}".rstrip("0").rstrip(".") if v else "0"


def tax_to_show(stored: str) -> str:
    try:
        v = float(str(stored).strip().rstrip("%"))
    except ValueError:
        return str(stored)
    v = v * 100 if v <= 1 else v
    return f"{v:g}"


# CSV import: column name variants → Customers fields.
CSV_COLUMNS = {
    "Company Name": ("company", "company name", "business", "business name", "organization"),
    "First Name": ("first", "first name", "firstname", "given name"),
    "Last Name": ("last", "last name", "lastname", "surname", "family name"),
    "Phone": ("phone", "phone number", "mobile", "cell", "telephone"),
    "Email": ("email", "e-mail", "email address"),
    "Street Address": ("street", "street address", "address", "address 1", "address line 1"),
    "City": ("city", "town"),
    "State": ("state", "province", "region"),
    "ZIP": ("zip", "zip code", "postal code", "postcode"),
}


def parse_customers_csv(text: str) -> tuple[list[dict], int]:
    """(customers, skipped) from CSV text. A row is kept if it has a company
    or a first/last name. A single "Name"/"Full Name" column is split into
    first + last. Unknown columns are ignored."""
    import csv
    import io
    rdr = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    heads = {h: (h or "").strip().lower() for h in (rdr.fieldnames or [])}
    colmap = {}
    for field, aliases in CSV_COLUMNS.items():
        for h, low in heads.items():
            if low in aliases and h not in colmap:
                colmap[h] = field
                break
    full_name = next((h for h, low in heads.items() if low in ("name", "full name", "customer",
                                                               "customer name")), None)
    out, skipped = [], 0
    for row in rdr:
        c = {f: (row.get(h) or "").strip() for h, f in colmap.items() if (row.get(h) or "").strip()}
        if full_name and (row.get(full_name) or "").strip() and not (c.get("First Name") or c.get("Last Name")):
            parts = row[full_name].strip().split(None, 1)
            c["First Name"] = parts[0]
            if len(parts) > 1:
                c["Last Name"] = parts[1]
        if not (c.get("Company Name") or c.get("First Name") or c.get("Last Name")):
            skipped += 1
            continue
        c.setdefault("Status Active/Inactive", "Active")
        out.append(c)
    return out, skipped


def detect_jobs() -> Optional[bool]:
    """Jobs step green: phone app seen + business info (entered or skipped)
    + customers (entered or skipped). The phone section cannot be skipped.
    (David 2026-10-01)"""
    return jobs_seen_on_phone() and _jobs_biz_ok() and _jobs_cust_ok()


JOBS_SEEN_PATH = Path.home() / ".ai-prowler" / "jobs_app_seen.json"


def jobs_seen_on_phone() -> bool:
    try:
        return bool(json.loads(JOBS_SEEN_PATH.read_text(encoding="utf-8")).get("phone_seen"))
    except (OSError, ValueError):
        return False


JOBS_SKIPS_PATH = Path.home() / ".ai-prowler" / "jobs_section_skips.json"


def _jobs_skips() -> dict:
    """Which Jobs setup sections the user skipped: business info / customers."""
    try:
        d = json.loads(JOBS_SKIPS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    return {"business": bool(d.get("business")), "customers": bool(d.get("customers"))}


def _set_job_skip(section: str, value: bool) -> None:
    d = _jobs_skips()
    d[section] = bool(value)
    JOBS_SKIPS_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        from safe_save import atomic_write_text as _ss_write_text   # atomic (safe_save)
        _ss_write_text(JOBS_SKIPS_PATH, json.dumps(d))
    except ImportError:  # pragma: no cover - partial update without safe_save.py
        JOBS_SKIPS_PATH.write_text(json.dumps(d), encoding="utf-8")


def _jobs_biz_ok() -> bool:
    return bool(read_settings(["Business Name"])["Business Name"]) or _jobs_skips()["business"]


def _jobs_cust_ok() -> bool:
    return customer_count() > 0 or _jobs_skips()["customers"]


def _tool(name: str, **kw) -> str:
    """Call one of AI-Prowler's own tools as a plain function (the same way
    rag_gui.py does — filepath='' = the default job database)."""
    import inspect
    import ai_prowler_mcp as _mcp
    fn = getattr(_mcp, name)
    params = inspect.signature(fn).parameters
    if "ctx" in params and "ctx" not in kw:
        kw["ctx"] = None
    return str(fn(**kw))


def setting_exists(key: str) -> bool:
    p = job_db_path()
    if not p.exists():
        return False
    import sqlite3
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            return con.execute("SELECT 1 FROM settings WHERE key = ? COLLATE NOCASE", (key,)).fetchone() is not None
        finally:
            con.close()
    except Exception:
        return False


def save_setting(key: str, value: str) -> str:
    """Update a Settings row, or create it if it doesn't exist yet (decided by
    looking, not by parsing an error message)."""
    if setting_exists(key):
        return _tool("update_job_spreadsheet", job_identifier=key, updates={"Value": value},
                     sheet_name="Settings", id_column="Setting")
    return _tool("create_setting", updates={"Setting": key, "Value": value})


def add_customer(fields: dict) -> str:
    return _tool("create_customer", updates=dict(fields))


# ── Phase 5: Payment links (Stripe · Square) ───────────────────────────────
# The Small Business tab's "Payment Links" section owns these settings (it keeps
# them in memory and saves config.json) — so the Setup Center only READS them,
# explains, opens that section, and makes a $1 test link with AI-Prowler's own
# checkout functions. It never writes them (no second copy that could clash).
PAYMENT_KEY_PAGES = [
    ("Stripe — API keys", "https://dashboard.stripe.com/apikeys"),
    ("Square — Developer apps (token + Location ID)", "https://developer.squareup.com/apps"),
]


def payment_status() -> dict:
    """What's configured (read-only, same config.json keys the server reads)."""
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        cfg = {}
    g = lambda k: str(cfg.get(k, "")).strip()
    stripe = "automatic" if g("stripe_secret_key") else ("fixed link" if g("stripe_payment_url") else "")
    square = ("automatic" if g("square_access_token") and g("square_location_id")
              else "fixed link" if g("square_payment_url") else
              "incomplete" if g("square_access_token") or g("square_location_id") else "")
    return {"stripe": stripe, "square": square,
            "email_on": bool(cfg.get("email_payment_link_enabled", True)),
            "sms_on": bool(cfg.get("sms_payment_link_enabled", False))}


def detect_payments() -> Optional[bool]:
    s = payment_status()
    return s["stripe"] in ("automatic", "fixed link") or s["square"] in ("automatic", "fixed link")


def make_test_payment_link(provider: str) -> str:
    """A real $1.00 checkout link in the user's own Stripe/Square account,
    made by AI-Prowler's own invoice functions (nothing is charged unless
    someone pays it). Returns the URL, or '' if it couldn't be made."""
    import ai_prowler_mcp as _mcp
    pay = _mcp._load_payment_settings()
    desc, ref = "AI-Prowler setup test ($1)", "SETUP-TEST"
    if provider == "stripe" and pay.get("stripe_secret_key"):
        return _mcp._create_stripe_checkout_url(pay["stripe_secret_key"], 1.00, desc, ref) or ""
    if provider == "square" and pay.get("square_access_token") and pay.get("square_location_id"):
        return _mcp._create_square_checkout_url(pay["square_access_token"], pay["square_location_id"],
                                                1.00, desc, ref) or ""
    return ""


# ── Phase 6: Crew routes ────────────────────────────────────────────────────
# (2026-10-22: AI routing is done in any AI chat — Jobs app → Route →
# 📋 Copy AI Route / 🗓️ Plan Week — so this step no longer installs the Claude
# Code CLI or checks a Claude token; it sets the Plan Week distance instead.)
WEEK_PLAN_KEY = "Week Plan Distance (miles)"
ROUTE_KEYS = ["Route Origin Mode", "Start/End Street Address", "Start/End City", "Start/End State",
              "Start/End ZIP", "Email Route On Build", WEEK_PLAN_KEY]
ROUTE_MODES = ("Jobs Only", "Company Location")


def home_address() -> str:
    """The owner's home address (Settings tab → Home address; config.json
    owner_*), one line; '' if not set. Read-only — the Settings tab owns it."""
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return ""
    street, city = str(cfg.get("owner_street", "")).strip(), str(cfg.get("owner_city", "")).strip()
    state, zip_ = str(cfg.get("owner_state", "")).strip(), str(cfg.get("owner_zip", "")).strip()
    if not (street and city):
        return ""
    return ", ".join(p for p in (street, city, f"{state} {zip_}".strip()) if p)


def route_settings() -> dict:
    s = read_settings(ROUTE_KEYS)
    s["Route Origin Mode"] = s["Route Origin Mode"] or "Jobs Only"
    s["Email Route On Build"] = s["Email Route On Build"] or "Disabled"
    s[WEEK_PLAN_KEY] = s[WEEK_PLAN_KEY] or "5"
    return s


def week_plan_miles_ok(value: str) -> tuple[bool, str]:
    """(ok, cleaned value or message) for the Plan Week distance: a number of
    miles from 0.1 to 100 (week_plan.read_week_plan_miles clamps the same way)."""
    try:
        miles = float(str(value).strip())
    except ValueError:
        return False, "Plan Week distance must be a number of miles, like 5"
    if not 0.1 <= miles <= 100:
        return False, "Plan Week distance must be between 0.1 and 100 miles"
    return True, (str(int(miles)) if miles == int(miles) else str(round(miles, 1)))


def route_origin_ok(s: dict | None = None) -> tuple[bool, str]:
    """(ok, plain explanation) — is the address the chosen mode needs set?"""
    s = s or route_settings()
    if s["Route Origin Mode"] == "Company Location":
        if s["Start/End Street Address"] and s["Start/End City"]:
            return True, ("Company Location: every route starts and ends at " +
                          ", ".join(p for p in (s["Start/End Street Address"], s["Start/End City"],
                                                f"{s['Start/End State']} {s['Start/End ZIP']}".strip()) if p))
        return False, "Company Location needs a Start/End street address and city."
    if on_server():
        n = sum(1 for u in server_users() if str(u.get("home_address") or "").strip())
        return ((True, f"Jobs Only: each crew's jobs in order; mileage counts from each person's home address ({n} on file).")
                if n else (False, "Jobs Only needs each crew member's home address (👥 Admin tab) for mileage. Or use "
                                  "Company Location."))
    home = home_address()
    if home:
        return True, f"Jobs Only: your jobs in order; mileage counts from your home address ({home})."
    return False, "Jobs Only needs your home address (Settings tab → Home address) for mileage."


def detect_routes() -> Optional[bool]:
    return route_origin_ok()[0]


def agent_key_status() -> dict:
    """{'claude': bool, 'grok': bool, 'provider': 'claude'|'grok', 'ready': bool} — is an Agent API Key saved
    for the AI the Task Queue runs on? (2026-11-01: scheduled analyses run on the Agent API Key — no Claude
    CLI, no sign-in token.) Read-only."""
    try:
        import desk_agent_providers as prov
        import task_queue_automation as tqa
        provider = tqa.provider_of(tqa.load_config())
        st = {"claude": prov.has_agent_key("anthropic"), "grok": prov.has_agent_key("grok"),
              "muse": prov.has_agent_key("muse"), "open": prov.local_on(), "provider": provider}
        st["ready"] = st[provider]
        return st
    except Exception as e:
        return {"claude": False, "grok": False, "provider": "claude", "ready": False, "detail": str(e)}


# ── "Index your first folder": the User Guide as the first document ────────
GUIDE_NAME = "COMPLETE_USER_GUIDE.md"


def guide_candidates() -> list[Path]:
    """Where the User Guide lives — the indexed copy in Documents\\AI-Prowler
    (update_install.bat keeps it there) first, then the installed copy."""
    return [Path.home() / "Documents" / "AI-Prowler" / GUIDE_NAME,
            Path(__file__).resolve().parent / GUIDE_NAME]


def find_user_guide() -> Optional[Path]:
    return next((p for p in guide_candidates() if p.is_file()), None)


def _norm(p) -> str:
    return os.path.normcase(os.path.normpath(str(p))).rstrip("\\/")


def is_tracked(path) -> bool:
    """True if `path` is tracked itself or sits inside a tracked folder."""
    target = _norm(path)
    for t in _tracked_paths():
        tn = _norm(t)
        if target == tn or target.startswith(tn + os.sep):
            return True
    return False


def ocr_summary(info: dict) -> tuple[str, str]:
    """(state, plain message) from rag_gui's _check_ocr_ready() result.
    state: 'ready' | 'partial' (runs, a language pack is missing) | 'missing'."""
    if not info or not info.get("ready"):
        return "missing", (info or {}).get("detail") or "OCR (Tesseract) is not installed"
    if info.get("missing_langs"):
        return "partial", info.get("detail") or "OCR is missing a language pack"
    return "ready", info.get("detail") or "OCR ready"


# ── "Connect your AI": Claude · Grok · Muse (David 2026-09-30) ──────────────
CONNECTOR_NAME = "AI-Prowler Local"
CONFIG_PATH = Path.home() / ".ai-prowler" / "config.json"


def tunnel_domain() -> str:
    """The user's secure-link domain (set by ⚡ Configure Mobile Access), bare
    host only; '' if phone access isn't set up yet."""
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return ""
    d = str(cfg.get("tunnel_domain", "")).strip()
    return d.replace("https://", "").replace("http://", "").strip("/")


def mcp_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/mcp" if d else ""


def connect_page_url(domain: str | None = None) -> str:
    d = tunnel_domain() if domain is None else domain
    return f"https://{d}/connect" if d else ""


# Each AI: where its connector is added, and the steps. Grok is just like
# Claude (URL → name → Bearer). Muse HAS a connector menu, but it doesn't work
# with AI-Prowler yet, so for now you give Muse the URL + Bearer Token in a
# message and it connects itself (David 2026-09-30) — only this entry changes
# when Muse's menu starts working.
AI_APPS = [
    {"id": "claude", "name": "Claude", "icon": "🟠",
     "connect_url": "https://claude.ai/customize/connectors?modal=add-custom-connector",
     "get_url": "https://claude.ai",
     "apps": "Claude on the web (claude.ai) and the Claude phone app (App Store / Google Play). "
             "Using Claude Desktop on this PC instead? That's the first tab — free, no subscription.",
     "steps": ["Paste the URL into “Remote MCP server URL”",
               f"Name it “{CONNECTOR_NAME}”",
               "Leave the OAuth fields blank → Add",
               "Sign in with your Bearer Token when asked",
               "Set “Always allow” for the tools",
               "Added once on claude.ai → it's in the Claude phone app too"]},
    {"id": "grok", "name": "Grok", "icon": "⚫",
     "connect_url": "https://grok.com/connectors",
     "get_url": "https://grok.com",
     "apps": "Grok app: App Store / Google Play (optional) — nothing to install on the PC",
     "steps": ["New Connector → Custom",
               f"Name it “{CONNECTOR_NAME}”",
               "Paste the URL as the server URL → Add Connector",
               "Sign in with your Bearer Token when asked"]},
    {"id": "muse", "name": "Muse", "icon": "🔵",
     "connect_url": "https://muse.ai",
     "get_url": "https://muse.ai",
     "apps": "Muse app: App Store / Google Play, the web, or WhatsApp — nothing to install on the PC "
             "(U.S. only for now; sign-up asks for a payment card, even for the free plan)",
     "message": True,
     "steps": ["Muse's connector menu doesn't work with AI-Prowler yet — use a message instead:",
               "Copy the message below and send it to Muse",
               "When Muse asks, give it your Bearer Token",
               "Muse connects itself and saves it as a skill"],
     "caution": "Your Bearer Token is the password to your whole AI-Prowler. If you stop using "
                "Muse, change the token on the Settings tab."},
]
AI_BY_ID = {a["id"]: a for a in AI_APPS}

# Connect your AI — the two ways (David 2026-10-21)
SUBSCRIPTION_PRICE = "$10/month"
FREE_TEXT = "free, no subscription"
CLAUDE_SIGNUP_URL = "https://claude.ai/login"          # "Sign up" is on this page
CLAUDE_DOWNLOAD_URL = "https://claude.ai/download"
SUBSCRIBE_INFO_URL = "https://www.ai-prowler.com"
CLAUDE_UPGRADE_URL = "https://claude.ai/upgrade"

# Scheduled AI analyses — what they need (2026-11-01: an Agent API Key, nothing else)
CLAUDE_CONSOLE_URL = "https://console.anthropic.com/settings/keys"
XAI_CONSOLE_URL = "https://console.x.ai"
KEY_NEEDS_TEXT = (
    "Scheduled analyses run by themselves on this PC on an API key — the same Agent API Key the "
    "agents use (🔑 Agent API Key at the top of the Small Business tab). No paid Claude plan is needed: "
    "the key is pay-as-you-go from the AI company, usually a few cents per run, "
    "and it counts in the agents' monthly budget.\n"
    "• Get a key: Claude → console.anthropic.com → API Keys (starts with sk-ant-api…), or "
    "Grok → console.x.ai (starts with xai-…).\n"
    "• Paste it below and click Save.\n"
    "No key yet? Click ⏭ Skip for now — everything else works without it, and you can come back any time.")
CLI_NEEDS_TEXT = KEY_NEEDS_TEXT                    # older name


def _open_web(url: str) -> None:
    import webbrowser
    webbrowser.open(url)


def claude_desktop_config_path() -> Optional[Path]:
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "")
        return Path(appdata) / "Claude" / "claude_desktop_config.json" if appdata else None
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    return Path.home() / ".config" / "Claude" / "claude_desktop_config.json"


def claude_desktop_connected(path: Optional[Path] = None) -> bool:
    """True when Claude Desktop's config has a working local (stdio) AI-Prowler
    entry — the same test as the Settings tab's MCP status (no URL entry,
    never pythonw.exe)."""
    p = path or claude_desktop_config_path()
    if p is None:
        return False
    try:
        entry = (json.loads(Path(p).read_text(encoding="utf-8-sig")).get("mcpServers") or {}).get("AI-Prowler")
    except (OSError, ValueError, AttributeError):
        return False
    return (isinstance(entry, dict) and "url" not in entry and bool(entry.get("command"))
            and "pythonw" not in str(entry.get("command", "")).lower())


def muse_message(url: str) -> str:
    return (f"Please connect to my AI-Prowler MCP server at {url} and name the connection "
            f"\"{connector_name()}\". It uses a Bearer Token for sign-in — ask me for it.")


def connector_name() -> str:
    return SERVER_CONNECTOR_NAME if on_server() else CONNECTOR_NAME


def ai_steps(a: dict) -> list:
    """An AI's connect steps, in this install's words (a server: its own name, and each person's own token)."""
    if not on_server():
        return list(a["steps"])
    return [s.replace(CONNECTOR_NAME, SERVER_CONNECTOR_NAME).replace("your Bearer Token", "your own AI-Prowler token")
            for s in a["steps"]]


def email_link(url: str, to: str = "") -> str:
    """mailto: link that opens the user's own mail app with the connector URL,
    so they can send it to themselves (or their phone). No token, ever."""
    from urllib.parse import quote
    if on_server():
        subject = "Connect your AI to our AI-Prowler Server"
        body = (f"Our AI-Prowler Server's connector URL:\n\n{url}\n\n"
                f"In Claude, Grok or Muse, add it as a custom connector and name it \"{SERVER_CONNECTOR_NAME}\".\n"
                "Sign in with your own AI-Prowler token when asked. It is NOT in this email; if you don't have one yet, "
                "ask the person who runs our AI-Prowler.\n")
        return f"mailto:{quote(to)}?subject={quote(subject)}&body={quote(body)}"
    subject = "My AI-Prowler connector link"
    body = (f"My AI-Prowler connector URL:\n\n{url}\n\n"
            f"Add it as a custom connector in Claude, Grok or Muse and name it \"{CONNECTOR_NAME}\".\n"
            "Sign in with your Bearer Token when asked (it's on the AI-Prowler Settings tab — "
            "it is NOT in this email).\n")
    return f"mailto:{quote(to)}?subject={quote(subject)}&body={quote(body)}"


def qr_png(data: str, scale: int = 6) -> Optional[bytes]:
    """PNG bytes of a QR code for `data`, or None if segno isn't installed."""
    if not data:
        return None
    try:
        import io
        import segno
    except ImportError:
        return None
    buf = io.BytesIO()
    segno.make(data, error="m").save(buf, kind="png", scale=scale, border=3,
                                     dark="#111111", light="#ffffff")
    return buf.getvalue()


def open_ai_connector(root, ai_id: str, domain: str | None = None) -> bool:
    """The desktop "Connect <AI> (auto)" action — shared by the Settings tab's
    buttons and the Setup Center, so both always behave the same:
    copy the connector URL (for Muse: the ready-made message) to the clipboard,
    show the steps, then open that AI's connector page. Returns False (after
    telling the user why) if phone access isn't set up yet."""
    import webbrowser
    from tkinter import messagebox
    a = AI_BY_ID[ai_id]
    url = mcp_url(domain)
    if not url and on_server():
        messagebox.showwarning("No server link yet", no_link_words(a["name"]), parent=root)
        return False
    if not url:
        messagebox.showwarning(
            "Set up phone access first",
            f"{a['name']} connects to AI-Prowler over the internet, through your secure link.\n\n"
            "Activate your subscription and click ⚡ Configure Mobile Access on the Settings tab "
            "first, then try again." +
            ("\n\n(Claude Desktop on this PC can connect without it.)" if ai_id == "claude" else ""),
            parent=root)
        return False
    to_copy = muse_message(url) if a.get("message") else url
    try:
        root.clipboard_clear()
        root.clipboard_append(to_copy)
        root.update()
    except Exception:
        pass
    what = "A ready-made message (with your URL)" if a.get("message") else "Your connector URL"
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(ai_steps(a), 1))
    caution = f"\n\n⚠️ {a['caution']}" if a.get("caution") and not on_server() else ""
    messagebox.showinfo(
        f"Connect {a['name']} to AI-Prowler",
        f"{what} has been copied to the clipboard:\n\n  {to_copy}\n\n"
        f"Click OK and {a['name']} will open.\n\n{steps}{caution}", parent=root)
    webbrowser.open(a["connect_url"])
    return True


def connect_page_html(url: str) -> str:
    """The phone page served at /connect (ai_prowler_mcp.py, personal mode).
    Shows ONLY the connector URL — never the Bearer Token (the page needs no
    sign-in, so anything on it is visible to anyone with the link)."""
    import html as _h
    u = _h.escape(url, quote=True)
    cards = []
    for a in AI_APPS:
        steps = "".join(f"<li>{_h.escape(s)}</li>" for s in a["steps"])
        extra = ""
        if a.get("message"):
            msg = _h.escape(muse_message(url), quote=True)
            extra = (f'<textarea readonly id="msg-{a["id"]}">{msg}</textarea>'
                     f'<button onclick="cp(\'msg-{a["id"]}\', this)">📋 Copy message</button>')
        caution = f'<p class="warn">⚠️ {_h.escape(a["caution"])}</p>' if a.get("caution") else ""
        cards.append(
            f'<section><h2>{a["icon"]} {_h.escape(a["name"])}</h2><ol>{steps}</ol>{extra}{caution}'
            f'<a class="go" href="{_h.escape(a["connect_url"], quote=True)}" '
            f'onclick="cpText(\'{u}\')" target="_blank" rel="noopener">'
            f'Copy URL &amp; open {_h.escape(a["name"])} →</a>'
            f'<p class="small">{_h.escape(a["apps"])}</p></section>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Connect your AI to AI-Prowler</title>
<style>
:root{{color-scheme:light dark;--bg:#fff;--fg:#1a1a1a;--card:#f4f5f7;--acc:#0a66c2;--dim:#666}}
@media (prefers-color-scheme:dark){{:root{{--bg:#111;--fg:#eee;--card:#1d1f23;--acc:#4ea3ff;--dim:#aaa}}}}
body{{margin:0;padding:16px;font:16px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--fg)}}
main{{max-width:560px;margin:0 auto}}h1{{font-size:22px}}h2{{font-size:18px;margin:0 0 6px}}
section,.url{{background:var(--card);border-radius:12px;padding:14px;margin:12px 0}}
code{{display:block;word-break:break-all;font-size:15px;margin:6px 0 10px}}
button,.go{{display:inline-block;min-height:44px;padding:10px 14px;border-radius:10px;border:0;
background:var(--acc);color:#fff;font-size:16px;text-decoration:none;margin:4px 6px 4px 0;cursor:pointer}}
textarea{{width:100%;box-sizing:border-box;min-height:84px;font:inherit;border-radius:8px;padding:8px}}
.small{{color:var(--dim);font-size:13px}}.warn{{font-size:14px}}ol{{padding-left:20px}}
</style></head><body><main>
<h1>Connect your AI to AI-Prowler</h1>
<p class="small">Add AI-Prowler as a custom connector in Claude, Grok or Muse. Your Bearer Token is
<b>not</b> on this page — you'll type it (or paste it from your password manager) when your AI asks.</p>
<div class="url"><b>Your connector URL</b><code id="url">{u}</code>
<button onclick="cp('url', this)">📋 Copy URL</button>
<a class="go" href="{_h.escape(email_link(url), quote=True)}">📧 Email it to me</a>
<p class="small">Name the connection <b>{_h.escape(CONNECTOR_NAME)}</b>.</p></div>
{''.join(cards)}
</main><script>
function cpText(t){{try{{navigator.clipboard.writeText(t)}}catch(e){{}}}}
function cp(id,b){{var el=document.getElementById(id);var t=el.value||el.textContent;
cpText(t);var o=b.textContent;b.textContent='✅ Copied';setTimeout(function(){{b.textContent=o}},1500)}}
</script></body></html>"""


# "Connect your AI" (2026-12-23, David): the server program notes the first time a signed-in Claude, Grok or Muse uses
# AI-Prowler (ai_prowler_mcp._note_ai_connected). An API key isn't enough, and neither is AI-Prowler calling itself.
AI_SEEN_PATH = Path.home() / ".ai-prowler" / "ai_connected.json"


def detect_connect_ai() -> Optional[bool]:
    """True once an AI has used AI-Prowler; None (can't tell) before that, so an "I've connected it" is kept."""
    try:
        return True if json.loads(AI_SEEN_PATH.read_text(encoding="utf-8")).get("first_at") else None
    except (OSError, ValueError, AttributeError):
        return None


def detect_estimator() -> Optional[bool]:
    """2026-11-07 (Jamie): green once the Estimator's company basics and markups are in (estimator/ui/model.py)."""
    try:
        from estimator.ui.model import setup_light
        return setup_light()
    except Exception:
        return None


# ── the modules ─────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Module:
    id: str
    title: str
    minutes: int                          # not shown anywhere (2026-12-29: how long it takes is subjective)
    why: str
    tab: str = ""                         # the real tab where this is set up (Phase 1 target)
    requires: tuple = ()
    info_only: bool = False               # M12: nothing to set up
    detect: Optional[Callable[[], Optional[bool]]] = None   # None / returns None = can't tell yet
    confirmable: bool = False             # the person may also say it's done (the check can only ever say yes)


MODULES: list[Module] = [
    # Order (David 2026-09-30): Index your first folder FIRST, Connect your AI second.
    Module("index", "Index your first folder", 3,
           "Indexing lets your AI read and answer questions about your own documents — privately, "
           "from your PC. We'll check OCR (reading text in scanned PDFs and photos), repair it if "
           "needed, and index the AI-Prowler User Guide as your first document.",
           tab="📚 Index Docs", detect=detect_indexed),
    Module("connect_ai", "Connect your AI (Claude, Grok, Muse)", 5,
           "AI-Prowler is the memory; your AI app is the brain that reads it. "
           "Claude Desktop on this PC is free (a free Claude account, no subscription). "
           "Claude on the web or phone, Grok and Muse need an AI-Prowler subscription "
           "($10/month) for their connector URL. This turns green by itself the first time your AI uses AI-Prowler.",
           tab="⚙️ Settings", detect=detect_connect_ai, confirmable=True),
    Module("auto_index", "Keep your index up to date", 1,
           "New and changed files are picked up automatically — right away while AI-Prowler runs "
           "(File Watchdog), and with a nightly catch-up that runs even when it's closed.",
           tab="⏰ Schedule", requires=("index",), detect=detect_auto_index),
    Module("links", "Scheduled AI analyses (Links & Analysis)", 5,
           "Your AI can review things for you on a schedule — overdue invoices, a weekly summary — "
           "and save or email the result. Needs an Agent API Key (Claude, Grok or Muse, pay-as-you-go) — "
           "you can skip this step.", tab="🔗 Links & Analysis", requires=("index",),
           detect=detect_links),
    Module("learnings", "Teach AI-Prowler (Learnings)", 2,
           "Learnings are facts and preferences your AI should always remember.",
           tab="🧠 Learnings", detect=detect_learnings),
    Module("email", "Email", 3,
           "Lets AI-Prowler send reports, invoices and alerts.", tab="⚙️ Settings",
           detect=detect_email),
    Module("remote", "Remote Access (mobile secure link, phone apps, power settings)", 10,
           "Reach your AI-Prowler — and your AI apps' connection to it — from your phone, anywhere. "
           "Your PC stays on and awake to answer.", tab="⚙️ Settings", detect=detect_remote),
    Module("remote_pwa", "Remote app on your phone", 3,
           "Browse, download and search your files, and manage learnings and tasks, from your phone.",
           tab="⚙️ Settings", requires=("remote",), detect=detect_remote_pwa),
    Module("jobs", "Jobs app (customers, jobs, invoices)", 10,
           "Track customers, jobs, quotes and invoices; your crew uses the Jobs app on their phones.",
           tab="🏢 Small Business", requires=("remote",), detect=detect_jobs),
    Module("payments", "Payment links", 5,
           "Customers pay invoices by card from a link in the email or text.",
           tab="🏢 Small Business", requires=("jobs", "email"), detect=detect_payments),
    Module("routes", "Crew routes", 5,
           "Plan each day's route — free and instant, or with any AI chat that respects fixed "
           "appointment times — and send the crew a tap-to-navigate link.", tab="🏢 Small Business",
           requires=("jobs",),
           detect=detect_routes),
    Module("desk", "Service Desk (tickets)", 3,
           "Customers request service from their phone and every request, to-do and problem is tracked "
           "from Open to Closed — one owner, a history, photos, alerts. You and your team work tickets "
           "in the Service Desk app on your phones, or by asking Claude, Muse or Grok.",
           tab="🏢 Small Business", requires=("remote",), detect=detect_desk),
    Module("crm", "CRM (customers, sales, marketing)", 5,
           "Every customer's history in one place, follow-ups and service requests that don't get forgotten, leads "
           "and deals, marketing messages, lead sources and your own Request-a-bid page, and public bids found for "
           "you. Use the CRM app on your phone, or ask Claude, Muse or Grok.",
           tab="🏢 Small Business", detect=detect_crm),
    Module("estimator", "Estimator (estimates and bids)", 5,
           "Ask your AI for an estimate (\"quote a pressure wash for the Garcia house\", \"bid the Miller plans\") "
           "and the Estimating Director asks the questions, prices it from your price book and writes the bid "
           "for you to approve. 15 construction trades and 8 service quotes. Start with your company basics: "
           "name, sales tax, overhead and profit.", tab="🏗 Estimator", detect=detect_estimator),
    Module("server_info", "About AI-Prowler Server (for teams)", 1,
           "One shared AI-Prowler for a whole company — shared knowledge, one job list for every "
           "crew, roles and per-person privacy. It runs on its own server box and is installed by "
           "the AI-Prowler IT team — there's nothing to set up here.", info_only=True),
]
BY_ID = {m.id: m for m in MODULES}

# "What do you want AI-Prowler to do?" → modules (dependencies are added on top)
SERVICES: list[tuple[str, str, tuple]] = [
    ("files",    "🔎 Ask questions about my own files",            ("connect_ai", "index", "auto_index", "learnings")),
    ("analyses", "🤖 Have AI review things for me on a schedule  (needs an API key)",  ("links",)),
    ("email",    "✉️ Send emails and reports",                     ("email",)),
    ("phone",    "📱 Use AI-Prowler from my phone",                ("remote", "remote_pwa")),
    ("business", "🧰 Run my service business (jobs, invoices, crew routes)",    ("jobs", "payments", "routes")),
    ("desk",     "🎫 File and track tickets (customer requests, to-dos)", ("desk",)),
    ("crm",      "🤝 Keep in touch with customers and find new work (CRM)", ("crm",)),
    ("estimator", "📐 Estimate and bid jobs (construction trades, service quotes)", ("estimator",)),
    ("team",     "🏢 A shared AI-Prowler for my whole team",       ("server_info",)),
]
SERVICE_IDS = [s[0] for s in SERVICES]
# David 2026-11-06: say up front which choices need Remote Access, and that Remote Access needs a subscription.
NEEDS_REMOTE = ("phone", "business", "desk")
REMOTE_APPS = ("business", "desk")              # can't be on without Remote Access ("phone")
NEEDS_REMOTE_MARK = "   \U0001F517"
NEEDS_REMOTE_NOTE = ("\U0001F517 Needs Remote Access: the Jobs app, the Service Desk app and the Remote app reach AI-Prowler over "
                     "Remote Access, which needs an AI-Prowler subscription.")
DEFAULT_SERVICES = ["files"]


# ══════════════════════════════════════════════════════════════════════════════
# AI-Prowler SERVER (2026-12-23, David): the same "Set up AI-Prowler" and "Add a service", on the Server tab, with only
# what a server has. Not offered: Remote Access subscription, the Remote app, Claude Desktop on this PC. Added: the
# server's link, the team's users, the HR apps. Personal installs keep the lists above.
# ══════════════════════════════════════════════════════════════════════════════
SERVER_CONNECTOR_NAME = "AI-Prowler Server"


def install_mode() -> str:
    """'server' only for edition=business AND mode=server - the same test the server program and the window use."""
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
        ok = str(cfg.get("edition", "")).strip().lower() == "business" and str(cfg.get("mode", "")).strip().lower() == "server"
    except (OSError, ValueError, AttributeError):
        ok = False
    return "server" if ok else "personal"


def on_server() -> bool:
    return install_mode() == "server"


def server_users() -> list:
    """The active people on this server, without their tokens."""
    try:
        users = json.loads((CONFIG_PATH.parent / "users.json").read_text(encoding="utf-8-sig")).get("users") or {}
        return [u for u in users.values() if isinstance(u, dict) and u.get("status", "active") == "active"]
    except (OSError, ValueError, AttributeError):
        return []


def detect_users() -> Optional[bool]:
    return bool(server_users())


def detect_server_link() -> Optional[bool]:
    return bool(tunnel_domain())


def hr_switched_on() -> bool:
    try:
        import tool_config_store as tcs
        return bool(tcs.hr_apps_enabled())
    except Exception:
        return False


def set_hr_switch(on: bool) -> tuple[bool, str]:
    try:
        import tool_config_store as tcs
        tcs.set_hr_apps_enabled(bool(on))
    except Exception as e:
        return False, f"Couldn't change the HR switch: {e}"
    return True, ("The HR apps are ON" if on else "The HR apps are OFF") + " — restart AI-Prowler to apply it."


def detect_hr() -> Optional[bool]:
    return hr_switched_on()


def detect_server_jobs() -> Optional[bool]:
    """A server with its business name and customers in is running the Jobs app, whoever's phone was seen."""
    return (customer_count() > 0 and _jobs_biz_ok()) or detect_jobs()


def services_in_use() -> list:
    """What this server already does, from its real settings, whether or not anyone ever answered "What should this
    server do?" (David 2026-12-23: Email was set up long ago and "Add more" still offered it)."""
    def yes(check) -> bool:
        try:
            return bool(check())
        except Exception:
            return False
    checks = {"analyses": lambda: feature_switched_on("analyses") and detect_links(),
              "email": lambda: feature_switched_on("email") and email_configured(),
              "business": lambda: jobs_switched_on() and customer_count() > 0,
              "desk": desk_switched_on, "crm": crm_switched_on,
              "estimator": lambda: feature_switched_on("estimator") and detect_estimator(),
              "hr": hr_switched_on}
    return [sid for sid, check in checks.items() if yes(check)]


SERVER_MODULES: list[Module] = [
    Module("index", "Index your company documents", 3,
           "Indexing lets your team's AI read and answer questions about company documents. A folder is shared with "
           "everyone unless the 👥 Admin tab gives it to a group or one person. We'll check OCR (reading text in "
           "scanned PDFs and photos) and index the AI-Prowler User Guide as the first document.",
           tab="📚 Index Docs", detect=detect_indexed),
    Module("server_link", "Server link (the address your team uses)", 1,
           "Your team's apps and AI reach this server at its own secure web address. The AI-Prowler IT team sets it up "
           "with your server license; there's nothing to buy or install here.",
           tab="⚙️ Settings", detect=detect_server_link),
    Module("users", "Add your team", 5,
           "Everyone signs in with their own name and token, and their role (owner, manager, staff or field crew) "
           "decides what they can see and do. Add people and assign their seats on the 👥 Admin tab.",
           tab="👥 Admin", detect=detect_users),
    Module("connect_ai", "Connect your team's AI (Claude, Grok, Muse)", 5,
           "AI-Prowler is the memory; each person's AI app is the brain that reads it. Everyone connects from their own "
           "computer or phone with this server's connector URL and their own token.",
           tab="⚙️ Settings", requires=("server_link", "users"), info_only=True),   # 2026-12-23 (David): not graded
    Module("auto_index", "Keep the index up to date", 1,
           "New and changed files are picked up automatically — right away while AI-Prowler runs (File Watchdog), and "
           "with a nightly catch-up.",
           tab="⏰ Schedule", requires=("index",), detect=detect_auto_index),
    Module("links", "Scheduled AI analyses (Links & Analysis)", 5,
           "The server can review things on a schedule — overdue invoices, a weekly summary — and email the result to "
           "the owner and managers. It runs on the server's Agent API Key (Claude, Grok or Muse, pay-as-you-go) — "
           "you can skip this step.", tab="🔗 Links & Analysis", requires=("index",), detect=detect_links),
    Module("learnings", "Teach AI-Prowler (Learnings)", 2,
           "Learnings are facts and preferences your team's AI should always remember.",
           tab="🧠 Learnings", detect=detect_learnings),
    Module("email", "Email", 3,
           "Lets the server send reports, invoices and alerts from your company's address.", tab="⚙️ Settings",
           detect=detect_email),
    Module("jobs", "Jobs app (customers, jobs, invoices)", 10,
           "Track customers, jobs, quotes and invoices; each crew sees its own jobs in the Jobs app on their phones.",
           tab="🏢 Small Business", requires=("server_link", "users"), detect=detect_server_jobs),
    Module("payments", "Payment links", 5,
           "Customers pay invoices by card from a link in the email or text.",
           tab="🏢 Small Business", requires=("jobs", "email"), detect=detect_payments),
    Module("routes", "Crew routes", 5,
           "Plan each crew's day — free and instant, or with any AI chat that respects fixed appointment times — and "
           "send the crew a tap-to-navigate link.", tab="🏢 Small Business", requires=("jobs",), detect=detect_routes),
    Module("desk", "Service Desk (tickets)", 3,
           "Customers request service from their phone and every request, to-do and problem is tracked from Open to "
           "Closed — one owner, a history, photos, alerts. Your team works tickets in the Service Desk app.",
           tab="🏢 Small Business", requires=("server_link", "users"), detect=detect_desk),
    Module("crm", "CRM (customers, sales, marketing)", 5,
           "Every customer's history in one place, follow-ups that don't get forgotten, leads and deals, marketing "
           "messages, and public bids found for you. For owners, managers and staff.",
           tab="🏢 Small Business", requires=("server_link", "users"), detect=detect_crm),
    Module("estimator", "Estimator (estimates and bids)", 5,
           "Your team asks for an estimate and the Estimating Director asks the questions, prices it from your price "
           "book and writes the bid for you to approve. Start with your company basics: name, sales tax, overhead "
           "and profit.", tab="🏗 Estimator", detect=detect_estimator),
    Module("hr", "HR apps (HR Admin and the employee portal)", 5,
           "Employee records, forms, onboarding tasks and time-off requests. Owners and managers use HR Admin; "
           "employees use the HR Portal on their phones.",
           tab="🏢 Small Business", requires=("server_link", "users"), detect=detect_hr),
]
SERVER_BY_ID = {m.id: m for m in SERVER_MODULES}
SERVER_SERVICES: list[tuple[str, str, tuple]] = [
    ("files",    "🔎 Answer questions from our company documents", ("connect_ai", "index", "auto_index", "learnings")),
    ("analyses", "🤖 Have AI review things for us on a schedule  (needs an API key)", ("links",)),
    ("email",    "✉️ Send emails and reports",                     ("email",)),
    ("business", "🧰 Run our service business (jobs, invoices, crew routes)", ("jobs", "payments", "routes")),
    ("desk",     "🎫 File and track tickets (customer requests, to-dos)", ("desk",)),
    ("crm",      "🤝 Keep in touch with customers and find new work (CRM)", ("crm",)),
    ("estimator", "📐 Estimate and bid jobs (construction trades, service quotes)", ("estimator",)),
    ("hr",       "🧑‍💼 Employee records, forms and time off (HR apps)", ("hr",)),
]


def modules() -> list[Module]:
    """This install's steps, in order."""
    return SERVER_MODULES if on_server() else MODULES


def services() -> list:
    """This install's choices for "Add a service"."""
    return SERVER_SERVICES if on_server() else SERVICES


def module_by_id(mid: str) -> Module:
    return (SERVER_BY_ID if on_server() else BY_ID).get(mid) or BY_ID.get(mid) or SERVER_BY_ID[mid]


def sign_in_words() -> str:
    return "your AI-Prowler name and token" if on_server() else "your Bearer Token"


def no_link_words(app: str) -> str:
    return (f"This server has no web address yet, and {app} needs one. The AI-Prowler IT team sets it up." if on_server()
            else f"Set up Remote Access first — {app} reaches your PC through your secure link.")


def modules_for(chosen) -> list[Module]:
    """Modules for the chosen services + everything they require, in the
    spec's order (MODULES order)."""
    mods_, wanted = modules(), set()
    by = {m.id: m for m in mods_}
    for sid, _label, mods in services():
        if sid in chosen:
            wanted.update(mods)
    stack = list(wanted)
    while stack:                                   # pull in requirements
        for req in by[stack.pop()].requires:
            if req not in wanted:
                wanted.add(req)
                stack.append(req)
    return [m for m in mods_ if m.id in wanted]


def added_by_requirement(chosen) -> list[str]:
    """Module ids that are in the plan only because another needs them."""
    direct = {mid for sid, _l, mods in services() if sid in chosen for mid in mods}
    return [m.id for m in modules_for(chosen) if m.id not in direct]


# ── progress (~/.ai-prowler/setup_progress.json) ────────────────────────────
# "Partly done" — read from the real settings, for steps where half-way is a
# real state (David 2026-10-01: yellow = partly done).
def _partial_jobs() -> bool:
    return _jobs_biz_ok() != _jobs_cust_ok()


def _partial_remote() -> bool:
    return bool(tunnel_domain()) != bool(bearer_token())


def _partial_payments() -> bool:
    return payment_status()["square"] == "incomplete"


def _partial_routes() -> bool:
    s = route_settings()
    return (s["Route Origin Mode"] == "Company Location"
            and bool(s["Start/End Street Address"]) != bool(s["Start/End City"]))


PARTIAL = {"jobs": _partial_jobs, "remote": _partial_remote,
           "payments": _partial_payments, "routes": _partial_routes}

# Lights (David 2026-10-01) — all based ONLY on the steps the user's
# "What do you want AI-Prowler to do?" choices put in their plan.
GREEN, YELLOW, RED, GREY = "green", "yellow", "red", "grey"
LIGHT_COLOR = {GREEN: "#2e7d32", YELLOW: "#f9a825", RED: "#c62828", GREY: "#9e9e9e"}
LIGHT_WORD = {GREEN: "done", YELLOW: "partly done", RED: "not done", GREY: "skipped"}

# The "core" steps for the overall light: the modules the "Ask questions about
# my own files" choice puts in your plan. The red light is reserved for these —
# and only when YOU chose them directly, never when they were pulled in as
# another step's requirement. Everything else in the plan is yellow until done.
CORE_IDS = frozenset(next(mods for _sid, _label, mods in SERVICES if _sid == "files"))


def chosen_module_ids(chosen) -> set[str]:
    """Module ids the user's choices name directly, before requirements are
    pulled in on top (see modules_for)."""
    return {mid for sid, _label, mods in services() if sid in chosen for mid in mods}


@dataclass
class Progress:
    services: list = field(default_factory=list)
    states: dict = field(default_factory=dict)       # module id -> state
    picked: bool = False                             # has the user answered the picker?
    collapsed: Optional[bool] = None                 # panel folded? None = not chosen yet
    # New-user nudge (David 2026-10-21): None = not a new install (never
    # blinks) · "picker" = "Add a service" blinks red until the picker has
    # been opened and closed · "setup" = it's green, "Set up AI-Prowler"
    # blinks red until clicked · "done".
    onboarding: Optional[str] = None
    path: Path = PROGRESS_PATH

    @classmethod
    def load(cls, path: Path = PROGRESS_PATH) -> "Progress":
        try:
            d = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cls(path=Path(path))
        services = normalize_choices(d.get("services", []))
        states = {k: v for k, v in (d.get("states") or {}).items()
                  if (k in BY_ID or k in SERVER_BY_ID) and v in (NOT_STARTED, IN_PROGRESS, DONE, SKIPPED)}
        col = d.get("collapsed")
        ob = d.get("onboarding")
        return cls(services=services, states=states, picked=bool(d.get("picked")),
                   collapsed=col if isinstance(col, bool) else None,
                   onboarding=ob if ob in ONBOARDING_STAGES else None, path=Path(path))

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": PROGRESS_VERSION, "services": self.services,
                                   "states": self.states, "picked": self.picked,
                                   "collapsed": self.collapsed,
                                   "onboarding": self.onboarding}, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    def set_onboarding(self, stage: Optional[str]) -> None:
        if stage != self.onboarding:
            self.onboarding = stage
            self.save()

    # ── lights ──────────────────────────────────────────────────────────────
    def light(self, m: "Module") -> str:
        """🟢 done · 🟡 partly done (started, or half-configured) · 🔴 not done · ⚪ skipped."""
        st = self.state(m)
        if st == DONE:
            return GREEN
        if st == SKIPPED:
            return GREY
        part = PARTIAL.get(m.id)
        try:
            half = bool(part()) if part else False
        except Exception:
            half = False
        return YELLOW if (st == IN_PROGRESS or half) else RED

    def overall_light(self) -> str:
        """Only the steps your "What do you want AI-Prowler to do?" choices put
        in your plan count — and the red light is only for chosen CORE steps:
        🔴 a directly-chosen core step (Index your first folder, Connect your
        AI, Keep your index up to date, Teach AI-Prowler) isn't done · 🟡 those
        are done but another plan step isn't — a requirement pulled in on top
        (phone access, the Jobs app, Email) or a chosen non-core step (crew
        routes, scheduled analyses) · 🟢 every plan step is done. Skipped
        counts as decided (not red). Steps you didn't choose never turn
        anything red."""
        services = self.services or DEFAULT_SERVICES
        direct = chosen_module_ids(services)
        plan = [m for m in self.plan() if not m.info_only]
        finished = lambda m: self.state(m) in (DONE, SKIPPED)
        if any(not finished(m) for m in plan if m.id in CORE_IDS and m.id in direct):
            return RED
        if any(not finished(m) for m in plan):
            return YELLOW
        return GREEN

    def is_collapsed(self) -> bool:
        """The user's own choice if they made one; otherwise folded once every
        chosen step is finished, open while there's still something to do."""
        return self.collapsed if self.collapsed is not None else self.all_finished()

    def set_collapsed(self, value: bool) -> None:
        self.collapsed = bool(value)
        self.save()

    # The state shown for a module: what's really true beats anything saved, BOTH ways (David 2026-11-04: Service Desk
    # turned off in Settings stayed green, because only "detected done" won and the saved DONE stayed forever).
    # A step whose check can't tell (None, or no check, like Connect your AI) keeps what was saved. Skipped stays
    # the person's own decision.
    def state(self, m: Module) -> str:
        saved = self.states.get(m.id, NOT_STARTED)
        if m.detect is None:
            return saved
        try:
            found = m.detect()
        except Exception:
            return saved
        if found:
            return DONE
        return NOT_STARTED if found is not None and saved == DONE else saved

    def sync_switches(self, save: bool = True) -> None:
        """The list follows the two switches shared with Settings → MCP Tool Configuration, wherever they were changed.
        On a server it also has everything the server already does."""
        if not SYNC_SWITCHES:
            return
        server = on_server()
        if not self.picked:
            if server:                                 # nobody has chosen yet: show what's there, save nothing
                self.services = normalize_choices(DEFAULT_SERVICES + services_in_use())
            return
        now = list(self.services) + (services_in_use() if server else [])
        if desk_switched_on():
            if "desk" not in now:
                now.append("desk")
        elif "desk" in now:
            now.remove("desk")
        if crm_switched_on():
            if "crm" not in now:
                now.append("crm")
        elif "crm" in now:
            now.remove("crm")
        if not jobs_switched_on():
            now = [s for s in now if s not in JOBS_SERVICES]
        elif "business" not in now:
            now.append("business")
        now = [s for s in now if s not in FEATURE_SERVICES or feature_switched_on(s)]
        if on_server():
            now = [s for s in now if s != "hr"] + (["hr"] if hr_switched_on() else [])
        now = normalize_choices(now)
        if now != self.services:
            if save:
                self.choose(now)
            else:
                self.services = now

    def set_state(self, mid: str, state: str) -> None:
        self.states[mid] = state
        self.save()

    def choose(self, services) -> None:
        self.services = normalize_choices(services)
        self.picked = True
        self.save()

    def add_service(self, sid: str) -> None:
        if sid in FEATURE_SERVICES and not feature_switched_on(sid):
            set_feature_switch(sid, True)              # "Add more" means it, or the list would take it straight off
        if sid not in self.services:
            self.choose(self.services + [sid])

    def plan(self) -> list[Module]:
        return modules_for(self.services or DEFAULT_SERVICES)

    def counts(self) -> tuple[int, int]:
        """(finished, total) — skipped counts as finished; info-only cards don't count."""
        plan = [m for m in self.plan() if not m.info_only]
        return sum(1 for m in plan if self.state(m) in (DONE, SKIPPED)), len(plan)

    def all_finished(self) -> bool:
        done, total = self.counts()
        return total > 0 and done == total


def is_first_launch(progress: Progress) -> bool:
    """Open the picker automatically only for a genuinely new user."""
    return not progress.picked and not _tracked_paths()


# New-user nudge (David 2026-10-21) — which button blinks red, in order.
ONB_PICKER, ONB_SETUP, ONB_DONE = "picker", "setup", "done"
ONBOARDING_STAGES = (ONB_PICKER, ONB_SETUP, ONB_DONE)
BLINK_MS = 550
BLINK_RED = ("#d32f2f", "white")          # bg, fg
BLINK_OFF = ("#ffcdd2", "#b71c1c")        # the "off" half of the blink: pale red
GO_GREEN = ("#2e7d32", "white")


# ── the Home-page panel (Tk) ────────────────────────────────────────────────
STATE_ICON = {DONE: "✅", SKIPPED: "⏭", IN_PROGRESS: "🟡", NOT_STARTED: "⬜"}


STARTUP_RECHECK_MS = 10000


# Where each step is set up on its tab: the start of a heading or button there, the first one showing wins.
SCROLL_DELAY_MS = 80
SCROLL_TRIES = 40                # a slow PC can take longer to lay a page out: look again until the section stops moving
SECTIONS = {
    "index": ("Directory Queue",),
    "connect_ai": ("📖 Connect Claude.ai", "Server Connection Test", "📡 Remote Access"),
    "server_link": ("Server Connection Test", "📡 Remote Access"),
    "users": ("👥 User & Seat Management",),
    "hr": ("👥 HR Admin",),
    "auto_index": ("🐾  File Watchdog",),
    "links": ("🧠  AI Analysis Tasks",),
    "learnings": ("📚 All Learnings",),
    "email": ("📧 Email Configuration",),
    "remote": ("📡 Remote Access",),
    "remote_pwa": ("Remote Control URL:",),
    "jobs": ("📱 Jobs App",),
    "payments": ("💳 Online Payment Links",),
    "routes": ("🗺 Route flow", "🧰 Jobs App Agent", "📱 Jobs App"),
    "desk": ("🎫 Service Desk — Mobile URL",),
    "crm": ("🤝 CRM — Mobile URL",),
    "agent_key": ("🔑 Agent API Key",),
    "estimator": ("🧭 Estimator setup",),
}
AGENT_KEY_TARGET = Module("agent_key", "Agent API Key", 0, "", tab="🏢 Small Business")   # a place, not a step


def find_section(page, module_id: str):
    """The showing widget that starts this step's section on its tab, or None."""
    found = {}

    def walk(w):
        for c in w.winfo_children():
            try:
                # 2026-11-13: a collapsible section's title starts with its ▼ / ▶ arrow (the Estimator tab's
                # sections), so the marker is matched after it.
                text = str(c.cget("text")).strip().lstrip("▼▶").strip()
            except Exception:
                text = ""
            if text and c.winfo_ismapped():
                for marker in SECTIONS.get(module_id, ()):
                    if marker not in found and text.startswith(marker.strip()):
                        found[marker] = c
            walk(c)
    walk(page)
    for marker in SECTIONS.get(module_id, ()):
        if marker in found:
            return found[marker]
    return None


def scroll_to_section(page, module_id: str) -> bool:
    """Scroll the tab so the step's section is at the top. False if it isn't on the page."""
    w = find_section(page, module_id)
    if w is None:
        return False
    box = w
    while box is not None and box.winfo_class() != "Canvas":
        inner = box
        box = box.master
    if box is None:
        return True                                    # the page doesn't scroll: it's already showing
    box.update_idletasks()
    height = inner.winfo_height()
    if height > 0:
        box.yview_moveto(max(0.0, (w.winfo_rooty() - inner.winfo_rooty() - 12) / height))
    return True


def scroll_when_drawn(page, module_id: str, done=None, tries: int = SCROLL_TRIES, last=None, top=None) -> None:
    """scroll_to_section, looked at again until the section stays where it is (2026-12-24). A page opened for the first time on a
    busy PC wasn't laid out yet after SCROLL_DELAY_MS, so it was left at the top. Stops as soon as the person scrolls."""
    finish = done or (lambda: None)
    try:
        w = find_section(page, module_id)
        box = inner = w
        while box is not None and box.winfo_class() != "Canvas":
            inner, box = box, box.master
        if w is not None and box is None:
            return finish()                                # the page doesn't scroll: it's already showing
        at = None
        if w is not None:
            box.update_idletasks()
            height = inner.winfo_height()
            now = box.yview()[0] * height
            if top is not None and height == last[1] and abs(now - top) > 2:
                return finish()                            # the person scrolled
            y = w.winfo_rooty() - inner.winfo_rooty()
            if box.winfo_height() > 1 and height > 1 and y >= 0:   # else the page has no size yet
                at = (y, height)
                if at == last:
                    return finish()
                box.yview_moveto(max(0.0, (y - 12) / height))
                top = box.yview()[0] * height
        if tries <= 1:
            return finish()
        page.after(SCROLL_DELAY_MS, lambda: scroll_when_drawn(page, module_id, done, tries - 1, at, top if at else None))
    except Exception:                                      # the page was closed meanwhile
        finish()


class SetupCenterPanel:
    """🧭 Set up AI-Prowler — lives on the Home tab (SETUP_CENTER_SPEC §4)."""
    scrolling = False            # open_tab is still taking the page to its section

    def __init__(self, parent, app, progress: Progress | None = None):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk = tk, ttk
        self.app = app                                   # the main GUI (for notebook / tabs)
        self.progress = progress or Progress.load()
        # Plain frame: the header row inside it carries the title, the fold
        # arrow and the overall light (David 2026-10-01: collapsible).
        self.frame = ttk.LabelFrame(parent, text="", padding=(14, 8))
        self.frame.pack(fill="x", pady=(0, 12))
        self._blink_job = None
        first = is_first_launch(self.progress)
        if first and self.progress.onboarding is None:
            self.progress.set_onboarding(ONB_PICKER)     # new install: start the red-button nudge
        self.render()
        if first:
            self.frame.after(600, self.open_picker)
        # Things that start just after the window (the File Watchdog) would otherwise look off until the next redraw.
        self.frame.after(STARTUP_RECHECK_MS, self._recheck)

    def _recheck(self):
        try:
            if self.frame.winfo_exists():
                self.render()
        except Exception:
            pass

    @property
    def expanded(self) -> bool:
        return not self.progress.is_collapsed()

    # ── drawing ─────────────────────────────────────────────────────────────
    def _dot(self, parent, light: str, size: int = 12):
        """A coloured ● (green / yellow / red / grey)."""
        lbl = self.tk.Label(parent, text="●", fg=LIGHT_COLOR[light], font=("Arial", size),
                            bd=0, padx=0, pady=0)
        try:
            lbl.configure(bg=self.ttk.Style().lookup("TFrame", "background") or lbl.cget("bg"))
        except Exception:
            pass
        return lbl

    def render(self):
        self.progress.sync_switches()
        tk, ttk = self.tk, self.ttk
        # Clear the panel's own rows only — the step windows (Toplevels) are
        # children of this frame too, and destroying them here would close a
        # step window the moment it finished (and hide its confirmation).
        for w in self.frame.winfo_children():
            if not isinstance(w, tk.Toplevel):
                w.destroy()
        done, total = self.progress.counts()
        overall = self.progress.overall_light()
        open_ = self.expanded

        self._stop_blink()
        stage = self.progress.onboarding
        # header — always visible: fold arrow · title · light · count
        head = ttk.Frame(self.frame)
        head.pack(fill="x")
        _setup_text = ("▾" if open_ else "▸") + " 🧭 Set up AI-Prowler"
        if stage == ONB_SETUP:
            # tk.Button (not ttk) so it can be coloured; blinks red until clicked
            self.toggle_btn = tk.Button(head, text=_setup_text + "  ← click here next",
                                        command=self._setup_clicked, relief="raised", bd=2,
                                        font=("Arial", 10, "bold"), padx=8, cursor="hand2")
        else:
            self.toggle_btn = ttk.Button(head, text=_setup_text,
                                         command=lambda: self._toggle(not self.expanded))
        self.toggle_btn.pack(side="left")
        self.light_lbl = self._dot(head, overall, size=16)
        self.light_lbl.pack(side="left", padx=(8, 2))
        self.count_lbl = ttk.Label(head, text=f"{done} of {total} done  ({LIGHT_WORD[overall]})"
                                   if overall != GREEN else f"{done} of {total} done — all set")
        self.count_lbl.pack(side="left", padx=(2, 0))
        # "Add a service" — the picker. Blinks red for a new user until they've
        # been in and out of it, then stays green (David 2026-10-21).
        if stage in ONBOARDING_STAGES:
            self.add_btn = tk.Button(head, text="➕ Add a service" + ("  ← start here" if stage == ONB_PICKER else ""),
                                     command=self.open_picker, relief="raised", bd=2,
                                     font=("Arial", 10, "bold"), padx=8, cursor="hand2")
            if stage != ONB_PICKER:                    # been in and out of it: green from now on
                self.add_btn.configure(bg=GO_GREEN[0], fg=GO_GREEN[1],
                                       activebackground=GO_GREEN[0], activeforeground=GO_GREEN[1])
        else:
            self.add_btn = ttk.Button(head, text="➕ Add a service" if not open_ else "Change my choices",
                                      command=self.open_picker)
        self.add_btn.pack(side="right")
        if stage == ONB_PICKER:
            self._start_blink(self.add_btn)
        elif stage == ONB_SETUP:
            self._start_blink(self.toggle_btn)
        if not open_:
            return

        leg = ttk.Frame(self.frame)
        leg.pack(anchor="w", pady=(4, 0))
        ttk.Label(leg, text="Based on what you chose AI-Prowler to do: ", foreground="#777",
                  font=("Arial", 8)).pack(side="left")
        for lt in (GREEN, YELLOW, RED, GREY):
            self._dot(leg, lt, size=9).pack(side="left")
            ttk.Label(leg, text=LIGHT_WORD[lt] + "   ", foreground="#777", font=("Arial", 8)).pack(side="left")

        rows = ttk.Frame(self.frame)
        rows.pack(fill="x", pady=(6, 4))
        for m in self.progress.plan():
            self._row(rows, m)

        more = [s for s in services() if s[0] not in (self.progress.services or DEFAULT_SERVICES)]
        if more:
            bar = ttk.Frame(self.frame)
            bar.pack(fill="x", pady=(8, 0))
            ttk.Label(bar, text="➕ Add more:", font=("Arial", 9, "bold")).pack(side="left", padx=(0, 6))
            box = ttk.Frame(bar)                       # 2026-12-23: two to a row; the last ones ran off the window
            box.pack(side="left", fill="x")
            for i, (sid, label, _mods) in enumerate(more):
                ttk.Button(box, text=label, command=lambda s=sid: self._add(s)
                           ).grid(row=i // 2, column=i % 2, sticky="ew", padx=2, pady=2)

    def _row(self, parent, m: Module):
        ttk = self.ttk
        st = self.progress.state(m)
        r = ttk.Frame(parent)
        r.pack(fill="x", pady=2)
        if m.info_only:
            ttk.Label(r, text="ℹ️", width=3).pack(side="left")
        else:
            lt = self.progress.light(m)
            dot = self._dot(r, lt, size=12)
            dot.pack(side="left", padx=(2, 8))
            r.light = lt                                   # for tests / screen readers
        ttk.Label(r, text=m.title, font=("Arial", 10)).pack(side="left")
        if m.info_only and guided(m.id):               # a server's "Connect your team's AI": help, never graded
            ttk.Button(r, text="Show how", command=lambda: guided(m.id)(self)).pack(side="right")
            self._leader(r)
            return
        if not m.info_only and self.progress.light(m) == YELLOW:
            ttk.Label(r, text="partly done", foreground=LIGHT_COLOR[YELLOW]).pack(side="left", padx=8)
        if m.info_only:
            ttk.Button(r, text="Learn more", command=lambda: self.show_info(m)).pack(side="right")
            self._leader(r)
            return
        if st == DONE:
            ttk.Button(r, text="Open this tab", command=lambda: self.open_tab(m)).pack(side="right")
            if guided(m.id):
                ttk.Button(r, text="Check again", command=lambda: self.start(m)
                           ).pack(side="right", padx=(0, 4))
        elif st == SKIPPED:
            ttk.Button(r, text="Undo skip", command=lambda: self._set(m, NOT_STARTED)).pack(side="right")
        else:
            ttk.Button(r, text="Skip", command=lambda: self._set(m, SKIPPED)).pack(side="right", padx=(4, 0))
            ttk.Button(r, text="Continue" if st == IN_PROGRESS else "Start",
                       command=lambda: self.start(m)).pack(side="right")
        self._leader(r)

    def _leader(self, row):
        """David 2026-11-06: a dashed line from the step's name to its buttons, which sit far across a wide window.
        Packed last, so it fills exactly the gap between them."""
        try:
            bg = self.ttk.Style().lookup("TFrame", "background") or row.winfo_toplevel().cget("bg")
        except Exception:
            bg = ""
        line = self.tk.Canvas(row, height=3, highlightthickness=0, bd=0, **({"bg": bg} if bg else {}))
        line.leader = True                             # for tests

        def draw(e=None):
            line.delete("all")
            line.create_line(0, 2, line.winfo_width(), 2, dash=(3, 4), fill="#8a8a8a")
        line.bind("<Configure>", draw)
        line.pack(side="left", fill="x", expand=True, padx=(8, 8))

    # ── new-user nudge: blinking red buttons (David 2026-10-21) ────────────
    def _start_blink(self, btn):
        """Alternate btn between strong red and pale red until _stop_blink()
        (every render() stops it first, so only the current button blinks)."""
        state = {"on": True}

        def tick():
            self._blink_job = None
            try:
                if not btn.winfo_exists():
                    return
                bg, fg = BLINK_RED if state["on"] else BLINK_OFF
                btn.configure(bg=bg, fg=fg, activebackground=BLINK_RED[0],
                              activeforeground=BLINK_RED[1])
                state["on"] = not state["on"]
                self._blink_job = btn.after(BLINK_MS, tick)
            except Exception:
                self._blink_job = None
        self._blinking = btn
        tick()

    def _stop_blink(self):
        job, self._blink_job = getattr(self, "_blink_job", None), None
        self._blinking = None
        if job is not None:
            try:
                self.frame.after_cancel(job)
            except Exception:
                pass

    def _picker_closed(self):
        """Picker opened and closed (Save, Cancel or X): "Add a service" turns
        green and "Set up AI-Prowler" starts blinking."""
        if self.progress.onboarding == ONB_PICKER:
            self.progress.set_onboarding(ONB_SETUP)

    def _setup_clicked(self):
        """The blinking "Set up AI-Prowler": open the panel (never fold it shut
        on this first click) and start the first step that isn't finished."""
        self.progress.set_onboarding(ONB_DONE)
        self.progress.set_collapsed(False)
        self.render()
        nxt = next((m for m in self.progress.plan()
                    if not m.info_only and self.progress.state(m) in (NOT_STARTED, IN_PROGRESS)), None)
        if nxt is not None:
            self.start(nxt)

    # ── actions ─────────────────────────────────────────────────────────────
    def _toggle(self, expanded: bool):
        self.progress.set_collapsed(not expanded)          # remembered between sessions
        self.render()

    def _set(self, m: Module, state: str):
        self.progress.set_state(m.id, state)
        self.render()

    def _add(self, sid: str):
        changed = False
        if sid == "desk" and not desk_switched_on():
            changed = set_desk_switch(True)[0]
        elif sid == "crm" and not crm_switched_on():
            changed = set_crm_switch(True)[0]
        elif sid in JOBS_SERVICES and not jobs_switched_on():
            changed = set_jobs_switch(True)[0]
        elif sid == "hr" and not hr_switched_on():
            changed = set_hr_switch(True)[0]
        self.progress.add_service(sid)
        self.progress.set_collapsed(False)
        self.render()
        if changed:
            self.offer_tool_restart()

    def start(self, m: Module):
        """Guided modules open their own step-by-step window; the rest (until
        their phase is built) take the user to the real tab."""
        if self.progress.state(m) == NOT_STARTED:
            self.progress.set_state(m.id, IN_PROGRESS)
        self.render()
        flow = guided(m.id)
        if flow is not None:
            flow(self)
            return
        self.open_tab(m, why=True)

    def open_tab(self, m: Module, why: bool = False):
        from tkinter import messagebox
        nb = getattr(self.app, "notebook", None)
        target = None
        if nb is not None and m.tab:
            for t in nb.tabs():
                if nb.tab(t, "text").strip() == m.tab:
                    target = t
                    break
        if why:
            messagebox.showinfo(m.title, f"{m.why}\n\n"
                                f"This is set up on the {m.tab} tab — taking you there now.\n"
                                "Step-by-step guidance for this step is coming in a later update.",
                                parent=self.frame)
        if target is not None:
            nb.select(target)
            # 2026-11-04 (David): the right place on the page too, not just the tab.
            page = self.frame.nametowidget(target)     # it has to be drawn before it can be measured
            self.scrolling = True
            self.frame.after(SCROLL_DELAY_MS, lambda: scroll_when_drawn(page, m.id, lambda: setattr(self, "scrolling", False)))
        elif nb is not None and m.tab:
            messagebox.showinfo(m.title, f"The {m.tab} tab isn't available on this AI-Prowler.", parent=self.frame)

    def show_info(self, m: Module):
        from tkinter import messagebox
        import webbrowser
        if messagebox.askyesno(m.title, m.why + "\n\nYour Personal AI-Prowler keeps working alongside it — "
                               "your AI app can connect to both (\"AI-Prowler Local\" and "
                               "\"AI-Prowler Server\").\n\nOpen the AI-Prowler website to learn more?",
                               parent=self.frame):
            webbrowser.open(SERVER_INFO_URL)

    def offer_tool_restart(self):
        """Leaving Setup after a tool choice changed (David 2026-11-04): one question, restart now or later."""
        from tkinter import messagebox
        parent = self.frame.winfo_toplevel()
        if not messagebox.askyesno(
                "Restart AI-Prowler now?",
                "Your tool choices changed, and they only take effect after a restart.\n\nRestart AI-Prowler now? "
                "It closes and opens again (about 30 seconds). The apps, crew phones and Claude, Muse or Grok lose "
                "the connection while it restarts, then reconnect.\n\nIf you choose No, your choices are saved and "
                "apply the next time AI-Prowler starts.", icon="warning", parent=parent):
            return False
        restart = getattr(self.app, "_restart_after_tool_change", None)
        if restart and restart():
            return True
        messagebox.showinfo("Restart AI-Prowler",
                            "AI-Prowler can't restart itself from here. Your choices are saved: close it (File → Exit "
                            "AI-Prowler) and start it again to apply them.", parent=parent)
        return False

    def open_picker(self):
        tk, ttk = self.tk, self.ttk
        win = tk.Toplevel(self.frame)
        server = on_server()
        choices = services()
        ask = "What should this server do for your team?" if server else "What do you want AI-Prowler to do?"
        win.title(ask)
        win.transient(self.frame.winfo_toplevel())
        win.resizable(False, False)
        body = ttk.Frame(win, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=ask, font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(body, text="Tick everything you're interested in — you can change this any time.",
                  foreground="#666").pack(anchor="w", pady=(2, 10))
        current = set(self.progress.services or DEFAULT_SERVICES)
        desk_was_on = desk_switched_on()            # the box shows the real switch
        if desk_was_on:
            current.add("desk")
        else:
            current.discard("desk")
        crm_was_on = crm_switched_on()              # …the CRM box too (2026-12-10)
        if crm_was_on:
            current.add("crm")
        else:
            current.discard("crm")
        jobs_was_on = jobs_switched_on()            # …and so do the job boxes
        if not jobs_was_on:
            current -= set(JOBS_SERVICES)
        else:
            current.add("business")
        current -= {s for s in FEATURE_SERVICES if not feature_switched_on(s)}
        hr_was_on = server and hr_switched_on()     # server only (2026-12-23)
        current = (current | {"hr"}) if hr_was_on else (current - {"hr"})
        vars_ = {}
        boxes = {}
        for sid, label, _mods in choices:
            v = tk.BooleanVar(master=win, value=sid in current)
            vars_[sid] = v
            boxes[sid] = ttk.Checkbutton(body, text=label + (NEEDS_REMOTE_MARK if sid in NEEDS_REMOTE and not server else ""), variable=v)
            boxes[sid].pack(anchor="w", pady=2)
        ttk.Label(body, text=("Your team reaches these at this server's own web address. Personal-only features "
                              "(the Remote app, Claude Desktop on this PC) aren't listed." if server else NEEDS_REMOTE_NOTE),
                  foreground="#666", wraplength=460, justify="left").pack(anchor="w", pady=(8, 0))
        note = ttk.Label(body, text="", foreground="#666", wraplength=420, justify="left")
        note.pack(anchor="w", pady=(10, 0))

        tie = {"busy": False, "phone": server or vars_["phone"].get()}

        def tie_to_remote(*_):
            """No Remote Access, no apps: unticking it unticks them, and ticking an app ticks it."""
            if tie["busy"] or server:
                return
            tie["busy"] = True
            try:
                phone = vars_["phone"].get()
                if tie["phone"] and not phone:
                    for a in REMOTE_APPS:
                        vars_[a].set(False)
                elif not phone and any(vars_[a].get() for a in REMOTE_APPS):
                    vars_["phone"].set(True)
                tie["phone"] = vars_["phone"].get()
            finally:
                tie["busy"] = False
        for v in vars_.values():
            v.trace_add("write", tie_to_remote)

        def refresh_note(*_):
            chosen = [s for s, v in vars_.items() if v.get()]
            extra = added_by_requirement(chosen)
            lines = (["Also added because they're needed: " + ", ".join(module_by_id(x).title for x in extra)] if extra else [])
            if not server and not vars_["phone"].get():
                lines.append("Without Remote Access the Jobs app, the Service Desk app and the Remote app can't work, so "
                             "they're off too.")
            note.config(text="\n".join(lines))
        for v in vars_.values():
            v.trace_add("write", refresh_note)
        refresh_note()

        btns = ttk.Frame(body)
        btns.pack(fill="x", pady=(14, 0))

        def save():
            from tkinter import messagebox
            chosen = normalize_choices([s for s, v in vars_.items() if v.get()] or list(DEFAULT_SERVICES))
            want_desk = "desk" in chosen
            want_jobs = "business" in chosen
            tools_changed = False
            # Only what was changed in this window. A box that was never ticked isn't someone asking to turn it off.
            going_off = [s for s in FEATURE_SERVICES if s in current and s not in chosen and feature_switched_on(s)]
            going_on = [s for s in FEATURE_SERVICES if s in chosen and not feature_switched_on(s)]
            apps_off = ([s for s in ("business",) if jobs_was_on and not want_jobs] +
                        [s for s in ("desk",) if desk_was_on and not want_desk])
            together = "phone" in going_off      # one question for Remote Access and the apps that go with it
            listed = going_off + (apps_off if together else [])
            if listed and not messagebox.askyesno(
                    "Turn these off?",
                    "Turn these off?\n\n" + "\n".join(next(l for i, l, _m in choices if i == s) for s in listed) +
                    ("\n\nThe HTTP server stops too. Claude Desktop keeps working." if together else "") +
                    "\n\nTheir tools and screens stop after the restart. Nothing you've set up is lost: tick them "
                    "again any time and everything's as you left it.", parent=win):
                return
            if jobs_was_on and not want_jobs and not together and not messagebox.askyesno(
                    "Turn Job Tracker off?",
                    "Turn Job Tracker & Routing off?\n\nClaude's job, invoice and route tools stop after the restart. "
                    "Your jobs are kept — tick it again any time to turn it back on.", parent=win):
                return
            if want_desk != desk_was_on:            # tick / untick = turn Service Desk on / off
                if not want_desk and not together and not messagebox.askyesno(
                        "Turn Service Desk off?",
                        "Turn Service Desk off?\n\nThe Service Desk app, the customer request page and "
                        "Claude's ticket tools stop after the restart. Your tickets are kept — tick it "
                        "again any time to turn it back on.", parent=win):
                    return
                ok, msg = set_desk_switch(want_desk)
                tools_changed = ok
                if not ok:
                    messagebox.showerror("Service Desk", msg, parent=win)
                    chosen = [s for s in chosen if s != "desk"] if want_desk else chosen + ["desk"]
            want_crm = "crm" in chosen
            if want_crm != crm_was_on:              # tick / untick = turn the CRM on / off (2026-12-10)
                if not want_crm and not messagebox.askyesno(
                        "Turn the CRM off?",
                        "Turn the CRM off?\n\nThe CRM app, the Request-a-bid page, the Bid Scout and Claude's crm_ "
                        "tools stop after the restart. Your customers, leads and history are kept — tick it again "
                        "any time to turn it back on.", parent=win):
                    return
                ok, msg = set_crm_switch(want_crm)
                tools_changed = tools_changed or ok
                if not ok:
                    messagebox.showerror("CRM", msg, parent=win)
                    chosen = [s for s in chosen if s != "crm"] if want_crm else chosen + ["crm"]
            want_hr = "hr" in chosen
            if server and want_hr != hr_was_on:
                if not want_hr and not messagebox.askyesno(
                        "Turn the HR apps off?",
                        "Turn the HR apps off?\n\nHR Admin, the HR Portal and the hr_ tools stop after the restart. Employee "
                        "records are kept — tick it again any time to turn them back on.", parent=win):
                    return
                ok, msg = set_hr_switch(want_hr)
                tools_changed = tools_changed or ok
                if not ok:
                    messagebox.showerror("HR apps", msg, parent=win)
                    chosen = [s for s in chosen if s != "hr"] if want_hr else chosen + ["hr"]
            if want_jobs != jobs_was_on:
                ok, msg = set_jobs_switch(want_jobs)
                tools_changed = tools_changed or ok
                if not ok:
                    messagebox.showerror("Job Tracker", msg, parent=win)
                    chosen = [s for s in chosen if s not in JOBS_SERVICES] if want_jobs else chosen + ["business"]
            for s in going_off + going_on:
                ok, msg = set_feature_switch(s, s in going_on)
                tools_changed = tools_changed or ok
                if not ok:
                    messagebox.showerror("Setup", msg, parent=win)
            self.progress.choose(chosen)
            self.progress.set_collapsed(False)              # show what they just chose
            self._picker_closed()
            win.destroy()
            self.render()
            if tools_changed:
                self.offer_tool_restart()

        def cancel():
            self._picker_closed()                           # in and out counts too
            win.destroy()
            self.render()
        ttk.Button(btns, text="Save", command=save).pack(side="right")
        ttk.Button(btns, text="Cancel", command=cancel).pack(side="right", padx=6)
        win.protocol("WM_DELETE_WINDOW", cancel)
        try:
            win.grab_set()
        except Exception:
            pass                                            # another window holds the grab


class IndexFirstFolderFlow:
    """Guided "Index your first folder" (David 2026-09-30):
      1. Check OCR with the app's own _check_ocr_ready(); if it isn't fully
         installed, self-repair with the app's own _install_or_repair_ocr()
         and wait until it reports ready.
      2. Index the AI-Prowler User Guide through the Index Docs tab's own queue
         + ▶ Start (same worker, same single database writer, and the worker
         adds it to the tracked list itself).
      3. "Try it" — a question to ask your AI.
    Everything runs in the background; the window just shows progress."""

    OCR_WAIT_SECONDS = 600
    POLL_MS = 3000

    def __init__(self, panel: "SetupCenterPanel"):
        import tkinter as tk
        from tkinter import ttk
        self.panel, self.app = panel, panel.app
        self.tk, self.ttk = tk, ttk
        self.win = tk.Toplevel(panel.frame)
        self.win.title("Index your first folder")
        self.win.transient(panel.frame.winfo_toplevel())
        self.win.resizable(False, False)
        body = ttk.Frame(self.win, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Index your first folder", font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(body, text=module_by_id("index").why, wraplength=460, justify="left",
                  foreground="#555").pack(anchor="w", pady=(4, 12))
        self.rows = {}
        for key, label in (("ocr", "1. Check OCR (reads text in scanned PDFs and photos)"),
                           ("guide", "2. Index the AI-Prowler User Guide as your first document"),
                           ("try", "3. Try it with your AI")):
            r = ttk.Frame(body)
            r.pack(fill="x", pady=3)
            icon = ttk.Label(r, text="⬜", width=3)
            icon.pack(side="left")
            ttk.Label(r, text=label, font=("Arial", 10)).pack(side="left")
            msg = ttk.Label(body, text="", foreground="#666", wraplength=440, justify="left")
            msg.pack(anchor="w", padx=(30, 0))
            self.rows[key] = (icon, msg)
        self.btns = ttk.Frame(body)
        self.btns.pack(fill="x", pady=(14, 0))
        self.close_btn = ttk.Button(self.btns, text="Close", command=self.win.destroy)
        self.close_btn.pack(side="right")
        self._ocr_deadline = 0.0
        self.win.after(200, self.check_ocr)

    # ── helpers ─────────────────────────────────────────────────────────────
    def _set(self, key, icon, msg=""):
        try:
            i, m = self.rows[key]
            i.config(text=icon)
            m.config(text=msg)
        except self.tk.TclError:
            pass                                       # window was closed

    def _alive(self) -> bool:
        try:
            return bool(self.win.winfo_exists())
        except self.tk.TclError:
            return False

    def _in_thread(self, fn, then):
        """Run fn() in the background; call then(result) on the Tk thread.
        The worker never touches Tk (calling Tk from another thread hangs
        unless the full mainloop is running) — it only fills a slot, and the
        window collects it on its own thread."""
        import threading
        box = {}

        def work():
            try:
                box["r"] = fn()
            except Exception as e:                     # pragma: no cover — defensive
                box["r"] = e

        def collect():
            if not self._alive():
                return
            if "r" in box:
                then(box["r"])
            else:
                self.win.after(50, collect)
        threading.Thread(target=work, daemon=True).start()
        self.win.after(50, collect)

    # ── step 1: OCR check + self-repair ─────────────────────────────────────
    def check_ocr(self):
        if not hasattr(self.app, "_check_ocr_ready"):
            self._set("ocr", "⚠️", "OCR check isn't available in this version — skipping.")
            return self.index_guide()
        self._set("ocr", "🔄", "Checking…")
        self._in_thread(self.app._check_ocr_ready, self._ocr_checked)

    def _ocr_checked(self, info):
        if not self._alive():
            return
        state, msg = ocr_summary(info if isinstance(info, dict) else {})
        if state == "ready":
            self._set("ocr", "✅", msg)
            return self.index_guide()
        if not hasattr(self.app, "_install_or_repair_ocr"):
            self._set("ocr", "⚠️", msg + " — repair isn't available here; continuing.")
            return self.index_guide()
        import time
        self._set("ocr", "🔧", f"{msg}. Repairing now (downloads OCR, about 50 MB) — "
                              "progress shows on the Index Docs tab's output…")
        try:
            self.app._install_or_repair_ocr()          # runs in its own background thread
        except Exception as e:
            self._set("ocr", "⚠️", f"Couldn't start the OCR repair ({e}) — continuing without it.")
            return self.index_guide()
        self._ocr_deadline = time.time() + self.OCR_WAIT_SECONDS
        self.win.after(self.POLL_MS, self._poll_ocr)

    def _poll_ocr(self):
        import time
        if not self._alive():
            return

        def done(info):
            if not self._alive():
                return
            state, msg = ocr_summary(info if isinstance(info, dict) else {})
            if state == "ready":
                self._set("ocr", "✅", "Repaired — " + msg)
                return self.index_guide()
            if time.time() > self._ocr_deadline:
                self._set("ocr", "⚠️", "The OCR repair hasn't finished. Text files still index fine; "
                                       "use Install / Repair OCR on the Index Docs tab to retry.")
                return self.index_guide()
            self.win.after(self.POLL_MS, self._poll_ocr)
        self._in_thread(self.app._check_ocr_ready, done)

    # ── step 2: index the User Guide via Index Docs ─────────────────────────
    def index_guide(self):
        guide = find_user_guide()
        if guide is None:
            self._set("guide", "⚠️", "Couldn't find the User Guide on this PC. Use Index Docs to add "
                                     "any folder instead.")
            return self._offer_more()
        if is_tracked(guide):
            self._set("guide", "✅", f"Already indexed: {guide}")
            self.panel.progress.set_state("index", DONE)
            return self.try_it()
        if not all(hasattr(self.app, a) for a in ("_queue_add_paths", "start_indexing")):
            self._set("guide", "⚠️", "Indexing isn't available here — use the Index Docs tab.")
            return self._offer_more()
        if getattr(self.app, "_index_running", False):
            self._set("guide", "⏳", "Another index is running — waiting for it to finish…")
            return self.win.after(self.POLL_MS, self.index_guide)
        queued_before = list(getattr(self.app, "_index_queue", []) or [])
        self.app._queue_add_paths([str(guide)])
        if queued_before:
            # Don't start the user's own queued folders without asking.
            self._set("guide", "🟡", f"Added {guide.name} to the Index Docs queue (it already had "
                                     "other items) — press ▶ Start there when you're ready.")
            self.panel.open_tab(module_by_id("index"))
            return self._offer_more()
        self._set("guide", "🔄", f"Indexing {guide} … (progress on the Index Docs tab)")
        self.panel.open_tab(BY_ID["index"])
        try:
            self.app.start_indexing()
        except Exception as e:
            self._set("guide", "⚠️", f"Couldn't start indexing ({e}).")
            return self._offer_more()
        self.win.lift()
        self.win.after(self.POLL_MS, lambda: self._poll_index(guide))

    def _poll_index(self, guide):
        if not self._alive():
            return
        if getattr(self.app, "_index_running", False):
            return self.win.after(self.POLL_MS, lambda: self._poll_index(guide))
        if is_tracked(guide):
            self._set("guide", "✅", f"Indexed and tracked: {guide}")
            self.panel.progress.set_state("index", DONE)
            self.panel.render()
            return self.try_it()
        self._set("guide", "⚠️", "Indexing finished but the guide isn't in the tracked list — check "
                                 "the Index Docs output.")
        self._offer_more()

    # ── step 3: try it ──────────────────────────────────────────────────────
    def try_it(self):
        self._set("try", "💬", 'Ask your AI app: "Using AI-Prowler, how do I schedule automatic '
                               'indexing?" — it will answer from the User Guide you just indexed.')
        self._offer_more()

    def _offer_more(self):
        ttk = self.ttk
        for w in self.btns.winfo_children():
            if w is not self.close_btn:
                w.destroy()
        ttk.Button(self.btns, text="📚 Index more folders…",
                   command=lambda: (self.panel.open_tab(BY_ID["index"]), self.win.destroy())
                   ).pack(side="right", padx=6)
        self.close_btn.config(text="Done")
        self.panel.render()


class ConnectAIFlow:
    """"Connect your AI" — Claude · Grok · Muse (David 2026-09-30).
    Opens from the Setup Center's Start button and from the Settings tab's
    "📱 Phone / QR · Copy · Email link…" button. Offers every way to get the
    connector URL: Copy, Email it to me, a QR code for the phone page
    (/connect), and a Connect (auto) button per AI. The Bearer Token is only
    ever copied to THIS desktop's clipboard on request — never put in a URL,
    an email, a QR code or the phone page."""

    # 2026-10-21 (David): the old window led with the phone link and read as if
    # every AI needed it. Now two clearly separate ways, one tab each:
    #   1. Claude Desktop on this PC — FREE Claude account, no subscription,
    #      no phone link; we walk them through account → install → connect.
    #   2. Claude web/phone, Grok, Muse — no desktop app, so they reach
    #      AI-Prowler over the internet: needs the AI-Prowler subscription
    #      ($10/month) → activation code → connector URL; we walk them through
    #      subscribe → paste code → connect each AI.
    TAB_DESKTOP, TAB_ONLINE = 0, 1

    def __init__(self, master, app, panel: "SetupCenterPanel | None" = None, tab: int | None = None):
        import tkinter as tk
        from tkinter import ttk
        self.tk, self.ttk, self.app, self.panel, self.master = tk, ttk, app, panel, master
        self.domain = tunnel_domain()
        self.url = mcp_url(self.domain)
        self.win = tk.Toplevel(master)
        self.win.title("Connect your AI to AI-Prowler")
        self.win.transient(master.winfo_toplevel())
        body = ttk.Frame(self.win, padding=16)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Connect your AI to AI-Prowler", font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(body, text="AI-Prowler is the memory; your AI app is the brain that reads it. "
                  "There are two ways to connect — use either one, or both:",
                  wraplength=600, justify="left", foreground="#555").pack(anchor="w", pady=(2, 8))

        self.tabs = ttk.Notebook(body)
        self.tabs.pack(fill="both", expand=True)
        desk = ttk.Frame(self.tabs, padding=12)
        online = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(desk, text=f" 🖥️ Claude Desktop on this PC — {FREE_TEXT} ")
        self.tabs.add(online, text=f" 📱 Phone / web — Claude, Grok, Muse — {SUBSCRIPTION_PRICE} ")
        self._desktop_tab(desk)
        self._online_tab(online)
        if tab is None:
            tab = self.TAB_ONLINE if (self.url and not claude_desktop_connected()) else self.TAB_DESKTOP
        self.tabs.select(tab)

        btns = ttk.Frame(body)
        btns.pack(fill="x", pady=(12, 0))
        ttk.Button(btns, text="Close", command=self.win.destroy).pack(side="right")
        if panel is not None:
            ttk.Button(btns, text="✓ I've connected my AI", command=self._done).pack(side="right", padx=6)

    # ── tab 1: Claude Desktop (free) ────────────────────────────────────────
    def _desktop_tab(self, f):
        ttk = self.ttk
        ttk.Label(f, text="Claude Desktop runs on this computer and talks to AI-Prowler directly.",
                  font=("Arial", 10, "bold")).pack(anchor="w")
        ttk.Label(f, text="• Works with a FREE Claude account — no AI-Prowler subscription needed.\n"
                          "• No phone link / mobile connection needed — nothing goes over the internet "
                          "to reach AI-Prowler.\n"
                          "• Only on this PC. To use AI-Prowler from your phone or the web, see the "
                          "other tab.",
                  wraplength=600, justify="left").pack(anchor="w", pady=(4, 10))
        self.desk_status = ttk.Label(f, text="", font=("Arial", 10, "bold"))
        self.desk_status.pack(anchor="w", pady=(0, 8))
        steps = [
            ("1. Create a free Claude account (skip if you have one)",
             "🌐 Sign up free at claude.ai", lambda: self._open_url(CLAUDE_SIGNUP_URL)),
            ("2. Install Claude Desktop for Windows and sign in with that account",
             "⬇️ Download Claude Desktop", lambda: self._open_url(CLAUDE_DOWNLOAD_URL)),
            ("3. Connect AI-Prowler to Claude Desktop (AI-Prowler does this for you)",
             "🔌 Connect automatically", self._connect_desktop),
        ]
        for text, btn, cmd in steps:
            r = ttk.Frame(f)
            r.pack(fill="x", pady=3)
            ttk.Label(r, text=text, wraplength=400, justify="left").pack(side="left")
            ttk.Button(r, text=btn, command=cmd).pack(side="right")
        ttk.Label(f, text="4. Restart Claude Desktop, then ask it something like:\n"
                          "     “Search AI-Prowler for my notes on …”",
                  justify="left").pack(anchor="w", pady=(6, 0))
        self._refresh_desktop_status()

    def _refresh_desktop_status(self):
        ok = claude_desktop_connected()
        try:
            self.desk_status.config(
                text="✅ Claude Desktop is connected to AI-Prowler" if ok
                else "⬜ Not connected yet — follow the steps below",
                foreground="#2e7d32" if ok else "#b35900")
        except Exception:
            pass
        return ok

    def _connect_desktop(self):
        from tkinter import messagebox
        fn = getattr(self.app, "_sw_auto_configure_claude_desktop", None)
        if fn is None:
            messagebox.showinfo("Connect Claude Desktop",
                                "Use “Auto-configure Claude Desktop” on the Settings tab "
                                "(MCP Tool Configuration).", parent=self.win)
            self._open_settings()
            return
        fn()
        self._refresh_desktop_status()

    # ── tab 2: phone / web (subscription) ──────────────────────────────────
    def _online_tab(self, f):
        ttk = self.ttk
        ttk.Label(f, text=f"Needs an AI-Prowler subscription ({SUBSCRIPTION_PRICE}).",
                  font=("Arial", 10, "bold")).pack(anchor="w")
        ttk.Label(f, text="Grok and Muse have no desktop app, and Claude's website and phone app can't "
                          "see this PC — they all reach AI-Prowler over the internet, through your own "
                          "secure link (your connector URL). That link comes with the subscription: "
                          "subscribing emails you an activation code, and activating it creates your link.",
                  wraplength=600, justify="left").pack(anchor="w", pady=(4, 10))
        if self.url:
            ttk.Label(f, text="✅ Subscription active — your secure link is ready.",
                      foreground="#2e7d32", font=("Arial", 10, "bold")).pack(anchor="w", pady=(0, 6))
            self._url_block(f)
        else:
            self._subscribe_steps(f)
        for a in AI_APPS:
            self._card(f, a)

    def _subscribe_steps(self, f):
        tk, ttk = self.tk, self.ttk
        box = ttk.LabelFrame(f, text=" Get your secure link — 2 steps ", padding=10)
        box.pack(fill="x", pady=(0, 8))
        r1 = ttk.Frame(box)
        r1.pack(fill="x", pady=2)
        ttk.Label(r1, text=f"1. Subscribe to AI-Prowler Personal ({SUBSCRIPTION_PRICE}) — "
                           "your activation code arrives by email").pack(side="left")
        ttk.Button(r1, text="🛒 Subscribe", command=self._subscribe).pack(side="right")
        r2 = ttk.Frame(box)
        r2.pack(fill="x", pady=(6, 2))
        ttk.Label(r2, text="2. Paste the activation code:").pack(side="left")
        self.code_var = tk.StringVar(master=self.win, value="APRO-")
        ttk.Entry(r2, textvariable=self.code_var, width=30, font=("Courier New", 10)
                  ).pack(side="left", padx=6)
        self.act_btn = ttk.Button(r2, text="⚡ Activate", command=self._activate)
        self.act_btn.pack(side="right")
        self.act_note = ttk.Label(box, text="Already subscribed? Just paste the code from your email.",
                                  foreground="#777", font=("Arial", 8))
        self.act_note.pack(anchor="w", pady=(4, 0))
        ttk.Label(f, text="3. Then connect your AI below (these buttons work once step 2 is done):",
                  font=("Arial", 9, "bold")).pack(anchor="w", pady=(2, 2))

    def _subscribe(self):
        fn = getattr(self.app, "_sw_open_subscribe", None)
        if fn is not None:
            fn("personal")
        else:
            self._open_url(SUBSCRIBE_INFO_URL)

    def _activate(self):
        from tkinter import messagebox
        code = (self.code_var.get() or "").strip()
        fn = getattr(self.app, "_sw_activate_with_code", None)
        if fn is None:
            messagebox.showinfo("Activate", "Paste the code on the Settings tab (Subscription) and "
                                "click ⚡ Configure Mobile Access.", parent=self.win)
            self._open_settings()
            return
        if not code or code.upper() == "APRO-":
            messagebox.showwarning("Activation code", "Paste the activation code from the email you "
                                   "got after subscribing (APRO-XXXXXX-XXXXXX-XXXXXX).", parent=self.win)
            return
        fn(code)                                   # same as Settings → ⚡ Configure Mobile Access
        self.act_note.config(text="⏳ Activating — this can take a minute or two…", foreground="#b35900")
        self._wait_for_link(tries=60)

    def _wait_for_link(self, tries):
        """Poll until activation has written the secure link, then reopen this
        window on the same tab so the connector URL and buttons appear."""
        if tunnel_domain():
            master, app, panel = self.master, self.app, self.panel
            try:
                self.win.destroy()
            except Exception:
                pass
            ConnectAIFlow(master, app, panel, tab=self.TAB_ONLINE)
            return
        if tries <= 0:
            try:
                self.act_note.config(text="Not active yet — check the Settings tab for the activation "
                                          "status, then reopen this window.", foreground="#b71c1c")
            except Exception:
                pass
            return
        try:
            self.win.after(3000, lambda: self._wait_for_link(tries - 1))
        except Exception:
            pass

    def _open_url(self, url):
        import webbrowser
        webbrowser.open(url)

    @classmethod
    def open_from(cls, app):
        """From the Settings tab: attach to the Home panel if it exists (so
        "I've connected it" updates the checklist), else to the main window."""
        panel = getattr(app, "_setup_center", None)
        master = panel.frame if panel is not None else app.root
        return cls(master, app, panel)

    # ── pieces ──────────────────────────────────────────────────────────────
    def _url_block(self, body):
        tk, ttk = self.tk, self.ttk
        box = ttk.LabelFrame(body, text=" Your connector URL — name it “AI-Prowler Local” ", padding=10)
        box.pack(fill="x", pady=(0, 10))
        row = ttk.Frame(box)
        row.pack(fill="x")
        left = ttk.Frame(row)
        left.pack(side="left", fill="x", expand=True)
        ent = ttk.Entry(left, width=52)
        ent.insert(0, self.url)
        ent.configure(state="readonly")
        ent.pack(anchor="w", fill="x")
        b = ttk.Frame(left)
        b.pack(anchor="w", pady=(6, 0))
        ttk.Button(b, text="📋 Copy URL", command=lambda: self._copy(self.url, "URL")).pack(side="left")
        ttk.Button(b, text="📧 Email it to me", command=self._email).pack(side="left", padx=6)
        ttk.Button(b, text="📋 Copy Bearer Token", command=self._copy_token).pack(side="left")
        self.note = ttk.Label(left, text="", foreground="#2e7d32")
        self.note.pack(anchor="w", pady=(4, 0))
        ttk.Label(left, text="The token is the password to your whole AI-Prowler — it's never in the URL, "
                  "the email, the QR code or the phone page.", wraplength=360, justify="left",
                  foreground="#777", font=("Arial", 8)).pack(anchor="w", pady=(4, 0))
        # QR → the /connect phone page
        qr = qr_png(connect_page_url(self.domain), scale=4)
        right = ttk.Frame(row)
        right.pack(side="right", padx=(12, 0))
        if qr:
            import base64
            self._qr_img = tk.PhotoImage(master=right, data=base64.b64encode(qr).decode("ascii"))
            ttk.Label(right, image=self._qr_img).pack()
            ttk.Label(right, text="📱 Scan with your phone\nto connect from there", justify="center",
                      font=("Arial", 8)).pack()
        else:
            ttk.Label(right, text="(QR code needs the\n'segno' package —\nuse Copy or Email)",
                      justify="center", foreground="#777", font=("Arial", 8)).pack()

    def _card(self, body, a):
        ttk = self.ttk
        f = ttk.LabelFrame(body, text=f" {a['icon']} {a['name']} ", padding=8)
        f.pack(fill="x", pady=3)
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Button(row, text=f"📖 Connect {a['name']}  (auto)",
                   command=lambda: open_ai_connector(self.win, a["id"], self.domain)).pack(side="left")
        if a.get("message") and self.url:
            ttk.Button(row, text="📋 Copy message",
                       command=lambda: self._copy(muse_message(self.url), "message")).pack(side="left", padx=6)
        ttk.Label(f, text=a["apps"], wraplength=540, justify="left", foreground="#777",
                  font=("Arial", 8)).pack(anchor="w", pady=(4, 0))

    # ── actions ─────────────────────────────────────────────────────────────
    def _copy(self, text, what):
        try:
            self.win.clipboard_clear()
            self.win.clipboard_append(text)
            self.win.update()
            if hasattr(self, "note"):
                self.note.config(text=f"✅ {what.capitalize()} copied to the clipboard")
        except Exception:
            pass

    def _copy_token(self):
        from tkinter import messagebox
        tok = bearer_token()
        if not tok:
            messagebox.showwarning("No Bearer Token", "No Bearer Token is set yet — set one on the Settings "
                                   "tab (Remote access).", parent=self.win)
            return
        self._copy(tok, "Bearer Token")

    def _email(self):
        import webbrowser
        webbrowser.open(email_link(self.url))
        if hasattr(self, "note"):
            self.note.config(text="📧 Your mail app opened with the link — send it to yourself")

    def _open_settings(self):
        tabs = getattr(self.app, "notebook", None)
        if tabs is not None:
            for t in tabs.tabs():
                if tabs.tab(t, "text").strip() == "⚙️ Settings":
                    tabs.select(t)
        self.win.destroy()

    def _done(self):
        if self.panel is not None:
            self.panel.progress.set_state("connect_ai", DONE)
            self.panel.render()
        self.win.destroy()


class AutoIndexFlow:
    """"Keep your index up to date" — both of AI-Prowler's own ways, both ticked
    by default:
      🐾 File Watchdog — indexes added/changed files within seconds while
         AI-Prowler runs (the Schedule tab's Start Watchdog: app._watchdog_toggle)
      🕑 Nightly catch-up — the Schedule tab's Windows task (app.set_schedule),
         runs even when AI-Prowler is closed (the PC must be on).
    Then re-checks the real state and marks the step done."""

    def __init__(self, panel: "SetupCenterPanel"):
        import tkinter as tk
        from tkinter import ttk
        self.panel, self.app, self.tk, self.ttk = panel, panel.app, tk, ttk
        self.win = tk.Toplevel(panel.frame)
        self.win.title("Keep your index up to date")
        self.win.transient(panel.frame.winfo_toplevel())
        self.win.resizable(False, False)
        body = ttk.Frame(self.win, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Keep your index up to date", font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(body, text="When you add or change files in your indexed folders, AI-Prowler can pick "
                  "them up for you. Most people use both:", wraplength=480, justify="left",
                  foreground="#555").pack(anchor="w", pady=(4, 10))

        self.watch = tk.BooleanVar(master=self.win, value=True)
        ttk.Checkbutton(body, text="🐾 Watch my folders — index changes within seconds while AI-Prowler runs",
                        variable=self.watch).pack(anchor="w")
        self.watch_state = ttk.Label(body, text="", foreground="#666")
        self.watch_state.pack(anchor="w", padx=(24, 0), pady=(0, 8))

        self.nightly = tk.BooleanVar(master=self.win, value=True)
        row = ttk.Frame(body)
        row.pack(anchor="w")
        ttk.Checkbutton(row, text="🕑 Nightly catch-up every day at", variable=self.nightly).pack(side="left")
        self.time = tk.StringVar(master=self.win, value=DEFAULT_NIGHTLY)
        ttk.Entry(row, textvariable=self.time, width=6).pack(side="left", padx=4)
        ttk.Label(row, text="(24-hour, e.g. 02:00)", foreground="#888").pack(side="left")
        ttk.Label(body, text="Runs through Windows even when AI-Prowler is closed — your PC needs to be on "
                  "(not asleep) at that time.", wraplength=460, justify="left", foreground="#666"
                  ).pack(anchor="w", padx=(24, 0))
        self.night_state = ttk.Label(body, text="", foreground="#666")
        self.night_state.pack(anchor="w", padx=(24, 0), pady=(0, 8))

        self.msg = ttk.Label(body, text="", foreground="#b00020", wraplength=460, justify="left")
        self.msg.pack(anchor="w")
        b = ttk.Frame(body)
        b.pack(fill="x", pady=(12, 0))
        ttk.Button(b, text="Close", command=self.win.destroy).pack(side="right")
        ttk.Button(b, text="✅ Turn it on", command=self.apply).pack(side="right", padx=6)
        self.refresh()

    def refresh(self):
        w, n = watchdog_running(), schedule_task_exists()
        self.watch_state.config(text="✅ Watchdog is running" if w else "Not running yet")
        self.night_state.config(text="✅ A nightly schedule is set" if n else "No schedule yet")
        return w, n

    def apply(self):
        self.msg.config(text="")
        if not (self.watch.get() or self.nightly.get()):
            self.msg.config(text="Tick at least one — or close this and use Update Index by hand.")
            return
        t = self.time.get().strip()
        if self.nightly.get() and not valid_hhmm(t):
            self.msg.config(text="Enter the time as HH:MM, e.g. 02:00 or 23:30.")
            return
        if self.watch.get() and not watchdog_running() and hasattr(self.app, "_watchdog_toggle"):
            try:
                self.app._watchdog_toggle()                 # starts the File Watchdog
            except Exception as e:
                self.msg.config(text=f"Couldn't start the Watchdog: {e}")
        if self.nightly.get() and hasattr(self.app, "set_schedule"):
            self.app.set_schedule(t, list(ALL_DAYS))        # shows its own "Schedule set!" message
        self.win.after(2500, self._verify)

    def _verify(self):
        try:
            w, n = self.refresh()
        except self.tk.TclError:
            return
        ok = (w or not self.watch.get()) and (n or not self.nightly.get())
        if w or n:
            self.panel.progress.set_state("auto_index", DONE)
            self.panel.render()
        if not ok:
            self.msg.config(text="Not everything turned on — see the messages above, or set it up on the "
                            "⏰ Schedule tab.")


class _SimpleFlow:
    """Shared window scaffolding for the Phase 3 steps."""

    def __init__(self, panel: "SetupCenterPanel", title: str, module_id: str):
        import tkinter as tk
        from tkinter import ttk
        self.panel, self.app, self.tk, self.ttk = panel, panel.app, tk, ttk
        self.module_id = module_id
        self.win = tk.Toplevel(panel.frame)
        self.win.title(title)
        self.win.transient(panel.frame.winfo_toplevel())
        self.win.resizable(False, False)
        self.body = ttk.Frame(self.win, padding=18)
        self.body.pack(fill="both", expand=True)
        ttk.Label(self.body, text=title, font=("Arial", 12, "bold")).pack(anchor="w")
        ttk.Label(self.body, text=module_by_id(module_id).why, wraplength=500, justify="left",
                  foreground="#555").pack(anchor="w", pady=(4, 10))

    def _footer(self, action_text: str, action):
        ttk = self.ttk
        self.msg = ttk.Label(self.body, text="", wraplength=500, justify="left")
        self.msg.pack(anchor="w", pady=(8, 0))
        b = ttk.Frame(self.body)
        b.pack(fill="x", pady=(10, 0))
        self._footer_bar = b
        ttk.Button(b, text="Close", command=self.win.destroy).pack(side="right")
        ttk.Button(b, text="Open this tab", command=self._go_to_tab).pack(side="right", padx=6)
        if action_text:
            ttk.Button(b, text=action_text, command=action).pack(side="right")

    def _go_to_tab(self):
        """To the section on the page; this window closes, or it would sit on top of it. Check again reopens it."""
        self.panel.open_tab(module_by_id(self.module_id))
        self.win.destroy()

    def _say(self, text: str, ok: bool = True):
        self.msg.config(text=text, foreground="#2e7d32" if ok else "#b00020")

    def _done(self):
        self.panel.progress.set_state(self.module_id, DONE)
        self.panel.render()


class LinksFlow(_SimpleFlow):
    """Scheduled AI analyses from ready-made templates (Links & Analysis)."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Scheduled AI analyses", "links")
        tk, ttk = self.tk, self.ttk
        self._cli_box()                                # what it needs: an Agent API Key (Claude or Grok)
        ttk.Label(self.body, text="Pick the analyses to schedule:", font=("Arial", 10, "bold")
                  ).pack(anchor="w", pady=(10, 2))
        business = "business" in panel.progress.services
        self.templates = [t for t in ANALYSIS_TEMPLATES if t["needs"] is None or business]
        self.vars = {}
        for t in self.templates:
            v = tk.BooleanVar(master=self.body, value=t["id"] == "weekly_docs")
            self.vars[t["id"]] = v
            when = "every Monday" if t["schedule"] == "weekly" else "on the 1st of each month"
            ttk.Checkbutton(self.body, text=f"{t['label']}  ({when})", variable=v).pack(anchor="w", pady=1)
        self.email_on = tk.BooleanVar(master=self.body, value=False)
        e = ttk.Checkbutton(self.body, text="✉️ Also email me the result", variable=self.email_on)
        e.pack(anchor="w", pady=(8, 0))
        if not email_configured():
            e.state(["disabled"])
            ttk.Label(self.body, text="(Set up Email first to use this.)", foreground="#888"
                      ).pack(anchor="w", padx=(24, 0))
        ttk.Label(self.body, text="Results are saved as Learnings your AI can use. Each run is billed to your "
                  "Agent API Key (a few cents) and counts in the agents' monthly budget. Due analyses wait until you run them — or until you switch on the "
                  "Autonomous AI Task Queue on the Links & Analysis tab (it's off unless you turn it on).",
                  wraplength=500, justify="left", foreground="#666").pack(anchor="w", pady=(8, 0))
        self._footer("✅ Add these", self.add)
        ttk.Button(self._footer_bar, text="⏭ Skip for now", command=self._skip).pack(side="left")

    # ── what scheduled analyses need (2026-11-01: an Agent API Key) ────────
    # They run on AI-Prowler's own scheduler on the Agent API Key (the same key
    # the agents use). No Claude CLI, no sign-in token, no paid Claude plan.
    def _cli_box(self):
        tk, ttk = self.tk, self.ttk
        box = ttk.LabelFrame(self.body, text=" 🔑 What this needs ", padding=10)
        box.pack(fill="x")
        ttk.Label(box, text=KEY_NEEDS_TEXT, wraplength=500, justify="left").pack(anchor="w")
        self.cli_lbl = ttk.Label(box, text="Checking…", font=("Arial", 9, "bold"))
        self.cli_lbl.pack(anchor="w", pady=(8, 4))
        row = ttk.Frame(box)
        row.pack(anchor="w", fill="x")
        self.key_provider = tk.StringVar(master=self.body, value="claude")
        for val, lab in (("claude", "Claude"), ("grok", "Grok")):
            ttk.Radiobutton(row, text=lab, variable=self.key_provider, value=val).pack(side="left", padx=(0, 6))
        self.key_var = tk.StringVar(master=self.body)
        ttk.Entry(row, textvariable=self.key_var, show="•", width=38).pack(side="left", padx=(4, 6))
        ttk.Button(row, text="💾 Save key", command=self._save_key).pack(side="left")
        self.cli_fix = ttk.Frame(box)
        self.cli_fix.pack(anchor="w", pady=(6, 0))
        ttk.Button(self.cli_fix, text="🌐 Get a Claude key", command=lambda: _open_web(CLAUDE_CONSOLE_URL)
                   ).pack(side="left", padx=(0, 6))
        ttk.Button(self.cli_fix, text="🌐 Get a Grok key", command=lambda: _open_web(XAI_CONSOLE_URL)
                   ).pack(side="left")
        # 2026-11-04 (David): where to change or remove the key later.
        ttk.Button(self.cli_fix, text="🔑 Change or remove my key →", command=self._go_to_key
                   ).pack(side="left", padx=(6, 0))
        ttk.Label(box, text="Or run them free on an open model on this PC, such as Qwen4: switch it on under your key, on the Small Business tab.",
                  wraplength=500, justify="left", foreground="#666").pack(anchor="w", pady=(6, 0))
        self.cli_ready = None
        self.win.after(150, self._check_cli)

    def _go_to_key(self):
        self.panel.open_tab(AGENT_KEY_TARGET)
        self.win.destroy()

    def _check_cli(self):
        self._show_cli_status(agent_key_status())

    def _show_cli_status(self, st: dict):
        self.cli_ready = bool(st.get("ready"))
        have = [n for n, k in (("Claude", "claude"), ("Grok", "grok"), ("Muse", "muse")) if st.get(k)]
        if st.get("open"):
            self.cli_lbl.config(text="✔ An AI on this PC runs them. No key is needed.", foreground="#2e7d32")
            return
        self.cli_lbl.config(
            text=("✅ Agent API Key saved (" + ", ".join(have) + ")" if have
                  else "❌ No Agent API Key saved yet"),
            foreground="#2e7d32" if have else "#b35900")
        if have and not st.get(st.get("provider", "claude")):
            self.key_provider.set("grok" if st.get("grok") else "claude")

    def _save_key(self):
        """Save the key as an Agent API Key and point the Task Queue at that AI."""
        prov = self.key_provider.get()
        try:
            import desk_gui_agent as dga
            import task_queue_automation as tqa
            ok, msg = dga.save_agent_key("anthropic" if prov == "claude" else "grok", self.key_var.get())
            if ok:
                cfg = tqa.load_config()
                cfg["provider"] = prov
                tqa.save_config(cfg)
                import desk_agent_providers as dap
                dap.set_agent_key_use("anthropic" if prov == "claude" else "grok", True)      # the AI just chosen here
                self.key_var.set("")
        except Exception as e:
            ok, msg = False, str(e)
        self._say(("✅ " if ok else "❌ ") + str(msg)[:200], ok=ok)
        self._check_cli()

    def _skip(self):
        """Skip for now: nothing is added; the step shows ⏭ and can be undone
        on the Home panel."""
        self.panel.progress.set_state(self.module_id, SKIPPED)
        self.panel.render()
        self.win.destroy()

    def add(self):
        import datetime as dt
        chosen = [t for t in self.templates if self.vars[t["id"]].get()]
        if not chosen:
            return self._say("Tick at least one analysis.", ok=False)
        try:
            import custom_tasks_manager as ctm
        except Exception as e:
            return self._say(f"Couldn't load the task manager: {e}", ok=False)
        tasks = ctm.load_custom_tasks()
        have = {t.get("label") for t in tasks}
        added, skipped = [], []
        for t in chosen:
            if t["label"] in have:
                skipped.append(t["label"])
                continue
            try:
                tasks.append(ctm.create_task(**template_task_args(t, dt.date.today(), self.email_on.get())))
                added.append(t["label"])
            except ValueError as e:
                return self._say(f"Couldn't add “{t['label']}”: {e}", ok=False)
        if added and not ctm.save_custom_tasks(tasks):
            return self._say("Couldn't save the tasks — nothing was added.", ok=False)
        # the Links tab's own list refresh (it also polls the tasks file on its own)
        refresh = getattr(self.app, "_refresh_custom_task_list", None)
        if callable(refresh):
            try:
                refresh()
            except Exception:
                pass
        parts = []
        if added:
            parts.append("Added: " + ", ".join(added))
        if skipped:
            parts.append("Already there: " + ", ".join(skipped))
        note = "" if getattr(self, "cli_ready", None) else (
            " ⚠️ They won't run on their own until an Agent API Key is saved "
            "(see “What this needs” above).")
        self._say(". ".join(parts) + ". See them on the Links & Analysis tab." + note, ok=not note)
        self._done()


class LearningsFlow(_SimpleFlow):
    """Record a first learning, from an example or their own words."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Teach AI-Prowler", "learnings")
        tk, ttk = self.tk, self.ttk
        ex = ttk.Frame(self.body)
        ex.pack(anchor="w", pady=(0, 6))
        ttk.Label(ex, text="Start from an example:").pack(side="left", padx=(0, 6))
        for title, content in LEARNING_EXAMPLES:
            ttk.Button(ex, text=title, command=lambda t=title, c=content: self._fill(t, c)
                       ).pack(side="left", padx=2)
        ttk.Label(self.body, text="Title").pack(anchor="w")
        self.title = tk.StringVar(master=self.body)
        ttk.Entry(self.body, textvariable=self.title, width=60).pack(anchor="w", fill="x")
        ttk.Label(self.body, text="What should your AI remember?").pack(anchor="w", pady=(6, 0))
        self.content = tk.Text(self.body, width=60, height=5, wrap="word")
        self.content.pack(anchor="w", fill="x")
        self._footer("✅ Save learning", self.save)

    def _fill(self, t, c):
        self.title.set(t)
        self.content.delete("1.0", "end")
        self.content.insert("1.0", c)

    def save(self):
        t, c = self.title.get().strip(), self.content.get("1.0", "end").strip()
        if not t or not c:
            return self._say("Fill in both the title and what to remember.", ok=False)
        try:
            import self_learning as sl
            sl.record_learning(title=t, content=c, category="general", source="operator",
                               context="Recorded from the Setup Center")
        except Exception as e:
            return self._say(f"Couldn't save it: {e}", ok=False)
        self._say(f"Saved “{t}”. Try it — ask your AI: \"Using AI-Prowler, {t.lower()}?\"")
        self._done()


class EmailFlow(_SimpleFlow):
    """Email: the Settings tab's Email Configuration does the work (type your
    address → server settings fill in → Save → Send Test Email). This explains
    it, links to the app-password pages, and detects when it's configured."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Email", "email")
        ttk = self.ttk
        steps = ("1. Outlook on this PC? Choose Outlook — no password needed.\n"
                 "2. Otherwise type your email address — the server settings fill in for you.\n"
                 "3. Paste an app password (not your normal password — links below).\n"
                 "4. Save, then Send Test Email to yourself.")
        ttk.Label(self.body, text=steps, justify="left").pack(anchor="w")
        links = ttk.Frame(self.body)
        links.pack(anchor="w", pady=(8, 0))
        ttk.Label(links, text="Make an app password:").pack(side="left", padx=(0, 6))
        import webbrowser
        for name, url in APP_PASSWORD_LINKS:
            ttk.Button(links, text=name, command=lambda u=url: webbrowser.open(u)).pack(side="left", padx=2)
        self.state_lbl = ttk.Label(self.body, text="")
        self.state_lbl.pack(anchor="w", pady=(8, 0))
        self._footer("🔄 Check again", self.check)
        self.check()

    def check(self):
        if email_configured():
            self.state_lbl.config(text="✅ Email is set up. (Use Send Test Email on Settings to confirm it "
                                       "reaches you.)", foreground="#2e7d32")
            self._done()
        else:
            self.state_lbl.config(text="Not set up yet — click Open this tab and follow the steps.",
                                  foreground="#666")


class RemoteFlow(_SimpleFlow):
    """Remote Access — four checks, each with its one-click fix:
      1. Secure link: domain set (Settings → activate → ⚡ Configure Mobile Access)
         AND it answers from the internet.
      2. Bearer Token set (the password for phone apps / AI connectors).
      3. Power settings — the shared power_status() checks; fix = the Settings
         tab's own Apply Power Settings Now (Windows asks permission).
      4. Start AI-Prowler with Windows — the installer's AI-Prowler-AutoStart
         task; fix = create it the same way (Windows asks permission).
    Done when the link answers and a token is set (power + autostart are
    strongly recommended, shown, but not required)."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Remote Access", "remote")
        ttk = self.ttk
        self.rows = {}
        for key, label in (("link", "Secure link to your phone (subscription + ⚡ Configure Mobile Access)"),
                           ("token", "Bearer Token — the password for your phone apps and AI connectors"),
                           ("power", "Power settings — the PC stays awake to answer"),
                           ("autostart", "Start AI-Prowler with Windows")):
            r = ttk.Frame(self.body)
            r.pack(fill="x", pady=3)
            icon = ttk.Label(r, text="⬜", width=3)
            icon.pack(side="left")
            ttk.Label(r, text=label).pack(side="left")
            fix = ttk.Frame(r)
            fix.pack(side="right")
            detail = ttk.Label(self.body, text="", foreground="#666", wraplength=520, justify="left")
            detail.pack(anchor="w", padx=(30, 0))
            self.rows[key] = (icon, detail, fix)
        self._footer("🔄 Check again", self.check)
        self.check()

    def _row(self, key, ok, detail, fix_text=None, fix=None):
        icon, lbl, fixf = self.rows[key]
        icon.config(text="✅" if ok else "❌")
        lbl.config(text=detail)
        for w in fixf.winfo_children():
            w.destroy()
        if not ok and fix_text:
            self.ttk.Button(fixf, text=fix_text, command=fix).pack(side="right")

    def check(self):
        d = tunnel_domain()
        self._row("link", False, "Checking…" if d else "")
        self._row("token", bool(bearer_token()),
                  "Set." if bearer_token() else "Not set — set one on the Settings tab (Remote access).",
                  "Open Settings", self._go_to_tab)
        ps = power_status()
        bad = [label for k, label in POWER_CHECKS if not ps[k][0]]
        self._row("power", not bad, "All four are set." if not bad else "Not yet: " + "; ".join(bad) + ".",
                  "⚡ Apply power settings", self.apply_power)
        auto = autostart_task_exists()
        self._row("autostart", auto, "AI-Prowler starts when you sign in to Windows." if auto
                  else "AI-Prowler won't start by itself after a restart.",
                  "Turn on", self.turn_on_autostart)
        if not d:
            self._row("link", False, "Not set up yet: on the Settings tab, activate your subscription "
                      "(Manage Subscription), then click ⚡ Configure Mobile Access.",
                      "Open Settings", self._go_to_tab)
            return self._finish(False)
        import threading
        box = {}
        threading.Thread(target=lambda: box.setdefault("ok", link_reachable(d)), daemon=True).start()

        def collect():
            try:
                if not self.win.winfo_exists():
                    return
            except self.tk.TclError:
                return
            if "ok" not in box:
                return self.win.after(200, collect)
            ok = box["ok"]
            self._row("link", ok, f"https://{d} answers from the internet." if ok else
                      f"https://{d} isn't answering — is AI-Prowler's secure link running? Try "
                      "⚡ Configure Mobile Access again on the Settings tab.",
                      "Open Settings", self._go_to_tab)
            self._finish(ok)
        self.win.after(200, collect)

    def _finish(self, link_ok: bool):
        if link_ok and bearer_token():
            self._say("✅ Remote Access is set up. Next: the Remote app on your phone.")
            self._done()
        else:
            self._say("Fix the ❌ items above, then click Check again.", ok=False)

    def apply_power(self):
        fn = getattr(self.app, "_apply_power_settings", None)
        if not callable(fn):
            return self._say("Use Apply Power Settings Now on the Settings tab.", ok=False)
        fn()                                       # the Settings tab's own script (Windows asks permission)
        self._say("Approve Windows' permission prompt, then click Check again.")
        lights = getattr(self.app, "_refresh_power_lights", None)
        if callable(lights):
            self.win.after(8000, lights)

    def turn_on_autostart(self):
        ok, msg = create_autostart_task()
        self._say(msg, ok=ok)


class RemotePwaFlow(_SimpleFlow):
    """Remote app on your phone: QR for https://<link>/remote/, Copy / Email the
    link, iPhone + Android "add to home screen" steps; turns ✅ when the server
    sees the Remote app used from a phone (remote_app_seen.json)."""

    POLL_MS = 3000

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Remote app on your phone", "remote_pwa")
        tk, ttk = self.tk, self.ttk
        self.url = remote_app_url()
        if not self.url:
            ttk.Label(self.body, text="Set up Remote Access first — the Remote app reaches your PC through "
                      "your secure link.", wraplength=500, justify="left").pack(anchor="w")
            self._footer("", None)
            return
        row = ttk.Frame(self.body)
        row.pack(fill="x")
        left = ttk.Frame(row)
        left.pack(side="left", fill="x", expand=True)
        steps = ("1. Point your phone's camera at the code → tap the link.\n"
                 "2. iPhone: in Safari tap Share → Add to Home Screen. If the link opened in another browser, copy it into Safari first.\n"
                 "    Android: in Chrome tap the Install button on the page (or ⋮ → Install app).\n"
                 "3. Open it from your home screen and sign in with your Bearer Token\n"
                 "    (📋 Copy Bearer Token is on the Connect your AI window / Settings tab).")
        ttk.Label(left, text=steps, justify="left").pack(anchor="w")
        b = ttk.Frame(left)
        b.pack(anchor="w", pady=(8, 0))
        ttk.Button(b, text="📋 Copy link", command=self._copy).pack(side="left")
        ttk.Button(b, text="📧 Email it to me", command=self._email).pack(side="left", padx=6)
        qr = qr_png(self.url, scale=4)
        if qr:
            import base64
            self._qr_img = tk.PhotoImage(master=self.body, data=base64.b64encode(qr).decode("ascii"))
            right = ttk.Frame(row)
            right.pack(side="right", padx=(12, 0))
            ttk.Label(right, image=self._qr_img).pack()
            ttk.Label(right, text="📱 Scan to open\nthe Remote app", justify="center",
                      font=("Arial", 8)).pack()
        self.wait_lbl = ttk.Label(self.body, text="", foreground="#666")
        self.wait_lbl.pack(anchor="w", pady=(10, 0))
        self._footer("", None)
        self._poll()

    def _copy(self):
        self.win.clipboard_clear()
        self.win.clipboard_append(self.url)
        self._say("✅ Link copied.")

    def _email(self):
        import webbrowser
        from urllib.parse import quote
        body = (f"Open this on your phone to install the AI-Prowler Remote app:\n\n{self.url}\n\n"
                "Sign in with your Bearer Token (it is NOT in this email).\n")
        webbrowser.open(f"mailto:?subject={quote('My AI-Prowler Remote app link')}&body={quote(body)}")
        self._say("📧 Your mail app opened with the link — send it to yourself.")

    def _poll(self):
        try:
            if not self.win.winfo_exists():
                return
        except self.tk.TclError:
            return
        if remote_seen_on_phone():
            self.wait_lbl.config(text="✅ Your phone is connected — the Remote app has signed in from it.",
                                 foreground="#2e7d32")
            self._done()
            return
        self.wait_lbl.config(text="⏳ Waiting for your phone to sign in…")
        self.win.after(self.POLL_MS, self._poll)


class JobsFlow(_SimpleFlow):
    """Jobs app: 1. your business (the Settings rows invoices print), 2. customers
    (add one, or import a CSV), 3. the Jobs app on your phone (QR, Copy, Email,
    install steps; ✅ when the server sees it used from a phone). Every write
    goes through AI-Prowler's own tools (update_job_spreadsheet / create_setting
    / create_customer). Done = a business name + at least one customer — or
      "Skip for now" to add them later in the Jobs app's Database tab."""

    POLL_MS = 3000

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Jobs app", "jobs")
        tk, ttk = self.tk, self.ttk

        # 1. business
        biz = ttk.LabelFrame(self.body, text=" 1. Your business — printed on invoices and receipts ", padding=8)
        biz.pack(fill="x")
        cur = read_settings([k for k, _, _ in BUSINESS_FIELDS])
        self.biz_vars = {}
        for i, (key, label, req) in enumerate(BUSINESS_FIELDS):
            ttk.Label(biz, text=label + (" *" if req else "")).grid(row=i, column=0, sticky="w", pady=1)
            v = tk.StringVar(master=self.body,
                             value=tax_to_show(cur[key]) if key == "Tax Rate" and cur[key] else cur[key])
            self.biz_vars[key] = v
            ttk.Entry(biz, textvariable=v, width=44).grid(row=i, column=1, sticky="w", padx=6, pady=1)
        self.biz_orig = {k: v.get() for k, v in self.biz_vars.items()}
        brow = ttk.Frame(biz)
        brow.grid(row=len(BUSINESS_FIELDS), column=1, sticky="w", padx=6, pady=(6, 0))
        ttk.Button(brow, text="💾 Save business details", command=self.save_business).pack(side="left")
        ttk.Button(brow, text="Skip this step", command=self.skip_business).pack(side="left", padx=(8, 0))
        self.biz_note = ttk.Label(biz, text="", foreground="#666", wraplength=400, justify="left")
        self.biz_note.grid(row=len(BUSINESS_FIELDS) + 1, column=0, columnspan=2, sticky="w", padx=6, pady=(2, 0))

        # 2. customers
        cust = ttk.LabelFrame(self.body, text=" 2. Customers ", padding=8)
        cust.pack(fill="x", pady=(8, 0))
        self.count_lbl = ttk.Label(cust, text="")
        self.count_lbl.grid(row=0, column=0, columnspan=4, sticky="w")
        self.cust_vars = {}
        fields = [("Company Name", "Company (or leave blank)"), ("First Name", "First name"),
                  ("Last Name", "Last name"), ("Phone", "Phone"), ("Email", "Email"),
                  ("Street Address", "Street"), ("City", "City"), ("State", "State"), ("ZIP", "ZIP")]
        for i, (key, label) in enumerate(fields):
            r, c = 1 + i // 3, (i % 3) * 2
            ttk.Label(cust, text=label).grid(row=r, column=c, sticky="w", padx=(0 if c == 0 else 8, 2))
            v = tk.StringVar(master=self.body)
            self.cust_vars[key] = v
            ttk.Entry(cust, textvariable=v, width=16).grid(row=r, column=c + 1, sticky="w")
        bb = ttk.Frame(cust)
        bb.grid(row=5, column=0, columnspan=6, sticky="w", pady=(6, 0))
        ttk.Button(bb, text="➕ Add customer", command=self.add_one).pack(side="left")
        ttk.Button(bb, text="📄 Import from CSV…", command=self.import_csv).pack(side="left", padx=6)
        ttk.Button(bb, text="Skip", command=self.skip_customers).pack(side="left", padx=6)
        ttk.Label(bb, text="(columns like Name, Company, Phone, Email, Address, City, State, ZIP)",
                  foreground="#888", font=("Arial", 8)).pack(side="left")
        ttk.Label(cust, text="💡 Have QuickBooks? Connect the QuickBooks Online connector in Claude.ai, "
                  "then just ask Claude, Muse, or Grok to import your customers, invoices, or payments.",
                  ).grid(row=7, column=0, columnspan=6, sticky="w", pady=(2, 0))
        self.cust_note = ttk.Label(cust, text="", foreground="#666", wraplength=460, justify="left")
        self.cust_note.grid(row=6, column=0, columnspan=6, sticky="w", pady=(2, 0))

        # 3. the app on your phone
        app = ttk.LabelFrame(self.body, text=" 3. The Jobs app on your phone ", padding=8)
        app.pack(fill="x", pady=(8, 0))
        self.url = jobs_app_url()
        if self.url:
            row = ttk.Frame(app)
            row.pack(fill="x")
            left = ttk.Frame(row)
            left.pack(side="left", fill="x", expand=True)
            ttk.Label(left, text="Scan the code with your phone (or a crew member's), then:\n" +
                      PHONE_INSTALL_STEPS + f"\nSign in with {sign_in_words()}.", justify="left").pack(anchor="w")
            b = ttk.Frame(left)
            b.pack(anchor="w", pady=(6, 0))
            ttk.Button(b, text="📋 Copy link", command=self._copy).pack(side="left")
            ttk.Button(b, text="📧 Email it", command=self._email).pack(side="left", padx=6)
            qr = qr_png(self.url, scale=3)
            if qr:
                import base64
                self._qr_img = tk.PhotoImage(master=row, data=base64.b64encode(qr).decode("ascii"))
                ttk.Label(row, image=self._qr_img).pack(side="right", padx=(10, 0))
            self.phone_lbl = ttk.Label(app, text="", foreground="#666")
            self.phone_lbl.pack(anchor="w", pady=(6, 0))
        else:
            self.phone_lbl = None
            ttk.Label(app, text=no_link_words("the Jobs app"), wraplength=480).pack(anchor="w")
        self._footer("", None)
        self._refresh()
        if self.phone_lbl is not None:
            self._poll()

    # ── actions ─────────────────────────────────────────────────────────────
    def _refresh(self):
        n = customer_count()
        self.count_lbl.config(text=f"You have {n} customer{'s' if n != 1 else ''}." if n else
                              "No customers yet — add your first one, or import a list.")
        skips = _jobs_skips()
        # a skip clears itself as soon as the real data shows up
        if skips["business"] and read_settings(["Business Name"])["Business Name"]:
            _set_job_skip("business", False)
            skips["business"] = False
        if skips["customers"] and n > 0:
            _set_job_skip("customers", False)
            skips["customers"] = False
        self.biz_note.config(
            text="Skipped — add your business info anytime in the Jobs app → Database tab."
            if skips["business"] else "")
        self.cust_note.config(
            text="Skipped — add customers anytime in the Jobs app → Database tab."
            if skips["customers"] else "")
        if detect_jobs():
            self._done()

    def save_business(self):
        if not self.biz_vars["Business Name"].get().strip():
            return self._say("Enter your business name.", ok=False)
        try:
            tax = tax_to_store(self.biz_vars["Tax Rate"].get())
        except ValueError:
            return self._say("Enter the tax rate as a percent, e.g. 7 or 6.5.", ok=False)
        errors, saved = [], 0
        for key, v in self.biz_vars.items():
            val = tax if key == "Tax Rate" else v.get().strip()
            if v.get() == self.biz_orig.get(key) or (not val and not self.biz_orig.get(key)):
                continue
            try:
                res = save_setting(key, val)
            except Exception as e:
                res = f"❌ {e}"
            if res.lstrip().startswith("❌"):
                errors.append(f"{key}: {res.strip()[:120]}")
            else:
                saved += 1
                self.biz_orig[key] = v.get()
        if errors:
            return self._say("Not saved — " + "; ".join(errors), ok=False)
        self._say(f"✅ Saved {saved} business detail{'s' if saved != 1 else ''}." if saved
                  else "Nothing changed.")
        self._refresh()

    def add_one(self):
        f = {k: v.get().strip() for k, v in self.cust_vars.items() if v.get().strip()}
        if not (f.get("Company Name") or f.get("First Name") or f.get("Last Name")):
            return self._say("Enter a company or a name for the customer.", ok=False)
        f["Status Active/Inactive"] = "Active"
        try:
            res = add_customer(f)
        except Exception as e:
            res = f"❌ {e}"
        if res.lstrip().startswith("❌"):
            return self._say(res.strip()[:200], ok=False)
        for v in self.cust_vars.values():
            v.set("")
        self._say("✅ " + res.strip().splitlines()[0][:160])
        self._refresh()

    def import_csv(self):
        from tkinter import filedialog, messagebox
        path = filedialog.askopenfilename(parent=self.win, title="Choose a customer list (CSV)",
                                          filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
        if not path:
            return
        try:
            rows, skipped = parse_customers_csv(Path(path).read_text(encoding="utf-8-sig", errors="replace"))
        except Exception as e:
            return self._say(f"Couldn't read that file: {e}", ok=False)
        if not rows:
            return self._say("No customers found — the file needs a Name or Company column.", ok=False)
        if not messagebox.askyesno("Import customers",
                                   f"Import {len(rows)} customer{'s' if len(rows) != 1 else ''}"
                                   + (f" ({skipped} row{'s' if skipped != 1 else ''} without a name skipped)"
                                      if skipped else "") + "?", parent=self.win):
            return
        ok, bad = 0, []
        for r in rows:
            try:
                res = add_customer(r)
            except Exception as e:
                res = f"❌ {e}"
            if res.lstrip().startswith("❌"):
                bad.append(r.get("Company Name") or f"{r.get('First Name', '')} {r.get('Last Name', '')}".strip())
            else:
                ok += 1
        self._say(f"✅ Imported {ok}." + (f" Couldn't add: {', '.join(bad[:5])}"
                                         + ("…" if len(bad) > 5 else "") if bad else ""), ok=not bad)
        self._refresh()

    def _copy(self):
        self.win.clipboard_clear()
        self.win.clipboard_append(self.url)
        self._say("✅ Link copied.")

    def _email(self):
        import webbrowser
        from urllib.parse import quote
        body = (f"Open this on your phone to install the AI-Prowler Jobs app:\n\n{self.url}\n\n"
                f"Sign in with {sign_in_words() if on_server() else 'the Bearer Token'} (it is NOT in this email).\n")
        webbrowser.open(f"mailto:?subject={quote('AI-Prowler Jobs app link')}&body={quote(body)}")
        self._say("📧 Your mail app opened with the link.")

    def skip_business(self):
        """Section 1 skipped — business info can be added later in the Jobs app."""
        _set_job_skip("business", True)
        self._refresh()

    def skip_customers(self):
        """Section 2 skipped — customers can be added later in the Jobs app."""
        _set_job_skip("customers", True)
        self._refresh()

    def _poll(self):
        try:
            if not self.win.winfo_exists():
                return
        except self.tk.TclError:
            return
        if jobs_seen_on_phone():
            self.phone_lbl.config(text="✅ The Jobs app has been opened on a phone.", foreground="#2e7d32")
            return
        self.phone_lbl.config(text="⏳ Waiting for the Jobs app to be opened on a phone…")
        self.win.after(self.POLL_MS, self._poll)


class PaymentsFlow(_SimpleFlow):
    """Payment links — guide + check + $1 test link. The Small Business tab's
    Payment Links section owns the settings; this never writes them."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Payment links", "payments")
        ttk = self.ttk
        ttk.Label(self.body, justify="left", wraplength=520, text=(
            "Pick one (or both):\n"
            "• Stripe — paste your Secret Key (sk_live_…) and AI-Prowler makes a checkout link for each "
            "invoice's exact amount. Or paste a fixed Stripe payment link instead.\n"
            "• Square — paste your Access Token AND Location ID for exact-amount links, or a fixed "
            "Square payment link.\n"
            "Enter them on the Small Business tab → Payment Links, then Save.")).pack(anchor="w")
        links = ttk.Frame(self.body)
        links.pack(anchor="w", pady=(6, 0))
        ttk.Label(links, text="Get your keys:").pack(side="left", padx=(0, 6))
        import webbrowser
        for name, url in PAYMENT_KEY_PAGES:
            ttk.Button(links, text=name, command=lambda u=url: webbrowser.open(u)).pack(side="left", padx=2)
        self.state = ttk.Label(self.body, text="", justify="left")
        self.state.pack(anchor="w", pady=(10, 0))
        self.test_row = ttk.Frame(self.body)
        self.test_row.pack(anchor="w", pady=(6, 0))
        self._footer("🔄 Check again", self.check)
        self.check()

    def check(self):
        s = payment_status()
        label = {"automatic": "✅ exact-amount links", "fixed link": "✅ fixed payment link",
                 "incomplete": "❌ needs both the Access Token and the Location ID", "": "— not set"}
        self.state.config(text=(f"Stripe: {label[s['stripe']]}\n"
                                f"Square: {label[s['square']]}\n"
                                f"Pay Now button in emailed invoices: {'on' if s['email_on'] else 'off'}\n"
                                f"Payment link in texted invoices: {'on' if s['sms_on'] else 'off'}"
                                + ("" if s['sms_on'] else " (leave off until your texting registration "
                                   "allows links)")))
        for w in self.test_row.winfo_children():
            w.destroy()
        for prov in ("stripe", "square"):
            if s[prov] == "automatic":
                self.ttk.Button(self.test_row, text=f"🧪 Make a $1 {prov.capitalize()} test link",
                                command=lambda p=prov: self.test(p)).pack(side="left", padx=(0, 6))
        if detect_payments():
            self._say("✅ Payment links are set up." + (" Try a $1 test link — nothing is charged unless "
                                                        "you pay it." if "automatic" in (s["stripe"], s["square"])
                                                        else ""))
            self._done()
        else:
            self._say("Not set up yet — click Open this tab, fill in Payment Links, Save, then Check again.",
                      ok=False)

    def test(self, provider: str):
        """Make the $1 link in the background (Stripe/Square can take up to
        15 s) — the worker never touches Tk; the window collects the result."""
        import threading
        import webbrowser
        self._say(f"Making a $1 {provider.capitalize()} test link…")
        box = {}

        def work():
            try:
                box["url"] = make_test_payment_link(provider)
            except Exception as e:
                box["url"], box["err"] = "", str(e)

        def collect():
            try:
                if not self.win.winfo_exists():
                    return
            except self.tk.TclError:
                return
            if "url" not in box:
                return self.win.after(200, collect)
            if box["url"]:
                webbrowser.open(box["url"])
                self._say(f"✅ {provider.capitalize()} made a $1 checkout link and it opened in your browser. "
                          "Nothing is charged unless you pay it.")
            else:
                err = box.get("err", "")
                self._say(f"❌ {provider.capitalize()} didn't make a link — check the key on the Small Business "
                          "tab" + (f" ({err})" if err else "") + ".", ok=False)
        threading.Thread(target=work, daemon=True).start()
        self.win.after(200, collect)


class RoutesFlow(_SimpleFlow):
    """Crew routes: 1. where the day starts/ends (Route Origin Mode + Start/End
    address — job-database Settings, saved with AI-Prowler's own tools; the
    home address belongs to the Settings tab, which this opens), 2. email the
    route on build, 3. AI routing with any AI chat (📋 Copy AI Route /
    🗓️ Plan Week) + the Plan Week distance. Done = the address the chosen mode
    needs is set. (2026-10-22: no Claude Code / Claude token step any more.)"""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Crew routes", "routes")
        tk, ttk = self.tk, self.ttk
        s = route_settings()

        # 1. start / end
        box = ttk.LabelFrame(self.body, text=" 1. Where each day's route starts and ends ", padding=8)
        box.pack(fill="x")
        self.mode = tk.StringVar(master=self.body,
                                 value=s["Route Origin Mode"] if s["Route Origin Mode"] in ROUTE_MODES
                                 else "Jobs Only")
        ttk.Radiobutton(box, text="Jobs Only — each crew's jobs in order; mileage counts from each person's home address"
                        if on_server() else "Jobs Only — the route is my jobs in order; mileage counts from my home "
                        "address", variable=self.mode, value="Jobs Only", command=self._mode_changed
                        ).pack(anchor="w")
        ttk.Radiobutton(box, text="Company Location — start and end every route at a shop / yard address",
                        variable=self.mode, value="Company Location", command=self._mode_changed).pack(anchor="w")
        self.addr = ttk.Frame(box)
        self.addr.pack(fill="x", padx=(20, 0), pady=(4, 0))
        self.addr_vars = {}
        for i, (key, label, width) in enumerate((("Start/End Street Address", "Street", 30),
                                                 ("Start/End City", "City", 16),
                                                 ("Start/End State", "State", 5),
                                                 ("Start/End ZIP", "ZIP", 8))):
            ttk.Label(self.addr, text=label).grid(row=0, column=i * 2, sticky="w", padx=(0 if i == 0 else 6, 2))
            v = tk.StringVar(master=self.body, value=s[key])
            self.addr_vars[key] = v
            ttk.Entry(self.addr, textvariable=v, width=width).grid(row=0, column=i * 2 + 1, sticky="w")
        self.home_row = ttk.Frame(box)
        self.home_row.pack(fill="x", padx=(20, 0), pady=(4, 0))
        self.origin_lbl = ttk.Label(box, text="", wraplength=520, justify="left")
        self.origin_lbl.pack(anchor="w", pady=(6, 0))

        # 2. email on build
        em = ttk.LabelFrame(self.body, text=" 2. Route email ", padding=8)
        em.pack(fill="x", pady=(8, 0))
        self.email_on = tk.BooleanVar(master=self.body,
                                      value=s["Email Route On Build"].lower() == "enabled")
        ttk.Checkbutton(em, text="Email me the route (stops, times, tap-to-navigate link) every time one is "
                        "built", variable=self.email_on).pack(anchor="w")
        ttk.Label(em, text="Either way, 📧 Email Approved Route Now (Jobs app → Route) sends it on request.",
                  foreground="#666").pack(anchor="w")

        # 3. AI routing — any AI chat (2026-10-22)
        ai = ttk.LabelFrame(self.body, text=" 3. AI routing (optional) — with any AI chat ", padding=8)
        ai.pack(fill="x", pady=(8, 0))
        ttk.Label(ai, wraplength=520, justify="left", foreground="#555", text=(
            "Route Today is free and instant — it orders your jobs by drive time. For a smarter plan, "
            "the Jobs app's Route tab has 📋 Copy AI Route for Any AI (one day: fixed appointment times, "
            "gaps filled sensibly) and 🗓️ Plan Week with Any AI (suggests moving soft jobs so nearby jobs "
            "share a day — you approve every move). Paste the prompt into Claude, Muse, Grok or any AI "
            "chat that has AI-Prowler connected. Nothing to install here.")).pack(anchor="w")
        row = ttk.Frame(ai)
        row.pack(anchor="w", pady=(6, 0))
        ttk.Label(row, text="Plan Week: jobs count as near each other within").pack(side="left")
        self.week_miles = tk.StringVar(master=self.body, value=s[WEEK_PLAN_KEY])
        ttk.Entry(row, textvariable=self.week_miles, width=6).pack(side="left", padx=4)
        ttk.Label(row, text="miles (default 5)").pack(side="left")

        self._footer("💾 Save", self.save)
        self._mode_changed()

    # ── pieces ──────────────────────────────────────────────────────────────
    def _mode_changed(self):
        company = self.mode.get() == "Company Location"
        for w in self.addr.winfo_children():
            try:
                w.configure(state="normal" if company else "disabled")
            except self.tk.TclError:
                pass
        for w in self.home_row.winfo_children():
            w.destroy()
        if not company and on_server():
            self.ttk.Button(self.home_row, text="Open the 👥 Admin tab",
                            command=lambda: self.panel.open_tab(SERVER_BY_ID["users"])).pack(side="left")
        elif not company:
            home = home_address()
            self.ttk.Label(self.home_row, text=f"Home address: {home}" if home else
                           "Home address: not set yet").pack(side="left")
            self.ttk.Button(self.home_row, text="Set it on the Settings tab" if not home else "Change it",
                            command=self._open_settings).pack(side="left", padx=8)
        self._show_origin()

    def _show_origin(self):
        s = route_settings()
        s["Route Origin Mode"] = self.mode.get()
        for k, v in self.addr_vars.items():
            s[k] = v.get().strip()
        ok, msg = route_origin_ok(s)
        self.origin_lbl.config(text=("✅ " if ok else "❌ ") + msg, foreground="#2e7d32" if ok else "#b00020")
        return ok

    def _open_settings(self):
        nb = getattr(self.app, "notebook", None)
        if nb is not None:
            for t in nb.tabs():
                if nb.tab(t, "text").strip() == "⚙️ Settings":
                    nb.select(t)

    # ── save ────────────────────────────────────────────────────────────────
    def save(self):
        cur = route_settings()
        miles_ok, miles = week_plan_miles_ok(self.week_miles.get())
        if not miles_ok:
            return self._say("Not saved — " + miles, ok=False)
        want = {"Route Origin Mode": self.mode.get(),
                "Email Route On Build": "Enabled" if self.email_on.get() else "Disabled",
                WEEK_PLAN_KEY: miles}
        if self.mode.get() == "Company Location":
            want.update({k: v.get().strip() for k, v in self.addr_vars.items()})
        errors, saved = [], 0
        for k, v in want.items():
            if cur.get(k, "") == v:
                continue
            try:
                res = save_setting(k, v)
            except Exception as e:
                res = f"❌ {e}"
            if res.lstrip().startswith("❌"):
                errors.append(f"{k}: {res.strip()[:100]}")
            else:
                saved += 1
        if errors:
            return self._say("Not saved — " + "; ".join(errors), ok=False)
        ok = self._show_origin()
        self._say((f"✅ Saved {saved} setting{'s' if saved != 1 else ''}." if saved else "Nothing changed.")
                  + ("" if ok else " Still needed: see ❌ above."), ok=ok)
        if ok:
            self._done()


class DeskFlow(_SimpleFlow):
    """Service Desk (2026-10-28): 1. the on/off switch (same one as Settings →
    MCP Tool Configuration), 2. the Service Desk app on your phone (QR, Copy,
    Email, install steps), 3. the customer request page link. ✅ once it's on."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Service Desk (tickets)", "desk")
        tk, ttk = self.tk, self.ttk
        # 1. on / off
        box = ttk.LabelFrame(self.body, text=" 1. Turn it on ", padding=8)
        box.pack(fill="x")
        self.state_lbl = ttk.Label(box, text="", wraplength=500, justify="left")
        self.state_lbl.pack(anchor="w")
        self.on_btn = ttk.Button(box, text="✅ Turn Service Desk on", command=self._turn_on)
        self.on_btn.pack(anchor="w", pady=(6, 0))
        # 2. the app on your phone
        self.app_url, self.req_url = desk_app_url(), desk_request_url()
        box2 = ttk.LabelFrame(self.body, text=" 2. The Service Desk app on your phone ", padding=8)
        box2.pack(fill="x", pady=(8, 0))
        if not self.app_url:
            ttk.Label(box2, text=no_link_words("the Service Desk app"), wraplength=500, justify="left").pack(anchor="w")
        else:
            row = ttk.Frame(box2)
            row.pack(fill="x")
            left = ttk.Frame(row)
            left.pack(side="left", fill="x", expand=True)
            ttk.Label(left, justify="left", wraplength=360, text=(
                "1. Point your phone's camera at the code → tap the link.\n"
                f"2. {PHONE_INSTALL_STEPS}\n"
                "3. Open it from your home screen and sign in — your Bearer Token on a personal "
                "install, your AI-Prowler name and token on a server.")).pack(anchor="w")
            b = ttk.Frame(left)
            b.pack(anchor="w", pady=(8, 0))
            ttk.Button(b, text="📋 Copy link", command=lambda: self._copy(self.app_url)).pack(side="left")
            ttk.Button(b, text="📧 Email it to me", command=self._email).pack(side="left", padx=6)
            qr = qr_png(self.app_url, scale=4)
            if qr:
                import base64
                self._qr_img = tk.PhotoImage(master=self.body, data=base64.b64encode(qr).decode("ascii"))
                right = ttk.Frame(row)
                right.pack(side="right", padx=(12, 0))
                ttk.Label(right, image=self._qr_img).pack()
                ttk.Label(right, text="📱 Scan to open\nService Desk", justify="center",
                          font=("Arial", 8)).pack()
            # 3. customer request page
            box3 = ttk.LabelFrame(self.body, text=" 3. Your customers' request page ", padding=8)
            box3.pack(fill="x", pady=(8, 0))
            ttk.Label(box3, wraplength=500, justify="left", text=(
                "Customers request service here — no app or sign-in. Put the link on your website, "
                f"invoices or texts:\n{self.req_url}")).pack(anchor="w")
            ttk.Button(box3, text="📋 Copy request-page link",
                       command=lambda: self._copy(self.req_url)).pack(anchor="w", pady=(6, 0))
        self._footer("", None)
        self._tools_changed = False
        self.win.bind("<Destroy>", self._on_closed)
        self._show_state()

    def _on_closed(self, e):
        if e.widget is self.win and self._tools_changed:
            self._tools_changed = False
            self.panel.frame.after_idle(self.panel.offer_tool_restart)

    def _show_state(self):
        on = desk_switched_on()
        mode = "server" if desk_mode() == "server" else "personal"
        self.state_lbl.config(
            text=(f"✅ Service Desk is ON for this {mode} AI-Prowler." if on else
                  f"Service Desk is OFF for this {mode} AI-Prowler. Turning it on also switches on "
                  "Claude's ticket tools (Settings → MCP Tool Configuration → \"Service Desk (tickets)\")."),
            foreground="#2e7d32" if on else "#333")
        if on:
            self.on_btn.pack_forget()
            self._done()

    def _turn_on(self):
        ok, msg = set_desk_switch(True)
        self._tools_changed = self._tools_changed or ok
        self._say(("✅ " if ok else "❌ ") + msg, ok=ok)
        self._show_state()

    def _copy(self, url: str):
        self.win.clipboard_clear()
        self.win.clipboard_append(url)
        self._say("✅ Link copied.")

    def _email(self):
        import webbrowser
        from urllib.parse import quote
        body = (f"Open this on your phone to install the AI-Prowler Service Desk app:\n\n{self.app_url}\n\n"
                "Sign in with your AI-Prowler token (it is NOT in this email).\n\n"
                f"Customers request service here (no sign-in):\n{self.req_url}\n")
        webbrowser.open(f"mailto:?subject={quote('My AI-Prowler Service Desk app')}&body={quote(body)}")
        self._say("📧 Your mail app opened with the link — send it to yourself.")


class CrmFlow(DeskFlow):
    """The CRM (2026-12-10, David): 1. the on/off switch (same one as Settings → MCP Tool Configuration
    "CRM (customers, sales, marketing)"), 2. the CRM app on your phone (QR, Copy, Email), 3. the public
    Request-a-bid page link. ✅ once it's on."""

    def __init__(self, panel: "SetupCenterPanel"):
        _SimpleFlow.__init__(self, panel, "CRM (customers, sales, marketing)", "crm")
        tk, ttk = self.tk, self.ttk
        box = ttk.LabelFrame(self.body, text=" 1. Turn it on ", padding=8)
        box.pack(fill="x")
        self.state_lbl = ttk.Label(box, text="", wraplength=500, justify="left")
        self.state_lbl.pack(anchor="w")
        self.on_btn = ttk.Button(box, text="✅ Turn the CRM on", command=self._turn_on)
        self.on_btn.pack(anchor="w", pady=(6, 0))
        self.app_url = crm_app_url()
        self.req_url = (self.app_url.rstrip("/") + "/request") if self.app_url else ""
        box2 = ttk.LabelFrame(self.body, text=" 2. The CRM app on your phone ", padding=8)
        box2.pack(fill="x", pady=(8, 0))
        if not self.app_url:
            ttk.Label(box2, text=no_link_words("the CRM app") if on_server() else
                      "The CRM app reaches your PC through Remote Access — set that up to use it on your "
                      "phone. Claude, Muse or Grok can use the CRM without it.", wraplength=500,
                      justify="left").pack(anchor="w")
        else:
            row = ttk.Frame(box2)
            row.pack(fill="x")
            left = ttk.Frame(row)
            left.pack(side="left", fill="x", expand=True)
            ttk.Label(left, justify="left", wraplength=360, text=(
                "1. Point your phone's camera at the code → tap the link.\n"
                f"2. {PHONE_INSTALL_STEPS}\n"
                "3. Open it from your home screen and sign in — your Bearer Token on a personal "
                "install, your AI-Prowler name and token on a server.")).pack(anchor="w")
            b = ttk.Frame(left)
            b.pack(anchor="w", pady=(8, 0))
            ttk.Button(b, text="📋 Copy link", command=lambda: self._copy(self.app_url)).pack(side="left")
            ttk.Button(b, text="📧 Email it to me", command=self._email).pack(side="left", padx=6)
            qr = qr_png(self.app_url, scale=4)
            if qr:
                import base64
                self._qr_img = tk.PhotoImage(master=self.body, data=base64.b64encode(qr).decode("ascii"))
                right = ttk.Frame(row)
                right.pack(side="right", padx=(12, 0))
                ttk.Label(right, image=self._qr_img).pack()
                ttk.Label(right, text="📱 Scan to open\nthe CRM", justify="center", font=("Arial", 8)).pack()
            box3 = ttk.LabelFrame(self.body, text=" 3. Your Request-a-bid page ", padding=8)
            box3.pack(fill="x", pady=(8, 0))
            ttk.Label(box3, wraplength=500, justify="left", text=(
                "Customers ask you for a bid here — no app or sign-in — and each request becomes a lead. Turn it on "
                f"in the CRM app's Lead sources tab, then share the link:\n{self.req_url}")).pack(anchor="w")
            ttk.Button(box3, text="📋 Copy Request-a-bid link",
                       command=lambda: self._copy(self.req_url)).pack(anchor="w", pady=(6, 0))
        self._footer("", None)
        self._tools_changed = False
        self.win.bind("<Destroy>", self._on_closed)
        self._show_state()

    def _show_state(self):
        on = crm_switched_on()
        mode = "server" if desk_mode() == "server" else "personal"
        self.state_lbl.config(
            text=(f"✅ The CRM is ON for this {mode} AI-Prowler." if on else
                  f"The CRM is OFF for this {mode} AI-Prowler. Turning it on also switches on Claude's crm_ tools "
                  "(Settings → MCP Tool Configuration → \"CRM (customers, sales, marketing)\")."),
            foreground="#2e7d32" if on else "#333")
        if on:
            self.on_btn.pack_forget()
            self._done()

    def _turn_on(self):
        ok, msg = set_crm_switch(True)
        self._tools_changed = self._tools_changed or ok
        self._say(("✅ " if ok else "❌ ") + msg, ok=ok)
        self._show_state()

    def _email(self):
        import webbrowser
        from urllib.parse import quote
        body = (f"Open this on your phone to install the AI-Prowler CRM app:\n\n{self.app_url}\n\n"
                "Sign in with your AI-Prowler token (it is NOT in this email).\n\n"
                f"My Request-a-bid page (no sign-in):\n{self.req_url}\n")
        webbrowser.open(f"mailto:?subject={quote('My AI-Prowler CRM app')}&body={quote(body)}")
        self._say("📧 Your mail app opened with the link — send it to yourself.")


def bearer_token() -> str:
    """The personal Bearer Token (config.json remote_token) — for the desktop's
    own 'Copy Bearer Token' button only."""
    try:
        return str(json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig")).get("remote_token", "")).strip()
    except (OSError, ValueError):
        return ""


# Modules with a guided step-by-step window (the rest open their tab until
# their phase is built). Filled in as each phase lands.
GUIDED: dict = {"index": IndexFirstFolderFlow,
                "connect_ai": lambda panel: ConnectAIFlow(panel.frame, panel.app, panel),
                "auto_index": AutoIndexFlow,
                "links": LinksFlow,
                "learnings": LearningsFlow,
                "email": EmailFlow,
                "remote": RemoteFlow,
                "remote_pwa": RemotePwaFlow,
                "jobs": JobsFlow,
                "payments": PaymentsFlow,
                "routes": RoutesFlow,
                "desk": DeskFlow,
                "crm": CrmFlow,
                "estimator": lambda panel: __import__("estimator.ui.setup_flow",
                                                      fromlist=["make_flow"]).make_flow(panel)}


# ── the server's own steps (2026-12-23) ─────────────────────────────────────
class ServerConnectFlow(_SimpleFlow):
    """"Connect your team's AI": the connector URL and how each person signs in. No subscription, no Claude Desktop on
    this PC, and no token on this window: everyone uses their own. Information only: setup doesn't check or count it."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Connect your team's AI", "connect_ai")
        ttk = self.ttk
        self.domain = tunnel_domain()
        self.url = mcp_url(self.domain)
        if not self.url:
            ttk.Label(self.body, text=no_link_words("your team's AI"), wraplength=500, justify="left").pack(anchor="w")
            self._footer("", None)
            return
        box = ttk.LabelFrame(self.body, text=f" This server's connector URL — name it “{SERVER_CONNECTOR_NAME}” ", padding=10)
        box.pack(fill="x")
        ent = ttk.Entry(box, width=58)
        ent.insert(0, self.url)
        ent.configure(state="readonly")
        ent.pack(anchor="w", fill="x")
        b = ttk.Frame(box)
        b.pack(anchor="w", pady=(6, 0))
        ttk.Button(b, text="📋 Copy URL", command=self._copy).pack(side="left")
        ttk.Button(b, text="📧 Email it to my team", command=self._email).pack(side="left", padx=6)
        ttk.Label(self.body, justify="left", wraplength=520, text=(
            "Each person does this once, on their own computer or phone:\n"
            "1. In Claude, Grok or Muse, add a custom connector and paste the URL.\n"
            f"2. Name it “{SERVER_CONNECTOR_NAME}”.\n"
            "3. Sign in with their own AI-Prowler token (you give it to them when you add them on the 👥 Admin tab).\n"
            "Claude Team: the Claude owner adds it once for everyone, then each person signs in.")).pack(anchor="w", pady=(10, 0))
        row = ttk.Frame(self.body)
        row.pack(anchor="w", pady=(8, 0))
        ttk.Label(row, text="Try it with your own AI:").pack(side="left", padx=(0, 6))
        for a in AI_APPS:
            ttk.Button(row, text=f"Connect {a['name']}",
                       command=lambda x=a["id"]: open_ai_connector(self.win, x, self.domain)).pack(side="left", padx=2)
        self._footer("", None)

    def _copy(self):
        self.win.clipboard_clear()
        self.win.clipboard_append(self.url)
        self._say("✅ URL copied.")

    def _email(self):
        _open_web(email_link(self.url))
        self._say("📧 Your mail app opened with the link. It has no tokens in it.")


class ServerLinkFlow(_SimpleFlow):
    """The server's web address: shown and checked, never set up here."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Server link", "server_link")
        self.state_lbl = self.ttk.Label(self.body, text="", wraplength=500, justify="left")
        self.state_lbl.pack(anchor="w")
        self._footer("🔄 Check again", self.check)
        self.check()

    def check(self):
        import threading
        d = tunnel_domain()
        if not d:
            self.state_lbl.config(text="This server has no web address yet. Contact the AI-Prowler IT team.", foreground="#b00020")
            return
        self.state_lbl.config(text=f"Checking https://{d} …", foreground="#666")
        box = {}
        threading.Thread(target=lambda: box.setdefault("ok", link_reachable(d)), daemon=True).start()

        def collect():
            try:
                if not self.win.winfo_exists():
                    return
            except self.tk.TclError:
                return
            if "ok" not in box:
                return self.win.after(200, collect)
            if box["ok"]:
                self.state_lbl.config(text=f"✅ https://{d} answers from the internet.", foreground="#2e7d32")
                self._done()
            else:
                self.state_lbl.config(text=f"❌ https://{d} isn't answering. Use Server Connection Test on the Settings "
                                      "tab, or contact the AI-Prowler IT team.", foreground="#b00020")
        self.win.after(200, collect)


class UsersFlow(_SimpleFlow):
    """Who is on this server; people are added on the Admin tab, which owns users.json."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "Add your team", "users")
        self.state_lbl = self.ttk.Label(self.body, text="", wraplength=500, justify="left")
        self.state_lbl.pack(anchor="w")
        self.ttk.Label(self.body, wraplength=500, justify="left", foreground="#555", text=(
            "• Owner — everything, including settings and this setup\n• Manager — all work, HR and most tools\n"
            "• Staff — all jobs, customers, tickets and estimates; no HR\n• Field crew — only their own jobs, time and tickets"
        )).pack(anchor="w", pady=(8, 0))
        self._footer("🔄 Check again", self.check)
        self.check()

    def check(self):
        roles = {}
        for u in server_users():
            r = str(u.get("role") or "field_crew").replace("_", " ")
            roles[r] = roles.get(r, 0) + 1
        n = sum(roles.values())
        self.state_lbl.config(
            text=(f"✅ {n} active {'person' if n == 1 else 'people'}: " + ", ".join(f"{v} {k}" for k, v in sorted(roles.items())) + ".")
            if n else "Nobody yet — click Open this tab, then ➕ Add User. Start with yourself as Owner.",
            foreground="#2e7d32" if n else "#333")
        if n:
            self._done()


class HrFlow(_SimpleFlow):
    """The HR apps: on / off, and where their links are."""

    def __init__(self, panel: "SetupCenterPanel"):
        super().__init__(panel, "HR apps", "hr")
        ttk = self.ttk
        self.state_lbl = ttk.Label(self.body, text="", wraplength=500, justify="left")
        self.state_lbl.pack(anchor="w")
        self.on_btn = ttk.Button(self.body, text="✅ Turn the HR apps on", command=self._turn_on)
        self.on_btn.pack(anchor="w", pady=(6, 0))
        ttk.Label(self.body, wraplength=500, justify="left", foreground="#555", text=(
            "The links for HR Admin (owners and managers) and the HR Portal (employees) are on the Small Business tab, "
            "with 📋 Copy, 📧 Email and 📱 QR.")).pack(anchor="w", pady=(8, 0))
        self._footer("", None)
        self._tools_changed = False
        self.win.bind("<Destroy>", self._on_closed)
        self._show_state()

    _on_closed = DeskFlow._on_closed

    def _show_state(self):
        on = hr_switched_on()
        self.state_lbl.config(text="✅ The HR apps are ON for this server." if on else "The HR apps are OFF for this server.",
                              foreground="#2e7d32" if on else "#333")
        if on:
            self.on_btn.pack_forget()
            self._done()

    def _turn_on(self):
        ok, msg = set_hr_switch(True)
        self._tools_changed = self._tools_changed or ok
        self._say(("✅ " if ok else "❌ ") + msg, ok=ok)
        self._show_state()


SERVER_GUIDED: dict = {"connect_ai": ServerConnectFlow, "server_link": ServerLinkFlow, "users": UsersFlow, "hr": HrFlow}


def guided(mid: str):
    return (SERVER_GUIDED.get(mid) if on_server() else None) or GUIDED.get(mid)


def build_setup_center(parent, app) -> Optional[SetupCenterPanel]:
    """Called from the Home tab. Never breaks the Home page: any error just
    leaves the panel out (and is printed for the log)."""
    try:
        return SetupCenterPanel(parent, app)
    except Exception as e:                           # pragma: no cover — defensive
        print(f"Setup Center unavailable: {e}")
        return None
