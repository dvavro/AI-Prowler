"""
crm_gui_extras.py - desktop windows for the Software sales extras and the
seasonal reminders. crm_gui_growth.GrowthPages calls these:

  deal_account(g, deal_id)  "📅 Dates and setup" for one deal: trial and renewal
                            dates, its reminders and its setup checklist
  seasonal(g)               "🍂 Seasonal reminders" on the Marketing page

Both use the same actions as the phone (crm_pwa_extras). Nothing is sent and
nothing is deleted. Each returns a small object so tests can drive it.
"""

import crm_pwa_extras as px
import crm_seasonal
import crm_software

GREY = "#6b7280"
BIG = ("Arial", 11, "bold")


def _day(iso):
    import datetime
    try:
        d = datetime.date.fromisoformat(str(iso)[:10])
    except (TypeError, ValueError):
        return "Not set"
    return d.strftime("%a %b %d, %Y").replace(" 0", " ")


class _Handle:
    """What a window exposes to tests."""

    def __init__(self, win, **funcs):
        self.win = win
        self.__dict__.update(funcs)


def _do(g, action, params, then=None):
    g._do(action, params, then)


def deal_account(g, deal_id):
    tk, ttk, tab = g.tk, g.ttk, g.tab
    win = tk.Toplevel(tab.root)
    win.title("Dates and setup")
    win.transient(tab.root)
    f = ttk.Frame(win, padding=12)
    f.pack(fill="both", expand=True)
    head = ttk.Label(f, text="", font=BIG)
    head.pack(anchor="w")
    dates = ttk.Label(f, text="", justify="left")
    dates.pack(anchor="w", pady=(4, 0))
    ttk.Label(f, text="Reminders are made for you: 2 days after the demo, 3 days before the trial ends, "
                      "2 weeks after going live and a month before renewal.", foreground=GREY).pack(anchor="w")

    ttk.Label(f, text="Reminders", font=("Arial", 10, "bold")).pack(anchor="w", pady=(8, 0))
    box, rem = tab._tree(f, [("what", "What to do"), ("due", "When")], [460, 150], height=4)
    box.pack(fill="both", expand=True)
    ttk.Label(f, text="Getting them set up", font=("Arial", 10, "bold")).pack(anchor="w", pady=(8, 0))
    box, onb = tab._tree(f, [("step", "Step"), ("status", "Done?")], [460, 150], height=6)
    box.pack(fill="both", expand=True)
    state = {"acc": None}

    def fill(acc):
        state["acc"] = acc
        head.config(text=acc["title"] + (f"   (plan: {acc['plan']})" if acc.get("plan") else ""))
        dates.config(text="   ".join(f"{crm_software.DATE_LABELS[k]}: {_day(acc.get(k))}"
                                     for k in crm_software.DATE_FIELDS))
        tab._fill(rem, [(f"r{t['task_id']}", (t["title"], _day(t["due_date"])), ())
                        for t in acc["follow_ups"] if t["status"] == "open"])
        words = {"open": "Not yet", "done": "✓ Done", "skipped": "Skipped"}
        tab._fill(onb, [(f"o{i['item_id']}", (i["title"], words[i["status"]]), ("grey",) if i["status"] != "open" else ())
                        for i in acc["onboarding"]])

    def reload(_r=None):
        tab._run(lambda: px.account(tab.db, deal_id=deal_id), lambda r: fill(r["account"]))

    def set_dates():
        acc = state["acc"] or {}
        fields = [(k, crm_software.DATE_LABELS[k] + " (YYYY-MM-DD)", None) for k in crm_software.DATE_FIELDS]
        fields.append(("plan", "Plan (optional)", None))
        form = tab._form("Trial and renewal dates", fields,
                         initial={k: acc.get(k) or "" for k in crm_software.DATE_FIELDS + ("plan",)})
        if form:
            _do(g, "account_save", {"deal_id": deal_id, **{k: form.get(k, "") for k in
                                                          crm_software.DATE_FIELDS + ("plan",)}}, reload)

    def _picked(tree):
        sel = tree.selection()
        return int(sel[0][1:]) if sel else None

    def task(status="done"):
        tid = _picked(rem)
        if tid is None:
            return tab.status.set("Pick a reminder first.")
        _do(g, "follow_up_done", {"task_id": tid, "status": status}, reload)

    def tick():
        iid = _picked(onb)
        if iid is None:
            return tab.status.set("Pick a step first.")
        item = next(i for i in state["acc"]["onboarding"] if i["item_id"] == iid)
        _do(g, "onboarding_mark", {"item_id": iid, "status": "open" if item["status"] != "open" else "done"}, reload)

    def start():
        _do(g, "onboarding_start", {"deal_id": deal_id}, reload)

    def add_step():
        form = tab._form("Add a setup step", [("title", "What needs doing?", None)])
        if form and form.get("title"):
            _do(g, "onboarding_add", {"deal_id": deal_id, "title": form["title"]}, reload)

    bar = ttk.Frame(f)
    bar.pack(fill="x", pady=(6, 0))
    ttk.Button(bar, text="📅 Set dates...", command=set_dates, style="CRMBig.TButton").pack(side="left")
    ttk.Button(bar, text="✓ Reminder done", command=task).pack(side="left", padx=4)
    ttk.Button(bar, text="Skip reminder", command=lambda: task("skipped")).pack(side="left")
    bar2 = ttk.Frame(f)
    bar2.pack(fill="x", pady=(4, 0))
    ttk.Button(bar2, text="✓ Step done / not done", command=tick).pack(side="left")
    ttk.Button(bar2, text="Add a step...", command=add_step).pack(side="left", padx=4)
    ttk.Button(bar2, text="Start the setup checklist", command=start).pack(side="left")
    ttk.Button(bar2, text="Close", command=win.destroy).pack(side="right")
    fill(px.account(tab.db, deal_id=deal_id)["account"])
    return _Handle(win, rem=rem, onb=onb, state=state, set_dates=set_dates, task=task, tick=tick, start=start,
                   add_step=add_step, reload=reload)


def seasonal(g):
    tk, ttk, tab = g.tk, g.ttk, g.tab
    win = tk.Toplevel(tab.root)
    win.title("Seasonal reminders")
    win.transient(tab.root)
    f = ttk.Frame(win, padding=12)
    f.pack(fill="both", expand=True)
    ttk.Label(f, text="Seasonal reminders", font=BIG).pack(anchor="w")
    ttk.Label(f, text="Each year on the day you pick, the CRM gets a message ready for customers who had that "
                      "service. You check it and send it. People who opted out are left out.",
              foreground=GREY, wraplength=640, justify="left").pack(anchor="w")
    box, tree = tab._tree(f, [("name", "Reminder"), ("when", "When"), ("status", "Status")], [280, 160, 200], height=8)
    box.pack(fill="both", expand=True, pady=4)
    rows = {}

    def fill(data):
        rows.clear()
        out = []
        for r in data["seasonal"]:
            rows[r["season_id"]] = r
            status = "Turned off" if not r["is_active"] else "Ready now" if r["ready"] else f"Next: {_day(r['next_date'])}"
            out.append((f"s{r['season_id']}", (r["name"], r["when"], status),
                        ("grey",) if not r["is_active"] else ("amber",) if r["ready"] else ()))
        tab._fill(tree, out)

    def reload(_r=None):
        tab._run(lambda: px.seasonal(tab.db), fill)
        if hasattr(g, "refresh_marketing"):
            g.refresh_marketing()

    def picked():
        sel = tree.selection()
        if not sel:
            tab.status.set("Pick a reminder first.")
            return None
        return rows.get(int(sel[0][1:]))

    def new():
        form = tab._form("New seasonal reminder", [
            ("service_type", "Which service? (e.g. Pressure washing)", None),
            ("month", "Which month?", list(crm_seasonal.MONTHS)),
            ("day", "Day of the month", None),
            ("text", "Message (optional, leave empty for the ready-made one)", None)],
            initial={"day": "1"})
        if form:
            _do(g, "seasonal_save", {k: form.get(k, "") for k in ("service_type", "month", "day", "text")}, reload)

    def who():
        r = picked()
        if r:
            people = px.seasonal_who(tab.db, season_id=r["season_id"])["people"]
            tab.status.set(f"{len(people)} customer(s) get it: " + ", ".join(p["name"] for p in people[:8]) +
                           ("..." if len(people) > 8 else ""))
            return people

    def make():
        r = picked()
        if not r:
            return
        if not r["ready"]:
            return tab.status.set(f"Not ready yet. {r['name']} is ready on {_day(r['next_date'])}.")
        _do(g, "seasonal_make", {"season_id": r["season_id"]}, reload)

    def on_off():
        r = picked()
        if r:
            _do(g, "seasonal_save", {"season_id": r["season_id"], "active": "0" if r["is_active"] else "1"}, reload)

    bar = ttk.Frame(f)
    bar.pack(fill="x", pady=(6, 0))
    ttk.Button(bar, text="➕ New reminder...", command=new, style="CRMBig.TButton").pack(side="left")
    ttk.Button(bar, text="Get the message ready", command=make).pack(side="left", padx=4)
    ttk.Button(bar, text="Who gets it", command=who).pack(side="left")
    ttk.Button(bar, text="Turn on / off", command=on_off).pack(side="left", padx=4)
    ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
    fill(px.seasonal(tab.db))
    return _Handle(win, tree=tree, rows=rows, new=new, who=who, make=make, on_off=on_off, reload=reload)


def products(g):
    """💲 What you sell and prices: add, change or turn off products (e.g. AI Prowler plans)."""
    tk, ttk, tab = g.tk, g.ttk, g.tab
    win = tk.Toplevel(tab.root)
    win.title("What you sell and prices")
    win.transient(tab.root)
    f = ttk.Frame(win, padding=12)
    f.pack(fill="both", expand=True)
    ttk.Label(f, text="What you sell and prices", font=BIG).pack(anchor="w")
    ttk.Label(f, text="Pick one of these when you make a deal, and its price fills in.", foreground=GREY).pack(anchor="w")
    box, tree = tab._tree(f, [("name", "Name"), ("price", "Price"), ("how", "How often"), ("status", "Status")],
                          [240, 100, 110, 90], height=8)
    box.pack(fill="both", expand=True, pady=4)
    rows = {}
    words = px.BILLING_WORDS
    choices = list(words.values())

    def fill(data):
        rows.clear()
        out = []
        for p in data["products"]:
            rows[p["product_id"]] = p
            out.append((f"p{p['product_id']}", (p["name"], f"${p['price']:,.2f}", words.get(p["billing"], p["billing"]),
                                                "On" if p["is_active"] else "Off"), () if p["is_active"] else ("grey",)))
        tab._fill(tree, out)

    def reload(_r=None):
        tab._run(lambda: px.products(tab.db), fill)
        if hasattr(g, "refresh_sales"):
            g.refresh_sales()

    def picked():
        sel = tree.selection()
        if not sel:
            tab.status.set("Pick one first.")
            return None
        return rows.get(int(sel[0][1:]))

    def _ask(title, initial):
        form = tab._form(title, [("name", "Name (e.g. AI Prowler Pro)", None), ("price", "Price ($)", None),
                                 ("how", "How often they pay", choices)], initial=initial)
        if not form:
            return None
        billing = {v: k for k, v in words.items()}.get(form.get("how"), "monthly")
        return {"name": form.get("name", ""), "price": form.get("price", ""), "billing": billing}

    def add():
        got = _ask("Add something you sell", {"how": words["monthly"]})
        if got:
            _do(g, "product_save", got, reload)

    def change():
        p = picked()
        if p:
            got = _ask(f"Change {p['name']}", {"name": p["name"], "price": str(p["price"]),
                                                "how": words.get(p["billing"], words["monthly"])})
            if got:
                _do(g, "product_save", {"product_id": p["product_id"], **got}, reload)

    def on_off():
        p = picked()
        if p:
            _do(g, "product_save", {"product_id": p["product_id"], "active": "0" if p["is_active"] else "1"}, reload)

    bar = ttk.Frame(f)
    bar.pack(fill="x", pady=(6, 0))
    ttk.Button(bar, text="➕ Add...", command=add, style="CRMBig.TButton").pack(side="left")
    ttk.Button(bar, text="Change...", command=change).pack(side="left", padx=4)
    ttk.Button(bar, text="Turn on / off", command=on_off).pack(side="left")
    ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
    fill(px.products(tab.db))
    return _Handle(win, tree=tree, rows=rows, add=add, change=change, on_off=on_off, reload=reload)


# -- Free-trial sign-ups --------------------------------------------------------------------

def _ask_open_path(parent):
    """Pick a CSV file to open (tests replace this)."""
    from tkinter import filedialog
    return filedialog.askopenfilename(parent=parent, title="Pick the sign-up list",
                                      filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])


def _ask_save_path(parent, name):
    """Pick where to save a file (tests replace this)."""
    from tkinter import filedialog
    return filedialog.asksaveasfilename(parent=parent, title="Save the messages", initialfile=name,
                                        defaultextension=".csv", filetypes=[("CSV files", "*.csv")])


def trials(g):
    """🧪 Free-trial sign-ups: add one person, or bring in a list (CSV) from a sign-up form."""
    tk, ttk, tab = g.tk, g.ttk, g.tab
    win = tk.Toplevel(tab.root)
    win.title("Free-trial sign-ups")
    win.transient(tab.root)
    f = ttk.Frame(win, padding=12)
    f.pack(fill="both", expand=True)
    ttk.Label(f, text="Free-trial sign-ups", font=BIG).pack(anchor="w")
    ttk.Label(f, text="Each sign-up becomes a lead with a trial deal. You get a reminder 3 days before the "
                      "trial ends.\nSomeone already here is not added twice.", foreground=GREY,
              justify="left").pack(anchor="w")
    result = tk.StringVar(value="")
    ttk.Label(f, textvariable=result, wraplength=460, justify="left").pack(anchor="w", pady=(8, 0))

    def done(r):
        lines = [r.get("message", "Done.")]
        for p in (r.get("problems") or [])[:8]:
            lines.append(f"Row {p['row']} {p['who']}: {p['why']}")
        result.set("\n".join(lines))
        if hasattr(g, "refresh_sales"):
            g.refresh_sales()

    def add_one():
        form = tab._form("Add a free-trial sign-up", [
            ("name", "Name", None), ("email", "Email", None), ("phone", "Phone", None),
            ("company", "Business name (optional)", None),
            ("start", "Trial started (empty = today)", None), ("plan", "Plan (optional)", None)])
        if not form:
            return
        if not form.get("email") and not form.get("phone"):
            tab.status.set("Add an email or a phone number.")
            return
        _do(g, "trial_add", {k: form.get(k, "") for k in ("name", "email", "phone", "company", "start", "plan")}, done)

    def bring_in(path=None):
        path = path or _ask_open_path(win)
        if not path:
            return
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            return tab._error(exc)
        _do(g, "trial_import", {"text": text}, done)

    import crm_trials
    folder = crm_trials.trial_folder(tab.db)

    def open_folder():
        try:
            path = crm_trials.make_folder(tab.db)
            import os
            if hasattr(os, "startfile") and tab.run_async:
                os.startfile(path)
            tab.status.set(f"Save sign-up files (CSV) here: {path}")
            return path
        except OSError as exc:
            return tab._error(exc)

    bar = ttk.Frame(f)
    bar.pack(fill="x", pady=(10, 0))
    ttk.Button(bar, text="➕ Add one sign-up...", command=add_one, style="CRMBig.TButton").pack(side="left")
    ttk.Button(bar, text="📂 Bring in a list (CSV file)...", command=bring_in).pack(side="left", padx=6)
    ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
    box = ttk.LabelFrame(f, text="Or let them come in by themselves", padding=8)
    box.pack(fill="x", pady=(10, 0))
    ttk.Label(box, text="Save sign-up files (CSV) from your website or spreadsheet in this folder. Each new file is "
                        "brought in when you open Sales. Files are only read, never changed.",
              foreground=GREY, wraplength=460, justify="left").pack(anchor="w")
    ttk.Label(box, text=folder, wraplength=460).pack(anchor="w", pady=(4, 0))
    ttk.Button(box, text="📁 Open the folder", command=open_folder).pack(anchor="w", pady=(4, 0))
    return _Handle(win, add_one=add_one, bring_in=bring_in, open_folder=open_folder, result=result)


# -- Group message: save all to a file, then mark them all sent ------------------------------

def save_messages(g, campaign_id, then=None, path=None):
    """Save the ready messages to a CSV file (for mail merge). Nothing is sent."""
    tab = g.tab
    saved = g.__dict__.setdefault("_saved_messages", {})

    def got(r):
        where = path or _ask_save_path(tab.root, r.get("file_name") or "messages.csv")
        if not where:
            return
        try:
            with open(where, "w", encoding="utf-8-sig", newline="") as fh:
                fh.write(r["csv"])
        except OSError as exc:
            return tab._error(exc)
        saved[campaign_id] = r.get("draft_ids") or []
        tab.status.set(f"{r.get('message', 'Saved.')} File: {where}")
        if then:
            then(r)
    _do(g, "campaign_file", {"campaign_id": campaign_id}, got)


def all_sent(g, campaign_id, then=None):
    """✓ I sent them all: mark the messages from the saved file (or all ready ones) as sent."""
    ids = g.__dict__.get("_saved_messages", {}).get(campaign_id) or []
    what = f"the {len(ids)} messages in the file you saved" if ids else "every message that is ready to send"
    if not g._confirm("Mark them all sent?", f"Did you send {what}? They will be marked sent and added to "
                                              "each person's history."):
        return
    _do(g, "campaign_all_sent", {"campaign_id": campaign_id, "draft_ids": ",".join(str(i) for i in ids)}, then)
