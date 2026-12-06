"""
crm_gui.py - the 🤝 CRM tab in AI Prowler's desktop app.

rag_gui.py calls build_crm_tab(app) once, after its own tabs (the same way
the Estimator tab is added). Everything else lives here. The tab has five
pages:

    Home              Today list, Needs attention, Unmatched messages
    Customers         search and filter, then one customer's profile and timeline
    Sales, Marketing  leads, deals, group messages, reviews, referrals, plans (crm_gui_growth.py)
    Service requests  open requests, most urgent first; change status, priority, person
    Reports           the four reports with a date range, save as CSV
    Settings          response-time targets, health limits, follow-up rules, business name

The tab only calls the CRM modules (crm_db, crm_service, ...), so it follows
the same rules: it writes only to crm_ tables, never deletes, and only drafts
messages. Sending stays with AI Prowler's existing send tools.

Database work runs on a background thread so the window never freezes;
tests set `tab.run_async = False` to run it in line.
"""

import getpass
import threading

import crm_comm_sync
import crm_db
import crm_insights
import crm_messages
import crm_schema
import crm_service
import crm_timeline
from crm_schema import CUSTOMER_STATUSES, REQUEST_PRIORITIES, REQUEST_STATUSES

TAB_TITLE = "🤝 CRM"
GREEN, RED, AMBER, GREY = "#2e7d32", "#b00020", "#b26a00", "#6b7280"
REPORT_KINDS = (("requests", "Open requests"), ("response_times", "Response times by week"),
                ("satisfaction", "Satisfaction"), ("customers", "New and active customers"),
                # Sales and Marketing results (crm_pwa_growth.results); keys start with "growth:"
                ("growth:pipeline", "Sales: open deals by step"), ("growth:forecast", "Sales: forecast by month"),
                ("growth:win_rate", "Sales: won and lost"), ("growth:sources", "Sales: results by lead source"),
                ("growth:campaigns", "Marketing: what each group message brought in"))


def build_crm_tab(app, db_path=None):
    """Add the tab to app.notebook. Returns the CRMTab, or None if it
    couldn't be built. Never raises: a CRM problem must not stop the GUI."""
    try:
        from tkinter import ttk
        outer = ttk.Frame(app.notebook)
        app.notebook.add(outer, text=TAB_TITLE)
        tab = CRMTab(app, outer, db_path=db_path)
        app._crm_tab = tab
        return tab
    except Exception as exc:  # noqa: BLE001
        print(f"[crm tab] not shown: {exc}")
        return None


def _short(when):
    """'2026-12-05T17:30:00+00:00' -> '2026-12-05 17:30' (local time when it has a zone)."""
    if not when:
        return ""
    try:
        dt = crm_service.parse_when(str(when))
        return dt.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(when)[:16].replace("T", " ")


def _money(v):
    try:
        return f"${float(v or 0):,.2f}"
    except (TypeError, ValueError):
        return ""


class CRMTab:
    def __init__(self, app, parent, db_path=None):
        import tkinter as tk
        from tkinter import ttk
        self.app, self.tk, self.ttk, self.parent = app, tk, ttk, parent
        self.root = parent.winfo_toplevel()
        self._db_path = db_path
        self.run_async = True
        self.actor = (getpass.getuser() or "desktop")[:40]
        self.customer_id = None          # customer shown on the profile
        self.status = tk.StringVar(value="")

        ttk.Label(parent, textvariable=self.status, foreground=GREY).pack(side="bottom", anchor="w", padx=10)
        self.pages = ttk.Notebook(parent)
        self.pages.pack(fill="both", expand=True, padx=6, pady=6)
        self.home = self._page("🏠 Home")
        self.customers = self._page("👤 Customers")
        self.requests = self._page("🛠 Service requests")
        self.reports = self._page("📊 Reports")
        self.settings = self._page("⚙️ Settings")
        for build in (self._build_home, self._build_customers, self._build_requests,
                      self._build_reports, self._build_settings):
            try:
                build()
            except Exception as exc:  # noqa: BLE001 - one broken page doesn't take the rest down
                print(f"[crm tab] {build.__name__} failed: {exc}")
        self.growth = None               # 💰 Sales and 📣 Marketing pages (crm_gui_growth.py)
        try:
            import crm_gui_growth
            crm_gui_growth.add_pages(self)
        except Exception as exc:  # noqa: BLE001
            print(f"[crm tab] Sales and Marketing pages not shown: {exc}")
        self._loaded = False
        parent.bind("<Map>", lambda e: self._first_load())

    # ------------------------------------------------------------------ plumbing

    @property
    def db(self):
        if not self._db_path:
            self._db_path = crm_schema.default_db_path()
        crm_schema.apply_crm_schema(self._db_path)
        return self._db_path

    def _page(self, title):
        frame = self.ttk.Frame(self.pages, padding=6)
        self.pages.add(frame, text=title)
        return frame

    def _first_load(self):
        if not self._loaded:
            self._loaded = True
            self.refresh_all()

    def refresh_all(self):
        self.refresh_home()
        self.refresh_customers()
        self.refresh_requests()
        self.load_settings()
        if self.growth is not None:
            self.growth.refresh()

    def _run(self, work, done=None, busy="Working..."):
        """Run work() off the UI thread, then done(result) on it. Errors show
        in the status line (CRM errors) or a message box (anything else)."""
        self.status.set(busy)

        def finish(result, error):
            self.status.set("")
            if error is not None:
                self._error(error)
            elif done is not None:
                done(result)

        if not self.run_async:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                return finish(None, exc)
            return finish(result, None)

        def worker():
            try:
                result, error = work(), None
            except Exception as exc:  # noqa: BLE001
                result, error = None, exc
            self.root.after(0, finish, result, error)

        threading.Thread(target=worker, daemon=True).start()

    def _error(self, exc):
        if isinstance(exc, crm_db.CRMError):
            self.status.set(f"Could not do that: {exc}")
            if self.run_async:
                from tkinter import messagebox
                messagebox.showwarning("CRM", str(exc), parent=self.root)
        else:
            self.status.set(f"CRM problem: {exc}")
            if self.run_async:
                from tkinter import messagebox
                messagebox.showerror("CRM", f"Something went wrong:\n{exc}", parent=self.root)

    def _tree(self, parent, columns, widths, height=8):
        """A Treeview with a vertical scrollbar. columns: list of (id, heading)."""
        box = self.ttk.Frame(parent)
        tree = self.ttk.Treeview(box, columns=[c for c, _ in columns], show="headings", height=height)
        for (cid, heading), w in zip(columns, widths):
            tree.heading(cid, text=heading)
            tree.column(cid, width=w, anchor="w", stretch=(w >= 200))
        sb = self.ttk.Scrollbar(box, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tree.tag_configure("red", foreground=RED)
        tree.tag_configure("amber", foreground=AMBER)
        tree.tag_configure("grey", foreground=GREY)
        return box, tree

    @staticmethod
    def _fill(tree, rows):
        """rows: list of (iid, values, tags)."""
        tree.delete(*tree.get_children())
        for iid, values, tags in rows:
            tree.insert("", "end", iid=iid, values=values, tags=tags)

    def _form(self, title, fields, initial=None):
        """A small modal form. fields: list of (key, label, choices or None).
        Returns a dict of stripped strings, or None if cancelled."""
        tk, ttk = self.tk, self.ttk
        initial = initial or {}
        win = tk.Toplevel(self.root)
        win.title(title)
        win.transient(self.root)
        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        vars_ = {}
        for row, (key, label, choices) in enumerate(fields):
            ttk.Label(body, text=label).grid(row=row, column=0, sticky="w", pady=3, padx=(0, 8))
            var = tk.StringVar(value=str(initial.get(key, "") or ""))
            if choices:
                w = ttk.Combobox(body, textvariable=var, values=list(choices), width=38, state="readonly")
                if not var.get():
                    var.set(choices[0])
            else:
                w = ttk.Entry(body, textvariable=var, width=40)
            w.grid(row=row, column=1, sticky="we", pady=3)
            vars_[key] = var
        result = {}

        def ok(_e=None):
            result.update({k: v.get().strip() for k, v in vars_.items()})
            win.destroy()

        buttons = ttk.Frame(body)
        buttons.grid(row=len(fields), column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=4)
        ttk.Button(buttons, text="OK", command=ok).pack(side="right")
        win.bind("<Return>", ok)
        win.bind("<Escape>", lambda e: win.destroy())
        win.grab_set()
        self.root.wait_window(win)
        return result or None

    def _show_draft(self, draft):
        """Show a drafted message with a Copy button. The CRM never sends."""
        tk, ttk = self.tk, self.ttk
        win = tk.Toplevel(self.root)
        win.title("Draft message (not sent)")
        win.transient(self.root)
        f = ttk.Frame(win, padding=12)
        f.pack(fill="both", expand=True)
        to = f"{(draft.get('channel') or '').upper()} to {draft.get('to') or '(no address on file)'}"
        ttk.Label(f, text=to, font=("Arial", 9, "bold")).pack(anchor="w")
        if draft.get("subject"):
            ttk.Label(f, text=f"Subject: {draft['subject']}").pack(anchor="w")
        if not draft.get("can_send"):
            ttk.Label(f, text=f"Do not send: {draft.get('blocked_reason')}", foreground=RED).pack(anchor="w")
        text = tk.Text(f, width=70, height=8, wrap="word")
        text.insert("1.0", draft.get("body") or "")
        text.pack(fill="both", expand=True, pady=6)

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(text.get("1.0", "end").strip())
            self.status.set("Draft copied. Send it from AI Prowler's text or email tools, or ask your AI.")

        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="The CRM only drafts. Send it with AI Prowler's text or email tools.",
                  foreground=GREY).pack(side="left")
        ttk.Button(row, text="Close", command=win.destroy).pack(side="right", padx=4)
        ttk.Button(row, text="Copy", command=copy).pack(side="right")
        if draft.get("can_send") and draft.get("channel") == "email" and draft.get("to"):
            def open_email():
                import crm_lead_drafts
                crm_lead_drafts.open_in_email(draft["to"], draft.get("subject") or "", text.get("1.0", "end").strip())
                self.status.set("Opened in your email program. Check it, then press Send there.")
            ttk.Button(row, text="✉ Open in Email", command=open_email).pack(side="right", padx=4)

    # ------------------------------------------------------------------ Home

    def _build_home(self):
        ttk, p = self.ttk, self.home
        top = ttk.Frame(p)
        top.pack(fill="x")
        self.home_summary = ttk.Label(top, text="", font=("Arial", 10, "bold"))
        self.home_summary.pack(side="left")
        ttk.Button(top, text="↻ Refresh", command=self.refresh_home).pack(side="right")
        ttk.Label(p, text="Double-click a row to open the customer.", foreground=GREY).pack(anchor="w")

        ttk.Label(p, text="Today", font=("Arial", 9, "bold")).pack(anchor="w", pady=(6, 0))
        box, self.today_tree = self._tree(p, [("what", "What"), ("customer", "Customer"),
                                               ("detail", "Detail"), ("due", "Due")],
                                          [170, 200, 330, 130], height=9)
        box.pack(fill="both", expand=True)
        row = ttk.Frame(p)
        row.pack(fill="x", pady=2)
        ttk.Button(row, text="✓ Follow-up done", command=lambda: self._followup_status("done")).pack(side="left")
        ttk.Button(row, text="Skip follow-up", command=lambda: self._followup_status("skipped")).pack(
            side="left", padx=4)
        ttk.Button(row, text="Move follow-up...", command=self._followup_move).pack(side="left")

        ttk.Label(p, text="Needs attention", font=("Arial", 9, "bold")).pack(anchor="w", pady=(8, 0))
        box, self.attention_tree = self._tree(p, [("health", "Health"), ("customer", "Customer"),
                                                   ("phone", "Phone"), ("reason", "Why")],
                                              [80, 200, 120, 430], height=6)
        box.pack(fill="both", expand=True)

        ttk.Label(p, text="Unmatched messages (from numbers or emails not on file)",
                  font=("Arial", 9, "bold")).pack(anchor="w", pady=(8, 0))
        box, self.unmatched_tree = self._tree(p, [("when", "When"), ("from", "From"),
                                                   ("channel", "Channel"), ("summary", "Message")],
                                              [130, 170, 80, 450], height=5)
        box.pack(fill="both", expand=True)
        row = ttk.Frame(p)
        row.pack(fill="x", pady=2)
        ttk.Button(row, text="Link to customer...", command=self._unmatched_link).pack(side="left")
        ttk.Button(row, text="Ignore", command=self._unmatched_ignore).pack(side="left", padx=4)

        for tree in (self.today_tree, self.attention_tree):
            tree.bind("<Double-1>", lambda e, t=tree: self._open_from(t))

    def load_home(self):
        db = self.db
        try:
            crm_comm_sync.sync_messages(db, on_interaction=lambda cid, item:
                                        crm_messages.handle_possible_rating(db, cid, item))
        except Exception as exc:  # noqa: BLE001 - a bad message file must not hide the list
            print(f"[crm tab] message sync skipped: {exc}")
        try:
            crm_insights.run_rules(db)
        except Exception as exc:  # noqa: BLE001
            print(f"[crm tab] follow-up rules skipped: {exc}")
        return {"today": crm_service.today(db), "attention": crm_insights.needs_attention(db, limit=200),
                "unmatched": crm_comm_sync.list_unmatched(db)}

    def show_home(self, data):
        t = data["today"]
        rows = []
        for f in t["overdue_followups"] + t["followups_due_today"]:
            late = f in t["overdue_followups"]
            rows.append((f"f{f['followup_id']}|{f['customer_id']}",
                         ("Follow-up (overdue)" if late else "Follow-up today", f["customer_name"],
                          f"{f['kind'].replace('_', ' ')}{': ' + f['note'] if f.get('note') else ''}",
                          _short(f["due_at"])), ("red",) if late else ()))
        for key, label, tag in (("requests_past_target", "Reply overdue", "red"),
                                ("requests_due_soon", "Reply due soon", "amber"),
                                ("requests_unanswered", "Not answered yet", "")):
            for r in t[key]:
                rows.append((f"r{r['request_id']}|{r['customer_id']}",
                             (label, r["customer_name"], f"#{r['request_id']} {r['title']} ({r['priority']})",
                              _short(r.get("respond_by"))), (tag,) if tag else ()))
        self._fill(self.today_tree, rows)
        self._fill(self.attention_tree, [
            (f"a{i}|{a['customer_id']}", (a["health"], f"{a['name']} ({a['customer_id']})", a["phone"] or "",
                                          a["reason"] or ""), ("red",) if a["health"] == "At risk" else ("amber",))
            for i, a in enumerate(data["attention"])])
        self._fill(self.unmatched_tree, [
            (f"u{u['unmatched_id']}", (_short(u["occurred_at"]), " ".join(x for x in (u.get("sender_name"), u.get("address")) if x),
                                       u["channel"], u["summary"]), ())
            for u in data["unmatched"]])
        at_risk = sum(1 for a in data["attention"] if a["health"] == "At risk")
        c = t["counts"]
        todo = c["overdue_followups"] + c["followups_due_today"] + c["requests_past_target"] + c["requests_due_soon"]
        self.home_summary.config(
            text=(f"{todo} thing(s) to do today, {at_risk} customer(s) at risk, "
                  f"{len(data['unmatched'])} unmatched message(s)") if (todo or at_risk or data["unmatched"])
            else "Nothing needs attention today.")

    def refresh_home(self):
        self._run(self.load_home, self.show_home, "Checking messages and today's list...")

    def _selected(self, tree):
        sel = tree.selection()
        return sel[0] if sel else None

    def _open_from(self, tree):
        iid = self._selected(tree)
        if iid and "|" in iid:
            self.open_customer(iid.split("|", 1)[1])

    def _selected_followup(self):
        iid = self._selected(self.today_tree)
        if not iid or not iid.startswith("f"):
            self.status.set("Pick a follow-up in the Today list first.")
            return None
        return int(iid[1:].split("|")[0])

    def _followup_status(self, status):
        fid = self._selected_followup()
        if fid is not None:
            self._run(lambda: crm_service.set_followup_status(self.db, fid, status, actor=self.actor),
                      lambda _r: self.refresh_home())

    def _followup_move(self):
        fid = self._selected_followup()
        if fid is None:
            return
        form = self._form("Move follow-up", [("due", "New date (YYYY-MM-DD, 'tomorrow', 'in 3 days')", None)])
        if form and form["due"]:
            self._run(lambda: crm_service.reschedule_followup(self.db, fid, form["due"], actor=self.actor),
                      lambda _r: self.refresh_home())

    def _selected_unmatched(self):
        iid = self._selected(self.unmatched_tree)
        if not iid:
            self.status.set("Pick an unmatched message first.")
            return None
        return int(iid[1:])

    def _unmatched_link(self):
        uid = self._selected_unmatched()
        if uid is None:
            return
        form = self._form("Link message to customer", [("customer_id", "Customer ID (for example CUST-0001)", None)],
                          initial={"customer_id": self.customer_id or ""})
        if form and form["customer_id"]:
            self._run(lambda: crm_comm_sync.link_unmatched(self.db, uid, form["customer_id"].upper(),
                                                           actor=self.actor),
                      lambda _r: self.refresh_home())

    def _unmatched_ignore(self):
        uid = self._selected_unmatched()
        if uid is not None:
            self._run(lambda: crm_comm_sync.ignore_unmatched(self.db, uid, actor=self.actor),
                      lambda _r: self.refresh_home())

    # ------------------------------------------------------------------ Customers and profile

    def _build_customers(self):
        tk, ttk, p = self.tk, self.ttk, self.customers
        bar = ttk.Frame(p)
        bar.pack(fill="x")
        ttk.Label(bar, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        entry = ttk.Entry(bar, textvariable=self.search_var, width=28)
        entry.pack(side="left", padx=4)
        entry.bind("<Return>", lambda e: self.refresh_customers())
        ttk.Label(bar, text="Status:").pack(side="left", padx=(8, 0))
        self.status_filter = tk.StringVar(value="Active and leads")
        ttk.Combobox(bar, textvariable=self.status_filter, state="readonly", width=16,
                     values=["Active and leads", "All"] + list(CUSTOMER_STATUSES)).pack(side="left", padx=4)
        ttk.Label(bar, text="Tag:").pack(side="left", padx=(8, 0))
        self.tag_filter = tk.StringVar()
        ttk.Entry(bar, textvariable=self.tag_filter, width=12).pack(side="left", padx=4)
        ttk.Button(bar, text="Search", command=self.refresh_customers).pack(side="left", padx=4)

        panes = ttk.PanedWindow(p, orient="horizontal")
        panes.pack(fill="both", expand=True, pady=(6, 0))
        left = ttk.Frame(panes)
        right = ttk.Frame(panes, padding=(8, 0, 0, 0))
        panes.add(left, weight=2)
        panes.add(right, weight=3)

        box, self.customer_tree = self._tree(left, [("name", "Customer"), ("phone", "Phone"),
                                                     ("status", "Status"), ("last", "Last contact")],
                                             [200, 110, 80, 110], height=20)
        box.pack(fill="both", expand=True)
        self.customer_tree.bind("<<TreeviewSelect>>", lambda e: self._customer_picked())

        self.profile_title = ttk.Label(right, text="Pick a customer", font=("Arial", 12, "bold"))
        self.profile_title.pack(anchor="w")
        self.profile_info = ttk.Label(right, text="", justify="left", wraplength=560)
        self.profile_info.pack(anchor="w", pady=(2, 4))
        self.profile_numbers = ttk.Label(right, text="", font=("Arial", 9, "bold"))
        self.profile_numbers.pack(anchor="w")
        actions = ttk.Frame(right)
        actions.pack(fill="x", pady=6)
        for label, cmd in (("📝 Note", lambda: self._log("note")), ("📞 Log call", lambda: self._log("call")),
                           ("⏰ Follow-up", self._new_followup), ("🛠 Service request", self._new_request),
                           ("✉️ Draft message", self._draft), ("✏️ Edit", self._edit_profile),
                           ("👥 Add contact", self._add_contact)):
            ttk.Button(actions, text=label, command=cmd).pack(side="left", padx=(0, 4))
        ttk.Label(right, text="Timeline (newest first)", font=("Arial", 9, "bold")).pack(anchor="w")
        box, self.timeline_tree = self._tree(right, [("when", "When"), ("what", "What"), ("detail", "Detail")],
                                             [120, 380, 160], height=14)
        box.pack(fill="both", expand=True)

    def load_customers(self):
        choice = self.status_filter.get()
        status = None if choice in ("Active and leads", "All") else choice
        return crm_db.list_customers(self.db, search=self.search_var.get().strip() or None, crm_status=status,
                                     tag=self.tag_filter.get().strip() or None,
                                     include_inactive=(choice == "All"), limit=500)

    def show_customers(self, rows):
        self._fill(self.customer_tree, [
            (r["customer_id"], (f"{r['display_name']} ({r['customer_id']})", r.get("phone") or "",
                                r["crm_status"], _short(r.get("last_contact_at"))[:10]),
             ("grey",) if r["crm_status"] in ("Inactive", "Do not contact") else ())
            for r in rows])
        self.status.set(f"{len(rows)} customer(s)")

    def refresh_customers(self):
        self._run(self.load_customers, self.show_customers, "Loading customers...")

    def _customer_picked(self):
        iid = self._selected(self.customer_tree)
        if iid and iid != self.customer_id:
            self.open_customer(iid, switch=False)

    def open_customer(self, customer_id, switch=True):
        self.customer_id = customer_id
        if switch:
            self.pages.select(self.customers)
        self.refresh_profile()

    def load_profile(self, customer_id):
        db = self.db
        return {"profile": crm_db.get_profile(db, customer_id),
                "timeline": crm_timeline.get_timeline(db, customer_id, limit=200)}

    def show_profile(self, data):
        p, t = data["profile"], data["timeline"]
        crm, s = p["crm"], t["summary"]
        self.profile_title.config(text=f"{p['display_name']}  ({p['customer_id']})")
        lines = [" · ".join(x for x in (p.get("phone"), p.get("email")) if x) or "No phone or email on file",
                 f"Status: {crm.get('crm_status')}" + (f"   Tags: {', '.join(crm['tags'])}" if crm.get("tags") else ""),
                 ]
        if crm.get("preferred_contact") or crm.get("best_time"):
            lines.append(f"Prefers: {crm.get('preferred_contact') or 'any'}"
                         + (f", best time {crm['best_time']}" if crm.get("best_time") else ""))
        if crm.get("health_score"):
            lines.append(f"Health: {crm['health_score']}" + (f" ({crm['health_reason']})"
                                                               if crm.get("health_reason") else ""))
        for c in p["contacts"]:
            lines.append(f"Contact: {c['name']}" + (f" ({c['role']})" if c.get("role") else "")
                         + (f" {c['phone']}" if c.get("phone") else "") + (f" {c['email']}" if c.get("email") else ""))
        if crm.get("notes"):
            lines.append(f"Notes: {crm['notes']}")
        self.profile_info.config(text="\n".join(lines))
        self.profile_numbers.config(text=(
            f"Paid to date {_money(s.get('lifetime_value'))}   Open balance {_money(s.get('open_balance'))}   "
            f"Open quotes {s.get('open_quotes', 0)}   Next job {s.get('next_job_date') or 'none'}   "
            f"Last contact {_short(s.get('last_contact_at'))[:10] or 'never'}"))
        self._fill(self.timeline_tree, [(f"e{i}", (_short(e["when"]), e["title"], e.get("detail") or ""), ())
                                        for i, e in enumerate(t["events"])])

    def refresh_profile(self):
        cid = self.customer_id
        if cid:
            self._run(lambda: self.load_profile(cid), self.show_profile, "Loading customer...")

    def _need_customer(self):
        if not self.customer_id:
            self.status.set("Pick a customer first.")
            return False
        return True

    def _after_change(self, _result=None):
        self.refresh_profile()
        self.refresh_home()

    def _log(self, channel):
        if not self._need_customer():
            return
        fields = [("summary", "What happened", None)]
        if channel == "call":
            fields.append(("direction", "Who called", ("They called us", "We called them")))
        form = self._form("Log a call" if channel == "call" else "Add a note", fields)
        if form and form["summary"]:
            direction = {"They called us": "in", "We called them": "out"}.get(form.get("direction"), "internal")
            cid = self.customer_id
            self._run(lambda: crm_db.add_interaction(self.db, cid, channel, form["summary"], direction=direction,
                                                     actor=self.actor), self._after_change)

    def _new_followup(self):
        if not self._need_customer():
            return
        form = self._form("Schedule a follow-up", [
            ("due", "When (YYYY-MM-DD, 'tomorrow', 'in 3 days')", None),
            ("kind", "What", ("call back", "send quote", "check after job", "annual service", "other")),
            ("note", "Note (optional)", None), ("assigned_to", "Who (optional)", None)],
            initial={"due": "tomorrow"})
        if form and form["due"]:
            cid = self.customer_id
            self._run(lambda: crm_service.schedule_followup(
                self.db, cid, form["due"], kind=form["kind"], note=form["note"] or None,
                assigned_to=form["assigned_to"] or None, actor=self.actor), self._after_change)

    def _new_request(self):
        if not self._need_customer():
            return
        form = self._form("New service request", [
            ("title", "What does the customer need", None), ("priority", "Priority", ("Normal", "High", "Urgent", "Low")),
            ("request_type", "Type (optional: complaint, question, warranty...)", None),
            ("assigned_to", "Who handles it (optional)", None)])
        if form and form["title"]:
            cid = self.customer_id
            self._run(lambda: crm_service.create_request(
                self.db, cid, form["title"], priority=form["priority"], request_type=form["request_type"] or None,
                assigned_to=form["assigned_to"] or None, actor=self.actor),
                lambda _r: (self._after_change(), self.refresh_requests()))

    def _draft(self):
        if not self._need_customer():
            return
        names = [t["name"] for t in crm_messages.list_templates(self.db)]
        form = self._form("Draft a message", [
            ("template", "Template", ["(write my own)"] + names), ("text", "Your words (if no template)", None),
            ("channel", "Send by", ("their preferred way", "sms", "email"))])
        if not form:
            return
        template = None if form["template"] == "(write my own)" else form["template"]
        if not template and not form["text"]:
            self.status.set("Pick a template or type the message.")
            return
        channel = None if form["channel"] == "their preferred way" else form["channel"]
        cid = self.customer_id
        self._run(lambda: crm_messages.draft_message(self.db, cid, text=form["text"] or None, template=template,
                                                     channel=channel), self._show_draft)

    def _edit_profile(self):
        if not self._need_customer():
            return
        cid = self.customer_id
        p = crm_db.get_profile(self.db, cid)["crm"]
        form = self._form("Edit customer", [
            ("crm_status", "Status", CUSTOMER_STATUSES), ("tags", "Tags (comma separated)", None),
            ("preferred_contact", "Preferred contact", ("", "sms", "call", "email")),
            ("best_time", "Best time to reach", None), ("notes", "Notes", None)],
            initial={"crm_status": p.get("crm_status"), "tags": ", ".join(p.get("tags") or []),
                     "preferred_contact": p.get("preferred_contact") or "", "best_time": p.get("best_time") or "",
                     "notes": p.get("notes") or ""})
        if form:
            changes = {k: (v or None) for k, v in form.items()}
            changes["crm_status"] = form["crm_status"]
            changes["tags"] = form["tags"]
            self._run(lambda: crm_db.update_profile(self.db, cid, actor=self.actor, **changes),
                      lambda _r: (self._after_change(), self.refresh_customers()))

    def _add_contact(self):
        if not self._need_customer():
            return
        form = self._form("Add a contact", [("name", "Name", None), ("role", "Role (for example tenant)", None),
                                            ("phone", "Phone", None), ("email", "Email", None)])
        if form and form["name"]:
            cid = self.customer_id
            self._run(lambda: crm_db.add_contact(self.db, cid, form["name"], role=form["role"] or None,
                                                 phone=form["phone"] or None, email=form["email"] or None,
                                                 actor=self.actor), self._after_change)

    # ------------------------------------------------------------------ Service requests

    def _build_requests(self):
        tk, ttk, p = self.tk, self.ttk, self.requests
        bar = ttk.Frame(p)
        bar.pack(fill="x")
        ttk.Label(bar, text="Show:").pack(side="left")
        self.request_filter = tk.StringVar(value="Open")
        box = ttk.Combobox(bar, textvariable=self.request_filter, state="readonly", width=20,
                           values=["Open"] + list(REQUEST_STATUSES))
        box.pack(side="left", padx=4)
        box.bind("<<ComboboxSelected>>", lambda e: self.refresh_requests())
        ttk.Label(bar, text="Person:").pack(side="left", padx=(8, 0))
        self.person_filter = tk.StringVar()
        e = ttk.Entry(bar, textvariable=self.person_filter, width=14)
        e.pack(side="left", padx=4)
        e.bind("<Return>", lambda ev: self.refresh_requests())
        ttk.Button(bar, text="↻ Refresh", command=self.refresh_requests).pack(side="left", padx=4)

        box, self.request_tree = self._tree(p, [("id", "#"), ("customer", "Customer"), ("title", "Request"),
                                                 ("priority", "Priority"), ("status", "Status"),
                                                 ("who", "Assigned"), ("reply", "Reply by")],
                                            [50, 180, 300, 70, 140, 100, 130], height=18)
        box.pack(fill="both", expand=True, pady=6)
        self.request_tree.bind("<Double-1>", lambda e: self._open_from(self.request_tree))
        row = ttk.Frame(p)
        row.pack(fill="x")
        for status in ("In progress", "Waiting on customer", "Resolved", "Closed"):
            ttk.Button(row, text=status, command=lambda s=status: self._request_change(status=s)).pack(
                side="left", padx=(0, 4))
        ttk.Button(row, text="Priority...", command=self._request_priority).pack(side="left", padx=(8, 4))
        ttk.Button(row, text="Assign...", command=self._request_assign).pack(side="left", padx=(0, 4))
        ttk.Button(row, text="Satisfaction check", command=self._request_satisfaction).pack(side="left")
        ttk.Label(p, text="Resolving a request also schedules a check-in 3 days later. "
                          "Double-click a request to open the customer.", foreground=GREY).pack(anchor="w")

    def load_requests(self):
        choice = self.request_filter.get()
        return crm_service.list_requests(self.db, status=None if choice == "Open" else choice,
                                         assigned_to=self.person_filter.get().strip() or None,
                                         open_only=(choice == "Open"), limit=500)

    def show_requests(self, rows):
        tag = {"overdue": ("red",), "due_soon": ("amber",)}
        self._fill(self.request_tree, [
            (f"r{r['request_id']}|{r['customer_id']}",
             (r["request_id"], r["customer_name"], r["title"], r["priority"], r["status"], r.get("assigned_to") or "",
              _short(r.get("respond_by")) if r["state"] in ("overdue", "due_soon", "ok") else "answered"),
             tag.get(r["state"], ()))
            for r in rows])

    def refresh_requests(self):
        self._run(self.load_requests, self.show_requests, "Loading requests...")

    def _selected_request(self):
        iid = self._selected(self.request_tree)
        if not iid:
            self.status.set("Pick a request first.")
            return None
        return int(iid[1:].split("|")[0])

    def _request_change(self, **fields):
        rid = self._selected_request()
        if rid is not None:
            self._run(lambda: crm_service.update_request(self.db, rid, actor=self.actor, **fields),
                      lambda _r: (self.refresh_requests(), self.refresh_home()))

    def _request_priority(self):
        form = self._form("Change priority", [("priority", "Priority", REQUEST_PRIORITIES)])
        if form:
            self._request_change(priority=form["priority"])

    def _request_assign(self):
        form = self._form("Assign request", [("assigned_to", "Who handles it", None)])
        if form and form["assigned_to"]:
            self._request_change(assigned_to=form["assigned_to"])

    def _request_satisfaction(self):
        rid = self._selected_request()
        if rid is not None:
            self._run(lambda: crm_messages.satisfaction_check(self.db, rid), self._show_draft)

    # ------------------------------------------------------------------ Reports

    def _build_reports(self):
        tk, ttk, p = self.tk, self.ttk, self.reports
        bar = ttk.Frame(p)
        bar.pack(fill="x")
        self.report_kind = tk.StringVar(value=REPORT_KINDS[0][1])
        ttk.Combobox(bar, textvariable=self.report_kind, state="readonly", width=26,
                     values=[label for _k, label in REPORT_KINDS]).pack(side="left")
        ttk.Label(bar, text="From:").pack(side="left", padx=(8, 0))
        self.report_start = tk.StringVar()
        ttk.Entry(bar, textvariable=self.report_start, width=11).pack(side="left", padx=4)
        ttk.Label(bar, text="To:").pack(side="left")
        self.report_end = tk.StringVar()
        ttk.Entry(bar, textvariable=self.report_end, width=11).pack(side="left", padx=4)
        ttk.Button(bar, text="Run", command=self.run_report).pack(side="left", padx=4)
        ttk.Button(bar, text="Save as CSV", command=self.save_report).pack(side="left")
        ttk.Label(p, text="Dates are YYYY-MM-DD. Leave them empty for the last 90 days. "
                          "CSV files open in Excel.", foreground=GREY).pack(anchor="w", pady=(2, 0))
        self.report_title = ttk.Label(p, text="", font=("Arial", 10, "bold"))
        self.report_title.pack(anchor="w", pady=(6, 0))
        self.report_box = ttk.Frame(p)
        self.report_box.pack(fill="both", expand=True)
        self.report_note = ttk.Label(p, text="", foreground=GREY, wraplength=900, justify="left")
        self.report_note.pack(anchor="w")
        self.last_report = None

    def _report_key(self):
        label = self.report_kind.get()
        return next(k for k, lbl in REPORT_KINDS if lbl == label)

    def load_report(self):
        key = self._report_key()
        if key.startswith("growth:"):
            import crm_pwa_growth
            return crm_pwa_growth.results(self.db, kind=key[7:], start=self.report_start.get().strip(),
                                          end=self.report_end.get().strip())
        return crm_insights.report(self.db, self._report_key(), start=self.report_start.get().strip() or None,
                                   end=self.report_end.get().strip() or None)

    def show_report(self, rep):
        self.last_report = rep
        for child in self.report_box.winfo_children():
            child.destroy()
        cols = [(f"c{i}", name) for i, name in enumerate(rep["columns"])]
        box, tree = self._tree(self.report_box, cols, [max(90, 900 // max(1, len(cols)))] * len(cols), height=16)
        box.pack(fill="both", expand=True)
        self._fill(tree, [(f"row{i}", tuple(row), ()) for i, row in enumerate(rep["rows"])])
        self.report_title.config(text=rep["title"])
        self.report_note.config(text=rep.get("note") or ("" if rep["rows"] else "No rows for these dates."))

    def run_report(self):
        self._run(self.load_report, self.show_report, "Running report...")

    def save_report(self):
        def work():
            rep = self.load_report()
            return rep, crm_insights.export_csv(rep, self._report_key().replace(":", "_"))   # no ':' in Windows names

        def done(result):
            rep, path = result
            self.show_report(rep)
            self.status.set(f"Saved {path}")
        self._run(work, done, "Saving report...")

    # ------------------------------------------------------------------ Settings

    def _build_settings(self):
        tk, ttk, p = self.tk, self.ttk, self.settings
        self.setting_vars = {}

        def group(title, keys, save):
            box = ttk.LabelFrame(p, text=title, padding=(10, 6))
            box.pack(fill="x", pady=(0, 8))
            for i, (key, label) in enumerate(keys):
                ttk.Label(box, text=label).grid(row=i, column=0, sticky="w", padx=(0, 8), pady=2)
                var = tk.StringVar()
                ttk.Entry(box, textvariable=var, width=12).grid(row=i, column=1, sticky="w", pady=2)
                self.setting_vars[key] = var
            ttk.Button(box, text="Save", command=save).grid(row=len(keys), column=1, sticky="w", pady=(4, 0))
            return box

        group("Reply-time targets (hours)", [("Urgent", "Urgent"), ("High", "High"), ("Normal", "Normal"),
                                             ("Low", "Low")], self.save_targets)
        group("Customer health and win-back", [
            ("no_contact_days", "Days without contact before Watch"),
            ("overdue_invoice_days", "Days an invoice is overdue before At risk"),
            ("low_rating_days", "Days a 1 or 2 rating counts"),
            ("winback_months", "Months without a job for win-back")], self.save_health)
        box = group("Messages", [("business_name", "Business name used in templates")], self.save_business_name)
        box.grid_columnconfigure(1, weight=1)
        for child in box.grid_slaves(row=0, column=1):
            child.configure(width=36)

        rules = ttk.LabelFrame(p, text="Automatic follow-ups", padding=(10, 6))
        rules.pack(fill="both", expand=True)
        box, self.rule_tree = self._tree(rules, [("id", "#"), ("name", "Rule"), ("delay", "After (days)"),
                                                 ("on", "On")], [40, 360, 90, 50], height=4)
        box.pack(fill="both", expand=True)
        row = ttk.Frame(rules)
        row.pack(fill="x", pady=(4, 0))
        ttk.Button(row, text="Turn on/off", command=self._rule_toggle).pack(side="left")
        ttk.Button(row, text="Change days...", command=self._rule_days).pack(side="left", padx=4)

    def load_settings_data(self):
        db = self.db
        return {"targets": crm_service.get_response_targets(db), "health": crm_insights.get_settings(db),
                "business_name": crm_messages.get_business_name(db), "rules": crm_insights.list_rules(db)}

    def show_settings(self, data):
        for k, v in data["targets"].items():
            if k in self.setting_vars:
                self.setting_vars[k].set(f"{v:g}")
        for k, v in data["health"].items():
            if k in self.setting_vars:
                self.setting_vars[k].set(str(v))
        self.setting_vars["business_name"].set(data["business_name"] or "")
        self._fill(self.rule_tree, [(f"rule{r['rule_id']}", (r["rule_id"], r["name"], r["delay_days"],
                                                             "on" if r["enabled"] else "off"),
                                     () if r["enabled"] else ("grey",)) for r in data["rules"]])

    def load_settings(self):
        self._run(self.load_settings_data, self.show_settings, "Loading settings...")

    def _numbers(self, keys, cast):
        out = {}
        for k in keys:
            raw = self.setting_vars[k].get().strip()
            try:
                out[k] = cast(raw)
            except ValueError:
                raise crm_db.CRMError(f"'{raw}' is not a number.")
        return out

    def save_targets(self):
        self._run(lambda: crm_service.set_response_targets(
            self.db, **self._numbers(("Urgent", "High", "Normal", "Low"), float)),
            lambda _r: (self.status.set("Reply-time targets saved."), self.load_settings()))

    def save_health(self):
        self._run(lambda: crm_insights.set_settings(
            self.db, **self._numbers(("no_contact_days", "overdue_invoice_days", "low_rating_days",
                                      "winback_months"), int)),
            lambda _r: (self.status.set("Health settings saved."), self.load_settings()))

    def save_business_name(self):
        name = self.setting_vars["business_name"].get().strip()
        self._run(lambda: crm_messages.set_business_name(self.db, name),
                  lambda _r: self.status.set("Business name saved."))

    def _selected_rule(self):
        iid = self._selected(self.rule_tree)
        if not iid:
            self.status.set("Pick a rule first.")
            return None
        return int(iid[4:])

    def _rule_toggle(self):
        rid = self._selected_rule()
        if rid is None:
            return
        on = self.rule_tree.set(f"rule{rid}", "on") == "on"
        self._run(lambda: crm_insights.update_rule(self.db, rid, enabled=not on), lambda _r: self.load_settings())

    def _rule_days(self):
        rid = self._selected_rule()
        if rid is None:
            return
        form = self._form("Change rule", [("days", "Days after", None)],
                          initial={"days": self.rule_tree.set(f"rule{rid}", "delay")})
        if form and form["days"]:
            try:
                days = int(form["days"])
            except ValueError:
                self.status.set("Days must be a whole number.")
                return
            self._run(lambda: crm_insights.update_rule(self.db, rid, delay_days=days),
                      lambda _r: self.load_settings())
