"""
crm_gui_growth.py - the 💰 Sales and 📣 Marketing pages of the desktop CRM tab.

crm_gui.CRMTab calls add_pages(tab) once. The pages use the same actions as
the phone screens (crm_pwa_growth), so both show the same thing. Made to be
simple: plain words, big buttons, one short form at a time.

Rules are the CRM's own: messages are only drafted (the user sends them),
nothing is deleted (things are "put away"), and people who opted out are
always left out of group messages.
"""

import datetime

import crm_db
import crm_marketing as mk
import crm_pwa_growth as pg
import crm_sales
import crm_sales_tools

GREY = "#6b7280"
BIG = ("Arial", 11, "bold")
WHEN_CHOICES = ("tomorrow", "in 3 days", "in 1 week", "in 2 weeks")
HOW_CHOICES = (("Called", "call"), ("Texted", "sms"), ("Emailed", "email"), ("Met in person", "visit"),
               ("Just a note", "note"))
LOST_REASONS = ("Price", "Went with someone else", "No answer", "Not ready yet", "Other")
LEAD_FILTERS = (("Open", "open"), ("Now customers", "converted"), ("Not interested", "lost"))
SETUPS = (("home_services", "Home services", "New lead, Contacted, Site visit, Quote sent, Won"),
          ("software", "Software (like AI Prowler)", "New lead, Demo, Trial, Proposal, Won"),
          ("blank", "Keep it simple", "Open, Won, Lost"))
WHO_CHOICES = (("everyone", "All active customers"), ("win_back", "Customers we have not seen in a year"),
               ("recent_customers", "Customers from the last 12 months"), ("open_leads", "Open leads"))
TEMPLATE_NAMES = {"thank_you": "Thank you", "win_back": "We miss you", "seasonal_reminder": "Seasonal reminder",
                  "check_in": "Checking in", "trial_check_in": "Trial check-in"}
SEND_BY = (("Each person's favorite", "any"), ("Text", "sms"), ("Email", "email"))
METRIC_WORDS = {"jobs": "jobs", "revenue": "dollars", "leads": "new leads", "deals_won": "sales won",
                "reviews": "reviews asked"}


def add_pages(tab):
    """Add the Sales and Marketing pages after Customers. Returns the GrowthPages."""
    g = GrowthPages(tab)
    tab.growth = g
    return g


def _money(v):
    try:
        return f"${float(v or 0):,.2f}"
    except (TypeError, ValueError):
        return ""


def _day(iso):
    if not iso:
        return ""
    try:
        return datetime.date.fromisoformat(str(iso)[:10]).strftime("%a %b %d")
    except ValueError:
        return str(iso)[:10]


def _kind(s):
    return str(s or "").replace("_", " ").capitalize()


def _goal_words(p):
    m = METRIC_WORDS.get(p.get("goal_metric") or "")
    if not m or p.get("goal_target") is None:
        return ""
    if p["goal_metric"] == "revenue":
        return f"{_money(p.get('actual'))} of {_money(p['goal_target'])}"
    return f"{p.get('actual') or 0} of {p['goal_target']} {m}"


def _camp_words(c):
    if c["status"] == "archived":
        return "Put away"
    if not c["total"]:
        return f"Planned for {_day(c['send_on'])}" if c.get("send_on") else "Messages not made yet"
    if c["ready"]:
        return f"{c['ready']} left to send, {c['sent']} sent"
    return f"Finished, {c['sent']} sent"


def _start_dates():
    today = datetime.date.today()
    monday = today + datetime.timedelta(days=(7 - today.weekday()) or 7)
    first = (today.replace(day=1) + datetime.timedelta(days=32)).replace(day=1)
    return (("Today", today.isoformat()), ("Next Monday", monday.isoformat()),
            ("First of next month", first.isoformat()))


def _creator():
    """AI Prowler's own create_customer, so a new customer gets the normal
    CUST-#### number. None if it can't be reached from here."""
    if crm_sales_tools.CREATE_CUSTOMER:
        return crm_sales_tools.CREATE_CUSTOMER
    try:
        from ai_prowler_mcp import create_customer  # noqa: local import, heavy module
    except Exception:  # noqa: BLE001
        return None
    return lambda fields: create_customer(fields)


class GrowthPages:
    def __init__(self, tab):
        self.tab, self.tk, self.ttk = tab, tab.tk, tab.ttk
        self.ttk.Style().configure("CRMBig.TButton", font=BIG, padding=(14, 8))
        self.sales_data, self.mkt_data = {}, {}
        self.deals, self.leads, self.todo = {}, {}, {}
        self.camps, self.plans, self.steps_due = {}, {}, {}
        self.sales = self._page("💰 Sales", 2)
        self.marketing = self._page("📣 Marketing", 3)
        self._build_sales()
        self._build_marketing()

    # ------------------------------------------------------------------ plumbing

    def _page(self, title, index):
        frame = self.ttk.Frame(self.tab.pages, padding=6)
        index = min(index, len(self.tab.pages.tabs()))
        self.tab.pages.insert(index, frame, text=title)
        return frame

    def refresh(self):
        self.refresh_sales()
        self.refresh_marketing()

    def _do(self, action, params=None, then=None):
        """Run one of the shared CRM actions in the background, show its
        message in the status line, then call then(result)."""
        params = dict(params or {})

        def work():
            return pg.ACTIONS[action](self.tab.db, user=self.tab.actor, **params)

        def done(r):
            if isinstance(r, dict) and r.get("message"):
                self.tab.status.set(r["message"])
            if then:
                then(r)
        self.tab._run(work, done)

    def _big(self, parent, text, cmd):
        b = self.ttk.Button(parent, text=text, command=cmd, style="CRMBig.TButton")
        b.pack(side="left", padx=(0, 8), pady=4)
        return b

    def _title(self, parent, text):
        self.ttk.Label(parent, text=text, font=("Arial", 10, "bold")).pack(anchor="w", pady=(8, 0))

    def _buttons(self, parent, items):
        row = self.ttk.Frame(parent)
        row.pack(fill="x", pady=2)
        for text, cmd in items:
            self.ttk.Button(row, text=text, command=cmd).pack(side="left", padx=(0, 4))
        return row

    def _picked(self, tree, store, what):
        sel = tree.selection()
        if not sel or sel[0] not in store:
            self.tab.status.set(f"Pick {what} in the list first.")
            return None
        return store[sel[0]]

    def _confirm(self, title, text):
        if not self.tab.run_async:
            return True
        from tkinter import messagebox
        return messagebox.askyesno(title, text, parent=self.tab.root)

    def find_customer(self, text):
        """'CUST-0001' or part of a name/phone -> (customer_id, name). One match only."""
        text = (text or "").strip()
        if not text:
            raise crm_db.CRMError("Type a customer's name or ID.")
        try:
            p = crm_db.get_profile(self.tab.db, text.upper())
            return p["customer_id"], p["display_name"]
        except Exception:  # noqa: BLE001 - not an ID; search by name instead
            pass
        rows = crm_db.list_customers(self.tab.db, search=text, limit=20)
        exact = [r for r in rows if r["customer_id"].lower() == text.lower()]
        rows = exact or rows
        if not rows:
            raise crm_db.CRMError(f"No customer matches {text!r}.")
        if len(rows) > 1:
            names = ", ".join(r["display_name"] for r in rows[:5])
            raise crm_db.CRMError(f"More than one customer matches {text!r} ({names}). Type more of the name.")
        return rows[0]["customer_id"], rows[0]["display_name"]

    # ------------------------------------------------------------------ Sales page

    def _build_sales(self):
        tk, ttk, p = self.tk, self.ttk, self.sales
        top = ttk.Frame(p)
        top.pack(fill="x")
        self.sales_summary = ttk.Label(top, text="", font=BIG)
        self.sales_summary.pack(side="left")
        ttk.Button(top, text="↻ Refresh", command=self.refresh_sales).pack(side="right")

        self.setup_box = ttk.LabelFrame(p, text="What do you sell? Pick one to set up the steps a sale goes through.",
                                        padding=8)
        for key, label, steps in SETUPS:
            ttk.Button(self.setup_box, text=f"{label}\n{steps}",
                       command=lambda k=key: self.choose_setup(k)).pack(side="left", padx=(0, 8))
        self._setup_shown = False

        self.sales_big = ttk.Frame(p)
        self.sales_big.pack(fill="x", pady=(6, 0))
        self._big(self.sales_big, "➕ New lead (someone who might buy)", self.new_lead)
        self._big(self.sales_big, "➕ New deal (a sale you are working on)", self.new_deal)
        self._big(self.sales_big, "💲 What you sell and prices", self.products)
        self._big(self.sales_big, "🧪 Free-trial sign-ups", self.trials)

        self._title(p, "To do (double-click to open)")
        box, self.todo_tree = self.tab._tree(p, [("what", "What"), ("who", "Who"), ("why", "Why")],
                                             [260, 220, 360], height=4)
        box.pack(fill="both", expand=True)
        self.todo_tree.bind("<Double-1>", lambda e: self._todo_open())

        self._title(p, "Your deals")
        box, self.deal_tree = self.tab._tree(p, [("deal", "Deal"), ("who", "Who"), ("value", "Value"),
                                                 ("step", "Step"), ("next", "Next step")],
                                             [240, 180, 90, 110, 260], height=7)
        box.pack(fill="both", expand=True)
        self._buttons(p, (("Move to step...", self.deal_move), ("🏆 Won it!", self.deal_won),
                          ("Lost it...", self.deal_lost), ("Next step or note...", self.deal_next),
                          ("Open customer", self.deal_customer), ("📅 Dates and setup...", self.deal_account)))

        bar = ttk.Frame(p)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Label(bar, text="Leads", font=("Arial", 10, "bold")).pack(side="left")
        self.lead_filter = tk.StringVar(value=LEAD_FILTERS[0][0])
        combo = ttk.Combobox(bar, textvariable=self.lead_filter, state="readonly", width=16,
                             values=[f[0] for f in LEAD_FILTERS])
        combo.pack(side="left", padx=8)
        combo.bind("<<ComboboxSelected>>", lambda e: self.refresh_sales())
        box, self.lead_tree = self.tab._tree(p, [("name", "Name"), ("want", "Wants"), ("source", "Found you by"),
                                                 ("phone", "Phone or email"), ("last", "Last contact")],
                                             [220, 200, 110, 170, 130], height=6)
        box.pack(fill="both", expand=True)
        self._buttons(p, (("Log a call or note...", self.lead_log), ("Start a deal", self.lead_deal),
                          ("They bought: make customer", self.lead_convert), ("Not interested...", self.lead_lost)))

    def load_sales(self):
        db = self.tab.db
        status = dict(LEAD_FILTERS).get(self.lead_filter.get(), "open")
        return {"home": pg.sales_home(db), "leads": pg.leads(db, status=status)["leads"]}

    def show_sales(self, data):
        d = self.sales_data = data["home"]
        c = d["counts"]
        if d.get("trial_import"):                 # sign-up files picked up from the trial folder
            self.tab.status.set(d["trial_import"])
        self.sales_summary.config(text=(
            f"Open deals {_money(c['open_value'])} ({c['open_deals']})     Leads {c['open_leads']} "
            f"({c['new_leads']} new)     Won this month {_money(c['won_month'])} ({c['won_month_count']})"))
        if not d.get("setup") and not self._setup_shown:
            self.setup_box.pack(fill="x", pady=(6, 0), before=self.sales_big)
            self._setup_shown = True
        elif d.get("setup") and self._setup_shown:
            self.setup_box.pack_forget()
            self._setup_shown = False
        self.todo = {}
        rows = []
        for i, t in enumerate(d["todo"]):
            iid = f"t{i}"
            self.todo[iid] = t
            if t["type"] == "deal":
                rows.append((iid, (f"Deal: {t['title']}", t.get("who") or "",
                                   t["why"] + (f": {t['next_step']}" if t.get("next_step") else "")), ()))
            else:
                rows.append((iid, (f"Lead: {t['name']}", t.get("phone") or t.get("email") or "", t["why"]), ()))
        self.tab._fill(self.todo_tree, rows)
        self.deals = {}
        rows = []
        for s in d["stages"]:
            for dl in s["deals"]:
                iid = f"d{dl['deal_id']}"
                self.deals[iid] = dl
                nxt = (dl.get("next_step") or "") + (f" ({_day(dl['next_step_at'])})" if dl.get("next_step_at") else "")
                rows.append((iid, (dl["title"], dl.get("who") or "", _money(dl["value"]), dl["stage"], nxt), ()))
        self.tab._fill(self.deal_tree, rows)
        self.leads = {}
        rows = []
        for l in data["leads"]:
            iid = f"l{l['lead_id']}"
            self.leads[iid] = l
            name = l["name"] + (f" ({l['company']})" if l.get("company") and l["company"] != l["name"] else "")
            rows.append((iid, (name, l.get("interest") or "", l.get("source") or "", l.get("phone") or l.get("email") or "",
                               (l.get("last_contact_at") or "")[:10] or "New"), ()))
        self.tab._fill(self.lead_tree, rows)

    def refresh_sales(self):
        self.tab._run(self.load_sales, self.show_sales, "Loading sales...")

    def choose_setup(self, key):
        self._do("sales_setup", {"setup": key}, lambda r: self.refresh_sales())

    def deal_account(self, dl=None):
        """📅 Dates and setup: trial / renewal dates, reminders, setup checklist (crm_gui_extras)."""
        dl = dl or self._deal()
        if dl:
            import crm_gui_extras
            return crm_gui_extras.deal_account(self, dl["deal_id"])

    def seasonal(self):
        """🍂 Seasonal reminders window (crm_gui_extras)."""
        import crm_gui_extras
        return crm_gui_extras.seasonal(self)

    def products(self):
        """💲 What you sell and prices window (crm_gui_extras)."""
        import crm_gui_extras
        return crm_gui_extras.products(self)

    def trials(self):
        """🧪 Free-trial sign-ups window (crm_gui_extras)."""
        import crm_gui_extras
        return crm_gui_extras.trials(self)

    def _todo_open(self):
        t = self._picked(self.todo_tree, self.todo, "a row")
        if not t:
            return
        if t.get("task_id"):            # a demo / trial / renewal reminder
            return self.deal_account(t)
        if t["type"] == "deal":
            self.deal_tree.selection_set(f"d{t['deal_id']}")
            self.deal_next()
        else:
            self.lead_filter.set(LEAD_FILTERS[0][0])
            if f"l{t['lead_id']}" in self.lead_tree.get_children():
                self.lead_tree.selection_set(f"l{t['lead_id']}")
            self.lead_log()

    def new_lead(self):
        sources = list(self.sales_data.get("sources") or crm_sales.LEAD_SOURCES)
        form = self.tab._form("New lead: someone who might buy", [
            ("name", "Name", None), ("phone", "Phone", None), ("email", "Email", None),
            ("company", "Business name (optional)", None), ("interest", "What do they want? (optional)", None),
            ("source", "How did they find you?", ["(not sure)"] + sources),
            ("referrer", "Did a customer send them? Name or ID (optional)", None)])
        if not form:
            return
        if not form["name"] and not form["company"]:
            self.tab.status.set("Add a name.")
            return
        if not form["phone"] and not form["email"]:
            self.tab.status.set("Add a phone number or an email.")
            return
        params = {k: form[k] for k in ("name", "phone", "email", "company", "interest")}
        params["source"] = "" if form["source"] == "(not sure)" else form["source"]
        if form["referrer"]:
            try:
                params["referrer_id"] = self.find_customer(form["referrer"])[0]
            except crm_db.CRMError as exc:
                return self.tab._error(exc)

        def done(r):
            self.refresh_sales()
            if r.get("thank_you"):
                self.tab._show_draft(r["thank_you"])
        self._do("lead_create", params, done)

    def _deal_form(self, title, who):
        prods = self.sales_data.get("products") or []
        fields = [("title", "What are you selling?", None), ("value", "How much? ($)", None)]
        if prods:
            fields.append(("product", "Product (optional)", ["None"] + [f"{x['name']} ({_money(x['price'])})"
                                                                         for x in prods]))
        fields += [("next_step", "Next step (optional)", None), ("when", "When", WHEN_CHOICES)]
        if who is None:
            fields.insert(0, ("who", "Customer: name or ID", None))
        form = self.tab._form(title, fields, initial={"who": self.tab.customer_id or ""})
        if not form:
            return None
        if not form["title"]:
            self.tab.status.set("Say what you are selling.")
            return None
        params = {"title": form["title"], "value": form["value"]}
        if prods and form.get("product") and form["product"] != "None":
            params["product_id"] = prods[[f"{x['name']} ({_money(x['price'])})" for x in prods]
                                         .index(form["product"])]["product_id"]
        if form["next_step"]:
            params["next_step"], params["next_step_at"] = form["next_step"], form["when"]
        return form, params

    def new_deal(self):
        got = self._deal_form("New deal: a sale you are working on", None)
        if not got:
            return
        form, params = got
        try:
            params["customer_id"] = self.find_customer(form["who"])[0]
        except crm_db.CRMError as exc:
            return self.tab._error(exc)
        self._do("deal_create", params, lambda r: self.refresh_sales())

    def _deal(self):
        return self._picked(self.deal_tree, self.deals, "a deal")

    def deal_move(self):
        dl = self._deal()
        if not dl:
            return
        steps = [s["name"] for s in self.sales_data.get("all_stages", []) if s["kind"] == "open"]
        form = self.tab._form(f"Move {dl['title']}", [("stage", "Move to", steps)], initial={"stage": dl["stage"]})
        if form and form["stage"]:
            self._do("deal_update", {"deal_id": dl["deal_id"], "stage": form["stage"]}, lambda r: self.refresh_sales())

    def deal_won(self):
        dl = self._deal()
        if dl:
            won = [s["name"] for s in self.sales_data.get("all_stages", []) if s["kind"] == "won"] or ["Won"]
            self._do("deal_update", {"deal_id": dl["deal_id"], "stage": won[0]}, lambda r: self.refresh_sales())

    def deal_lost(self):
        dl = self._deal()
        if not dl:
            return
        form = self.tab._form("Lost it: why?", [("why", "Why? This helps you see what to change.", LOST_REASONS)])
        if form:
            lost = [s["name"] for s in self.sales_data.get("all_stages", []) if s["kind"] == "lost"] or ["Lost"]
            self._do("deal_update", {"deal_id": dl["deal_id"], "stage": lost[0], "lost_reason": form["why"]},
                     lambda r: self.refresh_sales())

    def deal_next(self):
        dl = self._deal()
        if not dl:
            return
        form = self.tab._form(f"{dl['title']}: next step", [
            ("next_step", "Next step", None), ("when", "When", WHEN_CHOICES), ("note", "What happened? (optional)", None)],
            initial={"next_step": dl.get("next_step") or ""})
        if not form:
            return
        params = {"deal_id": dl["deal_id"]}
        if form["next_step"]:
            params["next_step"], params["next_step_at"] = form["next_step"], form["when"]
        if form["note"]:
            params["log_note"], params["log_channel"] = form["note"], "note"
        if len(params) == 1:
            self.tab.status.set("Add a next step or a note.")
            return
        self._do("deal_update", params, lambda r: self.refresh_sales())

    def deal_customer(self):
        dl = self._deal()
        if dl and dl.get("customer_id"):
            self.tab.open_customer(dl["customer_id"])
        elif dl:
            self.tab.status.set("This deal is for a lead, not a customer yet.")

    def _lead(self):
        return self._picked(self.lead_tree, self.leads, "a lead")

    def lead_log(self):
        l = self._lead()
        if not l:
            return
        form = self.tab._form(f"{l['name']}: what happened?", [
            ("how", "How", [h[0] for h in HOW_CHOICES]), ("note", "What happened? (optional)", None)])
        if form:
            how = dict(HOW_CHOICES).get(form["how"], "note")
            self._do("lead_update", {"lead_id": l["lead_id"], "log_channel": how, "log_note": form["note"] or form["how"]},
                     lambda r: self.refresh_sales())

    def lead_deal(self):
        l = self._lead()
        if not l:
            return
        got = self._deal_form(f"New deal for {l['name']}", l["name"])
        if got:
            params = got[1]
            params["lead_id"] = l["lead_id"]
            self._do("deal_create", params, lambda r: self.refresh_sales())

    def lead_convert(self):
        l = self._lead()
        if not l:
            return
        if l["status"] != "open":
            self.tab.status.set("Only open leads can become customers.")
            return
        creator = _creator()
        customer_id = ""
        if creator is None:
            form = self.tab._form("Link to a customer", [
                ("who", "Adding customers is not available here. Which existing customer is it? (name or ID)", None)])
            if not form:
                return
            try:
                customer_id = self.find_customer(form["who"])[0]
            except crm_db.CRMError as exc:
                return self.tab._error(exc)
        elif not self._confirm("Make them a customer?",
                               f"Add {l['name']} to your AI Prowler customers? Their deals move with them."):
            return
        lid, actor = l["lead_id"], self.tab.actor

        def work():
            return crm_sales.convert_lead(self.tab.db, lid, create_customer=creator, customer_id=customer_id,
                                          actor=actor)

        def done(r):
            self.tab.status.set(f"Now a customer ({r['customer_id']}).")
            self.refresh_sales()
            self.tab.refresh_customers()
        self.tab._run(work, done)

    def lead_lost(self):
        l = self._lead()
        if not l:
            return
        form = self.tab._form("Not interested: why?", [("why", "Why? This helps you see what to change.", LOST_REASONS)])
        if form:
            self._do("lead_update", {"lead_id": l["lead_id"], "status": "lost", "lost_reason": form["why"]},
                     lambda r: self.refresh_sales())

    # ------------------------------------------------------------------ Marketing page

    def _build_marketing(self):
        ttk, p = self.ttk, self.marketing
        top = ttk.Frame(p)
        top.pack(fill="x")
        ttk.Label(top, text="The CRM writes the messages. You check them and send them yourself. "
                            "People who opted out are always left out.", foreground=GREY).pack(side="left")
        ttk.Button(top, text="↻ Refresh", command=self.refresh_marketing).pack(side="right")
        big = ttk.Frame(p)
        big.pack(fill="x", pady=(6, 0))
        self._big(big, "👥 Message a group", self.group_message)
        self._big(big, "⭐ Ask for reviews", self.reviews)
        self._big(big, "🎁 Thank a referral", self.referral)
        self._big(big, "🗺 Make a plan", self.new_plan)
        self._big(big, "🍂 Seasonal reminders", self.seasonal)

        self._title(p, "To do today")
        box, self.due_tree = self.tab._tree(p, [("what", "What"), ("plan", "Plan"), ("due", "Due")],
                                            [360, 220, 120], height=3)
        box.pack(fill="both", expand=True)
        self._buttons(p, (("Open messages", self.due_messages), ("✓ Done", self.due_done)))

        self._title(p, "Group messages")
        box, self.camp_tree = self.tab._tree(p, [("name", "Name"), ("to", "To"), ("how", "Send by"),
                                                 ("status", "Where it is")],
                                             [240, 240, 90, 250], height=5)
        box.pack(fill="both", expand=True)
        self.camp_tree.bind("<Double-1>", lambda e: self.campaign_messages())
        self._buttons(p, (("Show the messages...", self.campaign_messages), ("Make the messages", self.campaign_make),
                          ("Put away", self.campaign_archive)))

        self._title(p, "Plans")
        box, self.plan_tree = self.tab._tree(p, [("plan", "Plan"), ("status", "Status"), ("dates", "Dates"),
                                                 ("goal", "Goal"), ("spent", "Spent")],
                                             [200, 140, 200, 180, 140], height=4)
        box.pack(fill="both", expand=True)
        self.plan_tree.bind("<Double-1>", lambda e: self.plan_steps())
        self._buttons(p, (("Show steps...", self.plan_steps), ("✓ Approve plan", self.plan_approve),
                          ("Mark plan finished", self.plan_finish)))

    def load_marketing(self):
        return pg.marketing_home(self.tab.db)

    def show_marketing(self, d):
        self.mkt_data = d
        self.steps_due = {f"s{s['step_id']}": s for s in d["steps_due"]}
        self.tab._fill(self.due_tree, [(iid, (s["title"], s.get("plan") or "", _day(s["due_date"])), ())
                                       for iid, s in self.steps_due.items()])
        self.camps = {f"c{c['campaign_id']}": c for c in d["campaigns"]}
        how = {"sms": "Text", "email": "Email"}
        self.tab._fill(self.camp_tree, [(iid, (c["name"], c.get("list_name") or "", how.get(c["channel"], "Favorite"),
                                               _camp_words(c)), ("grey",) if c["status"] == "archived" else ())
                                        for iid, c in self.camps.items()])
        self.plans = {f"p{x['plan_id']}": x for x in d["plans"]}
        words = {"draft": "Waiting for approval", "approved": "Running", "done": "Finished"}
        self.tab._fill(self.plan_tree, [
            (iid, (x["name"], words.get(x["status"], x["status"]), f"{_day(x['start_date'])} to {_day(x['end_date'])}",
                   _goal_words(x), f"{_money(x['spent'])} of {_money(x['budget'])}" if x["budget"] else ""),
             ("amber",) if x["status"] == "draft" else ())
            for iid, x in self.plans.items()])

    def refresh_marketing(self):
        self.tab._run(self.load_marketing, self.show_marketing, "Loading marketing...")

    # -- To do today

    def due_messages(self):
        s = self._picked(self.due_tree, self.steps_due, "a step")
        if s and s.get("campaign_id"):
            self.campaign_messages(s["campaign_id"])
        elif s and s.get("kind") == "review_requests":
            self.reviews()
        elif s:
            self.tab.status.set("This step has no messages. Tap Done when you have done it.")

    def due_done(self):
        s = self._picked(self.due_tree, self.steps_due, "a step")
        if s:
            self.step_done(s)

    def step_done(self, s, then=None):
        params = {"step_id": s["step_id"], "status": "done"}
        if s.get("kind") in ("flyer", "ad", "event"):
            form = self.tab._form("Done: what did it cost?", [("cost", "Cost ($, optional)", None)])
            if form is None:
                return
            params["cost"] = form["cost"]
        self._do("step_update", params, lambda r: (self.refresh_marketing(), then and then()))

    # -- Message a group (one simple window)

    def make_group_message(self, who, text, name="", channel="any", subject="", template=""):
        """Save the group message and write one draft per person. Nothing is sent."""
        if not (text or "").strip():
            self.tab.status.set("Write the message first.")
            return
        params = {"name": name or f"{TEMPLATE_NAMES.get(template, 'Message')} {datetime.date.today():%b %d}",
                  "text": text, "subject": subject, "channel": channel, "make_drafts": True}
        if str(who).startswith("list:"):
            params["list_id"] = int(str(who)[5:])
        else:
            params["preset"] = who

        def done(r):
            self.refresh_marketing()
            self.campaign_messages(r["campaign_id"])
        self._do("campaign_create", params, done)

    def group_message(self):
        tk, ttk = self.tk, self.ttk
        d = self.mkt_data or self.load_marketing()
        win = tk.Toplevel(self.tab.root)
        win.title("Message a group")
        win.transient(self.tab.root)
        f = ttk.Frame(win, padding=14)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="1. Who should get it?", font=BIG).pack(anchor="w")
        who = tk.StringVar(value="everyone")
        counts = {"everyone": d.get("everyone")}
        counts.update({k: v["count"] for k, v in (d.get("presets") or {}).items()})
        names = dict(WHO_CHOICES)
        for key, label in WHO_CHOICES:
            n = counts.get(key)
            ttk.Radiobutton(f, text=f"{label}" + (f"  ({n})" if n is not None else ""), value=key,
                            variable=who).pack(anchor="w", padx=12)
        for l in d.get("lists") or []:
            if l["name"] not in names.values():
                names[f"list:{l['list_id']}"] = l["name"]
                ttk.Radiobutton(f, text=f"{l['name']}  ({l['count']})", value=f"list:{l['list_id']}",
                                variable=who).pack(anchor="w", padx=12)

        ttk.Label(f, text="2. What should it say?", font=BIG).pack(anchor="w", pady=(10, 0))
        tpls = [t for t in d.get("templates") or [] if t["name"] in TEMPLATE_NAMES]
        row = ttk.Frame(f)
        row.pack(fill="x", padx=12)
        ttk.Label(row, text="Start from:").pack(side="left")
        chosen = {"name": "", "subject": ""}
        text = tk.Text(f, width=70, height=7, wrap="word")

        def use(t):
            chosen.update(name=t["name"], subject=t.get("subject") or "")
            text.delete("1.0", "end")
            text.insert("1.0", t["body"])
        for t in tpls:
            ttk.Button(row, text=TEMPLATE_NAMES[t["name"]], command=lambda t=t: use(t)).pack(side="left", padx=4)
        text.pack(fill="both", expand=True, padx=12, pady=4)
        ttk.Label(f, text="{first_name} becomes each person's first name. An opt-out line is added for you.",
                  foreground=GREY).pack(anchor="w", padx=12)

        ttk.Label(f, text="3. Name it and pick how to send", font=BIG).pack(anchor="w", pady=(10, 0))
        row = ttk.Frame(f)
        row.pack(fill="x", padx=12)
        ttk.Label(row, text="Name (just for you):").pack(side="left")
        name = tk.StringVar()
        ttk.Entry(row, textvariable=name, width=30).pack(side="left", padx=4)
        channel = tk.StringVar(value="any")
        for label, key in SEND_BY:
            ttk.Radiobutton(row, text=label, value=key, variable=channel).pack(side="left", padx=4)

        ttk.Label(f, text="Nothing is sent. The CRM writes one personal message for each person; you send them.",
                  foreground=GREY).pack(anchor="w", pady=(10, 0))

        def make():
            body = text.get("1.0", "end").strip()
            if not body:
                self.tab.status.set("Write the message first.")
                return
            win.destroy()
            self.make_group_message(who.get(), body, name.get().strip(), channel.get(), chosen["subject"],
                                    chosen["name"])
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=4)
        ttk.Button(bar, text="Make the messages", command=make, style="CRMBig.TButton").pack(side="right")

    # -- One group message: the drafts

    def _camp(self):
        return self._picked(self.camp_tree, self.camps, "a group message")

    def campaign_make(self):
        c = self._camp()
        if c:
            self._do("campaign_drafts", {"campaign_id": c["campaign_id"]}, lambda r: self.refresh_marketing())

    def campaign_archive(self):
        c = self._camp()
        if c and self._confirm("Put away", f"Put away {c['name']!r}? It stays in your records."):
            self._do("campaign_archive", {"campaign_id": c["campaign_id"]}, lambda r: self.refresh_marketing())

    def campaign_messages(self, campaign_id=None):
        if campaign_id is None:
            c = self._camp()
            if not c:
                return
            campaign_id = c["campaign_id"]
        self.tab._run(lambda: pg.campaign(self.tab.db, campaign_id=campaign_id), self._messages_window,
                      "Loading messages...")

    def mark_message(self, draft_id, status, then=None):
        self._do("draft_mark", {"draft_id": draft_id, "status": status},
                 lambda r: (self.refresh_marketing(), then and then()))

    def _messages_window(self, data):
        tk, ttk = self.tk, self.ttk
        c = data["campaign"]
        win = tk.Toplevel(self.tab.root)
        win.title(f"{c['name']}: messages (not sent)")
        win.transient(self.tab.root)
        f = ttk.Frame(win, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text=c["name"], font=BIG).pack(anchor="w")
        if not c["total"]:
            ttk.Label(f, text="The messages are not made yet. Use \"Make the messages\".").pack(anchor="w")
            ttk.Button(f, text="Close", command=win.destroy).pack(anchor="e")
            return
        ttk.Label(f, text="How to send: pick a person, Copy the message, send it from your phone or email, "
                          "then tap Mark sent.", foreground=GREY).pack(anchor="w")
        box, tree = self.tab._tree(f, [("who", "Who"), ("how", "Send by"), ("to", "To"), ("status", "Status")],
                                   [200, 70, 200, 260], height=10)
        box.pack(fill="both", expand=True, pady=4)
        text = tk.Text(f, width=80, height=6, wrap="word")
        text.pack(fill="both", expand=True)
        drafts = {}
        words = {"ready": "Ready to send", "sent": "Sent", "skipped": "Skipped", "blocked": "Left out"}

        def fill(rows):
            drafts.clear()
            out = []
            for x in rows:
                iid = f"m{x['draft_id']}"
                drafts[iid] = x
                status = words.get(x["status"], x["status"])
                if x["status"] == "blocked" and x.get("blocked_reason"):
                    status += f": {x['blocked_reason']}"
                out.append((iid, (x["who"], "Email" if x["channel"] == "email" else "Text", x.get("to_addr") or "",
                                  status), ("grey",) if x["status"] != "ready" else ()))
            self.tab._fill(tree, out)

        def picked():
            sel = tree.selection()
            return drafts.get(sel[0]) if sel else None

        def show(_e=None):
            x = picked()
            text.delete("1.0", "end")
            if x:
                text.insert("1.0", (f"Subject: {x['subject']}\n\n" if x.get("subject") else "") + (x.get("body") or ""))

        def reload():
            self.tab._run(lambda: pg.campaign(self.tab.db, campaign_id=c["campaign_id"]),
                          lambda d: fill(d["drafts"]))

        def copy():
            x = picked()
            if x:
                self.tab.root.clipboard_clear()
                self.tab.root.clipboard_append(x.get("body") or "")
                self.tab.status.set(f"Copied the message for {x['who']}.")

        def mark(status):
            x = picked()
            if not x:
                self.tab.status.set("Pick a person first.")
            elif x["status"] == "blocked":
                self.tab.status.set(f"{x['who']} is left out: {x.get('blocked_reason') or 'do not contact'}.")
            else:
                self.mark_message(x["draft_id"], status, reload)

        tree.bind("<<TreeviewSelect>>", show)
        fill(data["drafts"])
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(6, 0))
        def open_email():
            x = picked()
            if not x:
                self.tab.status.set("Pick a person first.")
            elif x["status"] == "blocked":
                self.tab.status.set(f"{x['who']} is left out: {x.get('blocked_reason') or 'do not contact'}.")
            elif x["channel"] != "email" or not x.get("to_addr"):
                self.tab.status.set(f"{x['who']} gets a text: Copy it and send it from your phone.")
            else:
                import crm_lead_drafts
                crm_lead_drafts.open_in_email(x["to_addr"], x.get("subject") or "", x.get("body") or "")
                self.tab.status.set(f"Opened {x['who']}'s email. Send it there, then tap Mark sent.")

        ttk.Button(bar, text="Copy", command=copy).pack(side="left")
        ttk.Button(bar, text="✉ Open in Email", command=open_email).pack(side="left", padx=(4, 0))
        ttk.Button(bar, text="✓ Mark sent", command=lambda: mark("sent")).pack(side="left", padx=4)
        ttk.Button(bar, text="Skip", command=lambda: mark("skipped")).pack(side="left")
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
        # Many people: save them all to a file for mail merge, then tick them all sent (crm_gui_extras).
        import crm_gui_extras
        bar2 = ttk.Frame(f)
        bar2.pack(fill="x", pady=(4, 0))
        ttk.Label(bar2, text="Many people?", foreground=GREY).pack(side="left")
        ttk.Button(bar2, text="💾 Save all to a file...",
                   command=lambda: crm_gui_extras.save_messages(self, c["campaign_id"], lambda r: reload())
                   ).pack(side="left", padx=4)
        ttk.Button(bar2, text="✓ I sent them all",
                   command=lambda: crm_gui_extras.all_sent(self, c["campaign_id"],
                                                           lambda r: (reload(), self.refresh_marketing()))
                   ).pack(side="left")

    # -- Reviews

    def reviews(self):
        d = self.mkt_data or self.load_marketing()
        if not d.get("review_link"):
            form = self.tab._form("Your review link", [
                ("link", "Paste the link where customers leave you a review (for example your Google review page)",
                 None)])
            if not form or not form["link"]:
                return

            def again(_r):
                self.mkt_data = self.load_marketing()
                self.reviews()
            return self._do("review_link", {"link": form["link"]}, again)
        rows = d.get("reviews") or []
        if not rows:
            self.tab.status.set("No one to ask for a review right now. Check back after your next jobs.")
            return
        tk, ttk = self.tk, self.ttk
        win = tk.Toplevel(self.tab.root)
        win.title("Ask for reviews")
        win.transient(self.tab.root)
        f = ttk.Frame(win, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="Happy customers from the last two weeks. Nobody is asked twice in 90 days.",
                  foreground=GREY).pack(anchor="w")
        box, tree = self.tab._tree(f, [("who", "Customer"), ("why", "Why")], [220, 360], height=8)
        box.pack(fill="both", expand=True, pady=4)
        rows_by = {f"r{i}": r for i, r in enumerate(rows)}
        self.tab._fill(tree, [(iid, (r["name"], r["why"]), ()) for iid, r in rows_by.items()])
        last = {}

        def ask():
            sel = tree.selection()
            if not sel:
                self.tab.status.set("Pick a customer first.")
                return
            self.ask_review(rows_by[sel[0]], last)

        def sent():
            if not last.get("id"):
                self.tab.status.set("Write the ask first.")
                return
            self._do("review_mark", {"review_request_id": last.pop("id"), "status": "sent"},
                     lambda r: self.refresh_marketing())
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Button(bar, text="Write the ask", command=ask, style="CRMBig.TButton").pack(side="left")
        ttk.Button(bar, text="✓ I sent it", command=sent).pack(side="left", padx=6)
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")

    def ask_review(self, row, last=None):
        def done(r):
            if last is not None:
                last["id"] = r["draft"].get("review_request_id")
            self.tab._show_draft(r["draft"])
        self._do("review_draft", {"customer_id": row["customer_id"], "ref": row.get("ref") or ""}, done)

    # -- Referrals

    def referral(self):
        form = self.tab._form("Thank a referral", [
            ("referrer", "Who sent you a customer? (name or ID)", None),
            ("referred", "Who did they send you? (name or ID)", None)],
            initial={"referrer": self.tab.customer_id or ""})
        if not form:
            return
        try:
            a = self.find_customer(form["referrer"])[0]
            b = self.find_customer(form["referred"])[0]
        except crm_db.CRMError as exc:
            return self.tab._error(exc)
        self._do("referral_add", {"referrer_id": a, "referred_customer_id": b},
                 lambda r: self.tab._show_draft(r["thank_you"]))

    # -- Plans

    def new_plan(self):
        d = self.mkt_data or self.load_marketing()
        tpls = d.get("plan_templates") or {k: {"label": v["label"], "goal": v["goal"], "days": v["days"],
                                               "steps": len(v["steps"])} for k, v in mk.PLAN_TEMPLATES.items()}
        labels = [f"{v['label']}: {v['goal']} ({v['steps']} steps, {v['days']} days)" for v in tpls.values()]
        starts = _start_dates()
        form = self.tab._form("Make a plan (nothing happens until you approve it)", [
            ("plan", "Pick a ready-made plan", labels), ("start", "Start", [s[0] for s in starts]),
            ("budget", "Budget ($, optional)", None)])
        if not form:
            return
        key = list(tpls)[labels.index(form["plan"])] if form["plan"] in labels else list(tpls)[0]
        start = dict(starts).get(form["start"], starts[0][1])

        def done(r):
            self.refresh_marketing()
            self.plan_steps(r["plan_id"])
        self._do("plan_create", {"template": key, "start": start, "budget": form["budget"]}, done)

    def _plan(self):
        return self._picked(self.plan_tree, self.plans, "a plan")

    def plan_approve(self):
        x = self._plan()
        if not x:
            return
        if x["status"] != "draft":
            self.tab.status.set("This plan is already approved.")
            return
        self._do("plan_update", {"plan_id": x["plan_id"], "status": "approved"}, lambda r: self.refresh_marketing())

    def plan_finish(self):
        x = self._plan()
        if x and self._confirm("Finish plan", f"Mark {x['name']!r} finished?"):
            self._do("plan_update", {"plan_id": x["plan_id"], "status": "done"}, lambda r: self.refresh_marketing())

    def plan_steps(self, plan_id=None):
        if plan_id is None:
            x = self._plan()
            if not x:
                return
            plan_id = x["plan_id"]
        self.tab._run(lambda: pg.plan(self.tab.db, plan_id=plan_id), self._plan_window, "Loading plan...")

    def _plan_window(self, data):
        tk, ttk = self.tk, self.ttk
        p = data["plan"]
        win = tk.Toplevel(self.tab.root)
        win.title(f"Plan: {p['name']}")
        win.transient(self.tab.root)
        f = ttk.Frame(win, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text=p["name"], font=BIG).pack(anchor="w")
        ttk.Label(f, text=f"{p.get('goal') or ''}\n{_day(p['start_date'])} to {_day(p['end_date'])}"
                          + (f"\nGoal: {_goal_words(p)}" if _goal_words(p) else "")
                          + (f"\nSpent {_money(p['spent'])} of {_money(p['budget'])}" if p["budget"] else ""),
                  justify="left").pack(anchor="w")
        if p["status"] == "draft":
            ttk.Label(f, text="This plan is waiting for you. Nothing happens until you approve it.",
                      foreground="#b26a00").pack(anchor="w", pady=4)

            def approve():
                win.destroy()
                self._do("plan_update", {"plan_id": p["plan_id"], "status": "approved"},
                         lambda r: (self.refresh_marketing(), self.plan_steps(p["plan_id"])))
            ttk.Button(f, text="✓ Approve this plan", command=approve, style="CRMBig.TButton").pack(anchor="w")
        box, tree = self.tab._tree(f, [("due", "When"), ("step", "Step"), ("kind", "Kind"), ("status", "Status")],
                                   [110, 330, 130, 100], height=8)
        box.pack(fill="both", expand=True, pady=4)
        steps = {f"s{s['step_id']}": s for s in data["steps"]}
        self.tab._fill(tree, [(iid, (_day(s["due_date"]), s["title"], _kind(s["kind"]),
                                     {"open": "To do"}.get(s["status"], s["status"].capitalize())),
                               ("grey",) if s["status"] != "open" else ()) for iid, s in steps.items()])

        def picked():
            sel = tree.selection()
            if not sel:
                self.tab.status.set("Pick a step first.")
                return None
            return steps[sel[0]]

        def again():
            win.destroy()
            self.plan_steps(p["plan_id"])

        def done():
            s = picked()
            if s and s["status"] == "open":
                self.step_done(s, again)

        def skip():
            s = picked()
            if s and s["status"] == "open":
                self._do("step_update", {"step_id": s["step_id"], "status": "skipped"},
                         lambda r: (self.refresh_marketing(), again()))

        def messages():
            s = picked()
            if s and s.get("campaign_id"):
                self.campaign_messages(s["campaign_id"])
            elif s:
                self.tab.status.set("This step has no messages.")
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Button(bar, text="✓ Done", command=done).pack(side="left")
        ttk.Button(bar, text="Skip", command=skip).pack(side="left", padx=4)
        ttk.Button(bar, text="Messages", command=messages).pack(side="left")
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="right")
