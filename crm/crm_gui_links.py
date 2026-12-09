"""CRM section on the AI-Prowler Business tab (2026-12-06, Jamie).

"Add a new section in the business tab" with the CRM app's address and the
settings it needs, like the Service Desk section. Works in personal and server
mode. The section has:

  * the CRM app row:  https://<tunnel>/crm/  with 📋 Copy · 📧 Email · 📱 QR · Open CRM app
    (the same look as the Jobs app and Service Desk rows)
  * a line when something stops the app from working (Remote Access not
    activated yet, or the Jobs app switched off - the CRM app signs in and
    talks to AI-Prowler through the Jobs app's /pwa-login and /pwa-api)
  * "⚙ Show CRM settings": business name, type of business (sales steps),
    review link, free-trial sign-up folder, reply-time targets, customer
     health/win-back settings and automatic follow-up rules, saved with one
    button. Daily CRM work stays in the browser/phone app.

The settings are read and saved by load_settings / save_settings, which need
no window, so they can be tested on their own. Nothing here deletes anything.
rag_gui.py calls build_section(app, parent) inside the Business tab.
"""
from __future__ import annotations

import os
import re

CRM_PATH = "/crm/"
BUSINESS_TYPES = (("home_services", "Service business (cleaning, repairs, ...)"),
                  ("software", "Software sales (selling AI-Prowler)"),
                  ("blank", "Something else (simple steps)"))
PRIORITIES = ("Urgent", "High", "Normal", "Low")
HEALTH_FIELDS = (("no_contact_days", "Days without contact before Watch"),
                 ("overdue_invoice_days", "Days an invoice is late before At risk"),
                 ("low_rating_days", "Days a 1 or 2 star rating counts"),
                 ("winback_months", "Months without a job before win-back"))

EMAIL_SUBJECT = "AI-Prowler CRM app"
EMAIL_BODY = ("Open this link on your phone or computer to use the AI-Prowler CRM "
              "(customers, sales and marketing):\n\n  {url}\n\n"
              "Sign in with the same name and token as the Jobs app. On a phone, tap the "
              "browser menu and choose 'Add to Home Screen' (iPhone: Share -> Add to Home "
              "Screen) to install it as an app icon.")


# -- address -----------------------------------------------------------------------------

def _links():
    import desk_gui_links          # AI-Prowler's own helper (config, mode, email)
    return desk_gui_links


def crm_url(cfg: dict | None = None) -> str:
    """https://<tunnel_domain>/crm/ - "" until Remote Access is activated."""
    try:
        b = _links().base_url(cfg)
    except Exception:
        b = ""
    return f"{b}{CRM_PATH}" if b else ""


def jobs_app_on(cfg: dict | None = None) -> bool:
    """The CRM app needs the Jobs app's sign-in and /pwa-api."""
    try:
        import tool_config_store as tcs
        return bool(tcs.group_enabled(_links().mode_of(cfg), "job_tracker"))
    except Exception:
        return True                       # can't tell - don't show a false warning


def notes(cfg: dict | None = None) -> list:
    """Plain-words lines shown above the link when something is missing."""
    out = []
    if not crm_url(cfg):
        out.append("Turn on Remote Access in the Settings tab first - then the CRM app link appears here.")
    if not jobs_app_on(cfg):
        out.append("The Jobs app is turned off. The CRM app signs in through it, so turn on "
                   "\"Job Tracker\" in Settings -> MCP Tool Configuration, then restart AI-Prowler.")
    return out


# -- settings (no window needed) ------------------------------------------------------------

def db_path(path: str | None = None) -> str:
    import crm_schema
    path = path or os.environ.get("CRM_DB_PATH") or crm_schema.default_db_path()
    crm_schema.apply_crm_schema(path)
    return path


def load_settings(db: str) -> dict:
    import crm_insights
    import crm_marketing
    import crm_sales
    import crm_service
    import crm_trials
    return {
        "business_name": crm_marketing._meta(db, "business_name") or "",
        "business_type": crm_sales.get_setup(db) or "",
        "review_link": crm_marketing.get_review_link(db) or "",
        "trial_folder": crm_trials.trial_folder(db),
        "response_hours": crm_service.get_response_targets(db),
        "health": crm_insights.get_settings(db),
        "rules": crm_insights.list_rules(db),
    }


def _hours(v, label):
    from crm_db import CRMError
    try:
        h = float(str(v).strip())
    except ValueError:
        raise CRMError(f"{label}: type a number of hours, for example 4.")
    if h <= 0:
        raise CRMError(f"{label}: the number of hours must be more than 0.")
    return h


def _whole_number(v, label, minimum):
    from crm_db import CRMError
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        raise CRMError(f"{label}: type a whole number, for example {max(minimum, 1)}.")
    if n < minimum:
        raise CRMError(f"{label}: the number must be {minimum} or more.")
    return n


def save_settings(db: str, values: dict) -> str:
    """Save what the form holds. Checks everything first, then saves, so a
    typo saves nothing. Returns a plain-words message."""
    import crm_insights
    import crm_marketing
    import crm_messages
    import crm_sales
    import crm_service
    import crm_trials
    from crm_db import CRMError

    before = load_settings(db)
    link = (values.get("review_link") or "").strip()
    if link and not link.lower().startswith(("http://", "https://")):
        raise CRMError("The review link should start with https://")
    btype = values.get("business_type") or ""
    if btype and btype not in crm_sales.SETUPS:
        raise CRMError("Pick a type of business from the list.")
    hours = {p: _hours(values.get("response_hours", {}).get(p, before["response_hours"][p]), p)
             for p in PRIORITIES}
    health_in = values.get("health") or {}
    health = {key: _whole_number(health_in.get(key, before["health"][key]), label, 1)
              for key, label in HEALTH_FIELDS}
    rules_in = values.get("rules")
    if rules_in is None:
        rules_in = before["rules"]
    known_rules = {r["rule_id"]: r for r in before["rules"]}
    rules = []
    seen_rules = set()
    for item in rules_in:
        try:
            rule_id = int(item.get("rule_id"))
        except (AttributeError, TypeError, ValueError):
            raise CRMError("Automatic follow-ups: one rule is missing its number.")
        if rule_id not in known_rules or rule_id in seen_rules:
            raise CRMError("Automatic follow-ups: reload the settings and try again.")
        seen_rules.add(rule_id)
        rules.append({
            "rule_id": rule_id,
            "enabled": bool(item.get("enabled", known_rules[rule_id]["enabled"])),
            "delay_days": _whole_number(
                item.get("delay_days", known_rules[rule_id]["delay_days"]),
                f"{known_rules[rule_id]['name']} delay", 0),
        })

    crm_messages.set_business_name(db, values.get("business_name") or "")
    crm_marketing.set_review_link(db, link)
    folder = (values.get("trial_folder") or "").strip()
    if folder and folder != before["trial_folder"]:
        crm_trials.set_trial_folder(db, folder)
    crm_service.set_response_targets(db, **hours)
    crm_insights.set_settings(db, **health)
    for rule in rules:
        crm_insights.update_rule(db, rule["rule_id"], enabled=rule["enabled"],
                                 delay_days=rule["delay_days"])
    extra = ""
    if btype and btype != before["business_type"]:
        had_steps = bool(crm_sales.list_stages(db, include_inactive=True))
        crm_sales.apply_setup(db, btype)              # seeds the sales steps only when there are none
        if had_steps:
            # Keep the business's own steps, but remember the new type (it turns on
            # the software-sales extras such as trial dates and the sign-up folder).
            crm_marketing._set_meta(db, "sales_setup", btype)
            extra = (" Your sales steps were already set up, so they stay as they are"
                     " (change them on the CRM's Sales page).")
    return "CRM settings saved." + extra


# -- the section ------------------------------------------------------------------------------

def build_section(app, parent, db: str | None = None) -> dict:
    """Build the CRM section in `parent` (the Business tab's frame). `app` gives
    .root and .status_var like the rest of the Business tab. Returns
    {"frame", "url_var", "settings": {...}, "save", "toggle"} for tests and for
    rag_gui's Remote Access refresh (url_var)."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    lf = ttk.LabelFrame(parent, text="🤝 CRM — Mobile URL for Customers, Sales & Marketing", padding=(8, 4))
    lf.pack(fill="x", pady=(8, 0))
    out = {"frame": lf}
    try:
        cfg = _links()._config()
    except Exception:
        cfg = {}
    for line in notes(cfg):
        ttk.Label(lf, text=line, font=("Arial", 8), foreground="#b45309",
                  wraplength=620, justify="left").pack(anchor="w", pady=(0, 4))

    url_var = tk.StringVar(value=crm_url(cfg))
    out["url_var"] = url_var
    row = ttk.Frame(lf)
    row.pack(fill="x", pady=(0, 2))
    ttk.Label(row, text="CRM app", width=17, font=("Arial", 8)).pack(side="left")
    ttk.Entry(row, textvariable=url_var, width=40, state="readonly",
              font=("Courier New", 9)).pack(side="left", padx=(0, 4))

    def _status(text, ms=3000):
        try:
            app.status_var.set(text)
            app.root.after(ms, lambda: app.status_var.set("Ready"))
        except Exception:
            pass

    def _url():
        u = url_var.get().strip()
        if not u:
            messagebox.showwarning("No URL", "Activate Remote Access in Settings tab first.")
        return u

    def _copy():
        u = _url()
        if u:
            app.root.clipboard_clear()
            app.root.clipboard_append(u)
            app.root.update()
            _status(f"📋  Copied: {u}")

    def _email():
        u = _url()
        if not u:
            return
        try:
            to = _links().email_link("", EMAIL_SUBJECT, EMAIL_BODY.format(url=u))
        except Exception as e:
            messagebox.showerror("Send Failed", str(e))
            return
        messagebox.showinfo("Email Sent", f"Link sent to {to}")
        _status(f"📧  CRM app link emailed to {to}", 4000)

    def _qr():
        try:
            import setup_wizard as sw
            sw.show_qr_window(app.root, "CRM app — scan with your phone", url_var.get().strip(),
                              "Opens the AI-Prowler CRM (customers, sales, marketing). Sign in, then "
                              "use the browser's \"Add to Home Screen\" to put it on the phone.")
        except Exception as e:
            messagebox.showerror("QR code", f"Couldn't show the QR code:\n{e}")

    ttk.Button(row, text="📋 Copy", command=_copy).pack(side="left", padx=(0, 4))
    ttk.Button(row, text="📧 Email", command=_email).pack(side="left", padx=(0, 4))
    ttk.Button(row, text="📱 QR", command=_qr).pack(side="left", padx=(0, 4))

    def _open():
        u = _url()
        if u:
            import webbrowser
            webbrowser.open(u)

    ttk.Button(row, text="👁 Open CRM app", command=_open).pack(side="left", padx=(0, 8))
    out["open_crm"] = _open
    ttk.Label(row, text="← owners, managers and office staff", font=("Arial", 8),
              foreground="gray").pack(side="left")
    ttk.Label(lf, font=("Arial", 8), foreground="gray", wraplength=620, justify="left",
              text=("Opens in any web browser or on a phone, like the Jobs app. Sign in with the same "
                    "name and token. Field crew can't open the CRM.")).pack(anchor="w", pady=(2, 0))

    # -- website sign-up form (2026-12-06): public link, QR and code for web pages --
    import crm_signup

    def _signup_url():
        u = url_var.get().strip()
        return crm_signup.link(u.rstrip("/").rsplit("/crm", 1)[0]) if u else ""

    signup_var = tk.StringVar(value=_signup_url())
    url_var.trace_add("write", lambda *_: signup_var.set(_signup_url()))
    out["signup_var"] = signup_var
    srow = ttk.Frame(lf)
    srow.pack(fill="x", pady=(8, 2))
    ttk.Label(srow, text="Website sign-up form", width=17, font=("Arial", 8)).pack(side="left")
    ttk.Entry(srow, textvariable=signup_var, width=40, state="readonly",
              font=("Courier New", 9)).pack(side="left", padx=(0, 4))

    def _clip(text, what):
        app.root.clipboard_clear()
        app.root.clipboard_append(text)
        app.root.update()
        _status(f"📋  Copied {what}")

    def _s_url():
        u = signup_var.get().strip()
        if not u:
            messagebox.showwarning("No URL", "Activate Remote Access in Settings tab first.")
        return u

    def _s_copy():
        u = _s_url()
        if u:
            _clip(u, f"the sign-up form link: {u}")

    def _s_code():
        u = _s_url()
        if u:
            _clip(crm_signup.embed_code(u), "the website code - paste it into your web page")
            messagebox.showinfo("Website code copied",
                                "The code for your web page is copied. Paste it into your website editor "
                                "(an \"HTML\" or \"Embed code\" box) where you want the form to show.\n\n"
                                "Or just add the link as a \"Sign up\" button.")

    def _s_qr():
        try:
            import setup_wizard as sw
            sw.show_qr_window(app.root, "Sign-up form — scan with your phone", signup_var.get().strip(),
                              "Opens your sign-up form. Print it on flyers or business cards.")
        except Exception as e:
            messagebox.showerror("QR code", f"Couldn't show the QR code:\n{e}")

    ttk.Button(srow, text="📋 Copy", command=_s_copy).pack(side="left", padx=(0, 4))
    ttk.Button(srow, text="🌐 Website code", command=_s_code).pack(side="left", padx=(0, 4))
    ttk.Button(srow, text="📱 QR", command=_s_qr).pack(side="left", padx=(0, 8))
    form_on = tk.BooleanVar(value=False)
    out["signup_on"] = form_on

    def _form_toggle():
        try:
            if "db" not in out:
                out["db"] = db_path(db)
            text = crm_signup.set_on(out["db"], form_on.get())
        except Exception as e:
            form_on.set(not form_on.get())
            messagebox.showerror("Sign-up form", f"Couldn't change it:\n{e}")
            return
        _status("🤝  " + text, 5000)

    # Second row (2026-12-06): the on/off switch where it's easy to see, the page's words, and a preview.
    srow2 = ttk.Frame(lf)
    srow2.pack(fill="x", pady=(2, 2))
    ttk.Label(srow2, text="", width=17).pack(side="left")
    ttk.Checkbutton(srow2, text="Form is on (anyone with the link can sign up)", variable=form_on,
                    command=_form_toggle).pack(side="left", padx=(0, 8))
    out["signup_toggle"] = _form_toggle

    def _s_open():
        u = _s_url()
        if u:
            import webbrowser
            webbrowser.open(u)

    def _s_page():
        try:
            if "db" not in out:
                out["db"] = db_path(db)
            cur = crm_signup.settings(out["db"])
        except Exception as e:
            messagebox.showerror("Sign-up page", f"Couldn't open the settings:\n{e}")
            return
        win = tk.Toplevel(app.root)
        win.title("Sign-up page")
        win.transient(app.root)
        body = ttk.Frame(win, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="What is the form for?").pack(anchor="w")
        labels = list(crm_signup.KINDS.values())
        keys = list(crm_signup.KINDS)
        kind_var = tk.StringVar(value=crm_signup.KINDS.get(cur["kind"], labels[0]))
        ttk.Combobox(body, textvariable=kind_var, values=labels, state="readonly", width=52).pack(anchor="w", pady=(2, 8))
        ttk.Label(body, text="Headline (leave empty for the usual one)").pack(anchor="w")
        title_var = tk.StringVar(value=cur["title"])
        ttk.Entry(body, textvariable=title_var, width=55).pack(anchor="w", pady=(2, 8))
        ttk.Label(body, text="A few words about you. Start a line with - to make a list.").pack(anchor="w")
        txt = tk.Text(body, width=60, height=6, wrap="word")
        txt.insert("1.0", cur["intro"])
        txt.pack(anchor="w", pady=(2, 8))

        # More of the page (all optional, all your own): name at the top, website, logo, video, button words,
        # who it's for, pictures and questions. Empty = not shown.
        page = crm_signup.get_page(out["db"])
        grid = ttk.Frame(body)
        grid.pack(fill="x", pady=(0, 6))
        pv = {}
        for r, (key, label) in enumerate((("brand", "Name at the top"), ("website", "Your website (https://...)"),
                                          ("logo", "Logo picture address (https://...)"),
                                          ("video", "Video address (https://..., .mp4)"),
                                          ("button", "Button words"))):
            ttk.Label(grid, text=label).grid(row=r, column=0, sticky="w", padx=(0, 6), pady=1)
            pv[key] = tk.StringVar(value=page.get(key, ""))
            ttk.Entry(grid, textvariable=pv[key], width=48).grid(row=r, column=1, sticky="w", pady=1)

        def _box(label, text, height):
            ttk.Label(body, text=label).pack(anchor="w")
            t = tk.Text(body, width=60, height=height, wrap="word")
            t.insert("1.0", text)
            t.pack(anchor="w", pady=(2, 6))
            return t

        who_t = _box("Who it's for (one per line)", "\n".join(page.get("who") or []), 4)
        pic_t = _box("Pictures: one per line, picture address | caption",
                     "\n".join(f"{p['url']} | {p.get('caption', '')}".rstrip(" |") for p in page.get("pictures") or []), 3)
        faq_t = _box("Questions: question on the first line, answer under it, a blank line between them",
                     "\n\n".join(f"{f['q']}\n{f['a']}" for f in page.get("faq") or []), 7)

        def _page_from_boxes():
            faq = []
            for block in re.split(r"\n\s*\n", faq_t.get("1.0", "end").strip()):
                lines = [x for x in block.strip().splitlines() if x.strip()]
                if len(lines) >= 2:
                    faq.append({"q": lines[0].strip(), "a": " ".join(x.strip() for x in lines[1:])})
            pics = []
            for line in pic_t.get("1.0", "end").splitlines():
                if line.strip():
                    url, _, cap = line.partition("|")
                    pics.append({"url": url.strip(), "caption": cap.strip()})
            return {**{k: v.get() for k, v in pv.items()},
                    "who": [x.strip() for x in who_t.get("1.0", "end").splitlines() if x.strip()],
                    "pictures": pics, "faq": faq}

        def _save():
            try:
                kind = keys[labels.index(kind_var.get())] if kind_var.get() in labels else ""
                crm_signup.save_page(out["db"], _page_from_boxes())
                msg = crm_signup.save_settings(out["db"], kind, title_var.get(), txt.get("1.0", "end"))
            except Exception as e:
                messagebox.showerror("Sign-up page", str(e), parent=win)
                return
            _status("🤝  " + msg, 4000)
            win.destroy()

        brow = ttk.Frame(body)
        brow.pack(fill="x")
        ttk.Button(brow, text="💾 Save", command=_save).pack(side="left")
        ttk.Button(brow, text="Cancel", command=win.destroy).pack(side="left", padx=(6, 0))

    ttk.Button(srow2, text="✏ Page words...", command=_s_page).pack(side="left", padx=(0, 4))
    ttk.Button(srow2, text="👁 Open the page", command=_s_open).pack(side="left")
    try:
        import crm_schema
        if db or os.path.isfile(crm_schema.default_db_path()):
            out["db"] = db_path(db)
            form_on.set(crm_signup.is_on(out["db"]))
    except Exception:
        pass
    ttk.Label(lf, font=("Arial", 8), foreground="gray", wraplength=620, justify="left",
              text=("For anyone: put this link, the QR code or the website code on your web pages. "
                    "People leave their name and how to reach them, and they show up in the CRM's Sales "
                    "page as a new lead (Software sales: a free trial). The form shows nothing from your "
                    "CRM. Tick \"Form is on\" to start taking sign-ups.")).pack(anchor="w", pady=(2, 0))

    # -- settings (hidden until asked for) --
    box = ttk.Frame(lf)
    shown = tk.BooleanVar(value=False)
    toggle_btn = ttk.Button(lf, text="⚙ Show CRM settings")
    toggle_btn.pack(anchor="w", pady=(6, 2))

    v = {"business_name": tk.StringVar(), "review_link": tk.StringVar(), "trial_folder": tk.StringVar(),
         "business_type": tk.StringVar()}
    hv = {p: tk.StringVar() for p in PRIORITIES}
    health_vars = {key: tk.StringVar() for key, _label in HEALTH_FIELDS}
    rule_vars = {}
    msg = tk.StringVar(value="")
    out["settings"], out["hours"], out["message"] = v, hv, msg
    out["health"], out["rules"] = health_vars, rule_vars
    labels = dict(BUSINESS_TYPES)

    def _grid(r, text, widget, hint=""):
        ttk.Label(box, text=text, font=("Arial", 9)).grid(row=r, column=0, sticky="w", padx=(0, 8), pady=2)
        widget.grid(row=r, column=1, sticky="w", pady=2)
        if hint:
            ttk.Label(box, text=hint, font=("Arial", 8), foreground="gray").grid(row=r, column=2, sticky="w", padx=(8, 0))

    _grid(0, "Business name", ttk.Entry(box, textvariable=v["business_name"], width=40),
          "used in messages the CRM drafts")
    type_box = ttk.Combobox(box, state="readonly", width=38, values=[t[1] for t in BUSINESS_TYPES])
    _grid(1, "Type of business", type_box, "sets up the sales steps the first time")
    _grid(2, "Review link", ttk.Entry(box, textvariable=v["review_link"], width=40),
          "your Google (or other) review page, starts with https://")
    tf = ttk.Frame(box)
    ttk.Entry(tf, textvariable=v["trial_folder"], width=40).pack(side="left")

    def _browse():
        d = filedialog.askdirectory(parent=app.root, title="Folder for free-trial sign-up files")
        if d:
            v["trial_folder"].set(os.path.normpath(d))

    ttk.Button(tf, text="Browse...", command=_browse).pack(side="left", padx=(4, 0))
    _grid(3, "Free-trial sign-ups folder", tf, "software sales: CSV files put here are added")
    hf = ttk.Frame(box)
    for p in PRIORITIES:
        ttk.Label(hf, text=p, font=("Arial", 8)).pack(side="left")
        ttk.Entry(hf, textvariable=hv[p], width=5).pack(side="left", padx=(2, 8))
    _grid(4, "Reply within (hours)", hf, "for customer requests, by priority")
    health_frame = ttk.Frame(box)
    for key, short in (("no_contact_days", "No contact"), ("overdue_invoice_days", "Invoice late"),
                       ("low_rating_days", "Low rating"), ("winback_months", "Win-back")):
        ttk.Label(health_frame, text=short, font=("Arial", 8)).pack(side="left")
        ttk.Entry(health_frame, textvariable=health_vars[key], width=5).pack(side="left", padx=(2, 8))
    _grid(5, "Customer health", health_frame,
          "days, days, days, then win-back months")
    rules_frame = ttk.Frame(box)
    _grid(6, "Automatic follow-ups", rules_frame,
          "on/off and days after the job or quote")

    def _load():
        try:
            s = load_settings(out["db"])
        except Exception as e:
            msg.set(f"Couldn't read the CRM settings: {e}")
            return
        for k in ("business_name", "review_link", "trial_folder"):
            v[k].set(s[k])
        v["business_type"].set(s["business_type"])
        type_box.set(labels.get(s["business_type"], ""))
        for p in PRIORITIES:
            h = s["response_hours"].get(p, "")
            hv[p].set(f"{h:g}" if isinstance(h, (int, float)) else str(h))
        for key, _label in HEALTH_FIELDS:
            health_vars[key].set(str(s["health"].get(key, "")))
        for child in rules_frame.winfo_children():
            child.destroy()
        rule_vars.clear()
        for r, rule in enumerate(s["rules"]):
            enabled = tk.BooleanVar(value=bool(rule["enabled"]))
            delay = tk.StringVar(value=str(rule["delay_days"]))
            rule_vars[rule["rule_id"]] = {"enabled": enabled, "delay_days": delay}
            ttk.Checkbutton(rules_frame, text=rule["name"], variable=enabled).grid(
                row=r, column=0, sticky="w", padx=(0, 8), pady=1)
            ttk.Entry(rules_frame, textvariable=delay, width=5).grid(row=r, column=1, pady=1)
            ttk.Label(rules_frame, text="day(s) after", font=("Arial", 8)).grid(
                row=r, column=2, sticky="w", padx=(4, 0), pady=1)
        msg.set("")

    def _save():
        pick = type_box.get()
        btype = next((k for k, lab in BUSINESS_TYPES if lab == pick), v["business_type"].get())
        values = {k: v[k].get() for k in ("business_name", "review_link", "trial_folder")}
        values["business_type"] = btype
        values["response_hours"] = {p: hv[p].get() for p in PRIORITIES}
        values["health"] = {key: health_vars[key].get() for key, _label in HEALTH_FIELDS}
        values["rules"] = [{"rule_id": rule_id, "enabled": vars_["enabled"].get(),
                             "delay_days": vars_["delay_days"].get()}
                            for rule_id, vars_ in rule_vars.items()]
        try:
            text = save_settings(out["db"], values)
        except Exception as e:
            msg.set(str(e))
            return False
        msg.set(text)
        _status("🤝  " + text)
        _load()
        msg.set(text)
        return True

    bar = ttk.Frame(box)
    bar.grid(row=7, column=0, columnspan=3, sticky="w", pady=(6, 2))
    ttk.Button(bar, text="💾 Save CRM settings", command=_save).pack(side="left")
    ttk.Label(bar, textvariable=msg, font=("Arial", 8), foreground="#2e7d32",
              wraplength=460, justify="left").pack(side="left", padx=(8, 0))

    def _toggle():
        if shown.get():
            box.pack_forget()
            shown.set(False)
            toggle_btn.configure(text="⚙ Show CRM settings")
        else:
            if "db" not in out:
                try:
                    out["db"] = db_path(db)
                except Exception as e:
                    messagebox.showerror("CRM settings", f"Couldn't open the CRM data:\n{e}")
                    return
            _load()
            box.pack(fill="x", pady=(2, 4), after=toggle_btn)
            shown.set(True)
            toggle_btn.configure(text="⚙ Hide CRM settings")

    toggle_btn.configure(command=_toggle)
    out["toggle"], out["save"], out["load"], out["type_box"] = _toggle, _save, _load, type_box
    if db:
        out["db"] = db
    return out
