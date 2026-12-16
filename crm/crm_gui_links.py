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
  * "🔎 Scout bid email setup" (2026-12-13, David: "the CRM email config should be in the Small Biz tab ... not in the
      CRM app"): the Bid Scout's bid email - the address, read with Outlook on this PC (no password) or an app password,
      the sub-folder for bid alerts (recommended), the sign-up address and what happens after reading - with Outlook
      detection, 🔌 Test and its own Save. Outlook and passwords live on this PC, so it is set up only here; the CRM
      app shows it and can test it.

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


# -- Scout bid email setup (2026-12-13) ---------------------------------------------------------

BID_EMAIL_AFTER = (("read", "Mark it read"), ("others", "Flag alerts with a bid for me; mark the rest read"),
                   ("leave", "Leave it unread"))
BID_EMAIL_FOLDER_TIP = ("Recommended: keep bid alerts in their own sub-folder. Gmail: a filter on yourname+bids@gmail.com "
                        "-> Skip the Inbox, label Bids. Outlook: a rule that moves mail from your bid sites into "
                        "Inbox > Bids. Blank reads the whole inbox.")


# Hover help (2026-12-13, David: "what does the Remove button do, can you add hover ... popup to explain").
BID_EMAIL_TIPS = {
    "save": "(The setup saves by itself a moment after each change.) Saves the bid email setup. From the next search the Bid Scout reads bid alerts from this mailbox only. "
            "Nothing is read or changed in the mailbox when you save.",
    "test": "Opens the bid email the way it's set above (the saved app password when the box is blank) and counts the "
            "messages of the last 14 days in the sub-folder (or inbox) and how many are from your bid sites. It only "
            "looks at senders and subjects - nothing is opened, marked or moved.",
    "find": "Looks for this address in classic Outlook on this PC and picks \"Outlook on this PC\" when it's there. "
            "Starts Outlook in the background if it isn't open.",
    "remove": "Stops the Bid Scout reading bid emails: clears the saved bid email setup (address, how it's read, the "
              "saved app password, sub-folder, sign-up address). It asks first. Your mailbox, its folders, your mail and "
              "Outlook are NOT touched. Sites that send bids by email wait (and Today says so) until you set up a bid "
              "email again.",
    "app_password": "NOT your normal email password. An app password is a separate password your email provider makes "
                    "for one program (here the Bid Scout) to read your mail. Gmail: 16 letters from "
                    "myaccount.google.com/apppasswords. Click ❓ for the steps. No password at all is needed if you pick "
                    "\"Outlook on this PC\".",
    "move": "Each search first moves the Inbox messages of the last 2 weeks that come from your email bid sites (their "
            "sender addresses) or were sent to the +bids address into the sub-folder - so a site that won't take a "
            "\"+\" address needs no filter or rule. Only those messages are moved; nothing else is touched and "
            "nothing is ever deleted. You can move them back any time.",
    "use_bids": "Fills in Bids. Make the folder (or Gmail label) first - press ❓ How to make one.",
    "howto": "How to make a sub-folder for bid alerts in Gmail, Outlook and other email - and the +bids sign-up "
             "address. Click to open the steps.",
    "via": "Outlook on this PC: the original (classic) Outlook that already has this address signs in itself - no "
           "password. Only the original (classic) Outlook - the one that came with Office, with File / Home / Send / "
           "Receive tabs - can do this. The new Outlook (the free Windows app, or classic Outlook with the \"New "
           "Outlook\" switch on) can't be read without a password: use an app password with it, or turn the \"New "
           "Outlook\" switch off at the top right to go back to classic Outlook. App password: the Bid Scout signs in "
           "to the mailbox itself (Gmail: the 16-letter app password).",
    "signup": "The address to give each bid site when you sign up for its bid alerts. Gmail and Outlook.com deliver "
              "yourname+bids@... to yourname@..., so a filter / rule can put those alerts in the sub-folder.",
    "after": "What happens to an alert once the Bid Scout has read it: marked read, or flagged when it has a bid for you "
             "(the rest marked read), or left unread. Nothing is ever deleted (only the move into the sub-folder above).",
}

# 2026-12-15 (David: "make the CRM settings save as you go instead of having to press save button just like the rest of
# the settings"): CRM settings and Scout bid email setup save themselves a moment after the last change, like AI-Prowler's
# other panels (desk_gui_agent.autosave). Loading the saved values never counts as a change; nothing changed = nothing
# written; a value that can't be saved yet says so ("Not saved yet: ...") and is saved once it is right.
AUTOSAVE_MS = 700


def _autosaver(widget, values_fn, save_fn):
    """-> (state, changed, mark). changed(*_) is the trace / event callback; mark() takes the saved values as the
    baseline; state["quiet"] > 0 while loading (changes ignored)."""
    import tkinter as tk
    st = {"id": None, "quiet": 0, "last": None}

    def fire():
        st["id"] = None
        try:
            if widget.winfo_exists() and values_fn() != st["last"]:
                save_fn()
        except tk.TclError:
            pass

    def changed(*_a):
        if st["quiet"]:
            return
        try:
            if st["id"]:
                widget.after_cancel(st["id"])
            st["id"] = widget.after(AUTOSAVE_MS, fire)
        except tk.TclError:
            pass

    def mark():
        st["last"] = values_fn()
    return st, changed, mark


APP_PASSWORD_HELP = """WHAT IS AN APP PASSWORD?

It is NOT the password you type to open your email.

An app password is a second, separate password that your email provider makes for you, for ONE program - here the
Bid Scout - so that program can read your mail without knowing your real password. Gmail, Yahoo, iCloud and others
require one: once 2-Step Verification is on, they refuse your normal password from any mail program. That is the
"Application-specific password required" error.

Good to know:
  * It only lets the Bid Scout read mail - it can't change your account or your normal password.
  * You can delete it any time on your provider's page; the Bid Scout then simply stops reading bid emails.
  * If you change your normal password, Google deletes your app passwords - make a new one and type it here.
  * AI-Prowler keeps it encrypted on this PC and never shows it again.
  * EASIEST: if classic Outlook on this PC already has the bid email, pick "Outlook on this PC" - no password at all.
    This works only with the original (classic) Outlook that came with Office. The NEW Outlook app (or classic
    Outlook with the "New Outlook" switch on) can't be read without a password - use an app password with it, or
    turn the "New Outlook" switch off at the top right to go back to classic Outlook.

HOW TO GET ONE

GMAIL (Google)
  1. Sign in to the bid email's Google account and open  myaccount.google.com/apppasswords
     (or: Google Account -> Security -> 2-Step Verification -> App passwords at the bottom).
  2. If Google says app passwords aren't available, turn on 2-Step Verification first (Security -> 2-Step Verification).
  3. App name: AI-Prowler Bid Scout -> Create.
  4. Google shows 16 letters in four groups (abcd efgh ijkl mnop). Copy them - Google shows them only once.
  5. Paste them in "App password" here (spaces are fine) - it saves by itself - then press Test.
  Also check Gmail has IMAP on: Gmail -> Settings (gear) -> See all settings -> Forwarding and POP/IMAP -> Enable IMAP.

OUTLOOK.COM / HOTMAIL / LIVE (Microsoft personal accounts)
  1. account.microsoft.com -> Security -> Advanced security options (turn on Two-step verification if needed).
  2. App passwords -> Create a new app password -> copy it -> paste here.

MICROSOFT 365 / WORK OR SCHOOL ACCOUNTS
  Many companies turn app passwords off. Use "Outlook on this PC" instead (classic Outlook with the account added).

YAHOO MAIL
  login.yahoo.com/account/security -> Generate app password (or "Manage app passwords") -> name it -> Generate ->
  copy -> paste here.

iCLOUD MAIL (Apple)
  account.apple.com -> Sign-In and Security -> App-Specific Passwords -> + -> name it -> copy -> paste here.

AOL MAIL
  login.aol.com/account/security -> Generate app password -> copy -> paste here.

OTHER PROVIDERS
  Look in the account's security settings for "app password" or "app-specific password". If there's none, your
  normal password may work, or use "Outlook on this PC"."""

BID_EMAIL_FOLDER_HOWTO = """HOW TO KEEP BID ALERTS IN THEIR OWN SUB-FOLDER (recommended)

Why: bid sites can send dozens of alerts a week. A sub-folder keeps them out of your inbox and lets the Bid Scout read
only that folder.

THE +bids SIGN-UP ADDRESS (Gmail, Outlook.com / Hotmail, iCloud)
  Mail sent to  yourname+bids@gmail.com  arrives in  yourname@gmail.com  - no new account. Sign up on every bid site
  with the +bids address; then one filter or rule on "sent to yourname+bids@..." catches every bid alert.
  (Some sites refuse a + in the address, e.g. VendorLink - then sign up with the plain address and either tick
  "Move bid alerts into this sub-folder" here (the Bid Scout moves alerts from your bid sites' senders for you), or
  filter on the sender, see the list at the end.)

GMAIL (in a web browser)
  1. In the search box click the "Show search options" icon (the sliders at the right).
  2. To: yourname+bids@gmail.com    ->  Create filter.
  3. Tick: Skip the Inbox (Archive it), Apply the label -> New label... -> Bids, Never send it to Spam.
     Tick "Also apply filter to matching conversations" -> Create filter.
  4. Here: Sub-folder for bid alerts = Bids.   (Gmail labels show as folders in Outlook too.)
  Gmail must have IMAP on for Outlook or an app password: Settings (gear) -> See all settings ->
  Forwarding and POP/IMAP -> Enable IMAP.

CLASSIC OUTLOOK (the Outlook that came with Office - File, Home, Send/Receive tabs)
  Make the folder:
  1. In the folder list right-click the Inbox of the bid email account (e.g. yourbusiness@gmail.com) -> New Folder...
  2. Name it Bids -> Enter.   (For a Gmail account a Gmail label named Bids already shows as a folder - use that.)
  Make the rule that fills it:
  3. Home -> Rules -> Manage Rules & Alerts -> New Rule... -> "Apply rule on messages I receive" -> Next.
  4. Tick "with specific words in the recipient's address" -> click "specific words" -> type  +bids  -> Add -> OK.
     (Or tick "from people or public group" / "with specific words in the sender's address" and add the bid sites,
     e.g. opengov.com.)  Next.
  5. Tick "move it to the specified folder" -> click "specified" -> pick Bids -> OK -> Next -> Next.
  6. Tick "Run this rule now on messages already in Inbox" -> Finish -> OK.
  7. Here: Sub-folder for bid alerts = Bids.

NEW OUTLOOK / OUTLOOK.COM (web)
  1. Right-click Inbox -> Create new subfolder -> Bids.
  2. Settings (gear) -> Mail -> Rules -> + Add new rule: Condition "To" contains +bids (or "From" a bid site),
     Action "Move to" Bids -> Save.
  The Bid Scout can't read through the new Outlook app itself - read it with an app password, or with classic Outlook.

YAHOO MAIL
  No +address. Settings -> More Settings -> Filters -> Add new filters: From contains the bid site (opengov.com, ...)
  -> move to a new folder Bids. Read it with an app password (Yahoo: Account security -> Generate app password).

iCLOUD MAIL (icloud.com)
  Mailboxes -> + -> Bids. Settings (gear) -> Rules -> Add a Rule: "is addressed to" yourname+bids@icloud.com
  (or "is from" a bid site) -> Move to Bids.

ANY OTHER EMAIL
  Make a folder named Bids and a rule / filter that moves mail from the bid sites into it. Common bid senders:
  opengov.com, procurenow.com, myvendorlink.com, vendorlink.com, myfloridamarketplace.com, bidnetdirect.com,
  bonfirehub.com, demandstar.com, publicpurchase.com, periscopeholdings.com, bidsync.com, sam.gov,
  and each city / county's own domain.

Then press Test here (the setup saves by itself)."""


def crm_bid_mail_summary(mb: dict) -> str:
    """One line for the saved bid email: address, how it's read, sub-folder, sign-up address."""
    how = "classic Outlook on this PC (no password)" if mb.get("via") == "outlook" else (
        "an app password" + ("" if mb.get("has_password") else " - none saved yet"))
    where = f"sub-folder {mb['folder']}" if mb.get("folder") not in ("", "INBOX", None) else "the inbox"
    if mb.get("move"):
        where += " (bid alerts moved there from the Inbox)"
    return f"{mb['user']} - read with {how}, {where}; sign up on bid sites with {mb.get('signup') or mb['user']}."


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

    def _crm_values() -> dict:
        pick = type_box.get()
        values = {k: v[k].get() for k in ("business_name", "review_link", "trial_folder")}
        values["business_type"] = next((k for k, lab in BUSINESS_TYPES if lab == pick), v["business_type"].get())
        values["response_hours"] = {p: hv[p].get() for p in PRIORITIES}
        values["health"] = {key: health_vars[key].get() for key, _label in HEALTH_FIELDS}
        values["rules"] = [{"rule_id": rule_id, "enabled": vars_["enabled"].get(),
                             "delay_days": vars_["delay_days"].get()}
                            for rule_id, vars_ in rule_vars.items()]
        return values

    def _load():
        auto["quiet"] += 1
        try:
            _load_now()
        finally:
            auto["quiet"] -= 1
        auto_mark()

    def _load_now():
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
            enabled.trace_add("write", auto_changed)
            delay.trace_add("write", auto_changed)
            ttk.Checkbutton(rules_frame, text=rule["name"], variable=enabled).grid(
                row=r, column=0, sticky="w", padx=(0, 8), pady=1)
            ttk.Entry(rules_frame, textvariable=delay, width=5).grid(row=r, column=1, pady=1)
            ttk.Label(rules_frame, text="day(s) after", font=("Arial", 8)).grid(
                row=r, column=2, sticky="w", padx=(4, 0), pady=1)
        msg.set("")

    def _save(quiet: bool = False):
        try:
            text = save_settings(out["db"], _crm_values())
        except Exception as e:
            msg.set(("⚠ Not saved yet: " if quiet else "") + str(e))
            return False
        msg.set(text)
        _status("🤝  " + text)
        _load()
        msg.set("✓ " + text if quiet else text)
        return True

    auto, auto_changed, auto_mark = _autosaver(box, _crm_values, lambda: _save(quiet=True))
    for x in (*v.values(), *hv.values(), *health_vars.values()):
        x.trace_add("write", auto_changed)
    type_box.bind("<<ComboboxSelected>>", auto_changed, add="+")
    bar = ttk.Frame(box)
    bar.grid(row=7, column=0, columnspan=3, sticky="w", pady=(6, 2))
    ttk.Label(bar, text="Changes save by themselves.", font=("Arial", 8), foreground="gray").pack(side="left")
    ttk.Label(bar, textvariable=msg, font=("Arial", 8), foreground="#2e7d32",
              wraplength=460, justify="left").pack(side="left", padx=(8, 0))

    # -- Scout bid email setup (2026-12-13, David): the Bid Scout's bid email is set up here, on the PC - Outlook and
    #    passwords live here; the CRM app only shows it and can test it.
    mf = ttk.LabelFrame(box, text="🔎 Scout bid email setup", padding=(8, 4))
    mf.grid(row=8, column=0, columnspan=3, sticky="we", pady=(10, 2))
    mv = {"user": tk.StringVar(), "via": tk.StringVar(value="imap"), "password": tk.StringVar(), "host": tk.StringVar(),
          "folder": tk.StringVar(), "signup": tk.StringVar(), "after": tk.StringVar(), "move": tk.BooleanVar(value=False)}
    mail_msg, detect_var = tk.StringVar(value=""), tk.StringVar(value="")
    out["mail"], out["mail_message"], out["mail_detect"] = mv, mail_msg, detect_var
    after_words = dict(BID_EMAIL_AFTER)
    ttk.Label(mf, font=("Arial", 8), foreground="gray", wraplength=900, justify="left", text=(
        "Many bid sites only send new bids by email. Use an address just for bid alerts and sign up on each site with it; "
        "the Bid Scout reads only this mailbox (never your business email) and only mail from your bid sites.")
    ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 4))

    def _mrow(r, text, widget, hint=""):
        ttk.Label(mf, text=text, font=("Arial", 9)).grid(row=r, column=0, sticky="w", padx=(0, 8), pady=2)
        widget.grid(row=r, column=1, sticky="w", pady=2)
        if hint:
            ttk.Label(mf, text=hint, font=("Arial", 8), foreground="gray", wraplength=420,
                      justify="left").grid(row=r, column=2, sticky="w", padx=(8, 0))

    user_e = ttk.Entry(mf, textvariable=mv["user"], width=40)
    _mrow(1, "Bid email address", user_e, "an address just for bid alerts, e.g. yourcompany.bids@gmail.com")
    via_f = ttk.Frame(mf)
    ttk.Radiobutton(via_f, text="Outlook on this PC (classic Outlook, no password)", value="outlook",
                    variable=mv["via"]).pack(side="left")
    ttk.Radiobutton(via_f, text="App password (IMAP)", value="imap", variable=mv["via"]).pack(side="left", padx=(10, 0))
    _mrow(2, "Read it with", via_f, "Outlook: the original (classic) Outlook on this PC that has the address - it "
                                    "signs in itself. The new Outlook app can't do this: use an app password with it.")
    ttk.Label(mf, textvariable=detect_var, font=("Arial", 8), foreground="#1565c0", wraplength=900,
              justify="left").grid(row=3, column=0, columnspan=3, sticky="w")
    pw_f = ttk.Frame(mf)
    pw_e = ttk.Entry(pw_f, textvariable=mv["password"], width=40, show="•")
    pw_e.pack(side="left")
    pw_q = ttk.Button(pw_f, text="❓ What's an app password?")
    pw_q.pack(side="left", padx=(4, 0))
    pw_l = ttk.Label(mf, text="App password", font=("Arial", 9))
    pw_h = ttk.Label(mf, text="Gmail: the 16 letters from myaccount.google.com/apppasswords - not your Google password. "
                              "Blank keeps the saved one.", font=("Arial", 8), foreground="gray", wraplength=420,
                     justify="left")
    host_e = ttk.Entry(mf, textvariable=mv["host"], width=40)
    host_l = ttk.Label(mf, text="IMAP server", font=("Arial", 9))
    host_h = ttk.Label(mf, text="optional - worked out from the address", font=("Arial", 8), foreground="gray")
    for r, (lab, w, h) in enumerate(((pw_l, pw_f, pw_h), (host_l, host_e, host_h)), start=4):
        lab.grid(row=r, column=0, sticky="w", padx=(0, 8), pady=2)
        w.grid(row=r, column=1, sticky="w", pady=2)
        h.grid(row=r, column=2, sticky="w", padx=(8, 0))
    imap_widgets = (pw_l, pw_f, pw_h, host_l, host_e, host_h)

    def _via_changed(*_a):
        for w in imap_widgets:
            if mv["via"].get() == "outlook":
                w.grid_remove()
            else:
                w.grid()
    mv["via"].trace_add("write", _via_changed)
    try:
        from desk_gui_agent import _tooltip as _tip            # AI-Prowler's hover help
    except Exception:
        def _tip(*_a, **_k):
            return None

    def _howto():
        return _help_window("How to make a sub-folder for bid alerts", BID_EMAIL_FOLDER_HOWTO, "howto_window")

    def _apphelp():
        return _help_window("What's an app password, and how to get one", APP_PASSWORD_HELP, "apppw_window")

    def _help_window(title, text, key):
        win = tk.Toplevel(app.root)
        win.title(title)
        win.transient(app.root)
        body = ttk.Frame(win, padding=8)
        body.pack(fill="both", expand=True)
        txt = tk.Text(body, wrap="word", width=100, height=34, font=("Consolas", 9))
        sb = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.insert("1.0", text)
        txt.configure(state="disabled")
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="left", fill="y")
        ttk.Button(win, text="Close", command=win.destroy).pack(pady=(0, 8))
        out[key] = win
        return win

    pw_q.configure(command=_apphelp)
    _tip(pw_q, BID_EMAIL_TIPS["app_password"])
    _tip(pw_e, BID_EMAIL_TIPS["app_password"])
    _tip(pw_l, BID_EMAIL_TIPS["app_password"])
    out["apphelp"] = _apphelp

    fold = ttk.Frame(mf)
    ff = ttk.Frame(fold)
    ff.pack(anchor="w")
    move_cb = ttk.Checkbutton(fold, text="Move bid alerts into this sub-folder (from your bid sites' senders and the "
                                         "+bids address)", variable=mv["move"])
    move_cb.pack(anchor="w", pady=(2, 0))
    # 2026-12-15 (David): giving a sub-folder ticks "Move bid alerts into this sub-folder" (it can be unticked);
    # clearing the sub-folder unticks it. Loading the saved setup sets the box afterwards, so the saved choice wins.
    fold_prev = {"v": ""}

    def _folder_changed(*_a):
        now = mv["folder"].get().strip()
        if now and not fold_prev["v"]:
            mv["move"].set(True)
        elif not now:
            mv["move"].set(False)
        fold_prev["v"] = now

    mv["folder"].trace_add("write", _folder_changed)
    ttk.Entry(ff, textvariable=mv["folder"], width=28).pack(side="left")
    use_btn = ttk.Button(ff, text="Use \"Bids\"", command=lambda: mv["folder"].set("Bids"))
    use_btn.pack(side="left", padx=(4, 0))
    howto_btn = ttk.Button(ff, text="❓ How to make one", command=_howto)
    howto_btn.pack(side="left", padx=(4, 0))
    _tip(use_btn, BID_EMAIL_TIPS["use_bids"])
    _tip(howto_btn, BID_EMAIL_TIPS["howto"])
    out["howto"] = _howto
    _mrow(6, "Sub-folder for bid alerts", fold, BID_EMAIL_FOLDER_TIP)
    _tip(move_cb, BID_EMAIL_TIPS["move"])
    signup_e = ttk.Entry(mf, textvariable=mv["signup"], width=40)
    _mrow(7, "Sign up on bid sites with", signup_e,
          "blank = worked out (Gmail with a Bids sub-folder: yourname+bids@gmail.com)")
    _tip(signup_e, BID_EMAIL_TIPS["signup"])
    _tip(via_f, BID_EMAIL_TIPS["via"])
    after_box = ttk.Combobox(mf, state="readonly", width=46, values=[w for _k, w in BID_EMAIL_AFTER])
    _mrow(8, "After reading an alert", after_box, "nothing is ever deleted")
    _tip(after_box, BID_EMAIL_TIPS["after"])

    def _mail_load(detect: bool = True):
        mauto["quiet"] += 1
        try:
            ok = _mail_load_now()
        finally:
            mauto["quiet"] -= 1
        mauto_mark()                       # the saved setup is the baseline ...
        if ok and detect:                  # ... so Outlook picked by detection is a change and saves itself
            _mail_detect(launch=False, pick=True)

    def _mail_load_now() -> bool:
        try:
            import crm_bid_mail
            mb = crm_bid_mail.mailbox_info(out["db"])
        except Exception as e:
            mail_msg.set(f"Couldn't read the bid email setup: {e}")
            return False
        own = mb["from"] == "own"
        mv["user"].set(mb["user"] if own else "")
        mv["via"].set(mb.get("via") or "imap")
        mv["password"].set("")
        mv["host"].set(mb.get("host", "") if own and mb.get("via") != "outlook" else "")
        mv["folder"].set(mb["folder"] if own and mb.get("folder") not in ("", "INBOX") else "")
        mv["signup"].set(mb.get("signup", "") if own else "")
        mv["move"].set(bool(mb.get("move")) if own else False)
        after_box.set(after_words.get(mb.get("after") or "read", after_words["read"]))
        _via_changed()
        mail_msg.set(("Saved: " + crm_bid_mail_summary(mb)) if own else
                     "No bid email yet - sites that send bids by email wait until you add one.")
        return True

    def _mail_detect(launch: bool = False, pick: bool = False):
        try:
            import crm_bid_mail
            d = crm_bid_mail.detect(out["db"], mv["user"].get().strip(), launch=launch)
        except Exception as e:
            detect_var.set(f"Couldn't look for Outlook: {e}")
            return None
        text = ("✅ " if d["has_account"] else "ℹ ") + d["say"]
        if pick and d["has_account"] and mv["via"].get() != "outlook":
            mv["via"].set("outlook")
            text += " Picked \"Outlook on this PC\" for you (saved)." if mv["user"].get().strip() else \
                " Picked \"Outlook on this PC\" for you."
        detect_var.set(text)
        return d

    def _mail_values() -> dict:
        after = next((k for k, w in BID_EMAIL_AFTER if w == after_box.get()), "read")
        return {"user": mv["user"].get().strip(), "via": mv["via"].get(), "password": mv["password"].get().strip(),
                "host": mv["host"].get().strip(), "folder": mv["folder"].get().strip(),
                "signup": mv["signup"].get().strip(), "after": after, "move": bool(mv["move"].get())}

    def _mail_save(quiet: bool = False) -> bool:
        import crm_bid_mail
        v_ = _mail_values()
        try:
            if not v_["user"]:
                if not quiet:
                    mail_msg.set("Type the bid email address (use Remove to stop reading bid emails).")
                return False
            mb = crm_bid_mail.set_mailbox(out["db"], user=v_["user"], via=v_["via"],
                                          password=(v_["password"] or None) if v_["via"] == "imap" else None,
                                          host=v_["host"] if v_["via"] == "imap" else "", after=v_["after"],
                                          folder=v_["folder"], signup=v_["signup"],
                                          move=v_["move"] and bool(v_["folder"]))
        except Exception as e:
            mail_msg.set(("⚠ Not saved yet: " if quiet else "") + str(e))
            return False
        _mail_load(detect=False)
        text = "Bid email saved: " + crm_bid_mail_summary(mb)
        if not v_["folder"]:
            text += " Tip: a sub-folder just for bid alerts is recommended."
        mail_msg.set(text)
        _status("🔎  Bid email saved")
        return True

    mauto, mauto_changed, mauto_mark = _autosaver(mf, _mail_values, lambda: _mail_save(quiet=True))
    for x in mv.values():
        x.trace_add("write", mauto_changed)
    after_box.bind("<<ComboboxSelected>>", mauto_changed, add="+")

    def _mail_test(wait: bool = False):
        import crm_bid_mail
        v_ = _mail_values()
        mail_msg.set("Testing the bid email…")

        def work():
            try:
                return crm_bid_mail.check_mailbox(out["db"], user=v_["user"], password=v_["password"], host=v_["host"],
                                                  folder=v_["folder"], via=v_["via"])
            except Exception as e:
                return {"ok": False, "message": f"Couldn't test it: {e}"}
        if wait:
            r = work()
            mail_msg.set(r["message"])
            return r
        import threading

        def bg():
            r = work()
            try:
                app.root.after(0, lambda: mail_msg.set(r["message"]))
            except Exception:
                pass
        threading.Thread(target=bg, daemon=True).start()
        return None

    def _mail_remove():
        import crm_bid_mail
        if not messagebox.askyesno("Scout bid email setup", "Stop reading bid emails?\n\nThis clears the saved bid "
                                   "email setup here (address, how it's read, saved app password, sub-folder). Your "
                                   "mailbox, its folders and Outlook are not touched. Sites that send bids by email "
                                   "wait until you set up a bid email again.", parent=app.root):
            return
        crm_bid_mail.set_mailbox(out["db"], clear=True)
        _mail_load(detect=False)

    mbar = ttk.Frame(mf)
    mbar.grid(row=9, column=0, columnspan=3, sticky="w", pady=(6, 2))
    for i, (key, label, cmd) in enumerate((("test", "🔌 Test", _mail_test),
                                           ("find", "🔍 Find it in Outlook", lambda: _mail_detect(launch=True, pick=True)),
                                           ("remove", "Remove", _mail_remove))):
        b = ttk.Button(mbar, text=label, command=cmd)
        b.pack(side="left", padx=(6 if i else 0, 0))
        _tip(b, BID_EMAIL_TIPS[key])
    ttk.Label(mbar, text="Changes save by themselves.", font=("Arial", 8), foreground="gray").pack(side="left", padx=(10, 0))
    ttk.Label(mf, textvariable=mail_msg, font=("Arial", 8), foreground="#2e7d32", wraplength=900,
              justify="left").grid(row=10, column=0, columnspan=3, sticky="w")
    out["mail_load"], out["mail_save"], out["mail_test"], out["mail_detect_now"] = (_mail_load, _mail_save, _mail_test,
                                                                                    _mail_detect)
    out["mail_after_box"] = after_box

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
            _mail_load()
            box.pack(fill="x", pady=(2, 4), after=toggle_btn)
            shown.set(True)
            toggle_btn.configure(text="⚙ Hide CRM settings")

    toggle_btn.configure(command=_toggle)
    out["toggle"], out["save"], out["load"], out["type_box"] = _toggle, _save, _load, type_box
    if db:
        out["db"] = db
    return out
