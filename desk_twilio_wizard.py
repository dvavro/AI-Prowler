"""desk_twilio_wizard.py — the Twilio setup wizard's engine (2026-12-03, David).

"Create the AI-Wizzard for twillo that handles setting up a user for a twillo account through the twillo API and
also allow documents to be uploaded if necessary for the flow and allow entry of correspondence download and
communication to twillo via Email if needed. We will need testing for this without actually creating a twillo
account."

Spec: "AI-Prowler Phone Service (Twilio ISV) - Design Spec.md" → "Own-Twilio AI wizard". For a business that wants
its OWN Twilio account, billed by Twilio. Eight steps; the customer does a few by hand in Twilio (sign up, add a
card, tick the AI box) and the wizard does the rest through Twilio's API. A step is done only when AI-Prowler has
checked it with Twilio — never because the AI (or the user) said so.

Also here:
  • Documents — the user adds files (an EIN letter, a picture of their sign-up form, a letter from Twilio). They're
    copied into the wizard's folder, can be sent to Twilio (supporting documents) and attached to emails.
  • Correspondence — mail with Twilio in one place: paste or import an email Twilio sent, pull Twilio's mail from
    the inbox (IMAP), draft a message (the AI helps), send it by email (only after a yes), and save a copy
    of the whole thread.
  • Ask the AI — questions answered from a built-in, dated guide plus where this setup stands.

2026-12-03 (David): "move that twillow ai-wizzard to setting tab SMS texting section and we want it to setup the
voice requirements that the AI Voice assistant and the SMS texting operation needed for the service desk."
Spec: "AI-Prowler Voice Service Desk with Twilio - Design Spec" → Server account setup. So the wizard now:
  • opens from Settings → 📱 SMS / Text Messaging (no longer from Service Desk → 📞 Phone);
  • points the number's calls, texts AND call status callback at AI-Prowler (/voice-webhook, /sms-webhook,
    /voice-status), and checks the number can take calls;
  • ends with step 9, "Service Desk ready": texts go out from this number, Texting and the Service Desk are switched
    on, the transfer number's country may be rung (Voice geo permissions), natural voice is accepted if it's on. The
    phone assistant itself is never switched on here — that stays the owner's choice in the 📞 Phone tab;
  • fills the business details from the Jobs app's Settings (name, phone, email, address, website);
  • receives Twilio's spending alert at /twilio-usage-alert and emails / texts the owner (on_usage_alert).

Practice mode (practice=True) runs every step against desk_twilio_fake.FakeTwilio: no Twilio account, nothing
charged, no email sent, the wizard's progress isn't saved, and the real Twilio keys in config.json are never touched
(documents added in practice are copied to a separate practice folder; settings it would change are kept in memory).

Everything returns plain dicts so the wizard window and the tests share one engine. The auth token is never put in
the wizard's own files, a log line, an email or an AI prompt.
"""
from __future__ import annotations

import datetime as dt
import email
import email.header
import email.policy
import json
import os
import re
import shutil
import uuid
from pathlib import Path

import desk_twilio_api as api

GUIDE_DATE = "2026-12-03"         # when the steps below were last checked against Twilio's screens
PRICES = {"toll_free": 2.15, "local": 1.15}   # Twilio US, a month (Dec 2026); the purchase uses Twilio's own price
SUPPORT_EMAIL = "help@twilio.com"
ALERT_PATH = "/twilio-usage-alert"
VOICE_PATH, SMS_PATH, STATUS_PATH = "/voice-webhook", "/sms-webhook", "/voice-status"
MAX_DOC_BYTES = 10 * 1024 * 1024
DOC_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".txt", ".doc", ".docx", ".eml"}

STEPS = (
    ("account", "1. Twilio account"),
    ("keys", "2. Keys"),
    ("upgrade", "3. Upgrade"),
    ("number", "4. Phone number"),
    ("wiring", "5. Connect to AI-Prowler"),
    ("texting", "6. Texting approval"),
    ("voice", "7. Natural voice"),
    ("alert", "8. Spending alert"),
    ("desk", "9. Service Desk ready"),
)
STEP_IDS = tuple(s for s, _ in STEPS)

DOC_KINDS = (
    ("business_registration", "Business registration (IRS EIN letter, articles of organization)"),
    ("opt_in_proof", "Opt-in proof (a picture of your sign-up form or consent wording)"),
    ("from_twilio", "A letter or email from Twilio"),
    ("other", "Other"),
)

BUSINESS_TYPES = (
    ("SOLE_PROPRIETOR", "Sole proprietor (no EIN needed)"),
    ("PRIVATE_PROFIT", "Private company — LLC or corporation"),
    ("PUBLIC_PROFIT", "Public company"),
    ("NON_PROFIT", "Non-profit"),
    ("GOVERNMENT", "Government"),
)
OPT_IN_TYPES = (("WEB_FORM", "A form on our website"), ("VERBAL", "Customers agree on the phone"),
                ("PAPER_FORM", "A paper form"), ("VIA_TEXT", "Customers text us first"),
                ("MOBILE_QR_CODE", "A QR code"))
VOLUMES = ("10", "100", "1,000", "10,000", "100,000")

# ── Local numbers: A2P 10DLC (2026-12-03, David: "we need registering local numbers for texting (10DLC)").
# Twilio's API path (written for ISVs; run here on the customer's own account): a Trust Hub business profile
# (reused when the account already has one) → an A2P messaging bundle → a Low-Volume Standard brand → a
# Messaging Service holding the number → a campaign. Brand and campaign cost money, so each is read back with
# its price and waits for a yes. Sole proprietors (no EIN) and public companies register in the Console:
# Twilio offers direct customers no API for the sole-proprietor text-code check or the stock-ticker details.
PROFILE_POLICY = "RNdfbf3fae0e1107f8aded0e7cead80bf5"     # Trust Hub: business (customer) profile
A2P_POLICY = "RNb0d4771c2c98518d916a3d4cd70a8f8b"         # Trust Hub: US A2P messaging profile
TENDLC_PRICES = {"brand": 4.50, "vetting": 15.00, "monthly": 1.50}   # about, Dec 2026 — Twilio bills its own price
LEGAL_FORMS = (("Limited Liability Corporation", "LLC"), ("Corporation", "Corporation (Inc.)"),
               ("Partnership", "Partnership"), ("Co-operative", "Co-operative"),
               ("Non-profit Corporation", "Non-profit corporation"))
INDUSTRIES = (("CONSTRUCTION", "Construction and trades"), ("PROFESSIONAL_SERVICES", "Home and professional services"),
              ("REAL_ESTATE", "Real estate and property management"), ("AUTOMOTIVE", "Automotive"),
              ("RETAIL", "Retail"), ("HOSPITALITY", "Hospitality"), ("HEALTHCARE", "Healthcare"),
              ("FOOD_AND_BEVERAGE", "Food and beverage"), ("TECHNOLOGY", "Technology"),
              ("TRANSPORTATION", "Transportation"), ("EDUCATION", "Education"), ("CONSUMER", "Other consumer services"))
JOB_POSITIONS = ("Director", "GM", "VP", "CEO", "CFO", "General Counsel", "Other")
LOCAL_FIELDS = (
    # key, label, required — asked only for a local number
    ("legal_form", "Kind of company (carriers ask)", True),
    ("industry", "Industry", True),
    ("rep_title", "Your job title (e.g. Owner)", True),
    ("rep_position", "Your position", True),
    ("sample_message_2", "A second sample text", False),
)
COMPANY_TYPES = {"PRIVATE_PROFIT": "private", "NON_PROFIT": "non-profit", "GOVERNMENT": "government"}
OPT_IN_WORDS = {
    "WEB_FORM": "by ticking a consent box on the request form on our website",
    "VERBAL": "by saying yes on the phone when they book (we note it on their record)",
    "PAPER_FORM": "by signing the consent line on our paper service form",
    "VIA_TEXT": "by texting us first to ask for service",
    "MOBILE_QR_CODE": "by scanning our QR code and ticking a consent box",
}
USECASE_ORDER = ("LOW_VOLUME", "MIXED", "CUSTOMER_CARE", "ACCOUNT_NOTIFICATION")
BRAND_WORDS = {
    "PENDING": "business registration submitted — waiting for the carriers",
    "IN_REVIEW": "business registration being reviewed by the carriers",
    "APPROVED": "business approved — next: submit the texting campaign",
    "FAILED": "business registration failed — needs a fix",
    "SUSPENDED": "business registration suspended by the carriers — email Twilio support",
}
CAMPAIGN_WORDS = {
    "PENDING": "texting campaign submitted — waiting for review",
    "IN_PROGRESS": "texting campaign being reviewed (often 10–15 days)",
    "VERIFIED": "approved — texts are on",
    "FAILED": "texting campaign rejected — needs a fix",
}

DETAIL_FIELDS = (
    # key, label, required
    ("business_name", "Legal business name", True),
    ("business_type", "Business type", True),
    ("ein", "EIN (business registration number)", False),
    ("website", "Website", True),
    ("street", "Street address", True),
    ("city", "City", True),
    ("state", "State", True),
    ("zip", "ZIP", True),
    ("contact_first", "Contact first name", True),
    ("contact_last", "Contact last name", True),
    ("contact_email", "Contact email", True),
    ("contact_phone", "Contact phone", True),
    ("notification_email", "Email for Twilio's approval notices", True),
    ("privacy_url", "Privacy policy page (link)", True),
    ("terms_url", "Terms and conditions page (link)", True),
    ("use_case", "What you text customers about", True),
    ("sample_message", "A sample text you really send", True),
    ("opt_in_type", "How customers agree to texts", True),
    ("opt_in_urls", "Link(s) to a picture of where customers agree (one per line)", True),
    ("volume", "Texts a month", True),
)

GUIDE = {
    "account": (
        "Sign up at https://www.twilio.com/try-twilio with your business email and verify the email and your mobile "
        "number. When Twilio asks what you're building, pick 'Alerts & Notifications' (or similar) and 'With code'; "
        "it doesn't change anything that matters. Then open console.twilio.com — the Account SID is on the home "
        "page under 'Account Info' and starts with AC. Copy it into the wizard."),
    "keys": (
        "On the Twilio Console home page, under 'Account Info', click 'Show' next to Auth Token and copy it. Paste "
        "the Account SID and Auth Token into the wizard's key boxes (the token box hides what you type). Never "
        "paste the token into the chat. AI-Prowler tests the pair with Twilio and saves it where the rest of "
        "AI-Prowler reads it (Settings → 📱 SMS / Text Messaging)."),
    "upgrade": (
        "A trial account can't text your customers or get texting approved. In the Console, click 'Upgrade' (top "
        "of the page, or Admin → Account billing), add a card and a starting balance — $20 covers the first month "
        "for most small businesses — and turn on auto-recharge so the phone never stops when the balance runs low. "
        "Then click 'Check' in the wizard."),
    "number": (
        "Toll-free (833/844/855…) is recommended: one free approval for texting, no monthly registration fee. A "
        "local number has your area code, but texting needs a 10DLC registration: your business (about $4.50 once) "
        "and then a texting campaign (about $15 once for vetting plus about $1.50 a month), which the wizard "
        "submits for you in step 6. The wizard lists five numbers; it buys the one you pick after you say yes to "
        "the monthly price."),
    "wiring": (
        "The wizard points your number's 'A call comes in' and 'A message comes in' webhooks at your AI-Prowler "
        "public address (<address>/voice-webhook and <address>/sms-webhook, HTTP POST), and sets the call status "
        "callback to <address>/voice-status so missed and dropped calls are logged on the Service Desk. Remote "
        "access must be set up first so AI-Prowler has a public address."),
    "texting": (
        "Carriers block texts from a toll-free number until it is verified. The wizard fills the verification "
        "from your business details and submits it. Twilio needs: your legal name and address, an EIN unless you "
        "are a sole proprietor, separate links to your privacy policy and your terms, a sample text you really "
        "send, and a link to a picture showing where customers agree to get texts. Approval takes days to a few "
        "weeks. If it's rejected, the reason is shown with a Fix button; fix the details and resubmit.\n\n"
        "LOCAL NUMBER (10DLC): two submissions, each after a yes to its price. First your business (the brand, "
        "about $4.50 once): the wizard builds your Twilio business profile from the details (it reuses one you "
        "already have), adds the kind of company, industry and your title, and registers a Low-Volume Standard "
        "brand. Twilio may email the contact address a link to confirm the brand — click it. Brand review takes "
        "minutes to a few days. Then the texting campaign (about $15 once for vetting, plus about $1.50 a month): "
        "the wizard puts your number in a Messaging Service and submits what you text about, how customers agree, "
        "and two sample texts. Campaign review often takes 10–15 days. Sole proprietors without an EIN, and public "
        "companies, register in Twilio Console → Messaging → Regulatory Compliance instead."),
    "voice": (
        "Natural voice needs Twilio's AI terms accepted once: Console → Voice → Settings → Privacy & Security, "
        "scroll to the bottom, tick 'I understand use of these features is subject to the Predictive and "
        "Generative AI/ML Features Addendum', and Save. Twilio has no way for AI-Prowler to read that box, so "
        "after you tick it the wizard watches Twilio's error log: error 95250 means it isn't accepted yet."),
    "alert": (
        "Pick a monthly amount you'd want to hear about (for example $50). The wizard creates a Twilio usage "
        "trigger for it on your account, so Twilio tells AI-Prowler when this month's charges reach it, and "
        "AI-Prowler emails (and texts) you at the alert address and mobile set in Service Desk → ⚙ General."),
    "desk": (
        "The last check: everything the Service Desk's phone assistant and texting need. Texts go out from this "
        "number; Texting (SMS & WhatsApp) and the Service Desk are switched on (a switch takes effect after "
        "AI-Prowler restarts); the number takes calls and sends calls, texts and call status to AI-Prowler; and, "
        "if you set a transfer number in Service Desk → 📞 Phone, your Twilio account is allowed to ring it (Voice → "
        "Settings → Geo permissions). The phone assistant stays Off until you choose Take messages or Assistant in "
        "the 📞 Phone tab — try it there with 'Try it' first. Texting customers also needs step 6's carrier approval."),
}

STATUS_WORDS = {
    "PENDING_REVIEW": "submitted — waiting for review",
    "IN_REVIEW": "being reviewed by the carriers",
    "TWILIO_APPROVED": "approved — texts are on",
    "TWILIO_REJECTED": "rejected — needs a fix",
}

_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_SID_RE = re.compile(r"^AC[0-9a-fA-F]{32}$")
_URL_RE = re.compile(r"^https?://[^\s/]+\.[^\s]+$", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _res(ok: bool, msg: str, **extra) -> dict:
    return {"ok": bool(ok), "msg": msg, **extra}


def hide_secrets(text: str) -> str:
    """Anything shaped like an auth token (32 hex characters on their own) becomes [hidden]."""
    return _TOKEN_RE.sub("[hidden]", text or "")


def state_home() -> Path:
    d = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
    return Path(d) if d else Path.home() / ".ai-prowler"


def pretty_number(e164: str) -> str:
    d = re.sub(r"\D", "", e164 or "")[-10:]
    return f"({d[:3]}) {d[3:6]}-{d[6:]}" if len(d) == 10 else (e164 or "")


def explain_error(e: Exception) -> str:
    """A Twilio refusal in plain words."""
    if not isinstance(e, api.TwilioError):
        return str(e)
    code = str(e.code or "")
    plain = {
        "20003": "Twilio didn't accept that Account SID and Auth Token — copy both again from the Console home page",
        "20005": "this Twilio account isn't active (suspended or closed) — check it in the Console",
        "21404": "a trial account can only have one number — upgrade first (step 3)",
        "21422": "that number was just taken — search again and pick another",
        "30476": "a trial account can't get texting approved — upgrade first (step 3)",
        "30493": "Twilio needs separate links to your privacy policy and your terms",
        "21710": "this number is already in another Messaging Service in Twilio — take it out there first "
                 "(Console → Messaging → Services)",
        "21712": "the carriers haven't approved your business yet — check again later",
    }.get(code)
    if plain:
        return plain
    if e.status == 0:
        return e.message
    return f"Twilio said: {e.message}" + (f" (error {code})" if code else "")


class Wizard:
    def __init__(self, home: str | Path | None = None, *, practice: bool = False, transport=None,
                 base_url_fn=None, send_fn=None, ai_fn=None, imap_factory=None, db: str = "",
                 desk_settings_fn=None, group_fn=None, set_group_fn=None, business_fn=None):
        self.home = Path(home) if home else state_home()
        self.practice = bool(practice)
        self.dir = self.home / "twilio_wizard"
        self.docs_dir = self.dir / ("practice_documents" if practice else "documents")
        self.mail_dir = self.dir / ("practice_mail" if practice else "mail")
        if practice and transport is None:
            import desk_twilio_fake
            transport = desk_twilio_fake.FakeTwilio(auto=True)
        self.transport = transport
        self._base_url_fn = base_url_fn
        self.send_fn = send_fn
        self.ai_fn = ai_fn                 # fn(system, user) -> (dict | None, why_not)
        self.imap_factory = imap_factory
        self.db = db                       # the Service Desk database (Phone tab settings: transfer number, …)
        self._desk_settings_fn = desk_settings_fn    # tests: fn() -> settings dict
        self._group_fn = group_fn                    # tests: fn(group) -> on?
        self._set_group_fn = set_group_fn            # tests: fn(group, on)
        self._business_fn = business_fn              # tests: fn() -> Jobs app business info
        self._practice_token = ""
        self._practice_cfg: dict = {}                # practice: what would have gone into config.json
        self._practice_groups: dict = {}             # practice: Texting / Service Desk switches
        self.state = self._load()

    # ── storage
    @property
    def _state_path(self) -> Path:
        return self.dir / "state.json"

    def _blank(self) -> dict:
        return {"account_sid": "", "keys_ok": False, "upgraded": False, "number": "", "number_sid": "",
                "number_kind": "", "wired": False, "details": {}, "verification_sid": "", "verification": {},
                "voice_confirmed_at": "", "voice_ok": False, "alert_sid": "", "alert_amount": 0,
                "desk_ok": False, "alerts_seen": [], "tendlc": {}, "documents": [], "mail": [], "log": []}

    def _load(self) -> dict:
        st = self._blank()
        if self.practice:
            return st
        try:
            st.update(json.loads(self._state_path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
        return st

    def _save(self) -> None:
        if self.practice:
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2), encoding="utf-8")
        os.replace(tmp, self._state_path)

    def _log(self, text: str) -> None:
        self.state["log"] = (self.state.get("log") or [])[-199:] + [{"at": _now(), "text": hide_secrets(text)}]
        self._save()

    # ── the app's Twilio keys (config.json — where sms_backends and the phone assistant read them)
    @property
    def _config_path(self) -> Path:
        return self.home / "config.json"

    def _config(self) -> dict:
        if self.practice:
            return dict(self._practice_cfg)
        try:
            return json.loads(self._config_path.read_text(encoding="utf-8-sig")) or {}
        except (OSError, ValueError):
            return {}

    def _write_config(self, updates: dict) -> None:
        if self.practice:
            self._practice_cfg.update(updates)
            return
        cfg = self._config()
        cfg.update(updates)
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self._config_path.with_suffix(".wizard.tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        os.replace(tmp, self._config_path)

    def _token(self) -> str:
        if self.practice:
            return self._practice_token
        cfg = self._config()
        if (cfg.get("twilio_account_sid") or "") == self.state.get("account_sid"):
            return cfg.get("twilio_auth_token") or ""
        return ""

    def client(self, sid: str = "", token: str = "") -> api.TwilioClient:
        sid, token = sid or self.state.get("account_sid", ""), token or self._token()
        if not (sid and token):
            raise api.TwilioError(0, "the Twilio keys aren't saved yet (step 2)")
        return api.TwilioClient(sid, token, transport=self.transport)

    def base_url(self) -> str:
        if self.practice:
            return "https://practice.example.com"
        if self._base_url_fn is not None:
            return (self._base_url_fn() or "").rstrip("/")
        try:
            import desk_gui_links
            return desk_gui_links.base_url(self._config())
        except Exception:  # noqa: BLE001
            return ""

    # ── where things stand
    def steps(self) -> list:
        """[{id, title, state: done|next|waiting|todo|manual, detail}] from what's been checked with Twilio."""
        s = self.state
        v = s.get("verification") or {}
        done = {
            "account": bool(_SID_RE.match(s.get("account_sid") or "")),
            "keys": bool(s.get("keys_ok")),
            "upgrade": bool(s.get("upgraded")),
            "number": bool(s.get("number_sid")),
            "wiring": bool(s.get("wired")),
            "texting": (v.get("status") == "TWILIO_APPROVED" if s.get("number_kind") != "local"
                        else (s.get("tendlc") or {}).get("campaign_status") == "VERIFIED"),
            "voice": bool(s.get("voice_ok")),
            "alert": bool(s.get("alert_sid")),
            "desk": bool(s.get("desk_ok")),
        }
        detail = {
            "account": s.get("account_sid") or "Sign up at twilio.com, then paste the Account SID",
            "keys": "Saved and tested with Twilio" if done["keys"] else "Paste the Account SID and Auth Token",
            "upgrade": "Paid account" if done["upgrade"] else "Add a card in Twilio, then click Check",
            "number": pretty_number(s.get("number")) if done["number"] else "Pick a number",
            "wiring": ("Calls, texts and call status come to AI-Prowler" if done["wiring"]
                       else "Point the number at AI-Prowler"),
            "texting": (STATUS_WORDS.get(v.get("status"), "Fill in your business details and submit")
                        if s.get("number_kind") != "local" else self.tendlc_words()),
            "voice": "AI terms accepted (no error 95250)" if done["voice"] else "Tick the AI box in Twilio",
            "alert": f"Alert at ${s.get('alert_amount')}" if done["alert"] else "Choose a monthly amount",
            "desk": ("Calls and texts are set up for the Service Desk" if done["desk"]
                     else "Check what the phone assistant and texting need"),
        }
        out, seen_next = [], False
        for sid, title in STEPS:
            if done[sid]:
                state = "done"
            elif sid == "texting" and s.get("number_kind") == "local" and self.console_only_reason():
                state, detail[sid] = "manual", self.console_only_reason()
            elif sid == "texting" and s.get("number_kind") == "local" and self.tendlc_waiting():
                state = "waiting"
            elif sid == "texting" and v.get("status") in ("PENDING_REVIEW", "IN_REVIEW"):
                state = "waiting"
            elif not seen_next:
                state, seen_next = "next", True
            else:
                state = "todo"
            out.append({"id": sid, "title": title, "state": state, "detail": detail[sid]})
        return out

    def next_step(self) -> str:
        for st in self.steps():
            if st["state"] == "next":
                return st["id"]
        return ""

    def all_done(self) -> bool:
        return all(st["state"] in ("done", "manual") for st in self.steps())

    def refresh(self) -> dict:
        """Re-check everything with Twilio (reads only). Missing pieces stay as they were."""
        if not self.state.get("keys_ok"):
            return _res(True, "Nothing to check yet — save the keys first.")
        notes = []
        for fn in (self.check_upgrade, self.check_wiring, self.check_texting, self.check_voice, self.check_alert,
                   self.check_desk):
            r = fn(quiet=True)
            if not r["ok"] and r.get("skip") is not True:
                notes.append(r["msg"])
        return _res(not notes, "Checked with Twilio." if not notes else "Checked with Twilio. " + " ".join(notes))

    # ── 1 + 2: account and keys
    def set_account_sid(self, sid: str) -> dict:
        sid = (sid or "").strip()
        if not _SID_RE.match(sid):
            return _res(False, "That isn't an Account SID — it starts with AC and has 32 more letters and digits "
                               "(Twilio Console home page → Account Info).")
        if sid != self.state.get("account_sid"):
            self.state.update(account_sid=sid, keys_ok=False, upgraded=False)
        self._log(f"Account SID entered: {sid}")
        return _res(True, "Account SID saved. Next: the Auth Token.")

    def save_keys(self, sid: str, token: str) -> dict:
        sid, token = (sid or "").strip(), (token or "").strip()
        r = self.set_account_sid(sid)
        if not r["ok"]:
            return r
        if not token:
            return _res(False, "Paste the Auth Token too (Console home page → Account Info → Show).")
        try:
            acct = self.client(sid, token).account()
        except api.TwilioError as e:
            self.state["keys_ok"] = False
            self._log(f"Keys refused: {explain_error(e)}")
            return _res(False, explain_error(e))
        if self.practice:
            self._practice_token = token
        cfg = self._config()
        updates = {"twilio_account_sid": sid, "twilio_auth_token": token}   # practice: kept in memory only
        if not cfg.get("sms_provider"):
            updates["sms_provider"] = "twilio"
        self._write_config(updates)
        self.state.update(keys_ok=True, upgraded=acct.get("type") == "Full")
        self._log(f"Keys tested with Twilio ({acct.get('type')} account) and saved")
        return _res(True, f"Twilio accepted the keys — a {acct.get('type', '').lower()} account. "
                          + ("Next: pick a phone number." if acct.get("type") == "Full"
                             else "Next: upgrade it (step 3)."))

    # ── 3: upgrade
    def check_upgrade(self, quiet: bool = False) -> dict:
        try:
            c = self.client()
            acct = c.account()
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        full = acct.get("type") == "Full"
        self.state["upgraded"] = full
        bal = ""
        if full:
            try:
                b = c.balance()
                bal = f" Balance: ${float(b.get('balance') or 0):.2f}."
            except (api.TwilioError, ValueError):
                pass
        if not quiet:
            self._log("Upgrade checked: " + ("paid" if full else "still a trial"))
        else:
            self._save()
        return _res(full, ("Paid account." + bal) if full else
                    "Still a trial account — click Upgrade in the Twilio Console, add a card, then check again.")

    # ── 4: number
    def find_numbers(self, kind: str = "toll_free", area_code: str = "") -> dict:
        if kind not in PRICES:
            return _res(False, "Choose toll-free or local.")
        area_code = re.sub(r"\D", "", area_code or "")
        if kind == "local" and len(area_code) != 3:
            return _res(False, "Type a 3-digit area code, like 386.")
        try:
            nums = self.client().available_numbers(kind, area_code)
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        if not nums:
            return _res(False, "Twilio has no numbers like that right now — try another area code.", numbers=[])
        return _res(True, f"{len(nums)} numbers available.", numbers=[
            {"number": n["phone_number"], "label": n.get("friendly_name") or pretty_number(n["phone_number"]),
             "place": ", ".join(x for x in (n.get("locality"), n.get("region")) if x)} for n in nums])

    def buy_number(self, number: str, kind: str = "toll_free", *, confirm: bool = False) -> dict:
        if self.state.get("number_sid"):
            return _res(False, f"You already have {pretty_number(self.state['number'])} from this wizard.")
        if not re.match(r"^\+1\d{10}$", number or ""):
            return _res(False, "Pick one of the numbers in the list.")
        price = PRICES.get(kind, PRICES["toll_free"])
        if not confirm:
            return _res(False, "", confirm=(f"Buy {pretty_number(number)} for about ${price:.2f} a month? Twilio "
                                            "charges it to your Twilio balance (you can release it later)."))
        base = self.base_url()
        urls = self._urls(base)
        try:
            rec = self.client().buy_number(number, voice_url=urls.get("voice", ""), sms_url=urls.get("sms", ""),
                                           status_url=urls.get("status", ""), name="AI-Prowler")
        except api.TwilioError as e:
            self._log(f"Buying {number} failed: {explain_error(e)}")
            return _res(False, explain_error(e))
        self.state.update(number=rec["phone_number"], number_sid=rec["sid"], number_kind=kind,
                          wired=not self._wiring_problems(rec, base))
        self._write_config({"twilio_from_number": rec["phone_number"]})
        self._log(f"Bought {rec['phone_number']} ({kind}, about ${price:.2f}/month)")
        return _res(True, f"{pretty_number(rec['phone_number'])} is yours."
                    + (" Calls and texts already come to AI-Prowler." if self.state["wired"] else
                       " Next: connect it to AI-Prowler (step 5)."))

    # ── 5: wiring — calls, texts and the call status callback (Voice spec: "Set the call status callback to
    #    https://<tunnel>/voice-status so missed and dropped calls are logged")
    @staticmethod
    def _urls(base: str) -> dict:
        if not base:
            return {}
        return {"voice": base + VOICE_PATH, "sms": base + SMS_PATH, "status": base + STATUS_PATH}

    def _wiring_problems(self, rec: dict, base: str) -> list:
        """What's wrong with the number's Twilio setup for the Service Desk, in plain words ([] = all right)."""
        if not base:
            return ["AI-Prowler has no public address yet (Remote Access)"]
        u, probs = self._urls(base), []
        caps = rec.get("capabilities") or {}
        if caps and caps.get("voice") is False:
            probs.append("this number can't take calls — buy a voice-capable number")
        if caps and caps.get("sms") is False:
            probs.append("this number can't text — buy an SMS-capable number")
        if rec.get("voice_url") != u["voice"]:
            probs.append(f"calls go to {rec.get('voice_url') or 'nowhere'}")
        if rec.get("sms_url") != u["sms"]:
            probs.append(f"texts go to {rec.get('sms_url') or 'nowhere'}")
        if rec.get("status_callback") != u["status"]:
            probs.append("the call status callback isn't set (missed calls wouldn't be logged)")
        return probs

    def wire(self) -> dict:
        base = self.base_url()
        if not base:
            return _res(False, "AI-Prowler has no public address yet — set up Remote Access first, then try again.")
        if not self.state.get("number_sid"):
            return _res(False, "Pick a number first (step 4).")
        u = self._urls(base)
        try:
            self.client().update_number(self.state["number_sid"], voice_url=u["voice"], sms_url=u["sms"],
                                        status_url=u["status"])
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        r = self.check_wiring()
        self._log("Number pointed at AI-Prowler (calls, texts, call status)" if r["ok"]
                  else f"Wiring didn't read back: {r['msg']}")
        return r

    def check_wiring(self, quiet: bool = False) -> dict:
        if not self.state.get("number_sid"):
            return _res(False, "No number yet.", skip=True)
        base = self.base_url()
        try:
            rec = self.client().get_number(self.state["number_sid"])
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        probs = self._wiring_problems(rec, base)
        self.state["wired"] = not probs
        self._save()
        return _res(not probs, "Calls, texts and call status come to AI-Prowler." if not probs else
                    "Not connected yet: " + "; ".join(probs) + " — click Connect.")

    # ── 6: texting approval (toll-free verification)
    _BIZ_KEYS = {"Business Name": "name", "Business Phone": "phone", "Business Email": "email",
                 "Business Address": "address", "Website": "website"}

    def business_info(self) -> dict:
        """The Jobs app's Settings → business name, phone, email, address and website ({} when there's none).
        Read-only; never creates the Jobs database."""
        if self._business_fn is not None:
            return dict(self._business_fn() or {})
        if self.practice:
            return {}
        try:
            from db_access import DEFAULT_DB_FILENAME, DEFAULT_DB_SUBDIR
        except Exception:  # noqa: BLE001
            DEFAULT_DB_FILENAME, DEFAULT_DB_SUBDIR = "ai_prowler_jobs.db", "jobs_database"
        p = self.home / DEFAULT_DB_SUBDIR / DEFAULT_DB_FILENAME
        if not p.is_file():
            return {}
        import sqlite3
        out = {}
        try:
            con = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, timeout=2.0)
            try:
                for label, key in self._BIZ_KEYS.items():
                    row = con.execute("SELECT value FROM settings WHERE key = ?", (label,)).fetchone()
                    if row and row[0] not in (None, ""):
                        out[key] = str(row[0]).strip()
            finally:
                con.close()
        except Exception:  # noqa: BLE001 — no settings table yet, locked file …: just don't pre-fill
            return {}
        return out

    @staticmethod
    def split_address(addr: str) -> dict:
        """'1500 Shadow Pines Dr, New Smyrna Beach, FL 32168' → street/city/state/zip; else it's all the street."""
        m = re.match(r"^\s*(.+?),\s*([^,]+?),\s*([A-Za-z]{2})\.?\s+(\d{5})(?:-\d{4})?\s*$", addr or "")
        if m:
            return {"street": m.group(1), "city": m.group(2), "state": m.group(3).upper(), "zip": m.group(4)}
        return {"street": (addr or "").strip()} if (addr or "").strip() else {}

    def default_details(self, business: str = "") -> dict:
        """Saved details first, then the Jobs app's business settings, then the email account, then blanks."""
        info = self.business_info()
        business = business or info.get("name", "")
        d = {k: "" for k, _l, _r in DETAIL_FIELDS + LOCAL_FIELDS}
        d.update(rep_title="Owner", rep_position="CEO",
                 legal_form="Limited Liability Corporation" if re.search(r"\bL\.?L\.?C\b", business or "", re.I) else "")
        d.update(business_name=business, business_type="PRIVATE_PROFIT", opt_in_type="WEB_FORM", volume="1,000",
                 use_case="Appointment confirmations, reminders and replies to customers who asked us for service",
                 sample_message=(f"{business or 'Our team'}: your window cleaning is booked for Tue 9am. Reply C to "
                                 "confirm or call us to change. Reply STOP to opt out."))
        try:
            e = json.loads((self.home / "email_config.json").read_text(encoding="utf-8"))
            d["contact_email"] = d["notification_email"] = e.get("username", "")
        except (OSError, ValueError):
            pass
        if info.get("email"):
            d["contact_email"] = info["email"]
            d["notification_email"] = d["notification_email"] or info["email"]
        if info.get("phone"):
            d["contact_phone"] = info["phone"]
        if info.get("website"):
            w = info["website"]
            d["website"] = w if re.match(r"^https?://", w, re.I) else "https://" + w
        d.update(self.split_address(info.get("address", "")))
        saved = {k: v for k, v in (self.state.get("details") or {}).items() if v not in ("", None)}
        d.update(saved)
        return d

    @staticmethod
    def check_details(d: dict) -> list:
        """Plain problems with the business details, [] when they're ready for Twilio."""
        probs = []
        for k, label, required in DETAIL_FIELDS:
            v = d.get(k)
            if required and not (str(v).strip() if not isinstance(v, list) else v):
                probs.append(f"{label} is empty")
        if d.get("business_type") and d.get("business_type") not in dict(BUSINESS_TYPES):
            probs.append("Business type isn't one Twilio knows")
        if d.get("business_type") != "SOLE_PROPRIETOR" and not re.match(r"^\d{2}-?\d{7}$", str(d.get("ein") or "")):
            probs.append("EIN should look like 12-3456789 (only a sole proprietor can leave it out)")
        for k in ("website", "privacy_url", "terms_url"):
            if d.get(k) and not _URL_RE.match(str(d[k]).strip()):
                probs.append(f"{dict((a, b) for a, b, _ in DETAIL_FIELDS)[k]} must be a full link (https://…)")
        if d.get("privacy_url") and d.get("privacy_url") == d.get("terms_url"):
            probs.append("Twilio needs two different links: one for the privacy policy, one for the terms")
        for k in ("contact_email", "notification_email"):
            if d.get(k) and not _EMAIL_RE.match(str(d[k]).strip()):
                probs.append(f"{dict((a, b) for a, b, _ in DETAIL_FIELDS)[k]} isn't an email address")
        urls = d.get("opt_in_urls") or []
        urls = urls if isinstance(urls, list) else [u for u in str(urls).split() if u]
        if any(not _URL_RE.match(u) for u in urls):
            probs.append("Each opt-in picture must be a full link (https://…)")
        if d.get("sample_message") and "stop" not in str(d["sample_message"]).lower():
            probs.append("The sample text should tell people how to opt out (\"Reply STOP to opt out\")")
        if d.get("opt_in_type") and d.get("opt_in_type") not in dict(OPT_IN_TYPES):
            probs.append("Pick how customers agree to texts")
        if d.get("volume") and d.get("volume") not in VOLUMES:
            probs.append("Pick a monthly text volume from the list")
        return probs

    def save_details(self, d: dict) -> dict:
        keys = {f for f, _l, _r in DETAIL_FIELDS + LOCAL_FIELDS}
        clean = {k: (v if isinstance(v, list) else str(v or "").strip()) for k, v in d.items() if k in keys}
        if isinstance(clean.get("opt_in_urls"), str):
            clean["opt_in_urls"] = [u for u in clean["opt_in_urls"].split() if u]
        self.state["details"] = clean
        self._save()
        probs = self.check_details(clean)
        if self.state.get("number_kind") == "local" and not self.console_only_reason(clean):
            probs += self.check_local_details(clean)
        return _res(not probs, "Details saved." if not probs else "Saved, but before submitting: " + "; ".join(probs)
                    + ".", problems=probs)

    def _verification_fields(self, d: dict) -> dict:
        urls = d.get("opt_in_urls") or []
        f = {
            "BusinessName": d["business_name"], "BusinessWebsite": d["website"],
            "NotificationEmail": d["notification_email"], "UseCaseCategories": ["CUSTOMER_CARE", "ACCOUNT_NOTIFICATIONS"],
            "UseCaseSummary": d["use_case"], "ProductionMessageSample": d["sample_message"],
            "OptInImageUrls": urls if isinstance(urls, list) else str(urls).split(),
            "OptInType": d["opt_in_type"], "MessageVolume": d["volume"],
            "TollfreePhoneNumberSid": self.state.get("number_sid", ""),
            "BusinessStreetAddress": d["street"], "BusinessCity": d["city"],
            "BusinessStateProvinceRegion": d["state"], "BusinessPostalCode": d["zip"], "BusinessCountry": "US",
            "BusinessContactFirstName": d["contact_first"], "BusinessContactLastName": d["contact_last"],
            "BusinessContactEmail": d["contact_email"], "BusinessContactPhone": d["contact_phone"],
            "BusinessType": d["business_type"],
            "PrivacyPolicyUrl": d["privacy_url"], "TermsAndConditionsUrl": d["terms_url"],
        }
        if d.get("business_type") != "SOLE_PROPRIETOR":
            f.update(BusinessRegistrationNumber=re.sub(r"\D", "", d.get("ein") or ""),
                     BusinessRegistrationAuthority="EIN", BusinessRegistrationCountry="US")
        return f

    def submit_texting(self, *, confirm: bool = False) -> dict:
        if not self.state.get("number_sid"):
            return _res(False, "Pick a number first (step 4).")
        if self.state.get("number_kind") == "local":
            return self.submit_local(confirm=confirm)
        if not self.state.get("upgraded"):
            return _res(False, "Upgrade the Twilio account first (step 3) — trials can't get texting approved.")
        d = self.default_details()
        probs = self.check_details(d)
        if probs:
            return _res(False, "Fix these first: " + "; ".join(probs) + ".", problems=probs)
        v = self.state.get("verification") or {}
        resubmit = v.get("status") == "TWILIO_REJECTED" and self.state.get("verification_sid")
        if v.get("status") in ("PENDING_REVIEW", "IN_REVIEW", "TWILIO_APPROVED"):
            return _res(False, f"Already {STATUS_WORDS[v['status']]}.")
        if not confirm:
            return _res(False, "", confirm=(f"{'Resubmit' if resubmit else 'Submit'} texting approval for "
                                            f"{pretty_number(self.state['number'])} as {d['business_name']}? "
                                            "Twilio sends it to the carriers; it's free and takes days to weeks."))
        fields = self._verification_fields(d)
        try:
            c = self.client()
            if resubmit and v.get("edit_allowed"):
                rec = c.update_tollfree_verification(self.state["verification_sid"], fields)
            else:
                rec = c.submit_tollfree_verification(fields)
        except api.TwilioError as e:
            self._log(f"Texting approval refused: {explain_error(e)}")
            return _res(False, explain_error(e))
        self.state.update(verification_sid=rec["sid"], verification=self._keep_verification(rec))
        self._log(f"Texting approval {'resubmitted' if resubmit else 'submitted'} ({rec['sid']})")
        return _res(True, "Submitted. Twilio emails " + d["notification_email"] + " and the wizard checks the "
                          "status each time you open it.")

    @staticmethod
    def _keep_verification(rec: dict) -> dict:
        return {k: rec.get(k) for k in ("status", "rejection_reason", "error_code", "edit_allowed")} | {"checked_at": _now()}

    def check_texting(self, quiet: bool = False) -> dict:
        if self.state.get("number_kind") == "local":
            return self.check_local(quiet=quiet)
        hh = self.state.get("verification_sid")
        if not hh:
            return _res(False, "Texting approval not submitted yet.", skip=True)
        try:
            rec = self.client().get_tollfree_verification(hh)
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        before = (self.state.get("verification") or {}).get("status")
        self.state["verification"] = self._keep_verification(rec)
        if rec.get("status") != before:
            self._log(f"Texting approval: {STATUS_WORDS.get(rec.get('status'), rec.get('status'))}")
        else:
            self._save()
        st = rec.get("status")
        if st == "TWILIO_REJECTED":
            return _res(False, "Rejected: " + (rec.get("rejection_reason") or "no reason given") +
                        (f" (error {rec.get('error_code')})" if rec.get("error_code") else "") +
                        ". Fix the details and resubmit — or ask the AI or email Twilio about it.")
        return _res(st == "TWILIO_APPROVED", "Texting " + STATUS_WORDS.get(st, str(st)) + ".",
                    skip=st in ("PENDING_REVIEW", "IN_REVIEW"))

    # ── 6 for a local number: A2P 10DLC — business profile → A2P bundle → brand → Messaging Service → campaign.
    #    Every sid is kept as it's made, so a step that stops half-way picks up where it left off (brand and
    #    campaign reviews take days). Nothing that costs money happens without a yes.
    def _t(self) -> dict:
        t = self.state.get("tendlc")
        if not isinstance(t, dict):
            t = self.state["tendlc"] = {}
        return t

    def console_only_reason(self, d: dict | None = None) -> str:
        bt = (d if d is not None else (self.state.get("details") or {})).get("business_type")
        if bt == "SOLE_PROPRIETOR":
            return ("Sole proprietor: register in Twilio Console → Messaging → Regulatory Compliance → Sole "
                    "Proprietor (Twilio texts your mobile a code to confirm it)")
        if bt == "PUBLIC_PROFIT":
            return ("Public company: register in Twilio Console → Messaging → Regulatory Compliance (it asks for "
                    "the stock exchange and ticker)")
        return ""

    def tendlc_phase(self) -> str:
        """brand | wait_brand | brand_again | campaign | wait_campaign | campaign_again | done"""
        t = self._t()
        if not t.get("brand_sid"):
            return "brand"
        if t.get("brand_status") == "FAILED":
            return "brand_again"
        if t.get("brand_status") != "APPROVED":
            return "wait_brand"
        if not t.get("campaign_sid"):
            return "campaign"
        return {"FAILED": "campaign_again", "VERIFIED": "done"}.get(t.get("campaign_status"), "wait_campaign")

    def tendlc_waiting(self) -> bool:
        return self.tendlc_phase() in ("wait_brand", "wait_campaign")

    def tendlc_words(self) -> str:
        t, ph = self._t(), self.tendlc_phase()
        if ph == "brand":
            return "Fill in your business details, then register your business (about $4.50)"
        if t.get("campaign_sid"):
            words = CAMPAIGN_WORDS.get(t.get("campaign_status"), str(t.get("campaign_status")))
            errs = "; ".join(t.get("campaign_errors") or [])
            return words + (f" ({errs})" if errs and ph == "campaign_again" else "")
        words = BRAND_WORDS.get(t.get("brand_status"), str(t.get("brand_status")))
        return words + (f" ({t['brand_reason']})" if t.get("brand_reason") and ph == "brand_again" else "")

    @staticmethod
    def check_local_details(d: dict) -> list:
        """What carriers need for a local number on top of the business details ([] when ready)."""
        probs = []
        if d.get("legal_form") not in dict(LEGAL_FORMS):
            probs.append("Pick the kind of company (LLC, corporation, …)")
        if d.get("industry") not in dict(INDUSTRIES):
            probs.append("Pick an industry")
        if not str(d.get("rep_title") or "").strip():
            probs.append("Your job title is empty")
        if d.get("rep_position") not in JOB_POSITIONS:
            probs.append("Pick your position")
        if d.get("business_type") not in COMPANY_TYPES:
            probs.append("Business type must be a company, non-profit or government for this registration")
        if len(re.sub(r"\D", "", str(d.get("contact_phone") or ""))) not in (10, 11):
            probs.append("Contact phone should be a US number, like 386-555-0100")
        return probs

    @staticmethod
    def _e164(phone: str) -> str:
        dg = re.sub(r"\D", "", phone or "")
        return "+1" + dg[-10:] if len(dg) >= 10 else phone

    def _biz_attrs(self, d: dict) -> dict:
        return {"business_name": d["business_name"], "business_identity": "direct_customer",
                "business_industry": d["industry"], "business_registration_identifier": "EIN",
                "business_registration_number": re.sub(r"\D", "", d.get("ein") or ""),
                "business_regions_of_operation": "USA_AND_CANADA", "business_type": d["legal_form"],
                "website_url": d["website"]}

    def _rep_attrs(self, d: dict) -> dict:
        return {"first_name": d["contact_first"], "last_name": d["contact_last"], "email": d["contact_email"],
                "phone_number": self._e164(d["contact_phone"]), "business_title": d["rep_title"],
                "job_position": d["rep_position"]}

    @staticmethod
    def _a2p_attrs(d: dict) -> dict:
        return {"company_type": COMPANY_TYPES.get(d.get("business_type"), "private"),
                "brand_contact_email": d["contact_email"]}

    @staticmethod
    def _eval_problems(ev: dict) -> list:
        """Trust Hub's evaluation → the fields it didn't accept, in its words."""
        out = []

        def walk(x):
            if isinstance(x, dict):
                if x.get("passed") is False and (x.get("failure_reason") or x.get("friendly_name")):
                    name = str(x.get("friendly_name") or x.get("object_field") or "").strip()
                    why = str(x.get("failure_reason") or "").strip()
                    line = f"{name}: {why}" if name and why else (name or why)
                    if line not in out:
                        out.append(line)
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(ev.get("results"))
        # an outer "Business profile: missing" line is noise when the inner fields say what's missing
        return [p for p in out if not (p.endswith("Business profile") and len(out) > 1)] or out

    def submit_local(self, *, confirm: bool = False) -> dict:
        """The next paid 10DLC step for a local number: the brand (business), or the campaign once the brand is
        approved, or a resubmission after a rejection. Asks first, with the price."""
        s = self.state
        if not s.get("upgraded"):
            return _res(False, "Upgrade the Twilio account first (step 3) — trials can't register for texting.")
        d = self.default_details()
        reason = self.console_only_reason(d)
        if reason:
            return _res(False, reason + ".")
        ph = self.tendlc_phase()
        if ph in ("wait_brand", "wait_campaign"):
            return _res(False, "Already " + self.tendlc_words() + ". The wizard checks it each time you open it.")
        if ph == "done":
            return _res(False, "Texting is already approved for this number.")
        probs = self.check_details(d) + self.check_local_details(d)
        if probs:
            return _res(False, "Fix these first: " + "; ".join(probs) + ".", problems=probs)
        if not confirm:
            p, num = TENDLC_PRICES, pretty_number(s["number"])
            return _res(False, "", confirm={
                "brand": (f"Register {d['business_name']} with the carriers so {num} can text customers? Twilio "
                          f"charges about ${p['brand']:.2f} once for the business (brand) registration. After it's "
                          f"approved, the texting campaign costs about ${p['vetting']:.0f} once for vetting plus about "
                          f"${p['monthly']:.2f} a month — you'll be asked again before that."),
                "brand_again": (f"Resubmit {d['business_name']}'s business registration with the corrected details? "
                                f"Twilio may charge the brand fee (about ${p['brand']:.2f}) again."),
                "campaign": (f"Submit the texting campaign for {num}? Twilio charges about ${p['vetting']:.0f} once "
                             f"for vetting, then about ${p['monthly']:.2f} a month while it's active. Review often "
                             "takes 10–15 days."),
                "campaign_again": (f"Submit the texting campaign again with the fixes? The rejected one is removed "
                                   f"first, and Twilio charges the vetting fee (about ${p['vetting']:.0f}) again."),
            }[ph])
        try:
            c = self.client()
            if ph == "brand":
                r = self._register_brand(c, d)
            elif ph == "brand_again":
                r = self._resubmit_brand(c, d)
            else:
                r = self._submit_campaign(c, d)
        except api.TwilioError as e:
            self._log(f"Local-number texting registration stopped: {explain_error(e)}")
            return _res(False, explain_error(e))
        self._save()
        return r

    def _find_profile(self, c) -> str:
        """An existing business profile on the account, approved first — Twilio wants one per business."""
        rank = {"twilio-approved": 0, "in-review": 1, "pending-review": 2}
        found = sorted((p for p in c.list_customer_profiles()
                        if p.get("policy_sid") in (PROFILE_POLICY, None) and p.get("status") in rank),
                       key=lambda p: rank[p["status"]])
        return found[0]["sid"] if found else ""

    def _make_profile(self, c, d: dict) -> dict:
        t, name = self._t(), d["business_name"]
        bu = c.create_bundle("CustomerProfiles", policy_sid=PROFILE_POLICY, name=f"{name} (AI-Prowler)",
                             email=d["notification_email"])["sid"]
        biz = c.create_end_user("customer_profile_business_information", f"{name} business information",
                                self._biz_attrs(d))["sid"]
        rep = c.create_end_user("authorized_representative_1", f"{name} authorized representative",
                                self._rep_attrs(d))["sid"]
        ad = c.create_address(name=name, street=d["street"], city=d["city"], region=d["state"], postal=d["zip"])["sid"]
        rd = c.create_trust_document("customer_profile_address", f"{name} address", {"address_sids": ad})["sid"]
        for obj in (biz, rep, rd):
            c.assign("CustomerProfiles", bu, obj)
        ev = c.evaluate("CustomerProfiles", bu, PROFILE_POLICY)
        if ev.get("status") != "compliant":
            probs = self._eval_problems(ev) or ["no reason given"]
            self._log("Business profile not accepted: " + "; ".join(probs))
            return _res(False, "Twilio says the business profile isn't complete: " + "; ".join(probs)
                        + ". Fix the details and try again — nothing was charged.", problems=probs)
        c.submit_bundle("CustomerProfiles", bu)
        t.update(profile_sid=bu, biz_eu=biz, rep_eu=rep, profile_reused=False)
        self._log(f"Business profile submitted to Twilio ({bu})")
        return _res(True, "")

    def _make_a2p(self, c, d: dict) -> dict:
        t, name = self._t(), d["business_name"]
        bu = c.create_bundle("TrustProducts", policy_sid=A2P_POLICY, name=f"{name} texting profile (AI-Prowler)",
                             email=d["notification_email"])["sid"]
        eu = c.create_end_user("us_a2p_messaging_profile_information", f"{name} texting profile",
                               self._a2p_attrs(d))["sid"]
        c.assign("TrustProducts", bu, eu)
        c.assign("TrustProducts", bu, t["profile_sid"])
        ev = c.evaluate("TrustProducts", bu, A2P_POLICY)
        if ev.get("status") != "compliant":
            probs = self._eval_problems(ev) or ["no reason given"]
            self._log("Texting profile not accepted: " + "; ".join(probs))
            return _res(False, "Twilio says the texting profile isn't complete: " + "; ".join(probs)
                        + ". Nothing was charged.", problems=probs)
        c.submit_bundle("TrustProducts", bu)
        t.update(a2p_sid=bu, a2p_eu=eu)
        self._log(f"Texting (A2P) profile submitted to Twilio ({bu})")
        return _res(True, "")

    def _register_brand(self, c, d: dict) -> dict:
        t = self._t()
        if not t.get("profile_sid"):
            found = self._find_profile(c)
            if found:
                t.update(profile_sid=found, profile_reused=True)
                self._log(f"Using the business profile already on the Twilio account ({found})")
            else:
                r = self._make_profile(c, d)
                if not r["ok"]:
                    return r
        if not t.get("a2p_sid"):
            r = self._make_a2p(c, d)
            if not r["ok"]:
                return r
        rec = c.create_brand(t["profile_sid"], t["a2p_sid"], skip_sec_vet=True)
        t.update(brand_sid=rec["sid"], brand_status=rec.get("status") or "PENDING",
                 brand_reason=self._brand_reason(rec), checked_at=_now())
        self._log(f"Business registered with the carriers — 10DLC brand {rec['sid']} (about "
                  f"${TENDLC_PRICES['brand']:.2f})")
        return _res(True, f"Submitted {d['business_name']} to the carriers. Watch {d['contact_email']} for an email "
                          "from Twilio asking you to confirm the brand, and click its link. When the brand is "
                          "approved (minutes to a few days), submit the texting campaign in step 6.")

    def _resubmit_brand(self, c, d: dict) -> dict:
        t = self._t()
        for key, attrs in (("biz_eu", self._biz_attrs(d)), ("rep_eu", self._rep_attrs(d)), ("a2p_eu", self._a2p_attrs(d))):
            if t.get(key):
                c.update_end_user(t[key], attrs)
        rec = c.resubmit_brand(t["brand_sid"])
        t.update(brand_status=rec.get("status") or "PENDING", brand_reason=self._brand_reason(rec), checked_at=_now())
        self._log(f"Business registration resubmitted ({t['brand_sid']})")
        return _res(True, "Resubmitted your business registration with the corrected details.")

    @staticmethod
    def _brand_reason(rec: dict) -> str:
        why = rec.get("failure_reason") or ""
        if isinstance(why, list):
            why = "; ".join(str(x) for x in why)
        fb = rec.get("brand_feedback") or []
        if not why and fb:
            why = "carriers flagged: " + ", ".join(str(x) for x in fb)
        return str(why or "")

    def _campaign_fields(self, d: dict, usecase: str) -> dict:
        biz = d["business_name"]
        s1 = d["sample_message"]
        s2 = (d.get("sample_message_2") or f"{biz}: thanks for your request — we'll text you when the crew is on "
                                           "the way. Reply STOP to opt out, HELP for help.")
        urls = d.get("opt_in_urls") or []
        urls = urls if isinstance(urls, list) else str(urls).split()
        desc = (f"{biz} texts its own customers about the service they asked for: "
                f"{str(d.get('use_case') or '').rstrip('.')}. We never text purchased or rented lists.")
        flow = (f"Customers agree to get texts from {biz} "
                f"{OPT_IN_WORDS.get(d.get('opt_in_type'), 'when they ask us for service')}. "
                + (f"Where they agree, with the consent wording: {', '.join(urls)}. " if urls else "")
                + f"Privacy policy: {d.get('privacy_url')}. Terms: {d.get('terms_url')}. Messages are about their "
                  "own requests and appointments; message frequency varies. Reply STOP to opt out, HELP for help. "
                  "Message and data rates may apply.")
        samples = [s1, s2]
        return {"BrandRegistrationSid": self._t()["brand_sid"], "Description": desc, "MessageFlow": flow,
                "MessageSamples": samples, "UsAppToPersonUsecase": usecase,
                "HasEmbeddedLinks": any(re.search(r"https?://|www\.", x, re.I) for x in samples),
                "HasEmbeddedPhone": any(re.search(r"\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}", x) for x in samples)}

    def _submit_campaign(self, c, d: dict) -> dict:
        t, s = self._t(), self.state
        if not t.get("service_sid"):
            base = self.base_url()
            t["service_sid"] = c.create_messaging_service(f"{d['business_name']} — AI-Prowler",
                                                          inbound_url=(base + SMS_PATH) if base else "")["sid"]
            self._save()
        if not t.get("number_in_service"):
            c.add_number_to_service(t["service_sid"], s["number_sid"])
            t["number_in_service"] = True
            self._save()
        if t.get("campaign_sid") and t.get("campaign_status") == "FAILED":
            c.delete_campaign(t["service_sid"], t["campaign_sid"])
            self._log(f"Removed the rejected texting campaign ({t['campaign_sid']})")
            t.update(campaign_sid="", campaign_status="", campaign_errors=[])
            self._save()
        codes = [u.get("code") for u in c.campaign_usecases(t["service_sid"], t["brand_sid"])]
        usecase = next((u for u in USECASE_ORDER if u in codes), codes[0] if codes else "LOW_VOLUME")
        rec = c.create_campaign(t["service_sid"], self._campaign_fields(d, usecase))
        t.update(campaign_sid=rec["sid"], campaign_status=rec.get("campaign_status") or "PENDING",
                 campaign_errors=[], usecase=usecase, checked_at=_now())
        self._log(f"Texting campaign submitted ({rec['sid']}, {usecase}) — about ${TENDLC_PRICES['vetting']:.0f} "
                  f"vetting + ${TENDLC_PRICES['monthly']:.2f}/month")
        return _res(True, "Submitted the texting campaign. Review often takes 10–15 days; the wizard checks it each "
                          "time you open it. Calls already work meanwhile.")

    def check_local(self, quiet: bool = False) -> dict:
        t = self._t()
        if not t.get("brand_sid"):
            return _res(False, "Texting registration not submitted yet.", skip=True)
        before = (t.get("brand_status"), t.get("campaign_status"))
        try:
            c = self.client()
            if t.get("brand_status") != "APPROVED" or not t.get("campaign_sid"):
                b = c.get_brand(t["brand_sid"])
                t.update(brand_status=b.get("status"), brand_reason=self._brand_reason(b))
            if t.get("campaign_sid"):
                q = c.get_campaign(t["service_sid"], t["campaign_sid"])
                t.update(campaign_status=q.get("campaign_status"), campaign_errors=[
                    str(e.get("description") or e.get("error_code") or e) if isinstance(e, dict) else str(e)
                    for e in (q.get("errors") or [])])
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        t["checked_at"] = _now()
        if (t.get("brand_status"), t.get("campaign_status")) != before:
            self._log("Local-number texting: " + self.tendlc_words())
        else:
            self._save()
        ph = self.tendlc_phase()
        if ph == "done":
            return _res(True, "Texting is approved for " + pretty_number(self.state.get("number")) + ".")
        if ph in ("brand_again", "campaign_again"):
            return _res(False, self.tendlc_words()[0].upper() + self.tendlc_words()[1:]
                        + ". Fix the details and resubmit — or ask the AI or email Twilio about it.")
        if ph == "campaign":
            return _res(False, "Your business is approved — submit the texting campaign next (step 6).")
        return _res(False, "Texting: " + self.tendlc_words() + ".", skip=True)

    # ── 7: natural voice (the AI/ML addendum)
    def confirm_voice_box(self) -> dict:
        self.state.update(voice_confirmed_at=_now(), voice_ok=False)
        self._log("You said the AI/ML box is ticked — watching Twilio's error log for 95250")
        return self.check_voice()

    def check_voice(self, quiet: bool = False) -> dict:
        since = self.state.get("voice_confirmed_at")
        if not since:
            return _res(False, "Tick the AI/ML box in Twilio first, then click 'I've ticked it'.", skip=True)
        try:
            alerts = self.client().alerts(since)
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        bad = [a for a in alerts if str(a.get("error_code")) == "95250" and str(a.get("date_created", "")) >= since]
        self.state["voice_ok"] = not bad
        self._save()
        if bad:
            return _res(False, "Twilio still refused natural voice (error 95250) after you ticked the box — open "
                               "Voice → Settings → Privacy & Security again, make sure it's ticked, and click Save.")
        return _res(True, "No natural-voice refusals in Twilio's error log since you ticked it.")

    # ── 8: spending alert
    def create_alert(self, amount) -> dict:
        try:
            amount = round(float(str(amount).replace("$", "").strip()), 2)
        except ValueError:
            return _res(False, "Type an amount in dollars, like 50.")
        if not 1 <= amount <= 10000:
            return _res(False, "Choose an amount between $1 and $10,000.")
        base = self.base_url()
        if not base:
            return _res(False, "AI-Prowler has no public address yet — set up Remote Access first.")
        try:
            rec = self.client().create_usage_trigger(amount=amount, callback_url=base + ALERT_PATH,
                                                     name=f"AI-Prowler monthly alert ${amount:g}")
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        self.state.update(alert_sid=rec["sid"], alert_amount=amount)
        self._log(f"Spending alert set at ${amount:g} a month")
        return _res(True, f"Twilio will tell AI-Prowler when this month's charges reach ${amount:g}.")

    def check_alert(self, quiet: bool = False) -> dict:
        if not self.state.get("alert_sid"):
            return _res(False, "No spending alert yet.", skip=True)
        try:
            sids = {t.get("sid") for t in self.client().list_usage_triggers()}
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        if self.state["alert_sid"] not in sids:
            self.state.update(alert_sid="", alert_amount=0)
            self._save()
            return _res(False, "The spending alert was removed in Twilio — set it again.")
        return _res(True, "Spending alert is set.")

    # ── 9: Service Desk ready — what the phone assistant and the texting operation need (Voice spec: Server
    #    account setup). Required checks decide "done"; the rest are shown but never block. The phone assistant
    #    itself is never switched on here (the spec: "it stays off by default"; the owner turns it on).
    GROUPS = {"sms_whatsapp": "Texting (SMS & WhatsApp)", "service_desk": "the Service Desk"}

    def desk_settings(self) -> dict:
        if self._desk_settings_fn is not None:
            return dict(self._desk_settings_fn() or {})
        if self.practice:
            return {}
        try:
            import desk_db
            db = self.db or desk_db.default_db_path()
            return dict(desk_db.get_settings(db))
        except Exception:  # noqa: BLE001
            return {}

    def _mode(self) -> str:
        return "server" if str(self._config().get("mode", "")).strip().lower() == "server" else "personal"

    def group_on(self, group: str) -> bool:
        if self._group_fn is not None:
            return bool(self._group_fn(group))
        if self.practice:
            return bool(self._practice_groups.get(group))
        try:
            import tool_config_store as tcs
            return bool(tcs.group_enabled(self._mode(), group))
        except Exception:  # noqa: BLE001
            return False

    def _set_group(self, group: str, on: bool = True) -> None:
        if self._set_group_fn is not None:
            self._set_group_fn(group, on)
        elif self.practice:
            self._practice_groups[group] = on
        else:
            import tool_config_store as tcs
            tcs.set_group_enabled(self._mode(), group, on)

    def desk_checks(self) -> list:
        """[{id, ok, need, text, fix}] — fix is the name of a fix_desk() action, or ''. Reads only."""
        s, cfg, ds = self.state, self._config(), self.desk_settings()
        num = s.get("number", "")
        out = []

        def add(cid, ok, text, *, need=True, fix=""):
            out.append({"id": cid, "ok": bool(ok), "need": need, "text": text, "fix": "" if ok else fix})

        # texting — the Service Desk's texts (codes, status links, voicemail texts) go out from this number
        sends = (cfg.get("sms_provider") == "twilio" and cfg.get("twilio_account_sid") == s.get("account_sid")
                 and bool(cfg.get("twilio_auth_token")) and bool(num) and cfg.get("twilio_from_number") == num)
        add("sms_number", sends, f"Texts go out from {pretty_number(num)}" if sends else
            ("Texts don't go out from this number yet (Settings → 📱 SMS / Text Messaging uses "
             + (cfg.get("sms_provider") or "nothing") + (f", {cfg.get('twilio_from_number')}"
                                                         if cfg.get("twilio_from_number") else "") + ")"),
            fix="use_number")
        for g, label in self.GROUPS.items():
            on = self.group_on(g)
            add(g, on, f"{label[0].upper() + label[1:]} is switched on" if on else
                f"{label[0].upper() + label[1:]} is switched off (Settings → MCP Tool Configuration)", fix=g)
        v = s.get("verification") or {}
        if s.get("number_kind") == "local":
            add("carriers", self.tendlc_phase() == "done",
                "Carriers: " + (self.console_only_reason() or self.tendlc_words()), need=False)
        else:
            add("carriers", v.get("status") == "TWILIO_APPROVED",
                "Carriers: " + STATUS_WORDS.get(v.get("status"), "texting approval not submitted (step 6)"), need=False)
        # calls
        add("calls", s.get("wired"), "Calls, texts and call status come to AI-Prowler (the number takes calls)"
            if s.get("wired") else "The number isn't connected to AI-Prowler yet", fix="wire")
        transfer = str(ds.get("voice_transfer_number") or "").strip()
        digits = re.sub(r"\D", "", transfer)
        if not transfer:
            add("transfer", False, "No transfer number yet — set one in Service Desk → 📞 Phone before switching "
                                   "the assistant on (callers who ask for a person are put through to it)", need=False)
        elif len(digits) == 10 or (len(digits) == 11 and digits.startswith("1")):
            ok, why = self._may_ring("US")
            add("transfer", ok, f"Twilio may ring your transfer number {transfer}" if ok else
                f"Twilio won't ring {transfer}: {why} — Console → Voice → Settings → Geo permissions, tick the "
                "United States")
        else:
            add("transfer", False, f"Transfer number {transfer} is outside the US/Canada — check Console → Voice → "
                                   "Settings → Geo permissions allows that country", need=False)
        if ds.get("voice_relay"):
            add("natural_voice", s.get("voice_ok"), "Natural voice: Twilio's AI terms accepted" if s.get("voice_ok")
                else "Natural voice is on but Twilio's AI terms aren't confirmed (step 7)")
        mode = str(ds.get("voice_mode") or "off")
        words = {"off": "Off", "messages": "Take messages only", "assistant": "Assistant"}.get(mode, mode)
        add("assistant", mode != "off", f"Phone assistant: {words}" + (" — switch it on in Service Desk → 📞 Phone "
                                                                       "when you're ready" if mode == "off" else ""),
            need=False)
        return out

    def _may_ring(self, iso: str) -> tuple:
        try:
            rec = self.client().dialing_permission(iso)
        except api.TwilioError as e:
            if e.status == 0:
                return False, explain_error(e)
            return True, ""          # couldn't read it (older account / no access) — don't block on it
        return bool(rec.get("low_risk_numbers_enabled")), "that country is switched off for calls"

    def check_desk(self, quiet: bool = False) -> dict:
        if not self.state.get("number_sid"):
            return _res(False, "Pick a number first (step 4).", skip=True, checks=[])
        checks = self.desk_checks()
        missing = [c["text"] for c in checks if c["need"] and not c["ok"]]
        before = self.state.get("desk_ok")
        self.state["desk_ok"] = not missing
        if self.state["desk_ok"] != before and not quiet:
            self._log("Service Desk check: " + ("ready" if not missing else "; ".join(missing)))
        else:
            self._save()
        return _res(not missing, "Calls and texts are ready for the Service Desk." if not missing else
                    "Still needed: " + "; ".join(missing) + ".", checks=checks)

    def fix_desk(self, action: str, *, confirm: bool = False) -> dict:
        """One click per missing piece. Switching texting to this number asks first when another provider or
        number is in use; nothing here costs money."""
        s, cfg = self.state, self._config()
        if action == "wire":
            r = self.wire()
        elif action == "use_number":
            if not s.get("number") or not s.get("keys_ok"):
                return _res(False, "Save the keys and pick a number first (steps 2 and 4).")
            other = (cfg.get("sms_provider") not in ("", None, "twilio")
                     or (cfg.get("twilio_from_number") and cfg.get("twilio_from_number") != s["number"]))
            if other and not confirm:
                was = cfg.get("sms_provider") or "twilio"
                return _res(False, "", confirm=(
                    f"AI-Prowler texts through {was}" + (f" from {cfg.get('twilio_from_number')}"
                                                         if cfg.get("twilio_from_number") else "")
                    + f" now. Switch all of AI-Prowler's texting to Twilio, {pretty_number(s['number'])}?"))
            self._write_config({"sms_provider": "twilio", "twilio_from_number": s["number"], "twilio_sms_enabled": True})
            self._log(f"Texting set to go out from {s['number']}")
            r = _res(True, f"Texts now go out from {pretty_number(s['number'])}.")
        elif action in self.GROUPS:
            try:
                self._set_group(action, True)
            except Exception as e:  # noqa: BLE001
                return _res(False, f"Couldn't switch it on: {e}")
            self._log(f"Switched on: {self.GROUPS[action]}")
            r = _res(True, f"Switched on {self.GROUPS[action]} — it takes effect after AI-Prowler restarts.")
        else:
            return _res(False, "There's nothing to fix there.")
        after = self.check_desk(quiet=True)
        return dict(r, checks=after.get("checks", []))

    # ── documents
    def add_document(self, src: str | Path, kind: str = "other", note: str = "", *, name: str = "") -> dict:
        p = Path(src)
        name = (name or p.name).strip()
        if not p.is_file():
            return _res(False, "Couldn't find that file.")
        if p.suffix.lower() not in DOC_EXTS:
            return _res(False, "Add a PDF, picture (PNG/JPG/GIF), Word, text or .eml file.")
        if p.stat().st_size > MAX_DOC_BYTES:
            return _res(False, "That file is over 10 MB — Twilio won't take it. Save a smaller PDF or picture.")
        if kind not in dict(DOC_KINDS):
            kind = "other"
        did = uuid.uuid4().hex[:12]
        self.docs_dir.mkdir(parents=True, exist_ok=True)
        dest = self.docs_dir / f"{did}_{re.sub(r'[^A-Za-z0-9._ -]', '_', name)}"
        shutil.copy2(p, dest)
        doc = {"id": did, "name": name, "kind": kind, "note": note.strip(), "path": str(dest),
               "bytes": dest.stat().st_size, "added_at": _now(), "twilio_sid": ""}
        self.state["documents"] = (self.state.get("documents") or []) + [doc]
        self._log(f"Document added: {name} ({dict(DOC_KINDS)[kind]})")
        return _res(True, f"Added {name}.", document=doc)

    def documents(self) -> list:
        return list(self.state.get("documents") or [])

    def _doc(self, did: str) -> dict | None:
        return next((d for d in self.state.get("documents") or [] if d["id"] == did), None)

    def remove_document(self, did: str) -> dict:
        """Takes it off the list; the file goes to the wizard's 'removed' folder (not deleted)."""
        doc = self._doc(did)
        if doc is None:
            return _res(False, "That document isn't in the list.")
        src = Path(doc["path"])
        if src.exists():
            gone = self.docs_dir / "removed"
            gone.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(gone / src.name))
        self.state["documents"] = [d for d in self.state["documents"] if d["id"] != did]
        self._log(f"Document removed from the list: {doc['name']} (kept in the 'removed' folder)")
        return _res(True, f"Removed {doc['name']} from the list.")

    def send_document_to_twilio(self, did: str, *, confirm: bool = False) -> dict:
        doc = self._doc(did)
        if doc is None:
            return _res(False, "That document isn't in the list.")
        if doc["kind"] != "business_registration":
            return _res(False, "Only business registration papers go to Twilio as a supporting document. Attach "
                               "other files to an email to Twilio instead (Correspondence).")
        if doc.get("twilio_sid"):
            return _res(False, f"Already sent to Twilio ({doc['twilio_sid']}).")
        if not confirm:
            return _res(False, "", confirm=f"Send {doc['name']} to your Twilio account as a business registration "
                                           "document?")
        try:
            rec = self.client().upload_document(doc["path"], friendly_name=f"{doc['name']} (AI-Prowler)",
                                                doc_type="business_registration", filename=doc["name"])
        except api.TwilioError as e:
            return _res(False, explain_error(e))
        doc["twilio_sid"] = rec["sid"]
        self._log(f"Sent {doc['name']} to Twilio ({rec['sid']})")
        return _res(True, f"Twilio has {doc['name']} ({rec['sid']}).")

    # ── correspondence
    def mail(self) -> list:
        return sorted(self.state.get("mail") or [], key=lambda m: m.get("at") or "")

    def _add_mail(self, m: dict) -> dict:
        m = {"id": uuid.uuid4().hex[:12], "at": _now(), "direction": "in", "from": "", "to": "", "subject": "",
             "body": "", "attachments": [], "message_id": "", **m}
        for k in ("body", "subject", "from", "to"):
            m[k] = hide_secrets(str(m.get(k) or ""))
        self.state["mail"] = (self.state.get("mail") or []) + [m]
        self._log(f"Correspondence {'received' if m['direction'] == 'in' else 'sent'}: {m['subject'] or '(no subject)'}")
        return m

    def add_mail_text(self, text: str, *, subject: str = "", sender: str = "Twilio") -> dict:
        """Paste an email or note Twilio sent."""
        text = (text or "").strip()
        if not text:
            return _res(False, "Paste the message first.")
        if not subject:
            m = re.search(r"^Subject:\s*(.+)$", text, re.M | re.I)
            subject = m.group(1).strip() if m else text.splitlines()[0][:80]
        return _res(True, "Saved.", mail=self._add_mail({"from": sender, "subject": subject, "body": text}))

    def import_mail_file(self, path: str | Path) -> dict:
        """An .eml (or .txt) saved from the mail program; its attachments become documents."""
        p = Path(path)
        if not p.is_file():
            return _res(False, "Couldn't find that file.")
        if p.suffix.lower() != ".eml":
            return self.add_mail_text(p.read_text(encoding="utf-8", errors="replace"), subject=p.stem)
        msg = email.message_from_bytes(p.read_bytes(), policy=email.policy.default)
        return self._import_message(msg)

    def _import_message(self, msg) -> dict:
        mid = (msg.get("Message-ID") or "").strip()
        if mid and any(m.get("message_id") == mid for m in self.state.get("mail") or []):
            return _res(False, "That message is already saved.", duplicate=True)
        subject = str(email.header.make_header(email.header.decode_header(msg.get("Subject", ""))))
        body = ""
        part = msg.get_body(preferencelist=("plain", "html")) if msg.is_multipart() else msg
        if part is not None:
            body = part.get_content() if hasattr(part, "get_content") else ""
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            if "<html" in body[:300].lower():
                body = re.sub(r"<[^>]+>", " ", body)
        atts = []
        for a in msg.iter_attachments() if msg.is_multipart() else []:
            name = a.get_filename() or "attachment"
            self.mail_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.mail_dir / f"{uuid.uuid4().hex[:8]}_{re.sub(r'[^A-Za-z0-9._ -]', '_', name)}"
            tmp.write_bytes(a.get_content() if isinstance(a.get_content(), bytes) else str(a.get_content()).encode())
            r = self.add_document(tmp, "from_twilio", note=f"attached to \"{subject}\"", name=name)
            tmp.unlink(missing_ok=True)
            if r["ok"]:
                atts.append(r["document"]["id"])
        m = self._add_mail({"from": msg.get("From", ""), "to": msg.get("To", ""), "subject": subject,
                            "body": body.strip(), "attachments": atts, "message_id": mid,
                            "at": _date_of(msg) or _now()})
        return _res(True, f"Saved \"{subject}\".", mail=m)

    def fetch_twilio_mail(self, days: int = 30) -> dict:
        """Look in the inbox (the email account set up in Settings → Email) for mail from Twilio. Read-only:
        messages stay unread."""
        if self.practice:
            return _res(True, "Practice mode: no inbox is read.", added=0)
        try:
            cfg = json.loads((self.home / "email_config.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return _res(False, "Set up your email first (Settings → Email).")
        import base64
        import imaplib

        import desk_imap
        cfg = dict(cfg, password=cfg.get("password") or base64.b64decode(cfg.get("_password_b64", "") or b"").decode())
        s = desk_imap.imap_settings(cfg)
        if s is None:
            return _res(False, "This email account can't be read from AI-Prowler (Outlook-only or not set up). "
                               "Save Twilio's email as a file and use Import instead.")
        factory = self.imap_factory or imaplib.IMAP4_SSL
        added = 0
        try:
            box = factory(s["host"], s["port"])
            try:
                box.login(s["user"], s["password"])
                box.select("INBOX", readonly=True)
                since = (dt.datetime.now() - dt.timedelta(days=int(days))).strftime("%d-%b-%Y")
                _typ, data = box.search(None, "SINCE", since, "FROM", "twilio.com")
                for num in (data[0].split() if data and data[0] else []):
                    _typ, parts = box.fetch(num, "(BODY.PEEK[])")
                    raw = next((p[1] for p in parts if isinstance(p, tuple)), None)
                    if raw and self._import_message(email.message_from_bytes(raw, policy=email.policy.default))["ok"]:
                        added += 1
            finally:
                try:
                    box.logout()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            return _res(False, f"Couldn't read the inbox: {e}")
        self._save()
        return _res(True, f"{added} new message{'s' if added != 1 else ''} from Twilio." if added else
                    "No new mail from Twilio.", added=added)

    def draft_email(self, purpose: str = "") -> dict:
        """A message to Twilio support about where this setup is stuck. Never includes the auth token."""
        s, d = self.state, self.default_details()
        v = s.get("verification") or {}
        stuck = next((st for st in self.steps() if st["state"] in ("next", "waiting")), None)
        facts = [f"Account SID: {s.get('account_sid') or '(not yet)'}"]
        if s.get("number"):
            facts.append(f"Phone number: {s['number']} ({s.get('number_kind', '').replace('_', '-')})")
        if s.get("verification_sid"):
            facts.append(f"Toll-free verification: {s['verification_sid']} — {v.get('status', '')}"
                         + (f"; reason given: {v.get('rejection_reason')}" if v.get("rejection_reason") else "")
                         + (f" (error {v.get('error_code')})" if v.get("error_code") else ""))
        topic = purpose.strip() or (f"Help with: {stuck['title'][3:]}" if stuck else "A question about my account")
        body = (f"Hello Twilio Support,\n\n{topic}.\n\n" + "\n".join(facts) + "\n\n"
                f"Thank you,\n{d.get('contact_first', '')} {d.get('contact_last', '')}\n{d.get('business_name', '')}\n"
                f"{d.get('contact_phone', '')}").strip()
        draft = {"to": SUPPORT_EMAIL, "subject": f"{d.get('business_name') or 'My account'} — {topic}"[:120],
                 "body": body, "attachments": []}
        if self.ai_fn is not None:
            reply, _why = self._ask_ai(
                "You write short, polite emails to Twilio Support for a small business. Use only the facts given; "
                "never invent account details. Reply as JSON: {\"subject\": \"...\", \"body\": \"...\"}.",
                f"Purpose: {topic}\nFacts:\n" + "\n".join(facts) + "\nRecent messages from Twilio:\n"
                + "\n---\n".join(m["body"][:800] for m in self.mail()[-3:] if m["direction"] == "in"))
            if reply and reply.get("body"):
                draft.update(subject=str(reply.get("subject") or draft["subject"])[:120],
                             body=hide_secrets(str(reply["body"])))
        return _res(True, "Draft ready — check it before sending.", draft=draft)

    def send_email(self, draft: dict, *, confirm: bool = False) -> dict:
        to, subject, body = (draft.get("to") or "").strip(), (draft.get("subject") or "").strip(), draft.get("body") or ""
        if not _EMAIL_RE.match(to):
            return _res(False, "Type the address to send to.")
        if not subject or not body.strip():
            return _res(False, "The email needs a subject and a message.")
        body = hide_secrets(body)
        paths = [self._doc(i)["path"] for i in draft.get("attachments") or [] if self._doc(i)]
        if not confirm:
            return _res(False, "", confirm=f"Send \"{subject}\" to {to}" + (f" with {len(paths)} attachment(s)"
                                                                            if paths else "") + "?")
        if self.practice:
            sent_to = to
        else:
            try:
                sent_to = (self.send_fn or self._smtp_send)(to, subject, body, paths)
            except Exception as e:  # noqa: BLE001
                return _res(False, f"Not sent: {e}")
        self._add_mail({"direction": "out", "to": sent_to, "from": "me", "subject": subject, "body": body,
                        "attachments": list(draft.get("attachments") or [])})
        return _res(True, f"Sent to {sent_to}." + (" (Practice mode: nothing was really sent.)" if self.practice else ""))

    def _smtp_send(self, to: str, subject: str, body: str, paths: list) -> str:  # pragma: no cover - network
        import base64
        import mimetypes
        import smtplib
        import ssl
        from email.message import EmailMessage
        p = self.home / "email_config.json"
        if not p.exists():
            raise RuntimeError("set up your email first (Settings → Email)")
        e = json.loads(p.read_text(encoding="utf-8"))
        user = e.get("username", "")
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, f"{e.get('from_name', user)} <{user}>", to
        msg.set_content(body)
        for path in paths:
            mime = (mimetypes.guess_type(path)[0] or "application/octet-stream").split("/")
            msg.add_attachment(Path(path).read_bytes(), maintype=mime[0], subtype=mime[1], filename=Path(path).name)
        pw = e.get("password") or base64.b64decode(e.get("_password_b64", "") or b"").decode()
        host, port = e.get("smtp_host", ""), int(e.get("smtp_port", 587))
        if e.get("use_tls", True):
            with smtplib.SMTP(host, port, timeout=30) as s:
                s.ehlo()
                s.starttls(context=ssl.create_default_context())
                s.login(user, pw)
                s.send_message(msg)
        else:
            with smtplib.SMTP_SSL(host, port, timeout=30) as s:
                s.login(user, pw)
                s.send_message(msg)
        return to

    def export_mail(self, dest_dir: str | Path) -> dict:
        """Save the whole thread with Twilio (and its attachments) to a folder the user picks."""
        dest = Path(dest_dir)
        if not dest.is_dir():
            return _res(False, "Pick a folder to save into.")
        stamp = dt.datetime.now().strftime("%Y-%m-%d %H%M")
        out = dest / f"Twilio correspondence {stamp}.txt"
        lines = [f"Twilio correspondence — saved {stamp}", f"Account SID: {self.state.get('account_sid') or '-'}", ""]
        copied = 0
        for m in self.mail():
            lines += ["=" * 70, f"{'From' if m['direction'] == 'in' else 'To'}: "
                      f"{m['from'] if m['direction'] == 'in' else m['to']}", f"Date: {m['at']}",
                      f"Subject: {m['subject']}", ""]
            lines.append(m["body"])
            for did in m.get("attachments") or []:
                doc = self._doc(did)
                if doc and Path(doc["path"]).exists():
                    shutil.copy2(doc["path"], dest / doc["name"])
                    lines.append(f"[attachment saved: {doc['name']}]")
                    copied += 1
            lines.append("")
        out.write_text("\n".join(lines), encoding="utf-8")
        return _res(True, f"Saved {len(self.mail())} message(s) to {out.name}"
                          + (f" and {copied} attachment(s)" if copied else "") + ".", path=str(out))

    # ── Ask the AI
    def status_summary(self) -> str:
        lines = [f"{st['title']}: {st['state']} — {st['detail']}" for st in self.steps()]
        docs = ", ".join(f"{d['name']} ({d['kind']})" for d in self.documents()) or "none"
        return "\n".join(lines) + f"\nDocuments added: {docs}"

    def _ask_ai(self, system: str, user: str):
        try:
            return self.ai_fn(system, hide_secrets(user))
        except Exception as e:  # noqa: BLE001
            return None, str(e)

    def ask(self, question: str, history: list | None = None) -> dict:
        """Answer a question about setting up Twilio. The AI explains; it can't mark anything done."""
        q = hide_secrets((question or "").strip())
        if not q:
            return _res(False, "Type a question.")
        step = self.next_step() or "texting"
        if self.ai_fn is None:
            return _res(True, "AI help isn't available here (no Agent API Key is set up). Here's the guide for the "
                              f"next step:\n\n{GUIDE[step]}", say=GUIDE[step], ai=False)
        guide = "\n\n".join(f"[{t}]\n{GUIDE[s]}" for s, t in STEPS)
        system = (
            "You are AI-Prowler's Twilio setup guide for a small-business owner who is not technical. Answer in "
            "plain, short sentences. Use the guide below (checked " + GUIDE_DATE + ") and the setup status; if "
            "Twilio's screens might have changed, say so. Rules: never ask for the Twilio password or auth token "
            "and never repeat one; never say a step is done unless the status says done; anything that costs "
            "money is done by the wizard's buttons after a yes, not by you; if they're stuck, suggest the "
            "Correspondence tab to email Twilio support. Reply as JSON: {\"say\": \"...\"}.\n\nGUIDE:\n" + guide)
        convo = "\n".join(f"{who}: {hide_secrets(text)}" for who, text in (history or [])[-8:])
        reply, why = self._ask_ai(system, f"SETUP STATUS:\n{self.status_summary()}\n\nRECENT CHAT:\n{convo}\n\n"
                                          f"QUESTION: {q}")
        if not reply or not str(reply.get("say") or "").strip():
            return _res(True, f"The AI couldn't answer ({why or 'no answer'}). The guide for the next step:\n\n"
                              f"{GUIDE[step]}", say=GUIDE[step], ai=False)
        say = hide_secrets(str(reply["say"]).strip())
        return _res(True, say, say=say, ai=True)


def _date_of(msg) -> str:
    try:
        from email.utils import parsedate_to_datetime
        d = parsedate_to_datetime(msg.get("Date"))
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return ""


# ── The spending alert's receiver: POST /twilio-usage-alert (step 8's usage trigger calls it) ──────────────────
# desk_voice_http checks Twilio's signature first, like every /voice-* webhook. Twilio may retry a callback, so
# each IdempotencyToken is acted on once.

def _money(v) -> float:
    try:
        return float(str(v or "0").replace("$", "").strip())
    except ValueError:
        return 0.0


def usage_alert_text(params: dict) -> tuple:
    """(subject, text) for the owner."""
    now, at = _money(params.get("CurrentValue")), _money(params.get("TriggerValue"))
    subject = f"Twilio spending alert: ${now:,.2f} this month"
    text = (f"Your Twilio charges this month have reached ${now:,.2f} (your alert is at ${at:,.2f}). Calls and texts "
            "keep working — this is only a heads-up. See the details at https://console.twilio.com/us1/billing/usage "
            "or change the alert in Settings → 📱 SMS / Text Messaging → 🧙 Twilio setup wizard (step 8).")
    return subject, text


def on_usage_alert(params: dict, *, home=None, notify=None) -> dict:
    """Twilio says this month's charges reached the alert. Tells the owner (notify(subject, text) -> [channels])
    once per alert, and notes it in the wizard's log."""
    w = Wizard(home)
    token = str(params.get("IdempotencyToken") or params.get("UsageTriggerSid", "") + str(params.get("DateFired", "")))
    seen = list(w.state.get("alerts_seen") or [])
    if token and token in seen:
        return _res(True, "Already handled.", duplicate=True)
    subject, text = usage_alert_text(params)
    sent = []
    if notify is not None:
        try:
            sent = list(notify(subject, text) or [])
        except Exception as e:  # noqa: BLE001 — Twilio must still get its answer
            sent = []
            w._log(f"Spending alert couldn't be sent to you: {e}")
    w.state["alerts_seen"] = (seen + [token])[-20:] if token else seen
    w._log(f"{subject} — told you by {', '.join(sent) if sent else 'nothing (set the alert email / mobile)'}")
    return _res(True, subject, sent=sent)


# ── The wizard's steps as a Claude / Muse / Grok tool (twilio_setup in ai_prowler_mcp.py, 2026-12-03) ──────────
# Spec: "The same steps are also AI-Prowler tools, so the customer can do it by asking Claude, Muse or Grok to
# 'set up my phone number'." Same engine, same checks; plain text back. Rules carried over from the window:
# the Auth Token is never taken in chat (it goes in the wizard's masked box), and anything that costs money or
# changes texting comes back as a question for the owner — the AI calls again with confirm=true only after a yes.

ACTIONS = ("status", "guide", "check", "account_sid", "find_numbers", "buy_number", "connect", "details",
           "save_details", "submit_texting", "check_texting", "voice_box_ticked", "check_voice", "set_alert",
           "desk_check", "fix")
_PRACTICE: dict = {}                     # the chat's practice wizard (pretend Twilio), kept while AI-Prowler runs
ICONS = {"done": "✅", "next": "▶", "waiting": "⏳", "manual": "✋", "todo": "○"}


def _asks(res: dict) -> str:
    return ("⚠ This needs the owner's yes first:\n" + res["confirm"] + "\n\nAsk them. Only if they say yes, call "
            "twilio_setup again with the same arguments and confirm=true.")


def _say_res(res: dict) -> str:
    if res.get("confirm"):
        return _asks(res)
    return ("✅ " if res.get("ok") else "⚠ ") + (res.get("msg") or ("Done." if res.get("ok") else "Not done."))


def _status_text(w: "Wizard") -> str:
    lines = [("PRACTICE — pretend Twilio, nothing charged or saved.\n" if w.practice else "")
             + "Twilio setup (your own Twilio account, billed by Twilio):"]
    for st in w.steps():
        lines.append(f"{ICONS[st['state']]} {st['title']} — {st['detail']}")
    nxt = w.next_step()
    if nxt:
        lines += ["", f"Next: {dict(STEPS)[nxt]}. {GUIDE[nxt].split(chr(10))[0]}"]
    else:
        lines += ["", "Every step is done or waiting on Twilio."]
    return "\n".join(lines)


def chat_action(action: str = "status", *, step: str = "", account_sid: str = "", kind: str = "toll_free",
                area_code: str = "", number: str = "", details=None, amount: str = "", fix: str = "",
                confirm: bool = False, practice: bool = False, wizard: "Wizard | None" = None, db: str = "",
                **wizard_kw) -> str:
    """One step of the wizard for a chat. `wizard` is for tests; otherwise the saved setup (or the practice one)."""
    action = (action or "status").strip().lower()
    if action not in ACTIONS:
        return f"⚠ Unknown action '{action}'. Use one of: {', '.join(ACTIONS)}."
    every = " ".join(str(x) for x in (step, account_sid, area_code, number, amount, fix,
                                      json.dumps(details) if isinstance(details, (dict, list)) else details or ""))
    if _TOKEN_RE.search(every):
        return ("⚠ That looks like a Twilio Auth Token. Never put it in chat — nothing was saved. The owner types it "
                "into the masked box in Settings → 📱 SMS / Text Messaging → 🧙 Twilio setup wizard (step 2). If it "
                "was pasted somewhere it could be seen, they can make a new one in the Twilio Console.")
    if wizard is not None:
        w = wizard
    elif practice:
        w = _PRACTICE.get("w")
        if w is None:
            w = _PRACTICE["w"] = Wizard(practice=True, db=db, **wizard_kw)
    else:
        w = Wizard(db=db, **wizard_kw)

    if action == "status":
        return _status_text(w)
    if action == "guide":
        sid = (step or w.next_step() or "account").strip().lower()
        if sid not in GUIDE:
            return f"⚠ Steps are: {', '.join(STEP_IDS)}."
        return f"{dict(STEPS)[sid]} (guide checked {GUIDE_DATE}):\n{GUIDE[sid]}"
    if action == "check":
        r = w.refresh()
        return _say_res(r) + "\n\n" + _status_text(w)
    if action == "account_sid":
        if w.practice:                       # practice: the pretend account's keys, no token needed from anyone
            import desk_twilio_fake
            return _say_res(w.save_keys(account_sid or desk_twilio_fake.PRACTICE_SID, desk_twilio_fake.PRACTICE_TOKEN))
        r = w.set_account_sid(account_sid)
        if r["ok"]:
            r["msg"] = ("Account SID saved. Next the Auth Token — the owner types it into the masked box in Settings → "
                        "📱 SMS / Text Messaging → 🧙 Twilio setup wizard (step 2). It's never taken in chat.")
        return _say_res(r)
    if action == "find_numbers":
        r = w.find_numbers(kind, area_code)
        if not r["ok"]:
            return _say_res(r)
        nums = "\n".join(f"• {n['number']}  {n['label']}  {n['place']}".rstrip() for n in r["numbers"])
        price = PRICES.get(kind, PRICES["toll_free"])
        return (f"{r['msg']} About ${price:.2f} a month each:\n{nums}\n\nTo buy one: action buy_number, number=<one "
                "of these>, kind=" + kind + " (it asks for the owner's yes first).")
    if action == "buy_number":
        return _say_res(w.buy_number(number, kind, confirm=confirm))
    if action == "connect":
        return _say_res(w.wire())
    if action == "details":
        d = w.default_details()
        local = w.state.get("number_kind") == "local"
        fields = DETAIL_FIELDS + (LOCAL_FIELDS if local else ())
        lines = [f"• {k} ({label}{'' if req else ', optional'}): {d.get(k) if not isinstance(d.get(k), list) else ' '.join(d.get(k))}"
                 for k, label, req in fields]
        probs = w.check_details(d) + (w.check_local_details(d) if local and not w.console_only_reason(d) else [])
        choices = [f"business_type: {', '.join(k for k, _ in BUSINESS_TYPES)}",
                   f"opt_in_type: {', '.join(k for k, _ in OPT_IN_TYPES)}", f"volume: {', '.join(VOLUMES)}"]
        if local:
            choices += [f"legal_form: {', '.join(k for k, _ in LEGAL_FORMS)}",
                        f"industry: {', '.join(k for k, _ in INDUSTRIES)}", f"rep_position: {', '.join(JOB_POSITIONS)}"]
        return ("Business details for texting approval:\n" + "\n".join(lines)
                + "\n\nAllowed values — " + "; ".join(choices)
                + ("\n\nStill needed: " + "; ".join(probs) if probs else "\n\nReady to submit (action submit_texting)."))
    if action == "save_details":
        try:
            new = json.loads(details) if isinstance(details, str) else dict(details or {})
        except (ValueError, TypeError):
            return "⚠ details must be a JSON object, like {\"ein\": \"12-3456789\"}."
        if not isinstance(new, dict) or not new:
            return "⚠ Send the fields to change as a JSON object, like {\"ein\": \"12-3456789\"}."
        unknown = [k for k in new if k not in {f for f, _l, _r in DETAIL_FIELDS + LOCAL_FIELDS}]
        if unknown:
            return f"⚠ Unknown field(s): {', '.join(unknown)}. Use action 'details' to see the field names."
        merged = dict(w.default_details(), **new)
        return _say_res(w.save_details(merged))
    if action == "submit_texting":
        return _say_res(w.submit_texting(confirm=confirm))
    if action == "check_texting":
        return _say_res(w.check_texting())
    if action == "voice_box_ticked":
        return _say_res(w.confirm_voice_box())
    if action == "check_voice":
        return _say_res(w.check_voice())
    if action == "set_alert":
        return _say_res(w.create_alert(amount))
    if action == "desk_check":
        r = w.check_desk()
        out = [_say_res(r)]
        for c in r.get("checks") or []:
            icon = "✅" if c["ok"] else ("⚠" if c["need"] else "ℹ")
            out.append(f"{icon} {c['text']}" + (f"   (fix: action fix, fix={c['fix']})" if c.get("fix") else ""))
        return "\n".join(out)
    # fix
    return _say_res(w.fix_desk(fix, confirm=confirm))


def notify_owner(db: str, subject: str, text: str) -> list:
    """Email and text the owner at Service Desk → ⚙ General's alert address and mobile. ['email', 'text']."""
    import desk_alerts
    import desk_db
    s = desk_db.get_settings(db)
    sent = []
    if (s.get("alert_email") or "").strip() and desk_alerts.send_direct("email", s["alert_email"], subject, text):
        sent.append("email")
    if (s.get("alert_phone") or "").strip() and desk_alerts.send_direct("sms", s["alert_phone"], subject,
                                                                         f"AI-Prowler: {subject}. Details by email."):
        sent.append("text")
    return sent
