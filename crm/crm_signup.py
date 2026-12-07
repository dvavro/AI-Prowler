"""
crm_signup.py - the public sign-up form for websites (2026-12-06, Jamie).

    https://<your AI-Prowler address>/crm/signup

A short page anyone can open (no sign-in) to leave their name and how to
reach them. Owners put the link, a QR code or the "website code" (an iframe)
on their web pages. Each sign-up lands in the CRM:

  * Software sales setup  -> a free-trial lead + a deal in the Trial step with
    trial dates and reminders (crm_trials.add_trial).
  * any other setup       -> a new lead, found you by "website form".

Someone who signs up twice (same email or phone) is not added twice.

Safety, because this page is open to the whole internet:
  * OFF until the owner turns it on in the Business tab CRM section.
  * The page shows NOTHING from the CRM - only the business name and the form.
    The answer is always the same thank-you, so it can't be used to find out
    who is already a customer.
  * Spam trap: a hidden field people never fill in; a form sent back faster
    than 2 seconds after it was opened is treated as a robot. Both get the
    normal thank-you and nothing is saved.
  * Limits: 5 sign-ups per visitor in 10 minutes, 100 per hour in all.
  * Short fields only (name 120, email 200, phone 40, business 160,
    message 1000 characters). Writes only to crm_ tables; sends nothing;
    deletes nothing.
"""
from __future__ import annotations

import collections
import json
import os
import re
import threading
import time

from crm_db import CRMError

PATH = "/crm/signup"
META_ON = "signup_form"                # crm_meta: "on" / "off" (missing = off)
SOURCE = "website form"
ACTOR = "website sign-up form"
LIMITS = {"name": 120, "company": 160, "email": 200, "phone": 40, "message": 1000}
PER_VISITOR = (5, 600)                 # 5 in 10 minutes
ALL_VISITORS = (100, 3600)             # 100 in an hour
MIN_SECONDS = 2.0
THANKS = "Thank you! We got your details and will be in touch soon."
EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")

_lock = threading.Lock()
_hits = collections.defaultdict(collections.deque)      # visitor -> times
_all = collections.deque()


_ready = set()


def db_path(path: str | None = None) -> str:
    import crm_schema
    path = path or os.environ.get("CRM_DB_PATH") or crm_schema.default_db_path()
    if path not in _ready:                     # once per run, not on every visit
        crm_schema.apply_crm_schema(path)
        _ready.add(path)
    return path


# -- on / off ---------------------------------------------------------------------------------

def is_on(db: str) -> bool:
    import crm_marketing
    return crm_marketing._meta(db, META_ON) == "on"


def set_on(db: str, on: bool) -> str:
    import crm_marketing
    crm_marketing._set_meta(db, META_ON, "on" if on else "off")
    return ("The website sign-up form is ON. Anyone with the link can sign up."
            if on else "The website sign-up form is OFF. The link shows \"not taking sign-ups\".")


# What the form is for, and its words (2026-12-06, Jamie: "a page for customers to sign up for AI Prowler").
META_KIND = "signup_kind"              # "" = follow the Sales setup, "trial" = free-trial sign-up, "lead" = contact form
META_TITLE = "signup_title"            # headline ("" = the default for the kind)
META_INTRO = "signup_intro"            # a short paragraph; lines starting with "-" show as a list
KINDS = {"": "Follow my Sales setup", "trial": "Free-trial sign-up (software, like AI Prowler)",
         "lead": "Contact form (quotes and questions)"}
TEXT_LIMITS = {"title": 80, "intro": 600}
DEFAULTS = {
    "trial": ("Start your free trial", "Tell us how to reach you and we will set up your free trial.",
              "Start my free trial"),
    "lead": ("Get in touch", "Leave your details and we will get back to you.", "Send"),
}


def mode(db: str) -> str:
    import crm_marketing
    import crm_sales
    kind = crm_marketing._meta(db, META_KIND)
    if kind in ("trial", "lead"):
        return kind
    return "trial" if crm_sales.get_setup(db) == "software" else "lead"


def settings(db: str) -> dict:
    import crm_marketing
    return {"on": is_on(db), "kind": crm_marketing._meta(db, META_KIND), "title": crm_marketing._meta(db, META_TITLE),
            "intro": crm_marketing._meta(db, META_INTRO), "kinds": KINDS}


def save_settings(db: str, kind: str = "", title: str = "", intro: str = "") -> str:
    import crm_marketing
    kind = (kind or "").strip()
    if kind not in KINDS:
        raise CRMError("The form type must be trial, lead or empty.")
    title, intro = (title or "").strip(), (intro or "").strip().replace("\r\n", "\n")
    if len(title) > TEXT_LIMITS["title"] or len(intro) > TEXT_LIMITS["intro"]:
        raise CRMError(f"Keep the headline under {TEXT_LIMITS['title']} and the text under "
                       f"{TEXT_LIMITS['intro']} characters.")
    for key, value in ((META_KIND, kind), (META_TITLE, title), (META_INTRO, intro)):
        crm_marketing._set_meta(db, key, value)
    return "Sign-up page saved."


# Extra parts of the page (2026-12-06): each business fills in its OWN in its own database. Nothing here is
# about any one business, so every install starts with a plain page that shows only its own name and the form.
META_PAGE = "signup_page"              # JSON, see PAGE_KEYS
PAGE_KEYS = ("brand", "website", "logo", "video", "button", "who", "pictures", "faq")
PAGE_LIMITS = {"brand": 80, "website": 300, "logo": 500, "video": 500, "button": 40, "item": 200,
               "answer": 800, "who": 8, "pictures": 6, "faq": 12}


def _url(v: str, what: str) -> str:
    v = (v or "").strip()
    if not v:
        return ""
    if not re.match(r"^https://[^\s\"'<>]+$", v) or len(v) > PAGE_LIMITS["logo"]:
        raise CRMError(f"The {what} must be a full https:// web address.")
    return v


def _text(v, n: int, what: str) -> str:
    v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(v or "")).strip()
    if len(v) > n:
        raise CRMError(f"The {what} is too long (keep it under {n} characters).")
    return v


def get_page(db: str) -> dict:
    import crm_marketing
    try:
        p = json.loads(crm_marketing._meta(db, META_PAGE, "{}")) or {}
    except ValueError:
        p = {}
    return {k: p.get(k, [] if k in ("who", "pictures", "faq") else "") for k in PAGE_KEYS}


def save_page(db: str, page: dict) -> str:
    """Check and save the extra parts of the page. Unknown keys are dropped; nothing is fetched from the web."""
    import crm_marketing
    page = page or {}
    out = {"brand": _text(page.get("brand"), PAGE_LIMITS["brand"], "name at the top"),
           "website": _url(page.get("website"), "website"),
           "logo": _url(page.get("logo"), "logo picture"),
           "video": _url(page.get("video"), "video"),
           "button": _text(page.get("button"), PAGE_LIMITS["button"], "button words")}
    who = [_text(w, PAGE_LIMITS["item"], "\"who it's for\" line") for w in (page.get("who") or [])]
    out["who"] = [w for w in who if w][:PAGE_LIMITS["who"]]
    pics = []
    for p in page.get("pictures") or []:
        p = p if isinstance(p, dict) else {"url": p}
        url = _url(p.get("url"), "picture")
        if url:
            pics.append({"url": url, "caption": _text(p.get("caption"), PAGE_LIMITS["item"], "picture caption")})
    out["pictures"] = pics[:PAGE_LIMITS["pictures"]]
    faq = []
    for f in page.get("faq") or []:
        q = _text((f or {}).get("q"), PAGE_LIMITS["item"], "question")
        a = _text((f or {}).get("a"), PAGE_LIMITS["answer"], "answer")
        if q and a:
            faq.append({"q": q, "a": a})
    out["faq"] = faq[:PAGE_LIMITS["faq"]]
    crm_marketing._set_meta(db, META_PAGE, json.dumps(out))
    return "Sign-up page saved."


def page_info(db: str) -> dict:
    """The only things the public page is told: on/off, the business name, which form to show and the page's
    own words and pictures (all typed in by this business). Nothing from the CRM's customers or leads."""
    import crm_marketing
    m = mode(db)
    title, intro, button = DEFAULTS[m]
    name = crm_marketing._meta(db, "business_name") or ""
    page = get_page(db)
    if page["button"]:
        button = page["button"]
    page.pop("button", None)
    return {"on": is_on(db), "business": page.get("brand") or name, "mode": m,
            "title": crm_marketing._meta(db, META_TITLE) or title,
            "intro": crm_marketing._meta(db, META_INTRO) or intro,
            "button": button, "page": page}


def link(base: str) -> str:
    return f"{base.rstrip('/')}{PATH}" if base else ""


def embed_code(url: str) -> str:
    """What owners paste into a web page."""
    return (f'<iframe src="{url}" title="Sign up" style="width:100%;max-width:520px;height:620px;'
            f'border:0;border-radius:12px" loading="lazy"></iframe>')


# -- limits -----------------------------------------------------------------------------------

def _allowed(visitor: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    with _lock:
        q = _hits[visitor or "?"]
        while q and now - q[0] > PER_VISITOR[1]:
            q.popleft()
        while _all and now - _all[0] > ALL_VISITORS[1]:
            _all.popleft()
        if len(q) >= PER_VISITOR[0] or len(_all) >= ALL_VISITORS[0]:
            return False
        q.append(now)
        _all.append(now)
        if len(_hits) > 5000:                      # forget old visitors
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > PER_VISITOR[1]]:
                _hits.pop(k, None)
        return True


def reset_limits() -> None:
    with _lock:
        _hits.clear()
        _all.clear()


# -- a sign-up --------------------------------------------------------------------------------

def _clean(form: dict) -> dict:
    out = {}
    for k, n in LIMITS.items():
        v = form.get(k)
        v = "" if v is None else re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(v)).strip()
        if len(v) > n:
            raise CRMError(f"That is too long ({k}). Please keep it shorter.")
        out[k] = v
    if not out["name"] and not out["company"]:
        raise CRMError("Please type your name.")
    if not out["email"] and not out["phone"]:
        raise CRMError("Please give an email or a phone number so we can reach you.")
    if out["email"] and not EMAIL_RE.match(out["email"]):
        raise CRMError("That email doesn't look right. Please check it.")
    if out["phone"] and len(re.sub(r"\D", "", out["phone"])) < 7:
        raise CRMError("That phone number looks too short. Please check it.")
    return out


def submit(db: str, form: dict, visitor: str = "", now: float | None = None) -> dict:
    """Handle one sign-up from the public page. Returns {"ok", "message"}; never
    says whether the person was already in the CRM."""
    if not is_on(db):
        return {"ok": False, "message": "This form isn't taking sign-ups right now."}
    now = time.time() if now is None else now
    try:
        opened = float(form.get("t") or 0)
    except (TypeError, ValueError):
        opened = 0
    robot = bool(str(form.get("website") or "").strip()) or not opened or (now - opened / 1000.0) < MIN_SECONDS
    if not _allowed(visitor, now):
        return {"ok": False, "message": "Too many sign-ups just now. Please try again in a few minutes."}
    try:
        f = _clean(form)
    except CRMError as e:
        return {"ok": False, "message": str(e)}
    if robot:
        return {"ok": True, "message": THANKS, "saved": False}
    if mode(db) == "trial":
        import crm_trials
        crm_trials.add_trial(db, name=f["name"], email=f["email"], phone=f["phone"], company=f["company"],
                             notes=f["message"], actor=ACTOR)
    else:
        import crm_sales
        import crm_trials
        lead = crm_trials.find_lead(db, f["email"], f["phone"])
        note = "Filled in the website form" + (f": {f['message']}" if f["message"] else "")
        if lead:
            if lead.get("status") in ("lost", "archived"):
                crm_sales.update_lead(db, lead["lead_id"], actor=ACTOR, status="open")
            crm_sales.log_lead_contact(db, lead["lead_id"], "note", note[:1100], actor=ACTOR)
        else:
            crm_sales.add_lead(db, name=f["name"], company=f["company"], phone=f["phone"], email=f["email"],
                               source=SOURCE, interest=f["message"][:200], notes=f["message"], actor=ACTOR)
    return {"ok": True, "message": THANKS, "saved": True}


def handle_json(body: bytes, visitor: str = "", db: str | None = None) -> tuple[int, dict]:
    """For the web server: POST body (JSON) -> (status, answer)."""
    try:
        form = json.loads(body.decode("utf-8") or "{}")
        if not isinstance(form, dict):
            raise ValueError
    except Exception:
        return 400, {"ok": False, "message": "Something went wrong. Please try again."}
    try:
        return 200, submit(db or db_path(), form, visitor)
    except CRMError as e:
        return 200, {"ok": False, "message": str(e)}
