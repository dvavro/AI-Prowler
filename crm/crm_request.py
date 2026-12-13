"""
crm_request.py - the company's own Request-a-bid page (2026-12-10, spec 9.14.8).

    https://<your AI-Prowler address>/crm/request        the page (crm\\request.html)
    /crm/request-info                                    on/off, business name, the page's words, the services
    /crm/request-send                                    POST JSON - one request

Homeowners and businesses ask the company for a bid. Each request becomes a lead through crm_lead_intake.ingest
(repeats ignored, a known customer gets a service request instead), with the reply timer running, the source set
from "how did you hear about us" (or ?from= on the link), and the work area checked (outside the area is still
taken but marked). An optional thank-you text / email goes out through AI Prowler's own senders: a text only when
the person ticked the consent box.

Safety, because the page is open to the whole internet (same rules as crm_signup):
  * OFF until an owner or manager turns it on (Lead sources tab).
  * The page is told only: on/off, the business name, its own words and the services to pick from. The answer is
    always the same thank-you, so it can't be used to find out who is a customer.
  * Spam trap field + "sent faster than 2 seconds" -> thank-you, nothing saved. Limits per visitor and per hour
    (shared with the sign-up form). Every field has a length limit; no files.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid

import crm_signup
from crm_db import CRMError, reading

PATH = "/crm/request"
META_ON = "request_page"               # crm_meta "on" / "off" (missing = off)
META_PAGE = "request_page_json"        # the page's words and options
ACTOR = "request-a-bid page"
SOURCE = "bid_request"
LIMITS = {"name": 120, "company": 160, "email": 200, "phone": 40, "address": 300, "zip": 10, "message": 2000}
WHEN = {"asap": "As soon as possible", "week": "This week", "month": "This month", "flexible": "I'm flexible"}
PLACE = {"home": "Home", "business": "Business"}
HEARD = (                               # (value on the page, words, lead source key)
    ("google", "Google search or Maps", "google_profile"),
    ("google_ad", "A Google ad", "google_ads"),
    ("nextdoor", "Nextdoor", "nextdoor"),
    ("facebook", "Facebook / Instagram", "facebook"),
    ("yelp", "Yelp", "yelp"),
    ("referral", "A friend or neighbor", "referral"),
    ("truck", "Our truck, a sign or a flyer", SOURCE),
    ("other", "Somewhere else", SOURCE),
)
DEFAULTS = {"title": "Request a bid", "intro": "Tell us about the job and we'll get back to you with a price.",
            "services": [], "reply_promise": "within one business day", "reply_minutes": 60,
            "auto_reply": False, "auto_reply_text": ""}
TEXT_LIMITS = {"title": 80, "intro": 600, "reply_promise": 60, "auto_reply_text": 300}
THANKS = "Thank you! We got your request and will get back to you {promise}."
EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
SEND_IN_BACKGROUND = True              # tests: False


def _meta(db, key, default=""):
    import crm_marketing
    return crm_marketing._meta(db, key, default)


def _set_meta(db, key, value):
    import crm_marketing
    crm_marketing._set_meta(db, key, value)


def _clean_text(v, n: int, what: str) -> str:
    v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(v or "")).strip()
    if len(v) > n:
        raise CRMError(f"The {what} is too long (keep it under {n} characters).")
    return v


# -- settings (owner / manager, from the Lead sources tab) ----------------------------------------------

def is_on(db: str) -> bool:
    return _meta(db, META_ON) == "on"


def set_on(db: str, on: bool) -> str:
    _set_meta(db, META_ON, "on" if on else "off")
    return ("Your Request-a-bid page is ON - anyone with the link can ask you for a bid."
            if on else "Your Request-a-bid page is OFF - the link says it isn't taking requests.")


def get_settings(db: str) -> dict:
    try:
        p = json.loads(_meta(db, META_PAGE, "{}")) or {}
    except ValueError:
        p = {}
    out = {k: p.get(k, v) for k, v in DEFAULTS.items()}
    out["on"] = is_on(db)
    return out


def save_settings(db: str, **changes) -> dict:
    cur = get_settings(db)
    cur.pop("on", None)
    for k, v in changes.items():
        if k not in DEFAULTS:
            continue
        if k in TEXT_LIMITS:
            cur[k] = _clean_text(v, TEXT_LIMITS[k], k.replace("_", " "))
        elif k == "services":
            items = v if isinstance(v, (list, tuple)) else re.split(r"[,\n]+", str(v or ""))
            cur[k] = [_clean_text(s, 60, "service") for s in items if str(s).strip()][:25]
        elif k == "reply_minutes":
            try:
                m = int(float(v))
            except (TypeError, ValueError):
                raise CRMError("Reply minutes must be a number.") from None
            if not 5 <= m <= 7 * 24 * 60:
                raise CRMError("Reply minutes must be between 5 and 10080 (a week).")
            cur[k] = m
        elif k == "auto_reply":
            cur[k] = bool(v) and str(v).lower() not in ("0", "false", "off", "no")
    _set_meta(db, META_PAGE, json.dumps(cur))
    if "reply_minutes" in changes:              # the reply timer for leads from this page
        import crm_lead_intake
        crm_lead_intake.save_source(db, SOURCE, reply_minutes=cur["reply_minutes"])
    return get_settings(db)


def services(db: str) -> list:
    """What the page offers: the page's own list, else the company's Trades & services (Settings tab)."""
    s = get_settings(db)["services"]
    if s:
        return s
    try:
        import crm_bids
        return crm_bids.chosen_trades(crm_bids.get_settings(db))
    except Exception:  # noqa: BLE001
        return []


def business_name(db: str) -> str:
    try:
        page = crm_signup.get_page(db)
    except Exception:  # noqa: BLE001
        page = {}
    return (page.get("brand") or _meta(db, "business_name") or "").strip()


def page_info(db: str) -> dict:
    """The only things the public page is told."""
    s = get_settings(db)
    try:
        logo = crm_signup.get_page(db).get("logo") or ""
    except Exception:  # noqa: BLE001
        logo = ""
    _count(db, "visits")
    return {"on": s["on"], "business": business_name(db), "title": s["title"], "intro": s["intro"],
            "services": services(db), "reply_promise": s["reply_promise"], "logo": logo,
            "when": [[k, v] for k, v in WHEN.items()], "heard": [[k, w] for k, w, _ in HEARD]}


def _count(db: str, what: str) -> None:
    try:
        n = int(_meta(db, f"request_page:{what}", "0") or 0)
        _set_meta(db, f"request_page:{what}", str(n + 1))
    except Exception:  # noqa: BLE001 - a counter must never stop the page
        pass


def stats(db: str) -> dict:
    """Visits, requests and how many became customers - for the owner's card."""
    with reading(db) as conn:
        reqs = conn.execute("SELECT COUNT(*) FROM crm_inbound_events WHERE external_id LIKE 'req-%'").fetchone()[0]
        booked = conn.execute("SELECT COUNT(DISTINCT l.lead_id) FROM crm_inbound_events e JOIN crm_leads l ON"
                              " l.lead_id = e.lead_id WHERE e.external_id LIKE 'req-%' AND l.customer_id IS NOT NULL"
                              ).fetchone()[0]
    return {"visits": int(_meta(db, "request_page:visits", "0") or 0), "requests": int(reqs), "customers": int(booked)}


# -- one request from the public page -------------------------------------------------------------------

def _clean(form: dict, offered: list) -> dict:
    out = {}
    for k, n in LIMITS.items():
        v = form.get(k)
        v = "" if v is None else re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(v)).strip()
        if len(v) > n:
            raise CRMError(f"That is too long ({k}). Please keep it shorter.")
        out[k] = v
    if not out["name"]:
        raise CRMError("Please type your name.")
    if not out["email"] and not out["phone"]:
        raise CRMError("Please give an email or a phone number so we can reach you.")
    if out["email"] and not EMAIL_RE.match(out["email"]):
        raise CRMError("That email doesn't look right. Please check it.")
    if out["phone"] and len(re.sub(r"\D", "", out["phone"])) < 7:
        raise CRMError("That phone number looks too short. Please check it.")
    if out["zip"] and not re.fullmatch(r"\d{5}(-\d{4})?", out["zip"]):
        raise CRMError("Please type a 5-digit ZIP code.")
    if not (out["address"] or out["zip"]):
        raise CRMError("Please give the job's address or ZIP code.")
    picked = form.get("services") or []
    if isinstance(picked, str):
        picked = [picked]
    low = {s.lower(): s for s in offered}
    out["services"] = [low[str(p).strip().lower()] for p in picked if str(p).strip().lower() in low][:25]
    if offered and not out["services"] and not out["message"]:
        raise CRMError("Please pick a service or describe the job.")
    out["place"] = PLACE.get(str(form.get("place") or "").lower(), "")
    out["when"] = WHEN.get(str(form.get("when") or "").lower(), "")
    out["heard"] = str(form.get("heard") or "").lower()
    out["consent_text"] = bool(form.get("consent_text"))
    return out


def _source_for(db: str, heard: str, came_from: str) -> str:
    import crm_lead_intake
    keys = {s["source_key"] for s in crm_lead_intake.list_sources(db, include_inactive=True)}
    cf = re.sub(r"[^a-z0-9_]", "", str(came_from or "").lower())
    if cf and cf in keys:                       # a link made for one source, e.g. ?from=google_ads
        return cf
    for k, _w, key in HEARD:
        if k == heard and key in keys:
            return key
    return SOURCE


def _area(db: str, f: dict) -> dict:
    try:
        import crm_bids
        return crm_bids.area_check(db, {"site_zip": f["zip"][:5], "site_address": f["address"]})
    except Exception:  # noqa: BLE001 - the request is never lost over the area check
        return {"area_status": "unknown", "area_reason": ""}


def submit(db: str, form: dict, visitor: str = "", now: float | None = None) -> dict:
    """One request from the public page. Returns {"ok", "message"}; never says whether the person is known."""
    s = get_settings(db)
    if not s["on"]:
        return {"ok": False, "message": "This page isn't taking requests right now."}
    now = time.time() if now is None else now
    try:
        opened = float(form.get("t") or 0)
    except (TypeError, ValueError):
        opened = 0
    robot = bool(str(form.get("website") or "").strip()) or not opened or (now - opened / 1000.0) < \
        crm_signup.MIN_SECONDS
    if not crm_signup._allowed(visitor, now):
        return {"ok": False, "message": "Too many requests just now. Please try again in a few minutes."}
    try:
        f = _clean(form, services(db))
    except CRMError as e:
        return {"ok": False, "message": str(e)}
    thanks = THANKS.format(promise=s["reply_promise"] or "soon")
    if robot:
        return {"ok": True, "message": thanks, "saved": False}
    import crm_lead_intake
    area = _area(db, f)
    lines = [f"Services: {', '.join(f['services'])}" if f["services"] else "",
             f"For a: {f['place']}" if f["place"] else "", f"When: {f['when']}" if f["when"] else "",
             f"Job: {f['message']}" if f["message"] else "",
             f"Texts OK: {'yes' if f['consent_text'] else 'no'}",
             (f"Work area: {area.get('area_reason')}" if area.get("area_reason") else ""),
             "Came in through your Request-a-bid page."]
    if area.get("area_status") == "outside":
        lines.insert(0, "OUTSIDE YOUR WORK AREA")
    fields = {"name": f["name"], "company": f["company"], "phone": f["phone"], "email": f["email"],
              "service": ", ".join(f["services"])[:200] or (f["message"][:80] if f["message"] else "Bid request"),
              "message": "\n".join(x for x in lines if x), "address": f["address"], "zip": f["zip"]}
    out = crm_lead_intake.ingest(db, _source_for(db, f["heard"], form.get("from")), "req-" + uuid.uuid4().hex[:16],
                                 fields, raw={k: v for k, v in f.items()}, actor=ACTOR)
    if s["auto_reply"]:
        _auto_reply(db, s, f)
    return {"ok": True, "message": thanks, "saved": True, "status": out.get("status")}


def auto_reply_text(db: str, s: dict, f: dict) -> str:
    biz = business_name(db) or "We"
    what = ", ".join(f.get("services") or []) or "your job"
    base = s.get("auto_reply_text") or ("Thanks {name}! {business} got your request for {services}. We'll get back "
                                        "to you {promise}.")
    return (base.replace("{name}", f.get("name", "").split(" ")[0] or "there").replace("{business}", biz)
            .replace("{services}", what).replace("{promise}", s.get("reply_promise") or "soon"))[:320]


def _auto_reply(db: str, s: dict, f: dict) -> None:
    """Text (only with consent) or email the thank-you through AI Prowler's own senders. Best effort."""
    import crm_bulk

    def go():
        text = auto_reply_text(db, s, f)
        try:
            if f.get("consent_text") and f.get("phone") and "sms" in crm_bulk.SENDERS and crm_bulk.SENDERS["sms"][1]():
                crm_bulk.SENDERS["sms"][0](f["phone"], text)
            elif f.get("email") and "email" in crm_bulk.SENDERS and crm_bulk.SENDERS["email"][1]():
                crm_bulk.SENDERS["email"][0](f["email"], f"We got your request - {business_name(db) or 'thank you'}",
                                             text)
        except Exception:  # noqa: BLE001 - the lead is saved either way
            pass
    if SEND_IN_BACKGROUND:
        threading.Thread(target=go, name="crm-request-auto-reply", daemon=True).start()
    else:
        go()


def handle_json(body: bytes, visitor: str = "", db: str | None = None) -> tuple[int, dict]:
    """For the web server: POST body (JSON) -> (status, answer)."""
    try:
        form = json.loads(body.decode("utf-8") or "{}")
        if not isinstance(form, dict):
            raise ValueError
    except Exception:  # noqa: BLE001
        return 400, {"ok": False, "message": "Something went wrong. Please try again."}
    try:
        out = submit(db or crm_signup.db_path(), form, visitor)
    except CRMError as e:
        return 200, {"ok": False, "message": str(e)}
    out.pop("saved", None)
    out.pop("status", None)
    return 200, out


def link(base: str) -> str:
    return f"{base.rstrip('/')}{PATH}" if base else ""


def button_code(url: str) -> str:
    """What owners paste into their website: a "Request a bid" button."""
    return (f'<a href="{url}" target="_blank" rel="noopener" style="display:inline-block;background:#00d4ff;'
            f'color:#04121a;font:700 16px/1 Inter,Arial,sans-serif;padding:14px 22px;border-radius:12px;'
            f'text-decoration:none">Request a bid</a>')
