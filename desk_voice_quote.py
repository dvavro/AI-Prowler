"""
desk_voice_quote.py — Phase 3: quoting and scheduling by voice, 2026-11-27, David
("negotiate a service schedule quote with a customer with the AI voice assistant").

The AI picks; AI-Prowler decides. The AI may only name a service from the catalog, answer the
service's sizing questions, choose a plan, pick one of the windows it was offered, or pass on
the caller's counteroffer. Every price is computed HERE from the Jobs app's Services & Pricing
base price plus the Phone tab's per-service rules (voice_services):

    voice_services = {"<service code>": {
        "questions": [{"id": "windows", "ask": "How many windows?", "kind": "count",
                       "each": 6.0, "included": 0},
                      {"id": "screens", "ask": "Screens too?", "kind": "yesno", "add": 25.0},
                      {"id": "stories", "ask": "One or two stories?", "kind": "choice",
                       "options": {"one": 0, "two": 40}}],
        "plans": {"one_time": 0, "monthly": 10, "quarterly": 5},      # % off per visit
        "max_discount_pct": 15, "floor_price": 120,                   # counteroffer limits
        "site_visit": False}}                                         # True = book an estimate visit

Negotiation (voice_negotiation): firm = list price only · plans_first = plan discounts only ·
counteroffers = may come down to max(floor_price, price × (1 − max_discount)), in at most
voice_negotiation_steps steps; below that the offer is noted for a person to approve.

Times come only from booking_flow.windows() (the same open windows as the booking page), and
the chosen one is held while the call goes on. Agreeing creates the booking as Pending Approval
(the owner's approval settings then apply) plus a phone ticket with the terms, and texts the
customer the terms and the link to accept or change them.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re

import desk_db
import desk_rules as rules
import desk_voice_store as store

log = logging.getLogger("desk_voice_quote")

NUM_WORDS = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
             "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
             "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20, "thirty": 30,
             "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
PLAN_WORDS = {"one_time": "one time", "weekly": "weekly", "biweekly": "every two weeks",
              "monthly": "monthly", "quarterly": "quarterly"}

jobs_db_fn = None       # tests: fn() -> jobs db path


def _jobs_db() -> str:
    """The Jobs database. The server's process is handed it (desk_portal.jobs_db_fn); the
    AI-Prowler window (📞 Phone → Try it) isn't, so it falls back to the standard place,
    <AI-Prowler state>/jobs_database — the same path the Settings window uses. (2026-11-28,
    David: Try it said "I don't have a product list" — the window never found the Jobs app.)"""
    if jobs_db_fn is not None:
        return jobs_db_fn()
    import desk_portal
    p = desk_portal._jobs_db()
    if p:
        return p
    try:
        import os
        from pathlib import Path

        from db_access import DEFAULT_DB_FILENAME, DEFAULT_DB_SUBDIR
        td = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
        f = (Path(td) if td else Path.home() / ".ai-prowler") / DEFAULT_DB_SUBDIR / DEFAULT_DB_FILENAME
        return str(f) if f.is_file() else ""
    except Exception:  # noqa: BLE001
        return ""


def booking_open(s: dict) -> bool:
    """Can the phone offer and hold times? Only while 'Book a service' is on in Web forms → Choices on the page
    (2026-12-16, David: a business that doesn't book must not get bookings by phone either). Prices can still be
    quoted; an agreed quote then becomes a request to be scheduled, not a booking."""
    return "book" in (s.get("booking_paths") or ["problem"])


NO_BOOKING_SAY = ("We don't book visits over the phone. I can have someone call you back to set a time. "
                  "Would you like that?")


def booking_line(s: dict) -> str:
    """The phone assistant's instructions about times: today's date and the booking horizon, or that it can't book."""
    if booking_open(s):
        return date_line(s)
    return ("BOOKING IS OFF: never use offer_times or pick_time and never offer or promise a time or a visit. You may "
            "still quote prices; to set a time, offer a callback.")


def money(v: float) -> str:
    return f"${v:,.0f}" if float(v).is_integer() else f"${v:,.2f}"


# ── catalog and pricing ───────────────────────────────────────────────────────

def catalog(db: str, settings: dict) -> list:
    """Services the phone may quote: every service booked online (Web forms → Services offered online, Type =
    Service). A service with phone rules (voice_services) gets its sizing questions and plans; one without is quoted
    at its list price, one-time, no questions (2026-12-01, David: no screen set phone rules, so the phone could
    quote nothing). Products (Type = Product) are bought on the Shop page, never booked by phone."""
    rules_by = settings.get("voice_services") or {}
    jdb = _jobs_db()
    if not jdb:
        return []
    import booking_db
    out = []
    for x in booking_db.list_services(jdb, online_only=True):
        if x.get("mode") == "request":
            continue
        r = rules_by.get(x["code"], {})
        if r is not None:
            out.append({"code": x["code"], "name": x["name"], "base": float(x.get("unit_price") or 0),
                        "minutes": x.get("minutes", 0), "rule": r})
    return out


def catalog_text(db: str, settings: dict) -> str:
    lines = []
    for s in catalog(db, settings):
        r = s["rule"]
        q = "; ".join(f"{q['id']} ({q['kind']}): {q['ask']}" for q in r.get("questions", []) or [])
        plans = ", ".join(PLAN_WORDS.get(p, p) for p in (r.get("plans") or {"one_time": 0}))
        lines.append(f"- {s['code']}: {s['name']}" + (" — needs a site visit, no phone price" if r.get("site_visit")
                                                      else f" — questions: {q or 'none'}; plans: {plans}"))
    return "\n".join(lines)


def find_service(db: str, settings: dict, code_or_name: str):
    t = (code_or_name or "").strip().lower()
    for s in catalog(db, settings):
        if t in (s["code"].lower(), s["name"].lower()):
            return s
    return None


def parse_answer(q: dict, text) -> object:
    """A spoken or typed answer for one sizing question, or None when it can't be read."""
    if isinstance(text, (int, float)) and q["kind"] == "count":
        return int(text)
    t = str(text if text is not None else "").strip().lower()
    if q["kind"] == "count":
        m = re.search(r"\d+", t)
        if m:
            return int(m.group(0))
        total = 0
        for w in re.findall(r"[a-z]+", t):
            if w in NUM_WORDS:
                total += NUM_WORDS[w]
        return total or None
    if q["kind"] == "yesno":
        if isinstance(text, bool):
            return text
        if re.search(r"\b(yes|yeah|yep|sure|please|include|add)\b", t):
            return True
        if re.search(r"\b(no|nope|skip|without|don'?t)\b", t):
            return False
        return None
    if q["kind"] == "choice":
        for opt in (q.get("options") or {}):
            if opt.lower() in t:
                return opt
        return None
    return None


def price(svc: dict, answers: dict, plan: str = "one_time") -> dict:
    """{"list": per-visit price before the plan, "price": after the plan discount, "plan": plan}."""
    r = svc["rule"]
    total = float(svc["base"])
    for q in r.get("questions", []) or []:
        a = answers.get(q["id"])
        if q["kind"] == "count" and a is not None:
            total += max(0, int(a) - int(q.get("included", 0) or 0)) * float(q.get("each", 0) or 0)
        elif q["kind"] == "yesno" and a:
            total += float(q.get("add", 0) or 0)
        elif q["kind"] == "choice" and a is not None:
            total += float((q.get("options") or {}).get(a, 0) or 0)
    plans = r.get("plans") or {"one_time": 0}
    if plan not in plans:
        plan = "one_time" if "one_time" in plans else next(iter(plans))
    pct = float(plans.get(plan, 0) or 0)
    return {"list": round(total, 2), "price": round(total * (1 - pct / 100), 2), "plan": plan, "pct": pct}


def floor(svc: dict, listed: float) -> float:
    r = svc["rule"]
    md = float(r.get("max_discount_pct", 0) or 0)
    return round(max(float(r.get("floor_price", 0) or 0), listed * (1 - md / 100)), 2)


def missing_question(svc: dict, answers: dict):
    return next((q for q in svc["rule"].get("questions", []) or [] if q["id"] not in answers), None)


def plans_sentence(svc: dict, answers: dict) -> str:
    plans = svc["rule"].get("plans") or {"one_time": 0}
    parts = []
    for p in plans:
        pr = price(svc, answers, p)
        parts.append(f"{PLAN_WORDS.get(p, p)} {money(pr['price'])} a visit")
    return "; ".join(parts)


def usual_service(db: str, contact: dict) -> str:
    """The service name of the caller's most recent job (repeat customers)."""
    jdb = _jobs_db()
    if not jdb or not contact:
        return ""
    try:
        import booking_db
        conn = booking_db.get_connection(jdb)
        try:
            c = booking_db.find_customer(conn, contact.get("phone") or "", contact.get("email") or "")
            if not c:
                return ""
            r = conn.execute("SELECT service_type FROM jobs WHERE customer_id = ? AND COALESCE(service_type, '') != '' "
                             "ORDER BY COALESCE(service_date, '') DESC LIMIT 1", (c["customer_id"],)).fetchone()
            return (r["service_type"] or "") if r else ""
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return ""


# ── the service address (2026-12-03, David: "before booking a service it needs to look at the ZIP code, mileage …
# if someone books a service and they're 100 miles away obviously you can't get to that booking") ────────────────
# Before any time is offered the caller gives the address for the visit (a returning customer is asked to confirm the
# one on file), it's read back, and it goes through the same service-area check as the booking page. Outside the
# area: no times - a call-back ticket marked outside the service area. Inside: the times come nearby-first.

_DIGIT_WORDS = {"zero": "0", "oh": "0", "o": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
                "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_ADDR_FILLER = re.compile(r"^\s*(?:(?:the\s+)?address\s+is|it'?s|it\s+is|at|i'?m\s+at|we'?re\s+at)\s+", re.I)


def parse_address(speech: str, digits: str = "") -> dict:
    """{"street", "zip"} from what the caller said ("123 Main Street Daytona Beach 3 2 1 1 8") and/or typed on the
    keypad (a 5-digit ZIP). Either may come back empty."""
    toks = [_DIGIT_WORDS.get(t.lower().strip(".,"), t) for t in re.split(r"[\s-]+", str(speech or "").strip()) if t]
    merged, in_run = [], False                       # "3 2 1 1 8" / "three two one one eight" -> "32118"
    for t in toks:
        single = len(t) == 1 and t.isdigit()
        if single and in_run:
            merged[-1] += t
        else:
            merged.append(t)
            in_run = single
    text = " ".join(merged)
    text = re.sub(r"\bzip(?:\s*code)?\b", " ", text, flags=re.I)
    zip_code = ""
    hits = list(re.finditer(r"\b(\d{5})(?:-\d{4})?\b", text))
    if hits:
        zip_code = hits[-1].group(1)
        text = text[:hits[-1].start()] + text[hits[-1].end():]
    d = "".join(ch for ch in str(digits or "") if ch.isdigit())
    if len(d) == 5:
        zip_code = d
    street = _ADDR_FILLER.sub("", re.sub(r"\s+", " ", text)).strip(" ,.")
    return {"street": street[:120] if re.search(r"[A-Za-z]", street) else "", "zip": zip_code}


def known_address(contact: dict | None) -> dict | None:
    """The address on file for a returning customer (the Jobs app's customer with this phone), or None."""
    jdb = _jobs_db()
    if not jdb or not contact:
        return None
    try:
        import booking_db
        conn = booking_db.get_connection(jdb)
        try:
            c = booking_db.find_customer(conn, contact.get("phone") or "", contact.get("email") or "")
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return None
    if not c or not str(c.get("street_address") or "").strip():
        return None
    return {"street": str(c.get("street_address") or "").strip(), "city": str(c.get("city") or "").strip(),
            "state": str(c.get("state") or "").strip(), "zip": str(c.get("zip") or "").strip()[:5]}


def address_words(a: dict) -> str:
    """How the assistant reads an address back: the street, the city, and the ZIP digit by digit."""
    z = " ".join(str(a.get("zip") or ""))
    return ", ".join(x for x in (a.get("street"), a.get("city"), f"ZIP {z}" if z else "") if x)


def screen_address(s: dict, a: dict) -> tuple:
    """(in_area, why, place) - the booking page's service-area check, and where the address is on the map (for
    nearby-first times). A spoken street the map can't find is tried again by its ZIP alone, so a mis-heard street
    name doesn't turn away someone who lives inside the area."""
    import booking_db
    jdb = _jobs_db()
    ok, why = booking_db.area_check(jdb, s, a)
    if not ok and "couldn't find that address" in why and a.get("zip"):
        ok, why = booking_db.area_check(jdb, s, {"zip": a["zip"]})
    place = booking_db._geocode(booking_db.address_line(a)) or (
        booking_db._geocode(a["zip"]) if a.get("zip") else None)
    return ok, why, place


# ── open times for a day the caller names ─────────────────────────────────────
# 2026-12-02 (David: "I told it I wanted to book next week Monday … it said I could not view that far, it only found
# 3 open slots today and tomorrow"): offer_times always took the first three windows from today and the AI wasn't
# told the date, so a named day couldn't be searched. Now offer_times takes date (YYYY-MM-DD) and part
# (morning / afternoon); the search starts on that day and runs a week on, within the booking horizon.

def _parse_day(value) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(value or "").strip()[:10])
    except ValueError:
        return None


def _day_words(d: dt.date) -> str:
    return f"{d.strftime('%A')} the {d.day}{'th' if 11 <= d.day % 100 <= 13 else {1: 'st', 2: 'nd', 3: 'rd'}.get(d.day % 10, 'th')}"


def horizon(s: dict) -> int:
    try:
        return max(1, int(s.get("booking_horizon_days") or 21))
    except (TypeError, ValueError):
        return 21


def find_times(s: dict, code: str, edition: str, *, day: dt.date | None = None, part: str = "",
               today: dt.date | None = None, windows_fn=None, place=None, jobs_db: str | None = None) -> dict:
    """{"wins": up to 3 windows, "exact": the asked-for day had one, "too_far": day past the horizon, "last": the
    last bookable date}. Searches from `day` (or today) for a week; part = morning / afternoon narrows it.
    place (lat, lon) of the visit: the days we're already near it come first (2026-12-03) - unless the caller asked
    for a day and it has a time, which then comes first."""
    import booking_flow
    today = today or booking_flow._now().date()
    last = today + dt.timedelta(days=horizon(s))
    out = {"wins": [], "exact": False, "too_far": False, "last": last}
    if day and day > last:
        out["too_far"] = True
        return out
    start = max(day or today, today)
    fn = windows_fn or (lambda f, t: booking_flow.windows(_jobs_db(), s, code, edition, from_date=f, to_date=t))
    try:
        wins = fn(start, min(start + dt.timedelta(days=6), last) if day else None)
    except Exception as e:  # noqa: BLE001
        log.warning("phone quote: windows failed: %s", e)
        wins = []
    part = (part or "").strip().lower()
    if part in ("morning", "am"):
        wins = [w for w in wins if str(w.get("start", "")) < "12:00"]
    elif part in ("afternoon", "pm", "evening"):
        wins = [w for w in wins if str(w.get("start", "")) >= "12:00"]
    out["exact"] = bool(day) and any(w.get("date") == start.isoformat() for w in wins)
    if place:
        wins = booking_flow.nearby_first(jobs_db if jobs_db is not None else _jobs_db(), s, wins, place=place)
    if out["exact"]:
        wins = [w for w in wins if w.get("date") == start.isoformat()] + [w for w in wins if w.get("date") != start.isoformat()]
    out["wins"] = wins[:3]
    return out


def times_text(s: dict, svc: dict, args: dict, edition: str, q: dict, *, today=None, windows_fn=None,
               jobs_db: str | None = None) -> str:
    """What the assistant says for offer_times (and q["offered"] = the window keys offered)."""
    day = _parse_day(args.get("date"))
    part = str(args.get("part") or "")
    place = tuple(q["place"]) if q.get("place") else None
    r = find_times(s, svc["code"], edition, day=day, part=part, today=today, windows_fn=windows_fn, place=place,
                   jobs_db=jobs_db)
    q.pop("offered", None)
    if r["too_far"]:
        return (f"I can only book up to {horizon(s)} days ahead, so the latest day I can offer is "
                f"{_day_words(r['last'])}. Would you like a time before then, or shall I have someone call you "
                "to schedule it?")
    wins = r["wins"]
    when = (f" {part.strip().lower()}" if part.strip() else "")
    if not wins:
        if day:
            return (f"I don't see an open{when} time on {_day_words(day)} or the week after it. Would you like "
                    "another day, or shall I have someone call you to schedule?")
        return ("I don't see an open time I can offer right now; I can have someone call you to schedule. "
                "Would you like that?")
    q["offered"] = [w["key"] for w in wins]
    names = ["first", "second", "third"]
    listed = "; ".join(f"{names[i]}, {w['label']}" for i, w in enumerate(wins))
    if day and not r["exact"]:
        return f"{_day_words(day)} is full{when}. The closest I have are: {listed}. Which works for you?"
    if not day and wins[0].get("nearby"):
        return f"We'll already be working near you then, so I have {listed}. Which works for you?"
    return f"I have {listed}. Which works for you?"


def date_line(s: dict, today: dt.date | None = None) -> str:
    """For the assistant's instructions: today's date and how far ahead it may book."""
    import booking_flow
    today = today or booking_flow._now().date()
    last = today + dt.timedelta(days=horizon(s))
    return (f"TODAY is {today.strftime('%A %d %B %Y')}. Times can be booked up to {horizon(s)} days ahead "
            f"(through {last.strftime('%A %d %B %Y')}). When the caller names a day (\"next Monday\", \"the 14th\"), "
            "work out its date and pass it to offer_times as date YYYY-MM-DD (and part morning or afternoon if they "
            "say so). Never say a day can't be booked or is too far out yourself — offer_times checks and says so.")


# ── the call side ──────────────────────────────────────────────────────────────

def _v():
    import desk_voice
    return desk_voice


def _say_listen(db, call, text, base):
    return _v()._speak_and_listen(db, call, text, base)


def _say_listen_zip(db, call, text, base):
    """Like _say_listen, but a ZIP can be typed: the keypad takes 5 digits (2026-12-03)."""
    v = _v()
    store.add_turn(db, call["call_sid"], "assistant", text)
    return v._doc(v._gather(base, text, digits=5, timeout=7))


def apply(db: str, s: dict, call: dict, r: dict, caller: dict, *, base: str, now: dt.datetime, edition: str,
          business: str = "") -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    q = st.get("quote") or {}
    action, args = r["action"], r["args"]
    if action == "quote":
        svc = find_service(db, s, str(args.get("service") or q.get("service") or ""))
        if not svc:
            return _say_listen(db, call, "I can't price that one over the phone, but I can ask someone to call you "
                                         "back with a quote. Would you like that?", base)
        if svc["rule"].get("site_visit"):
            st["quote"] = {"service": svc["code"], "site_visit": True}
            store.update(db, sid, state=st)
            if not booking_open(s):
                return _say_listen(db, call, f"{svc['name']} needs a quick look before we can price it. I can have "
                                             "someone call you back to arrange that. Would you like that?", base)
            return _say_listen(db, call, f"{svc['name']} needs a quick look before we can price it. Would you like "
                                         "to book a free estimate visit?", base)
        answers = dict(q.get("answers") or {}) if q.get("service") == svc["code"] else {}
        for qq in svc["rule"].get("questions", []) or []:
            if qq["id"] in (args.get("answers") or {}):
                a = parse_answer(qq, args["answers"][qq["id"]])
                if a is not None:
                    answers[qq["id"]] = a
        st["quote"] = {"service": svc["code"], "answers": answers, "plan": str(args.get("plan") or q.get("plan") or ""),
                       "steps": q.get("steps", 0) if q.get("service") == svc["code"] else 0}
        for k in ("address", "place"):              # the checked address stays for the rest of the call
            if q.get(k):
                st["quote"][k] = q[k]
        nxt = missing_question(svc, answers)
        if nxt:
            st["step"] = "quote_ask"
            st["quote"]["asking"] = nxt["id"]
            store.update(db, sid, state=st)
            return _say_listen(db, call, nxt["ask"], base)
        return _speak_price(db, s, call, st, svc, base)
    if action in ("offer_times", "pick_time") and not booking_open(s):
        return _say_listen(db, call, NO_BOOKING_SAY, base)
    if action == "offer_times":
        code = str(args.get("service") or q.get("service") or "")
        svc = find_service(db, s, code)
        if not svc:
            return _say_listen(db, call, "Which service would you like to book?", base)
        if not q.get("address"):                     # 2026-12-03: where the visit is, before any time is offered
            return ask_address(db, s, call, st, svc, args, base)
        text = times_text(s, svc, args, edition, q)
        if q.get("offered"):
            q.setdefault("service", svc["code"])
            st["quote"] = q
            store.update(db, sid, state=st)
        return _say_listen(db, call, text, base)
    if action == "pick_time":
        return _pick(db, s, call, st, str(args.get("choice") or ""), base, now, edition)
    if action == "counter":
        return _counter(db, s, call, st, args.get("amount"), base, edition)
    if action == "agree":
        return _confirm_terms(db, s, call, st, base)
    return _say_listen(db, call, r.get("say") or "How can I help?", base)


ADDRESS_ASK = ("What's the address for the visit? Please say the street and the ZIP code — or say the street and "
               "type the ZIP on your keypad.")


def ask_address(db, s, call, st, svc, args, base) -> str:
    """Before offering times: confirm the address on file (a returning customer), or ask for it."""
    q = st.get("quote") or {}
    q.update(service=svc["code"], times_args=dict(args or {}), addr_tries=0)
    q.pop("addr_partial", None)
    said = parse_address(f"{args.get('street') or ''} {args.get('zip') or ''}") if args else {"street": "", "zip": ""}
    if said["street"] and said["zip"]:                # the caller already said it: just read it back
        q["addr_try"] = {**said, "city": "", "state": ""}
        st.update(step="quote_addr_ok", quote=q)
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, f"Just to check, the visit is at {address_words(q['addr_try'])}. Is that right?",
                           base)
    known = known_address(_v()._caller_contact(db, call))
    if known:
        q["addr_try"] = known
        st.update(step="quote_addr_ok", quote=q)
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, f"Is the visit at {address_words(known)}?", base)
    st.update(step="quote_addr", quote=q)
    store.update(db, call["call_sid"], state=st)
    return _say_listen_zip(db, call, ADDRESS_ASK, base)


def _address_step(db, s, call, st, speech, digits, base, edition) -> str:
    """quote_addr: the caller says the address (and may type the ZIP). Pieces are kept across turns."""
    q = st.get("quote") or {}
    got = parse_address(speech, digits)
    part = q.get("addr_partial") or {"street": "", "zip": ""}
    a = {"street": got["street"] or part["street"], "zip": got["zip"] or part["zip"], "city": "", "state": ""}
    if not a["street"] and not a["zip"]:
        q["addr_tries"] = int(q.get("addr_tries") or 0) + 1
        if q["addr_tries"] >= 3:
            return _outside_or_unclear(db, s, call, st, None, "the assistant couldn't get the address", base, edition)
        st["quote"] = q
        store.update(db, call["call_sid"], state=st)
        return _say_listen_zip(db, call, "Sorry, I didn't catch that. " + ADDRESS_ASK, base)
    q["addr_partial"] = {"street": a["street"], "zip": a["zip"]}
    st["quote"] = q
    store.update(db, call["call_sid"], state=st)
    if not a["zip"]:
        return _say_listen_zip(db, call, "And the ZIP code? You can say it or type it on your keypad.", base)
    if not a["street"]:
        return _say_listen(db, call, "And the street address?", base)
    q["addr_try"] = a
    st.update(step="quote_addr_ok", quote=q)
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, f"That's {address_words(a)}. Is that right?", base)


def _address_ok_step(db, s, call, st, speech, base, now, edition) -> str:
    """quote_addr_ok: yes -> the service-area check, then the times (nearby first); no -> ask again."""
    v = _v()
    q = st.get("quote") or {}
    a = q.get("addr_try") or {}
    if not (speech and v.YES_WORDS.search(speech) and not v.NO_WORDS.search(speech)):
        q.pop("addr_try", None)
        q.pop("addr_partial", None)
        st.update(step="quote_addr", quote=q)
        store.update(db, call["call_sid"], state=st)
        return _say_listen_zip(db, call, "Okay. " + ADDRESS_ASK, base)
    try:
        ok, why, place = screen_address(s, a)
    except Exception as e:  # noqa: BLE001 - a check that can't run never books blind: a person calls back
        log.warning("phone quote: area check failed: %s", e)
        ok, why, place = False, "the service-area check couldn't run", None
    if not ok:
        return _outside_or_unclear(db, s, call, st, a, why, base, edition)
    q.update(address=a, place=list(place) if place else None)
    q.pop("addr_try", None)
    q.pop("addr_partial", None)
    svc = find_service(db, s, q.get("service", ""))
    st.update(step="listen", quote=q)
    store.update(db, call["call_sid"], state=st)
    if not svc:
        return _say_listen(db, call, "Thanks. Which service would you like to book?", base)
    text = times_text(s, svc, q.get("times_args") or {}, edition, q)
    st["quote"] = q
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, "Thanks. " + text, base)


def _outside_or_unclear(db, s, call, st, a, why, base, edition) -> str:
    """No times on the phone: a call-back ticket marked outside the service area (or address not understood)."""
    v = _v()
    svc = find_service(db, s, (st.get("quote") or {}).get("service", ""))
    where = address_words(a) if a else "an address the assistant couldn't understand"
    reason = (f"Wanted to book {svc['name'] if svc else 'a visit'} at {where} - outside the service area ({why}). "
              "No time was offered on the phone." if a else
              f"Wanted to book {svc['name'] if svc else 'a visit'}, but {why}. No time was offered on the phone.")
    t = v.callback_ticket(db, s, call, edition=edition, reason=reason,
                          title_note=" (outside service area)" if a else " (address not understood)")
    store.update(db, call["call_sid"], outcome="callback")
    st.update(step="anything_else", quote=None)
    store.update(db, call["call_sid"], state=st)
    msg = ((f"Thanks. That address looks outside the area we can book by phone, so I've asked someone to call you "
            f"back about it. " if a else "I'm sorry, I couldn't get the address, so I've asked someone to call you back. ")
           + f"Your request number is {v._spell(t['ticket_id'])}. Is there anything else?")
    store.add_turn(db, call["call_sid"], "assistant", msg)
    return v._doc(v._gather(base, msg))


def _speak_price(db, s, call, st, svc, base) -> str:
    q = st["quote"]
    style = s.get("voice_negotiation", "plans_first")
    if style == "firm" or len(svc["rule"].get("plans") or {}) <= 1:
        pr = price(svc, q["answers"], q.get("plan") or "one_time")
        q.update(plan=pr["plan"], price=pr["price"], list=pr["list"])
        text = f"For {svc['name']} that's {money(pr['price'])} a visit."
    else:
        pr = price(svc, q["answers"], q.get("plan") or "one_time")
        q.update(plan=pr["plan"], price=pr["price"], list=pr["list"])
        text = f"For {svc['name']} it's {plans_sentence(svc, q['answers'])}."
    st["step"] = "listen"
    st["quote"] = q
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, text + " Would you like me to find a time?", base)


def handle_step(db: str, s: dict, call: dict, speech: str, digits: str, base: str, now, edition: str) -> str:
    st = call.get("state") or {}
    q = st.get("quote") or {}
    step = st.get("step")
    svc = find_service(db, s, q.get("service", ""))
    if step == "quote_addr":
        return _address_step(db, s, call, st, speech, digits, base, edition)
    if step == "quote_addr_ok":
        return _address_ok_step(db, s, call, st, speech, base, now, edition)
    if step == "quote_ask" and svc:
        qq = next((x for x in svc["rule"].get("questions", []) or [] if x["id"] == q.get("asking")), None)
        a = parse_answer(qq, speech or digits) if qq else None
        if a is None:
            return _say_listen(db, call, f"Sorry, I didn't get that. {qq['ask'] if qq else ''}".strip(), base)
        q.setdefault("answers", {})[qq["id"]] = a
        nxt = missing_question(svc, q["answers"])
        if nxt:
            q["asking"] = nxt["id"]
            st["quote"] = q
            store.update(db, call["call_sid"], state=st)
            return _say_listen(db, call, nxt["ask"], base)
        st["quote"] = q
        return _speak_price(db, s, call, st, svc, base)
    if step == "quote_confirm":
        v = _v()
        if speech and v.YES_WORDS.search(speech) and not v.NO_WORDS.search(speech):
            return _book(db, s, call, st, base, now, edition)
        st["step"] = "listen"
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, "No problem. What would you like to change?", base)
    st["step"] = "listen"
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, "How can I help?", base)


def _pick(db, s, call, st, choice, base, now, edition) -> str:
    q = st.get("quote") or {}
    offered = q.get("offered") or []
    idx = None
    c = choice.strip().lower()
    for i, word in enumerate(("first", "second", "third")):
        if word in c or c == str(i + 1):
            idx = i
    if idx is None:
        idx = next((i for i, k in enumerate(offered) if c and c in k.lower()), None)
    if idx is None or idx >= len(offered):
        return _say_listen(db, call, "Which of those times would you like: the first, second or third?", base)
    import booking_flow
    who = hashlib.sha256((call.get("from_number") or call["call_sid"]).encode()).hexdigest()[:16]
    try:
        hold = booking_flow.hold_for_checkout(_jobs_db(), s, q["service"], offered[idx], who=who, edition=edition, now=now)
    except Exception as e:  # noqa: BLE001
        log.info("phone quote: hold failed: %s", e)
        hold = None
    if not hold:
        return _say_listen(db, call, "Sorry, that time was just taken. Would you like me to find another?", base)
    q["hold"] = hold
    q["time_label"] = booking_flow.label_of(offered[idx])
    st["quote"] = q
    store.update(db, call["call_sid"], state=st)
    return _confirm_terms(db, s, call, st, base)


def _counter(db, s, call, st, amount, base, edition) -> str:
    q = st.get("quote") or {}
    svc = find_service(db, s, q.get("service", ""))
    if not svc or "price" not in q:
        return _say_listen(db, call, "Let me get you a price first. Which service is it?", base)
    try:
        amount = float(str(amount).replace("$", "").replace(",", ""))
    except (TypeError, ValueError):
        return _say_listen(db, call, "What price did you have in mind?", base)
    q.setdefault("counters", []).append(amount)
    style = s.get("voice_negotiation", "plans_first")
    current = float(q["price"])
    if style != "counteroffers":
        q["needs_approval"] = amount < current
        st["quote"] = q
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, f"{money(current)} a visit is our price for that. I can note your offer for the "
                                     "owner to look at and confirm by text. Shall I do that?", base)
    lowest = floor(svc, float(q["price"]))
    steps_allowed = int(s.get("voice_negotiation_steps", 2))
    used = int(q.get("steps", 0))
    if amount >= lowest:
        q.update(price=round(max(amount, lowest), 2), needs_approval=False)
        st["quote"] = q
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, f"I can do {money(q['price'])} a visit. Would you like me to find a time?", base)
    if used < steps_allowed:
        remaining = steps_allowed - used
        step_price = round(current - (current - lowest) / remaining, 2)
        q.update(price=step_price, steps=used + 1)
        best = q["steps"] >= steps_allowed or step_price <= lowest
        st["quote"] = q
        store.update(db, call["call_sid"], state=st)
        return _say_listen(db, call, f"I can come down to {money(step_price)} a visit"
                                     + (", and that's my best price." if best else ".")
                                     + " Does that work?", base)
    q["needs_approval"] = True
    st["quote"] = q
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, f"{money(current)} is my best price on the phone. I can pass your offer of "
                                 f"{money(amount)} to the owner and confirm by text. Shall I do that?", base)


def _confirm_terms(db, s, call, st, base) -> str:
    q = st.get("quote") or {}
    svc = find_service(db, s, q.get("service", ""))
    if not svc:
        return _say_listen(db, call, "Which service would you like?", base)
    if "price" not in q:
        pr = price(svc, q.get("answers") or {}, q.get("plan") or "one_time")
        q.update(price=pr["price"], plan=pr["plan"], list=pr["list"])
    when = f", first visit {q['time_label']}" if q.get("time_label") else ""
    text = (f"So that's {svc['name']}, {PLAN_WORDS.get(q['plan'], q['plan'])}, {money(q['price'])} a visit{when}. "
            "Shall I book that?")
    st.update(step="quote_confirm", quote=q)
    store.update(db, call["call_sid"], state=st)
    return _say_listen(db, call, text, base)


def _book(db, s, call, st, base, now, edition) -> str:
    """Save the agreement: a phone ticket with the terms, the booking as Pending Approval (or a
    Requested job when no time was held), and a text with the terms and the link."""
    v = _v()
    q = st.get("quote") or {}
    if q.get("hold") and not booking_open(s):          # booking turned off during the call: a request, not a booking
        q.pop("hold", None)
        q.pop("time_label", None)
    svc = find_service(db, s, q.get("service", ""))
    c = v._caller_contact(db, call, create=True)
    if not svc or not c:
        t = v.callback_ticket(db, s, call, edition=edition, reason="A phone quote couldn't be saved.")
        return v._goodbye(db, call, f"I've asked someone to call you to finish this. Your request number is "
                                    f"{v._spell(t['ticket_id'])}. Goodbye.", "callback", now)
    plan_words = PLAN_WORDS.get(q.get("plan", "one_time"), q.get("plan", ""))
    terms = (f"{svc['name']}, {plan_words}, {money(q['price'])} per visit"
             + (f", first visit {q['time_label']}" if q.get("time_label") else "")
             + (f" (list {money(q['list'])})" if q.get("list") and q["list"] != q["price"] else ""))
    approval = " — needs the owner's OK on price" if q.get("needs_approval") else ""
    answers = ", ".join(f"{k}: {a}" for k, a in (q.get("answers") or {}).items())
    # 2026-12-02 (David: the booking went to David AND Vicki): routed by the Phone tab's topics - a visit booked goes
    # to Scheduling, a quote with no time to New service or quote (each falls back to the Default person)
    r = v.route_ticket(db, s, edition, "Scheduling" if q.get("hold") else "New service or quote")
    t = desk_db.create_ticket(db, title=f"Phone quote: {svc['name']} ({plan_words})"[:120], kind=rules.EXTERNAL,
                              actor=v._agent_actor(s), edition=edition, source="phone", contact_id=c["contact_id"],
                              assignee=r["assignee"], queue_id=r["queue_id"],
                              description=(f"Service: {svc['name']} ({svc['code']}) — {money(q['price'])}"
                                           + (f", about {svc['minutes']} min" if svc.get("minutes") else "")
                                           + f"\nAgreed on the phone: {terms}{approval}.\nSizing: {answers or '-'}."
                                           f"\nCounteroffers: {q.get('counters') or 'none'}."
                                           "\nBooked by: the phone assistant, on a call.")[:5000])
    tid = t["ticket_id"]
    v.route_note(db, s, edition, tid, r)
    job_note = ""
    try:
        import booking_db
        import booking_flow
        jdb = _jobs_db()
        a = q.get("address") or {}                     # 2026-12-03: the visit's address, given and checked on the call
        where = dict(street=a.get("street") or "", city=a.get("city") or "", state=a.get("state") or "",
                     zip_code=a.get("zip") or "")
        cust_id, _new = booking_db.find_or_create_customer(jdb, name=c.get("name") or "", phone=c.get("phone") or "",
                                                           by="phone assistant", **where)
        notes = f"Phone quote {tid}: {terms}{approval}." + (f" Address: {address_words(a)}." if a else "")
        if q.get("hold"):
            b = booking_flow.create_pending(jdb, s, q["hold"], customer_id=cust_id, customer_name=c.get("name") or "",
                                            service_name=svc["name"], notes=notes, edition=edition, now=now,
                                            made_by="phone assistant", check_backups=False, price=q.get("price"),
                                            **where)
            booking_flow.link_ticket(jdb, b["job_id"], tid)
            job_note = f" Booking {b['job_id']} is waiting for approval."
        else:
            jid = booking_db.create_request_job(jdb, customer_id=cust_id, customer_name=c.get("name") or "",
                                                service=svc["name"], service_code=svc["code"], notes=notes,
                                                path="new", by="phone assistant", **where)
            booking_db.link_request_ticket(jdb, jid, tid)
            job_note = f" Request {jid} is waiting to be scheduled."
    except Exception as e:  # noqa: BLE001
        log.warning("phone quote: booking not saved (%s); the ticket holds the terms", e)
    if job_note:
        desk_db.add_message(db, tid, job_note.strip(), actor=v._agent_actor(s), edition=edition,
                            visibility="internal", channel="voice")
    store.update(db, call["call_sid"], ticket_id=tid, outcome="quote_agreed")
    v._note_transcript(db, s, store.get(db, call["call_sid"]), tid, edition)
    if not v._opted_out(c.get("phone") or ""):
        try:
            import desk_portal
            import desk_alerts
            url = desk_portal.link_url(desk_alerts._call("base_url", default="") or base,
                                       desk_portal.issue_link(db, tid, c["contact_id"]))
            v._sms_later(c["phone"], f"Your quote {tid}: {terms}. Confirmed by text once approved. "
                                     f"Accept or change it here: {url}")
        except Exception as e:  # noqa: BLE001
            log.warning("phone quote: terms text not sent: %s", e)
    st = store.get(db, call["call_sid"])["state"]
    st.update(step="anything_else", quote=None)
    store.update(db, call["call_sid"], state=st)
    msg = (f"You're all set. I've texted you the terms, and we'll confirm by text once it's approved. Your request "
           f"number is {v._spell(tid)}. Is there anything else?")
    store.add_turn(db, call["call_sid"], "assistant", msg)
    return v._doc(v._gather(base, msg))


# ── Try it ─────────────────────────────────────────────────────────────────────

def preview(db: str, s: dict, r: dict, caller: dict) -> tuple:
    """(what the assistant would say, what it would do) for Try it — writes nothing."""
    args = r["args"]
    if r["action"] in ("offer_times", "pick_time") and not booking_open(s):
        return NO_BOOKING_SAY, "no times: 'Book a service' is off in Choices on the page, so offer a call back"
    if r["action"] == "quote":
        svc = find_service(db, s, str(args.get("service") or ""))
        if not svc:
            return "I can't price that one over the phone.", "offer a call back with a quote"
        if svc["rule"].get("site_visit"):
            return (f"{svc['name']} needs a quick look first.",
                    "offer an estimate visit" if booking_open(s) else "offer a call back to arrange a visit")
        answers = {}
        for qq in svc["rule"].get("questions", []) or []:
            if qq["id"] in (args.get("answers") or {}):
                a = parse_answer(qq, args["answers"][qq["id"]])
                if a is not None:
                    answers[qq["id"]] = a
        nxt = missing_question(svc, answers)
        if nxt:
            return nxt["ask"], f"ask the sizing question '{nxt['id']}'"
        return f"For {svc['name']} it's {plans_sentence(svc, answers)}.", "quote from your prices"
    if r["action"] == "offer_times":
        day = _parse_day((r.get("args") or {}).get("date"))
        return ("What's the address for the visit?",
                "ask for the address (or confirm the one on file), check it's inside your service area - outside it, "
                "no times and a call-back ticket - then offer up to three open windows "
                + (f"from {day.isoformat()}" if day else "with the days you're already working nearby first"))
    if r["action"] == "pick_time":
        return "Let me hold that time.", "hold the chosen window"
    if r["action"] == "counter":
        return "Let me check what I can do.", "apply your negotiation limits to the counteroffer"
    return r.get("say") or "", "read back the terms and book as Pending Approval on a yes"
