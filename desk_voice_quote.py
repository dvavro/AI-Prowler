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


def money(v: float) -> str:
    return f"${v:,.0f}" if float(v).is_integer() else f"${v:,.2f}"


# ── catalog and pricing ───────────────────────────────────────────────────────

def catalog(db: str, settings: dict) -> list:
    """Services the phone may quote: online services that have phone rules."""
    rules_by = settings.get("voice_services") or {}
    if not rules_by:
        return []
    jdb = _jobs_db()
    if not jdb:
        return []
    import booking_db
    out = []
    for x in booking_db.list_services(jdb, online_only=True):
        r = rules_by.get(x["code"])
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


# ── the call side ──────────────────────────────────────────────────────────────

def _v():
    import desk_voice
    return desk_voice


def _say_listen(db, call, text, base):
    return _v()._speak_and_listen(db, call, text, base)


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
        nxt = missing_question(svc, answers)
        if nxt:
            st["step"] = "quote_ask"
            st["quote"]["asking"] = nxt["id"]
            store.update(db, sid, state=st)
            return _say_listen(db, call, nxt["ask"], base)
        return _speak_price(db, s, call, st, svc, base)
    if action == "offer_times":
        code = str(args.get("service") or q.get("service") or "")
        svc = find_service(db, s, code)
        if not svc:
            return _say_listen(db, call, "Which service would you like to book?", base)
        import booking_flow
        try:
            wins = booking_flow.windows(_jobs_db(), s, svc["code"], edition)[:3]
        except Exception as e:  # noqa: BLE001
            log.warning("phone quote: windows failed: %s", e)
            wins = []
        if not wins:
            return _say_listen(db, call, "I don't see an open time I can offer right now; I can have someone call "
                                         "you to schedule. Would you like that?", base)
        q.setdefault("service", svc["code"])
        q["offered"] = [w["key"] for w in wins]
        st["quote"] = q
        store.update(db, sid, state=st)
        names = ["first", "second", "third"]
        text = "I have " + "; ".join(f"{names[i]}, {w['label']}" for i, w in enumerate(wins)) + ". Which works for you?"
        return _say_listen(db, call, text, base)
    if action == "pick_time":
        return _pick(db, s, call, st, str(args.get("choice") or ""), base, now, edition)
    if action == "counter":
        return _counter(db, s, call, st, args.get("amount"), base, edition)
    if action == "agree":
        return _confirm_terms(db, s, call, st, base)
    return _say_listen(db, call, r.get("say") or "How can I help?", base)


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
    t = desk_db.create_ticket(db, title=f"Phone quote: {svc['name']} ({plan_words})"[:120], kind=rules.EXTERNAL,
                              actor=v._agent_actor(s), edition=edition, source="phone", contact_id=c["contact_id"],
                              description=(f"Agreed on the phone: {terms}{approval}.\nSizing: {answers or '-'}."
                                           f"\nCounteroffers: {q.get('counters') or 'none'}.")[:5000])
    tid = t["ticket_id"]
    job_note = ""
    try:
        import booking_db
        import booking_flow
        jdb = _jobs_db()
        cust_id, _new = booking_db.find_or_create_customer(jdb, name=c.get("name") or "", phone=c.get("phone") or "",
                                                           by="phone assistant")
        notes = f"Phone quote {tid}: {terms}{approval}."
        if q.get("hold"):
            b = booking_flow.create_pending(jdb, s, q["hold"], customer_id=cust_id, customer_name=c.get("name") or "",
                                            service_name=svc["name"], notes=notes, edition=edition, now=now,
                                            made_by="phone assistant", check_backups=False)
            booking_flow.link_ticket(jdb, b["job_id"], tid)
            job_note = f" Booking {b['job_id']} is waiting for approval."
        else:
            jid = booking_db.create_request_job(jdb, customer_id=cust_id, customer_name=c.get("name") or "",
                                                service=svc["name"], service_code=svc["code"], notes=notes,
                                                path="new", by="phone assistant")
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
            v._sms(c["phone"], f"Your quote {tid}: {terms}. Confirmed by text once approved. "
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
    if r["action"] == "quote":
        svc = find_service(db, s, str(args.get("service") or ""))
        if not svc:
            return "I can't price that one over the phone.", "offer a call back with a quote"
        if svc["rule"].get("site_visit"):
            return f"{svc['name']} needs a quick look first.", "offer an estimate visit"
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
        return "Here are the next open times…", "offer the next three open windows"
    if r["action"] == "pick_time":
        return "Let me hold that time.", "hold the chosen window"
    if r["action"] == "counter":
        return "Let me check what I can do.", "apply your negotiation limits to the counteroffer"
    return r.get("say") or "", "read back the terms and book as Pending Approval on a yes"
