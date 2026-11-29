"""
desk_voice.py — the Service Desk phone assistant (Twilio Voice), 2026-11-27, David.

Spec: "AI-Prowler Voice Service Desk with Twilio — Design Spec" (working folder PDF).
Plain Python: every function takes Twilio's form fields and returns TwiML text, so the whole
call flow is unit tested without a phone. ai_prowler_mcp.py routes the webhooks here:

    POST /voice-webhook          incoming()      a call comes in
    POST /voice-gather           gathered()      one spoken turn (or a key press)
    POST /voice-dial-done        dial_done()     a transfer ended
    POST /voice-status           status()        the call ended (status callback)
    POST /voice-recording-done   (desk_voicemail.done_twiml)
    POST /voice-recording        (desk_voicemail.on_recording)

Rules the code keeps (spec: Safety, privacy and confirmations):
  * The greeting with the recording notice is played BEFORE the first speech capture.
  * "person"/0 always transfers (in the transfer hours) or files a callback ticket.
  * A ticket is filed only after the assistant reads it back and the caller says yes.
  * Status is read only after a 6-digit code texted to the caller's number; only the public
    view (title, state) is read, never internal notes or staff last names.
  * The caller declining recording: nothing they said is kept.
  * No practice mode: when the assistant is on it acts for real. "Try it" (rehearse()) is
    the rehearsal and writes nothing.
  * The AI only proposes; AI-Prowler checks every action and does the writing.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import random
import re
import xml.sax.saxutils as _sx

import desk_db
import desk_rules as rules
import desk_voice_settings as vs
import desk_voice_store as store

log = logging.getLogger("desk_voice")

PERSON_WORDS = re.compile(r"\b(a person|real person|human|agent|representative|operator|talk to (a|an|someone)|^person)\b",
                          re.I)
MESSAGE_WORDS = re.compile(r"\b(leave a message|message|voicemail|call me back|callback|call back)\b", re.I)
DECLINE_WORDS = re.compile(r"\b(don'?t|do not|stop|no)\s+(record|recording|transcrib)", re.I)
YES_WORDS = re.compile(r"\b(yes|yeah|yep|yup|sure|correct|right|ok|okay|please do|go ahead|sounds good)\b", re.I)
NO_WORDS = re.compile(r"\b(no|nope|not right|wrong|change|that's not)\b", re.I)
BYE_WORDS = re.compile(r"\b(no(thing)?( else)?( thanks| thank you)?|that'?s (it|all)|goodbye|bye)\b", re.I)

ACTIONS = ("none", "propose_ticket", "add_note", "status", "transfer", "voicemail", "callback", "end",
           "quote", "offer_times", "pick_time", "counter", "agree")
MAX_SAY = 400
CODE_MINUTES, CODE_TRIES = 10, 5


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="seconds")


# ── TwiML ──────────────────────────────────────────────────────────────────────

def _say(text: str) -> str:
    return f"<Say>{_sx.escape(text)}</Say>"


def _doc(*parts: str) -> str:
    return "<?xml version='1.0' encoding='UTF-8'?><Response>" + "".join(parts) + "</Response>"


def _gather(base: str, prompt: str, *, digits: int = 1, timeout: int = 5) -> str:
    return (f"<Gather input=\"speech dtmf\" numDigits=\"{digits}\" action=\"{base}/voice-gather\" "
            f"method=\"POST\" speechTimeout=\"auto\" timeout=\"{timeout}\" actionOnEmptyResult=\"true\" "
            f"language=\"en-US\">{_say(prompt)}</Gather>")


def _base(base_url: str) -> str:
    return (base_url or "").rstrip("/")


NOTICE = "This call is recorded and transcribed to keep a record of your request and to improve our service."


def greeting(settings: dict, business: str = "") -> str:
    """The greeting, always with the recording notice and the way to a person."""
    import desk_agent_settings as das
    custom = (settings.get("voice_greeting") or "").strip()
    name = (settings.get("agent_name") or "").strip() or "our virtual assistant"
    who = f"{name}, our virtual assistant" if name != "our virtual assistant" else name
    biz = business or "us"
    text = custom or f"Thanks for calling {biz}. You've reached {who}."
    if "record" not in text.lower():
        text += " " + NOTICE
    if "person" not in text.lower():
        text += " To talk to a person instead, say person or press 0."
    if settings.get("voice_voicemail") and "message" not in text.lower():
        text += " To leave a message for a call back, say message or press 1."
    _ = das  # persona label kept in agent settings; the greeting always says "virtual assistant"
    return text


# ── helpers ────────────────────────────────────────────────────────────────────

def _local_hour(now: dt.datetime) -> int:
    return now.astimezone().hour


def _in_transfer_hours(settings: dict, now: dt.datetime) -> bool:
    lo, hi = settings.get("voice_transfer_hours") or [8, 17]
    return lo <= _local_hour(now) < hi


def _open_ticket(db: str, contact_id: str | None):
    if not contact_id:
        return None
    conn = desk_db.get_connection(db)
    try:
        r = conn.execute("SELECT ticket_id, title, state, kind FROM tickets WHERE contact_id = ? AND state != ? "
                         "AND kind IN ('external', 'subcontractor') ORDER BY last_edited_at DESC LIMIT 1",
                         (contact_id, rules.CLOSED)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def _agent_actor(settings: dict) -> dict:
    import desk_agent
    return desk_agent.actor(settings)


def _caller_contact(db: str, call: dict, *, create: bool = False, name: str = ""):
    phone = desk_db._norm_phone(call.get("from_number"))
    if not phone:
        return None
    if call.get("contact_id"):
        c = desk_db.get_contact(db, call["contact_id"])
        if c:
            return c
    c = desk_db.find_contact(db, phone=phone, contact_type="customer")
    if not c and create:
        c = desk_db.upsert_contact(db, name=name, phone=phone, contact_type="customer",
                                   actor={"id": "phone", "role": "customer"})
    if c:
        store.update(db, call["call_sid"], contact_id=c["contact_id"])
    return c


def _sms(to: str, text: str) -> bool:
    import desk_alerts
    return desk_alerts.send_direct("sms", to, "", text)


def _opted_out(phone: str) -> bool:
    try:
        import desk_agent
        return bool(desk_agent._opted_out(phone))
    except Exception:  # noqa: BLE001
        return False


def _who(call: dict, contact) -> str:
    return ((contact or {}).get("name") or "").strip() or call.get("from_number") or "a caller"


def _note_transcript(db: str, settings: dict, call: dict, ticket_id: str, edition: str) -> None:
    st = call.get("state") or {}
    if st.get("noted") or call.get("declined"):
        return
    text = store.transcript_text(db, call["call_sid"])
    if text:
        try:
            desk_db.add_message(db, ticket_id, "📞 Call transcript:\n" + text[:8000], actor=_agent_actor(settings),
                                edition=edition, visibility="internal", channel="voice")
        except Exception as e:  # noqa: BLE001
            log.warning("phone: transcript note not added: %s", e)
    st["noted"] = True
    store.update(db, call["call_sid"], state=st)


def callback_ticket(db: str, settings: dict, call: dict, *, edition: str, reason: str, keep_words: bool = True) -> dict:
    """A ticket asking a person to call back. 2026-11-28 (David): assigned to the Default person
    (personal: the owner) and texted once — not left unassigned for the general alerts, which
    texted twice. An employee's call-back is internal: they're not a customer contact."""
    import desk_voicemail as vm
    st = call.get("state") or {}
    staff = vs.person(st.get("staff", "")) if edition == rules.BUSINESS and st.get("staff") else None
    c = None if staff else _caller_contact(db, call, create=True)
    who = (staff or {}).get("name") or _who(call, c)
    number = call.get("from_number") or "no caller ID"
    desc = f"Phone call from {who} ({number}). {reason}"
    if keep_words and not call.get("declined"):
        tx = store.transcript_text(db, call["call_sid"])
        if tx:
            desc += "\n\nTranscript so far:\n" + tx
    r = vm.route(settings, "", edition)
    t = desk_db.create_ticket(db, title=f"Call back {who}"[:120], kind=rules.EXTERNAL if c else rules.INTERNAL,
                              actor=_agent_actor(settings), edition=edition, description=desc[:5000],
                              source="phone", contact_id=(c or {}).get("contact_id"), assignee=r["assignee"],
                              queue_id=r["queue_id"], sms_fallback=False)
    store.update(db, call["call_sid"], ticket_id=t["ticket_id"])
    label = vm.route_label(r, callback=True)
    try:                                        # the routing check, internal only (2026-11-28)
        desk_db.add_message(db, t["ticket_id"], f"🧭 AI routing: {label}\n(detail: {r['why']})",
                            actor=_agent_actor(settings), edition=edition, visibility="internal", channel="voice")
    except Exception as e:  # noqa: BLE001
        log.warning("phone: routing note not added: %s", e)
    tag = f" [{label}]" if edition == rules.BUSINESS else ""
    try:
        vm.text_people(settings, edition, [r["assignee"]] if r["assignee"] else [],
                       f"Call back {who} ({number}): {reason} Ticket {t['ticket_id']}.{tag}"[:600])
    except Exception as e:  # noqa: BLE001
        log.warning("phone: call-back text not sent: %s", e)
    return t


# ── the AI's turn ─────────────────────────────────────────────────────────────

def _offerings(db: str) -> tuple:
    """(services, products) the business offers online — the Jobs app's list, the same records the
    website shows. Not gated by which web pages are switched on: a caller may ask about anything you
    sell. (2026-11-27, David: "it didn't know about my products".)"""
    try:
        import booking_db
        import desk_voice_quote as vq
        jdb = vq._jobs_db()              # works in the server's process AND the AI-Prowler window (Try it)
        if not jdb:
            log.info("phone: no Jobs database found — the assistant has no product list")
            return [], []
        rows = booking_db.list_services(jdb, online_only=True)
    except Exception as e:  # noqa: BLE001
        log.debug("phone: no service/product list: %s", e)
        return [], []
    services = [{"code": x["code"], "name": x["name"], "description": x.get("description") or "",
                 "price": x.get("price"), "specs": x.get("specs") or "", "minutes": x.get("minutes") or 0}
                for x in rows if x.get("mode") != "request"]
    products = [{"code": x["code"], "name": x["name"], "description": x.get("description") or "",
                 "unit_price": x.get("unit_price"), "specs": x.get("specs") or "", "shipping": x.get("shipping")}
                for x in rows if x.get("mode") == "request"]
    return services, products


_AMOUNT = re.compile(r"\$\s?(\d[\d,]*(?:\.\d{1,2})?)|(\d[\d,]*(?:\.\d{1,2})?)\s?dollars", re.I)


def _amounts(text) -> set:
    out = set()
    for a, b in _AMOUNT.findall(str(text or "")):
        try:
            out.add(round(float((a or b).replace(",", "")), 2))
        except ValueError:
            pass
    return out


def _listed_amounts(db: str) -> set:
    """Every amount you've listed — service prices, product prices, shipping, and a product's price
    with its shipping — the only amounts the assistant may say. (2026-11-28: shipping wasn't in the
    list, so any answer that mentioned it was thrown away as "Let me work out the price for you.")"""
    out = set()
    services, products = _offerings(db)
    for x in services:
        v = x.get("price")
        out |= {round(float(v), 2)} if isinstance(v, (int, float)) and v else _amounts(v)
    for x in products:
        v = x.get("unit_price")
        price = {round(float(v), 2)} if isinstance(v, (int, float)) and v else _amounts(v)
        out |= price
        ship = x.get("shipping")
        if isinstance(ship, (int, float)) and ship:
            out.add(round(float(ship), 2))
            out |= {round(p + float(ship), 2) for p in price}
    return out


_SENTENCE = re.compile(r"(?<=[.!?])\s+")


def _keep_listed_prices(db: str, say: str) -> str:
    """Drop only the sentences that say an amount you haven't listed; keep the rest of the answer.
    If nothing is left, offer to have someone confirm the price — never promise one we won't give."""
    spoken = _amounts(say)
    if not spoken:
        return say
    listed = _listed_amounts(db)
    if spoken <= listed:
        return say
    kept = [s for s in _SENTENCE.split(say) if _amounts(s) <= listed]
    log.info("phone: dropped a sentence with an unlisted amount (%s)", sorted(spoken - listed))
    text = " ".join(kept).strip()
    return text or ("I don't want to guess at that price. I can have someone confirm it and get back to you — "
                    "would you like that?")


def _offerings_text(db: str) -> str:
    services, products = _offerings(db)
    if not (services or products):
        return ""
    import desk_portal
    svc = "\n".join(desk_portal._offering_block(x, "price") for x in services) or "(none listed)"
    prod = "\n".join(desk_portal._offering_block(x, "unit_price") for x in products) or "(none listed)"
    return ("WHAT WE OFFER (answer questions about these from the details below — description, specs, "
            "shipping. You may say a price or a shipping charge exactly as written here; never add, multiply, "
            "estimate or total prices yourself. Answer the question that was asked, and if they say yes to "
            "'details', describe the item they're most likely interested in or ask which one):\n"
            f"Services:\n{svc}\nProducts for sale:\n{prod}")[:6000]


def _context_text(db: str, settings: dict, edition: str, caller: dict, business: str) -> str:
    import desk_agent_settings as das
    parts = []
    info = das.ask_context_text(db, 4000)
    if info:
        parts.append("BUSINESS INFO (answer common questions only from this):\n" + info)
    offer = _offerings_text(db)
    if offer:
        parts.append(offer)
    neg = {"firm": "Quote list prices only; never discount.",
           "plans_first": "Offer the recurring plans first; only the plan discounts, no other discount.",
           "counteroffers": "Plans first; you may accept counteroffers only through the counter action — "
                            "AI-Prowler decides the lowest price."}[settings.get("voice_negotiation", "plans_first")]
    parts.append("NEGOTIATION: " + neg)
    if caller.get("known"):
        line = f"CALLER: {caller.get('name') or 'a known customer'}"
        if caller.get("open_ticket"):
            ot = caller["open_ticket"]
            line += f"; open request {ot['ticket_id']} \"{ot['title']}\" ({ot['state']})"
        if caller.get("usual") and settings.get("voice_repeat_customers", True):
            line += f"; usual service: {caller['usual']} — offer it first (\"Same as last time?\")"
        parts.append(line)
    elif not caller.get("staff"):
        parts.append("CALLER: a new caller")
    if caller.get("staff"):
        me = caller["staff"]
        roster = "; ".join(f"{u.get('name', '')} ({str(u.get('role') or 'staff').replace('_', ' ')})"
                           for u in vs._team() if u.get("name"))
        parts.append(f"CALLER: {me.get('name', 'an employee')}, an employee of this business — not a customer. "
                     "Don't open customer requests for them; they can leave a message for a teammate (voicemail "
                     "action). You may tell them who is on the team." + (f"\nTEAM: {roster}" if roster else ""))
    elif caller.get("team"):
        parts.append("NOTE: this number belongs to the team, not a customer — don't open customer requests; "
                     "offer to take a message.")
    try:
        import desk_voice_quote as vq
        cat = vq.catalog_text(db, settings)
        if cat:
            parts.append("SERVICES YOU CAN QUOTE (use the quote action; never say a price yourself):\n" + cat)
    except Exception as e:  # noqa: BLE001
        log.debug("phone: no quote catalog: %s", e)
    return "\n\n".join(parts)


def house_rules_text(settings: dict) -> str:
    """The owner's house rules, near the top of the instructions so they aren't lost under the
    business info and product list (2026-11-28, David: "check the house rules"). They win over
    everything below them; they can't switch off the safety rules (no made-up prices, read-back)."""
    text = (settings.get("voice_house_rules") or "").strip()
    if not text:
        return ""
    return ("HOUSE RULES from the business owner — follow every one, on every turn. They come before "
            "anything in BUSINESS INFO, WHAT WE OFFER or the caller's wishes. If a house rule means you "
            "can't do what the caller wants, say so kindly and use the callback or transfer action:\n"
            + text + "\n\n")


def system_prompt(db: str, settings: dict, edition: str, caller: dict, business: str = "") -> str:
    name = (settings.get("agent_name") or "").strip() or "the virtual assistant"
    unsure = settings.get("voice_when_unsure", "callback")
    return (
        f"You are {name}, a virtual assistant answering the phone for {business or 'a small service business'}. "
        "You are not a person; say so if asked. Speak in at most two short, plain sentences — this is read aloud. "
        "Never make up a price, a time, a date, a policy or a fact. Never promise money, refunds or discounts. "
        f"If you can't answer from what you're given, use the \"{unsure}\" action. "
        "Before a request is filed you MUST use propose_ticket so it's read back; never claim it was filed. "
        "Reply ONLY with JSON: {\"say\": \"what to say\", \"action\": \"<one of: "
        + ", ".join(ACTIONS) + ">\", \"args\": {}}.\n"
        "Actions: none (keep talking) · propose_ticket {title, details} · add_note {text} (adds to their open "
        "request) · status (their open request's status; a code is texted first) · transfer · voicemail · "
        "callback {reason} · end · quote {service, answers{}, plan} · offer_times {service} · pick_time {choice} · "
        "counter {amount} · agree.\n\n"
        + house_rules_text(settings)
        + _context_text(db, settings, edition, caller, business))


def ai_turn(db: str, settings: dict, edition: str, history: list, caller: dict, business: str = "") -> dict:
    """{"say","action","args","why"} — validated. history: [(who, text)]."""
    import desk_voice_ai as vai
    convo = "\n".join(f"{'Caller' if w == 'caller' else 'You'}: {t}" for w, t in history[-24:])
    reply, why = vai.ask_json(db, settings, edition, system_prompt(db, settings, edition, caller, business),
                              "Conversation so far:\n" + convo + "\n\nYour JSON reply:", what="phone")
    if not reply:
        fallback = "voicemail" if settings.get("voice_voicemail") else settings.get("voice_when_unsure", "callback")
        return {"say": "I'm sorry, I can't help with that right now.", "action": fallback, "args": {}, "why": why}
    action = str(reply.get("action") or "none").strip()
    if action not in ACTIONS:
        action = "none"
    say = re.sub(r"\s+", " ", str(reply.get("say") or "")).strip()[:MAX_SAY]
    args = reply.get("args") if isinstance(reply.get("args"), dict) else {}
    if action == "none":
        say = _keep_listed_prices(db, say)                         # prices only come from AI-Prowler
    return {"say": say, "action": action, "args": args, "why": ""}


def caller_info(db: str, call: dict, team_phones=()) -> dict:
    phone = desk_db._norm_phone(call.get("from_number"))
    team = bool(phone) and phone in {desk_db._norm_phone(p) for p in team_phones if p}
    c = desk_db.find_contact(db, phone=phone, contact_type="customer") if phone and not team else None
    out = {"known": bool(c), "name": (c or {}).get("name", ""), "team": team,
           "open_ticket": _open_ticket(db, (c or {}).get("contact_id")), "usual": ""}
    sid_staff = (call.get("state") or {}).get("staff")
    if sid_staff:                                   # an employee who said "no" to the internal ticket
        out.update(staff=vs.person(sid_staff) or {"id": sid_staff}, team=True, known=False, open_ticket=None)
        return out
    if c:
        try:
            import desk_voice_quote as vq
            out["usual"] = vq.usual_service(db, c)
        except Exception:  # noqa: BLE001
            pass
    return out


# ── call flow ──────────────────────────────────────────────────────────────────

def incoming(db: str, params: dict, *, edition: str, base_url: str = "", business: str = "",
             team_phones=(), now: dt.datetime | None = None) -> str:
    now = now or _now()
    s = desk_db.get_settings(db)
    base = _base(base_url)
    sid = params.get("CallSid") or f"local-{int(now.timestamp())}"
    frm = params.get("From", "")
    try:
        store.purge_old(db, int(s.get("voice_transcript_days") or 0), now=now)
    except Exception:  # noqa: BLE001
        pass
    mode = s.get("voice_mode", "off")
    if mode == "off":
        store.start(db, sid, from_number=frm, to_number=params.get("To", ""), now=_iso(now))
        store.finish(db, sid, "off", now=_iso(now))
        return _doc(_say("Sorry, this line isn't taking calls right now. Please text us instead."), "<Hangup/>")
    per_hour = int(s.get("voice_calls_per_hour") or 0)
    if per_hour and frm and store.calls_from(db, frm, _iso(now - dt.timedelta(hours=1))) >= per_hour:
        store.start(db, sid, from_number=frm, now=_iso(now))
        store.finish(db, sid, "rate_limited", now=_iso(now))
        return _doc(_say("Sorry, we can't take more calls from this number right now. Please try again later."),
                    "<Hangup/>")
    store.start(db, sid, from_number=frm, to_number=params.get("To", ""), now=_iso(now))
    store.update(db, sid, state={"step": "listen", "misses": 0, "nos": 0, "team_phones": list(team_phones or [])})
    staff = _staff_for(frm, edition)
    if staff:                                   # an employee: greet by name, offer an internal ticket
        store.update(db, sid, state={"step": "staff_offer", "misses": 0, "nos": 0, "staff": staff["id"],
                                     "team_phones": list(team_phones or [])})
        hello = staff_greeting(staff)
        store.add_turn(db, sid, "assistant", hello)
        return _doc(_gather(base, hello))
    hello = greeting(s, business)
    if mode == "messages":
        import desk_voicemail as vm
        store.add_turn(db, sid, "assistant", hello)
        record = vm.record_twiml(s, base).split("<Response>", 1)[1]        # its verbs and </Response>
        return "<?xml version='1.0' encoding='UTF-8'?><Response>" + _say(hello) + record
    store.add_turn(db, sid, "assistant", hello)
    if s.get("voice_relay"):
        try:
            import desk_voice_relay as relay
            return relay.connect_twiml(s, base, hello)
        except Exception as e:  # noqa: BLE001 — fall back to Gather
            log.warning("phone: ConversationRelay not used (%s); using Gather", e)
    return _doc(_say(hello), _gather(base, "How can I help you today?"))


# ── an employee calling: an internal ticket for another employee (2026-11-27, David) ──
# Greets them by name, asks if they want to file an internal ticket for another employee; on yes,
# asks who, confirms, then records their message. The voicemail becomes an INTERNAL ticket
# assigned to that employee, who gets a text (desk_voicemail.process, state "internal_to").
# Server edition only (a personal install has no team). The recording notice still plays first.

def _staff_for(phone: str, edition: str) -> dict | None:
    if edition != rules.BUSINESS:
        return None
    p = desk_db._norm_phone(phone or "")
    if not p:
        return None
    return next((u for u in vs._team() if desk_db._norm_phone(u.get("phone") or "") == p), None)


def _first(name: str) -> str:
    return (name or "").split()[0] if (name or "").strip() else "there"


def match_people(speech: str, team: list, caller_id: str = "") -> list:
    """Team members named in what was said: the full name, else the first or last name as a word.
    "me" / "myself" means the caller."""
    text = " " + re.sub(r"[^a-z ]", " ", (speech or "").lower()) + " "
    if caller_id and re.search(r"\b(me|myself)\b", text):
        return [u for u in team if u.get("id") == caller_id]
    full = [u for u in team if u.get("name") and f" {u['name'].lower()} " in text]
    if full:
        return full
    return [u for u in team if any(f" {w} " in text for w in (u.get("name") or "").lower().split() if len(w) > 1)]


def staff_greeting(staff: dict) -> str:
    return (f"Hi {_first(staff.get('name', ''))}. {NOTICE} Would you like to file an internal ticket for "
            "another employee? Say yes or no.")


def staff_decide(st: dict, speech: str, digits: str, team: list, mode: str) -> dict:
    """One turn of an employee's call — pure: no database, no texts (real calls in _staff_step,
    rehearsals in 📞 Phone → 🧪 Try it — employee use the same decisions).
    Changes `st` (step, misses, internal_to). Returns {"say", "do"}: do is ask (keep listening),
    transfer, voicemail (an ordinary message), record (the internal ticket's message) or listen
    (carry on as a normal call)."""
    step = st.get("step")
    me_id = st.get("staff", "")
    if digits == "0" or (speech and PERSON_WORDS.search(speech)):
        return {"say": "Connecting you to a person now.", "do": "transfer"}
    if step == "staff_offer":
        yes = digits == "1" or (speech and YES_WORDS.search(speech) and not NO_WORDS.search(speech))
        no = digits == "2" or (speech and NO_WORDS.search(speech))
        if yes:
            st["step"] = "staff_who"
            return {"say": "Who is the ticket for? Say their name.", "do": "ask"}
        if no or int(st.get("misses", 0)) >= 1:
            st["misses"] = 0
            if mode == "messages":
                st["step"] = "voicemail"
                return {"say": "Okay, please leave your message.", "do": "voicemail"}
            st["step"] = "listen"
            return {"say": "Okay. How can I help you today?", "do": "listen"}
        st["misses"] = int(st.get("misses", 0)) + 1
        return {"say": "Would you like to file an internal ticket for another employee? Say yes or no.", "do": "ask"}
    if step == "staff_who":
        found = match_people(speech, team, me_id)
        if len(found) == 1:
            st["internal_to"], st["misses"], st["step"] = found[0]["id"], 0, "staff_confirm"
            return {"say": f"A ticket for {found[0]['name']}. Is that right?", "do": "ask"}
        st["misses"] = int(st.get("misses", 0)) + 1
        if len(found) > 1:
            names = ", ".join(u["name"] for u in found[:4])
            return {"say": f"I found more than one: {names}. Please say the full name.", "do": "ask"}
        if st["misses"] >= 3:
            st["internal_to"], st["step"] = "", "voicemail"
            return {"say": "I couldn't find that person, so I'll pass your message on.", "do": "voicemail"}
        return {"say": "Sorry, I didn't catch who it's for. Please say their first and last name.", "do": "ask"}
    # staff_confirm
    who = next((u for u in team if u.get("id") == st.get("internal_to")), {})
    if digits == "1" or (speech and YES_WORDS.search(speech) and not NO_WORDS.search(speech)):
        st["step"] = "voicemail"
        extra = "" if (who.get("phone") or "").strip() else (
            f" {_first(who.get('name', ''))} has no mobile number on file, so they'll see it in the app.")
        import desk_voicemail as vm
        return {"say": f"Okay, your message is for {_first(who.get('name', ''))}.{extra} {vm.BEEP_STEPS}",
                "do": "record"}
    st.pop("internal_to", None)
    st["step"] = "staff_who"
    return {"say": "Okay. Who is the ticket for?", "do": "ask"}


def _staff_step(db: str, s: dict, call: dict, speech: str, digits: str, base: str, now, edition: str) -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    d = staff_decide(st, speech, digits, vs._team(), s.get("voice_mode", "assistant"))
    if d["do"] == "transfer":
        return _transfer(db, s, call, base, now, edition)
    store.update(db, sid, state=st)
    store.add_turn(db, sid, "assistant", d["say"])
    if d["do"] == "voicemail":
        call["state"] = st
        return _voicemail(db, s, call, base)
    if d["do"] == "record":
        import desk_voicemail as vm
        store.update(db, sid, kind="call")
        return vm.record_twiml(s, base, prompt=d["say"])
    return _doc(_gather(base, d["say"]))


def rehearse_staff(st: dict, text: str, team: list, mode: str = "assistant") -> dict:
    """One turn of 🧪 Try it — employee. Writes nothing and spends no AI credit (the employee
    flow is fixed steps). st: the screen's state — {"step", "staff", ...}; start with step
    "staff_offer". Returns {"say", "would", "do"}; on do == "listen" the screen carries on as
    a customer-style conversation (rehearse)."""
    if st.get("step") == "voicemail":                  # the message itself
        to = next((u for u in team if u.get("id") == st.get("internal_to")), None)
        me = next((u for u in team if u.get("id") == st.get("staff")), {})
        st["step"] = "done"
        if to:
            texted = "and text them" if (to.get("phone") or "").strip() else "(no mobile — they'd see it in the app)"
            would = (f"file an INTERNAL ticket \"Internal from {me.get('name', 'you')}: …\" with this message, "
                     f"assigned to {to['name']}, {texted}")
            return {"say": "Got it. I've filed the ticket and sent it to them. Goodbye.", "would": would, "do": "end"}
        return {"say": "Thank you. We got your message and someone will call you back. Goodbye.",
                "would": "file the message as a voicemail, routed by topic like any other", "do": "end"}
    d = staff_decide(st, text, text.strip() if text.strip().isdigit() else "", team, mode)
    if d["do"] == "transfer":
        st["step"] = "done"
    would = {"transfer": "transfer the call to the 'Talk to a person' number",
             "voicemail": "record a message (type it next)",
             "record": "record the message for the ticket (type it next)",
             "listen": "carry on as a normal call with the AI assistant"}.get(d["do"], "")
    return {"say": d["say"], "would": would, "do": d["do"]}


def _team_phones(call: dict) -> list:
    return (call.get("state") or {}).get("team_phones") or []


def _transfer(db: str, s: dict, call: dict, base: str, now: dt.datetime, edition: str) -> str:
    number = (s.get("voice_transfer_number") or "").strip()
    if number and _in_transfer_hours(s, now):
        store.add_turn(db, call["call_sid"], "assistant", "Connecting you to a person now.")
        st = call.get("state") or {}
        st["step"] = "transferring"
        store.update(db, call["call_sid"], state=st)
        return _doc(_say("Connecting you to a person now."),
                    f"<Dial timeout=\"20\" action=\"{base}/voice-dial-done\">{_sx.escape(number)}</Dial>")
    t = callback_ticket(db, s, call, edition=edition, reason="They asked for a person outside transfer hours.")
    store.finish(db, call["call_sid"], "callback", now=_iso(now))
    msg = f"Nobody can take the call right now, so I've asked someone to call you back. Your request number is {_spell(t['ticket_id'])}."
    store.add_turn(db, call["call_sid"], "assistant", msg)
    return _doc(_say(msg + " Goodbye."), "<Hangup/>")


def _spell(ticket_id: str) -> str:
    return " ".join(ticket_id.replace("T-", "T "))


def _voicemail(db: str, s: dict, call: dict, base: str) -> str:
    import desk_voicemail as vm
    st = call.get("state") or {}
    st["step"] = "voicemail"
    store.update(db, call["call_sid"], state=st, kind="call")
    return vm.record_twiml(s, base)


def _goodbye(db: str, call: dict, text: str, outcome: str, now) -> str:
    store.add_turn(db, call["call_sid"], "assistant", text)
    store.finish(db, call["call_sid"], outcome, now=_iso(now))
    return _doc(_say(text), "<Hangup/>")


def _code_hash(code: str, sid: str) -> str:
    return hashlib.sha256(f"{sid}:{code}".encode()).hexdigest()


def gathered(db: str, params: dict, *, edition: str, base_url: str = "", business: str = "",
             now: dt.datetime | None = None) -> str:
    now = now or _now()
    s = desk_db.get_settings(db)
    base = _base(base_url)
    sid = params.get("CallSid", "")
    call = store.get(db, sid) or store.start(db, sid, from_number=params.get("From", ""), now=_iso(now))
    st = call.get("state") or {}
    speech = (params.get("SpeechResult") or "").strip()
    digits = (params.get("Digits") or "").strip()
    conf = params.get("Confidence")
    try:
        conf = float(conf) if conf not in (None, "") else None
    except ValueError:
        conf = None

    # too long: wrap up politely
    try:
        started = dt.datetime.fromisoformat(call["started_at"])
        if (now - started).total_seconds() > int(s.get("voice_max_call_minutes", 10)) * 60:
            t = callback_ticket(db, s, call, edition=edition, reason="The call reached the time limit.")
            return _goodbye(db, call, f"We're out of time on this call, so I've asked someone to call you back "
                                      f"about request {_spell(t['ticket_id'])}. Goodbye.", "callback", now)
    except (KeyError, ValueError):
        pass

    # declining recording: keep nothing they said
    if speech and DECLINE_WORDS.search(speech):
        store.forget_turns(db, sid)
        store.update(db, sid, declined=1)
        call = store.get(db, sid)
        number = (s.get("voice_transfer_number") or "").strip()
        if number and _in_transfer_hours(s, now):
            store.update(db, sid, state={**st, "step": "transferring"})
            return _doc(_say("Of course. I've stopped, and I'll connect you to a person."),
                        f"<Dial timeout=\"20\" action=\"{base}/voice-dial-done\">{_sx.escape(number)}</Dial>")
        callback_ticket(db, s, call, edition=edition, reason="The caller declined recording.", keep_words=False)
        store.finish(db, sid, "declined", now=_iso(now))
        return _doc(_say("Of course. I've stopped, and someone will call you back. Goodbye."), "<Hangup/>")

    if speech:
        store.add_turn(db, sid, "caller", speech, conf, now=_iso(now))
    elif digits:
        store.add_turn(db, sid, "caller", f"(pressed {digits})", None, now=_iso(now))

    step = st.get("step", "listen")
    if step in ("staff_offer", "staff_who", "staff_confirm"):
        return _staff_step(db, s, call, speech, digits, base, now, edition)
    # the always-available ways out
    if step in ("listen", "readback", "offer_link") and (digits == "0" or (speech and PERSON_WORDS.search(speech))):
        return _transfer(db, s, call, base, now, edition)
    if step in ("listen", "readback") and s.get("voice_voicemail") and (
            digits == "1" or (speech and MESSAGE_WORDS.search(speech) and not YES_WORDS.fullmatch(speech or ""))):
        return _voicemail(db, s, call, base)

    if step == "verify":
        return _verify_step(db, s, call, speech, digits, base, now, edition)
    if step == "readback":
        return _readback_step(db, s, call, speech, digits, base, now, edition)
    if step == "offer_link":
        return _offer_link_step(db, s, call, speech, base, now)
    if step == "anything_else":
        if not speech or BYE_WORDS.fullmatch(speech.strip(" .!")) or NO_WORDS.fullmatch(speech.strip(" .!")):
            return _goodbye(db, call, "Thanks for calling. Goodbye.", "", now)
        st["step"] = "listen"
        store.update(db, sid, state=st)
    if step.startswith("quote_"):
        import desk_voice_quote as vq
        return vq.handle_step(db, s, call, speech, digits, base, now, edition)

    # nothing heard
    if not speech and not digits:
        st["misses"] = int(st.get("misses", 0)) + 1
        store.update(db, sid, state=st)
        if st["misses"] >= 2:
            t = callback_ticket(db, s, call, edition=edition, reason="We couldn't hear the caller.")
            return _goodbye(db, call, f"I'm having trouble hearing you, so I've asked someone to call you back. "
                                      f"Your request number is {_spell(t['ticket_id'])}. Goodbye.", "callback", now)
        return _doc(_gather(base, "Sorry, I didn't catch that. How can I help you?"))

    # the AI's turn
    caller = caller_info(db, call, _team_phones(call))
    history = [(t["who"], t["text"]) for t in store.turns(db, sid)]
    r = ai_turn(db, s, edition, history, caller, business)
    return apply_action(db, s, call, r, caller, base=base, now=now, edition=edition, business=business)


def apply_action(db: str, s: dict, call: dict, r: dict, caller: dict, *, base: str, now: dt.datetime,
                 edition: str, business: str = "") -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    say, action, args = r["say"], r["action"], r["args"]
    if action == "transfer":
        if say:
            store.add_turn(db, sid, "assistant", say)
        return _transfer(db, s, call, base, now, edition)
    if action == "voicemail":
        if s.get("voice_voicemail"):
            if say:
                store.add_turn(db, sid, "assistant", say)
            return _voicemail(db, s, call, base)
        action = "callback"
    if action == "callback":
        t = callback_ticket(db, s, call, edition=edition, reason=str(args.get("reason") or "The assistant couldn't help."))
        return _goodbye(db, call, (say + " " if say else "") + f"I've asked someone to call you back. Your request "
                                  f"number is {_spell(t['ticket_id'])}. Goodbye.", "callback", now)
    if action == "end":
        return _goodbye(db, call, say or "Thanks for calling. Goodbye.", "", now)
    if action == "propose_ticket":
        if caller.get("team"):
            msg = "This number belongs to our team, so I can't open a customer request from it."
            if s.get("voice_voicemail"):
                store.add_turn(db, sid, "assistant", msg)
                return _voicemail(db, s, call, base)
            return _goodbye(db, call, msg + " Goodbye.", "", now)
        details = re.sub(r"\s+", " ", str(args.get("details") or args.get("title") or "")).strip()[:600]
        title = re.sub(r"\s+", " ", str(args.get("title") or details[:80])).strip()[:120]
        if not details:
            return _speak_and_listen(db, call, say or "Could you tell me a little more about what you need?", base)
        st.update(step="readback", pending={"title": title, "details": details}, nos=st.get("nos", 0))
        store.update(db, sid, state=st)
        text = f"Here's what I have: {details}. Shall I send that in? Please say yes or no."
        store.add_turn(db, sid, "assistant", text)
        return _doc(_gather(base, text))
    if action == "add_note":
        ot = caller.get("open_ticket")
        text = re.sub(r"\s+", " ", str(args.get("text") or "")).strip()[:2000]
        if ot and text:
            c = _caller_contact(db, call)
            import desk_portal
            desk_db.add_message(db, ot["ticket_id"], text, actor=desk_portal.actor_for(c), edition=edition,
                                visibility="public", channel="voice")
            store.update(db, sid, ticket_id=ot["ticket_id"], outcome="added_to_ticket")
            msg = f"I've added that to your request {_spell(ot['ticket_id'])}. Is there anything else?"
            st["step"] = "anything_else"
            store.update(db, sid, state=st)
            store.add_turn(db, sid, "assistant", msg)
            return _doc(_gather(base, msg))
        return _speak_and_listen(db, call, say or "What would you like me to do?", base)
    if action == "status":
        return _start_verify(db, s, call, caller, base, now)
    if action in ("quote", "offer_times", "pick_time", "counter", "agree"):
        import desk_voice_quote as vq
        return vq.apply(db, s, call, r, caller, base=base, now=now, edition=edition, business=business)
    return _speak_and_listen(db, call, say or "How can I help?", base)


def _speak_and_listen(db: str, call: dict, text: str, base: str) -> str:
    store.add_turn(db, call["call_sid"], "assistant", text)
    return _doc(_gather(base, text))


def _readback_step(db, s, call, speech, digits, base, now, edition) -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    pending = st.get("pending") or {}
    if speech and YES_WORDS.search(speech) and not NO_WORDS.search(speech):
        c = _caller_contact(db, call, create=True)
        if not c:
            t = callback_ticket(db, s, call, edition=edition, reason="No caller ID, so no customer record.")
            return _goodbye(db, call, f"I've asked someone to call you back. Your request number is "
                                      f"{_spell(t['ticket_id'])}. Goodbye.", "callback", now)
        tx = store.transcript_text(db, sid)
        t = desk_db.create_ticket(db, title=pending.get("title") or "Phone request", kind=rules.EXTERNAL,
                                  actor=_agent_actor(s), edition=edition,
                                  description=(pending.get("details", "") + ("\n\nFrom a phone call." if tx else ""))[:5000],
                                  source="phone", contact_id=c["contact_id"], customer_id=c.get("linked_customer_id"))
        store.update(db, sid, ticket_id=t["ticket_id"], outcome="ticket_filed")
        call = store.get(db, sid)
        _note_transcript(db, s, call, t["ticket_id"], edition)
        st = store.get(db, sid)["state"]
        st.update(step="offer_link", pending=None, filed=t["ticket_id"])
        store.update(db, sid, state=st)
        if _opted_out(c.get("phone") or ""):
            st["step"] = "anything_else"
            store.update(db, sid, state=st)
            msg = f"Done. Your request number is {_spell(t['ticket_id'])}. Is there anything else?"
        else:
            msg = (f"Done. Your request number is {_spell(t['ticket_id'])}. Would you like a text with a link "
                   "to track it?")
        store.add_turn(db, sid, "assistant", msg)
        return _doc(_gather(base, msg))
    st["nos"] = int(st.get("nos", 0)) + 1
    if st["nos"] >= 2:
        store.update(db, sid, state=st)
        t = callback_ticket(db, s, call, edition=edition, reason="The read-back wasn't right twice.")
        return _goodbye(db, call, f"No problem. I've asked someone to call you back to get it right. Your request "
                                  f"number is {_spell(t['ticket_id'])}. Goodbye.", "callback", now)
    st["step"] = "listen"
    store.update(db, sid, state=st)
    return _speak_and_listen(db, call, "Okay, what should I change?", base)


def _offer_link_step(db, s, call, speech, base, now) -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    tid = st.get("filed")
    if speech and YES_WORDS.search(speech) and tid:
        c = _caller_contact(db, call)
        try:
            import desk_portal
            import desk_alerts
            url = desk_portal.link_url((desk_alerts._call("base_url", default="") or base),
                                       desk_portal.issue_link(db, tid, c["contact_id"]))
            _sms(c["phone"], f"Your request {tid}: track it or add photos here: {url}")
            msg = "I've sent the link. Is there anything else?"
        except Exception as e:  # noqa: BLE001
            log.warning("phone: status link not sent: %s", e)
            msg = "I couldn't send the text, but your request is in. Is there anything else?"
    else:
        msg = "Okay. Is there anything else?"
    st["step"] = "anything_else"
    store.update(db, sid, state=st)
    store.add_turn(db, sid, "assistant", msg)
    return _doc(_gather(base, msg))


def _start_verify(db, s, call, caller, base, now) -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    ot = caller.get("open_ticket")
    c = _caller_contact(db, call)
    if not ot or not c or not c.get("phone"):
        return _speak_and_listen(db, call, "I don't see an open request for this number. How else can I help?", base)
    if st.get("verified"):
        return _read_status(db, call, ot, base)
    code = f"{random.SystemRandom().randint(0, 999999):06d}"
    st.update(step="verify", code=_code_hash(code, sid), code_until=_iso(now + dt.timedelta(minutes=CODE_MINUTES)),
              tries=0)
    store.update(db, sid, state=st)
    _sms(c["phone"], f"Your code to hear your request status is {code}. It works for {CODE_MINUTES} minutes.")
    msg = "I've texted you a 6-digit code. Please say it or enter it on your keypad."
    store.add_turn(db, sid, "assistant", msg)
    return _doc(_gather(base, msg, digits=6, timeout=10))


def _verify_step(db, s, call, speech, digits, base, now, edition) -> str:
    sid, st = call["call_sid"], call.get("state") or {}
    typed = re.sub(r"\D", "", digits or speech or "")
    st["tries"] = int(st.get("tries", 0)) + 1
    expired = _iso(now) > (st.get("code_until") or "")
    if typed and not expired and _code_hash(typed, sid) == st.get("code"):
        st.update(step="listen", verified=True, code=None)
        store.update(db, sid, state=st)
        ot = caller_info(db, store.get(db, sid), _team_phones(call)).get("open_ticket")
        return _read_status(db, store.get(db, sid), ot, base)
    if expired or st["tries"] >= CODE_TRIES:
        st.update(step="listen", code=None)
        store.update(db, sid, state=st)
        return _speak_and_listen(db, call, "That code didn't work, so I can't read the status. How else can I help?", base)
    store.update(db, sid, state=st)
    msg = "That code didn't match. Please try again."
    store.add_turn(db, sid, "assistant", msg)
    return _doc(_gather(base, msg, digits=6, timeout=10))


def _read_status(db, call, ot, base) -> str:
    if not ot:
        return _speak_and_listen(db, call, "I don't see an open request for this number. How else can I help?", base)
    state_words = {rules.OPEN: "received and waiting to be assigned", rules.ASSIGNED: "assigned to our team",
                   rules.IN_PROGRESS: "in progress", rules.ON_HOLD: "on hold for now", rules.FIXED: "done"}
    msg = (f"Your request {_spell(ot['ticket_id'])}, {ot['title']}, is "
           f"{state_words.get(ot['state'], ot['state'].lower())}. Is there anything else?")
    st = call.get("state") or {}
    st["step"] = "anything_else"
    store.update(db, call["call_sid"], state=st, outcome="status_given", ticket_id=ot["ticket_id"])
    store.add_turn(db, call["call_sid"], "assistant", msg)
    return _doc(_gather(base, msg))


def dial_done(db: str, params: dict, *, edition: str, base_url: str = "", now: dt.datetime | None = None) -> str:
    now = now or _now()
    s = desk_db.get_settings(db)
    call = store.get(db, params.get("CallSid", ""))
    if not call:
        return _doc("<Hangup/>")
    if (params.get("DialCallStatus") or "") == "completed":
        store.finish(db, call["call_sid"], "transferred", now=_iso(now))
        return _doc("<Hangup/>")
    if s.get("voice_voicemail"):
        store.add_turn(db, call["call_sid"], "assistant", "Nobody could pick up. Please leave a message.")
        return _voicemail(db, s, call, _base(base_url))
    t = callback_ticket(db, s, call, edition=edition, reason="The transfer wasn't answered.")
    return _goodbye(db, call, f"Nobody could pick up, so I've asked someone to call you back. Your request number "
                              f"is {_spell(t['ticket_id'])}. Goodbye.", "callback", now)


def status(db: str, params: dict, *, edition: str, now: dt.datetime | None = None) -> None:
    """Twilio's status callback: the call ended."""
    now = now or _now()
    call = store.get(db, params.get("CallSid", ""))
    if not call:
        return
    s = desk_db.get_settings(db)
    if call.get("ticket_id"):
        _note_transcript(db, s, call, call["ticket_id"], edition)
    if not call.get("ended_at"):
        store.finish(db, call["call_sid"], "hung_up", now=_iso(now))


# ── Try it (the rehearsal) ────────────────────────────────────────────────────

def rehearse(db: str, history: list, text: str, *, edition: str, business: str = "",
             pretend_caller: str = "", overrides: dict = None) -> dict:
    """One turn of Try it. history: [(who, text)] kept by the screen. Writes NOTHING — no call
    record, ticket, booking, hold or text; only the AI tokens are spent (and logged).
    pretend_caller: "" (a new caller) or a contact id.
    overrides: what's on the Phone tab right now, saved or not (2026-11-28, David: "I typed in a
    greeting and it's not being followed when I hit Try it")."""
    s = {**desk_db.get_settings(db), **(overrides or {})}
    caller = {"known": False, "name": "", "team": False, "open_ticket": None, "usual": ""}
    if pretend_caller:
        c = desk_db.get_contact(db, pretend_caller)
        if c:
            caller.update(known=True, name=c.get("name", ""), open_ticket=_open_ticket(db, c["contact_id"]))
            try:
                import desk_voice_quote as vq
                caller["usual"] = vq.usual_service(db, c)
            except Exception:  # noqa: BLE001
                pass
    hist = list(history or [])
    if not hist:
        hist.append(("assistant", greeting(s, business)))
    hist.append(("caller", text))
    r = ai_turn(db, s, edition, hist, caller, business)
    would = {
        "propose_ticket": "read the request back, then file a ticket if the caller says yes",
        "add_note": "add this to the caller's open request",
        "status": "text a 6-digit code, then read the request status",
        "transfer": "transfer the call to a person (or a callback ticket outside the hours)",
        "voicemail": "take a voicemail",
        "callback": "file a callback ticket and end the call",
        "end": "end the call",
    }.get(r["action"], "")
    say = r["say"]
    if r["action"] in ("quote", "offer_times", "pick_time", "counter", "agree"):
        try:
            import desk_voice_quote as vq
            say, would = vq.preview(db, s, r, caller)
        except Exception as e:  # noqa: BLE001
            would = f"quote ({e})"
    if r["action"] == "propose_ticket" and r["args"].get("details"):
        say = f"Here's what I have: {r['args']['details']}. Shall I send that in?"
    hist.append(("assistant", say))
    return {"say": say, "action": r["action"], "would": would, "history": hist, "why": r.get("why", "")}
