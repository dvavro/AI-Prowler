"""
desk_voice_settings.py — the 📞 Phone tab's settings (voice_* keys), 2026-11-27, David.

Spec: "AI-Prowler Voice Service Desk with Twilio — Design Spec" (working folder PDF).
Stored with the other Service Desk settings (desk_db.SETTING_DEFAULTS merges DEFAULTS;
desk_db._checked_setting calls validate(); desk_db.set_settings calls check_combo()).

Decisions recorded in the spec:
  * One Twilio number (the SMS number) takes calls too.
  * No practice mode on the phone; "Try it" is the rehearsal.
  * Voicemail on a server routes by message topic to an employee by SMS and assigns the
    ticket to that employee; anything unrouted goes to the person or queue chosen in
    voice_unrouted_to — there is NO built-in default (never the owner unless chosen).
  * Personal mode: every message and ticket goes to the owner; topics, the unrouted
    handler and the urgent copy are ignored (and hidden in the Phone tab).
"""
from __future__ import annotations

import re

MODES = ("off", "messages", "assistant")          # messages = take messages only (voicemail)
NEGOTIATION = ("firm", "plans_first", "counteroffers")
WHEN_UNSURE = ("transfer", "callback")
PLAN_KEYS = ("one_time", "weekly", "biweekly", "monthly", "quarterly")
QUESTION_KINDS = ("count", "yesno", "choice")

DEFAULT_TOPICS = [
    {"name": "New service or quote", "listen": "New work, prices, estimates"},
    {"name": "Scheduling", "listen": "Booking, rescheduling, cancelling, when are you coming"},
    {"name": "Billing and payments", "listen": "Invoices, receipts, payment problems"},
    {"name": "Complaint or redo", "listen": "Unhappy with the work, missed spots, return visit"},
    {"name": "Damage or safety", "listen": "Something broken, an injury, insurance"},
    {"name": "Recurring plans", "listen": "Starting, pausing, changing or cancelling a plan"},
    {"name": "Commercial accounts", "listen": "Businesses, property managers, HOAs"},
    {"name": "Open job follow-up", "listen": "A job in progress, crew arrival, job status"},
    {"name": "Jobs and hiring", "listen": "Applicants, employment questions"},
    {"name": "Vendors and suppliers", "listen": "Sales calls, deliveries, partners"},
]
MIN_TOPIC_ROWS = 10
MAX_TOPIC_ROWS = 30
HOUSE_RULES_MAX = 2000
GREETING_MAX = 600

DEFAULTS = {
    "voice_mode": "off",                    # off | messages | assistant
    "voice_voice": "Polly.Joanna-Neural",   # the assistant's speaking voice (VOICES)
    "voice_greeting": "",                   # "" = built from the business and assistant name
    "voice_transfer_number": "",            # where "talk to a person" goes
    "voice_transfer_hours": [8, 17],        # local hours a transfer is tried; outside = callback ticket
    "voice_negotiation": "plans_first",     # firm | plans_first | counteroffers
    "voice_negotiation_steps": 2,           # how many times it may come down (counteroffers)
    "voice_house_rules": "",                # plain-English rules the assistant must follow
    "voice_when_unsure": "callback",        # transfer | callback
    "voice_repeat_customers": True,         # offer a known caller's usual service first
    "voice_transcript_days": 365,           # keep transcripts this long (0 = keep)
    "voice_save_audio": False,              # record whole calls (voicemail audio is always kept)
    "voice_voicemail": False,               # offer "leave a message"
    "voice_voicemail_seconds": 120,         # longest message
    "voice_whisper_model": "base.en",       # local speech-to-text size (desk_transcribe.MODELS)
    "voice_unrouted_to": "",                # server: a team user id or "queue:<id>" — required for voicemail
    "voice_urgent_to": "",                  # server: optional team user id copied on urgent messages
    "voice_text_people": True,              # text the person a phone message / call-back goes to (one text per ticket)
    "voice_topics": [dict(t, employee="", backup="") for t in DEFAULT_TOPICS],
    "voice_max_call_minutes": 10,           # a call is ended politely after this
    "voice_calls_per_hour": 6,              # calls one number may make per hour (0 = no limit)
    "voice_relay": False,                   # Phase 4: natural conversation (ConversationRelay)
    "voice_services": {},                   # Phase 3: per service code phone quote rules
    # 2026-12-01 (David: "if there is any background noise the assistant decides the message is garbled and
    # assigns the ticket to me to call back"): the speech recogniser, how long a pause ends what was said, how many
    # times it asks again before it takes a recorded message (to the Default person), and the keypad menu.
    "voice_speech_model": "deepgram_nova-3",  # SPEECH_MODELS
    "voice_speech_wait": 2,                 # seconds of quiet that end what the caller said (not "auto": a model is set)
    "voice_retries": 3,                     # tries ("say it again?") before a recorded message
    "voice_menu": False,                    # read the keypad menu (topics with a key) in the greeting
    # 2026-12-02 (David): employees can quote, book and file requests like a customer (after "no" to the internal ticket)
    "voice_staff_as_customer": False,
    # 2026-12-02 (David): the same greeting for employees and customers (so its recording notice is said to
    # everyone), a recognised number greeted by name. Only the greeting - the rest of the call is unchanged.
    "voice_same_for_all": False,
}

# Website routing (2026-12-02, David: "make them separate because a user that has both may change one and not
# realize that the other has changed … this allows the Voice capabilities to be different than the On Line
# Assistant"). Its own Default and one row per choice on the customer page. [] = not set up yet: the first time
# it's needed it starts as a one-time copy of the phone's (so an update doesn't leave website requests unrouted);
# after that the two never change each other. Server only.
WEB_CHOICES = (                              # (page choice, topic name it was copied from, label on the screen)
    ("book", "Scheduling", "Book a visit"),
    ("new", "New service or quote", "New service request"),
    ("problem", "Complaint or redo", "Report a problem"),
    ("buy", "Billing and payments", "Buy a product (order)"),
)
WEB_DEFAULTS = {
    "web_unrouted_to": "",                   # server: user id or "queue:<id>" when no row's person is free
    "web_topics": [],                        # [{"path","name","employee","backup","on"}] - one per WEB_CHOICES
}
DEFAULTS.update(WEB_DEFAULTS)


def web_seed(s: dict) -> dict:
    """The website's routing as a one-time copy of the phone's (same topic names → same people)."""
    by_name = {str(t.get("name") or "").strip().lower(): t for t in (s.get("voice_topics") or [])}
    rows = []
    for path, name, _label in WEB_CHOICES:
        t = by_name.get(name.lower(), {})
        rows.append({"path": path, "name": name, "employee": str(t.get("employee") or ""),
                     "backup": str(t.get("backup") or ""), "on": t.get("on", True) is not False})
    return {"web_unrouted_to": str(s.get("voice_unrouted_to") or ""), "web_topics": rows}


def web_routing(s: dict) -> dict:
    """The website's routing in the shape desk_voicemail.route() reads (voice_topics / voice_unrouted_to)."""
    w = s if s.get("web_topics") else {**s, **web_seed(s)}
    return {"voice_topics": list(w["web_topics"]), "voice_unrouted_to": w.get("web_unrouted_to") or ""}


def _check_web_topics(rows, business: bool) -> None:
    paths = [p for p, _n, _l in WEB_CHOICES]
    if not isinstance(rows, list) or len(rows) != len(paths):
        raise ValueError(f"the website routing table needs one row for each page choice ({', '.join(paths)})")
    seen = set()
    for r in rows:
        if not isinstance(r, dict) or r.get("path") not in paths or r["path"] in seen:
            raise ValueError(f"each website routing row needs a different page choice: {', '.join(paths)}")
        seen.add(r["path"])
        name = str(r.get("name") or "").strip()
        if not name or len(name) > 40:
            raise ValueError(f"website routing {r['path']}: the topic needs a name of 1-40 characters")
        if "on" in r and not isinstance(r["on"], bool):
            raise ValueError(f"website routing {name!r}: on must be yes or no")
        if business:
            for field in ("employee", "backup"):
                uid = str(r.get(field) or "").strip()
                if uid:
                    _check_person(f"website {name!r} {field}", uid, need_phone=False)

# 2026-12-01: Twilio <Gather speechModel=…>. Deepgram Nova-3 scores well on English word accuracy in independent
# benchmarks and takes the team names as hints; "default" lets Twilio pick (and fail over in an outage - the named
# models don't). Pricing per answer (Twilio US, Dec 2026): Twilio picks $0.020, Deepgram / Google v2 $0.025.
SPEECH_MODELS = (
    ("deepgram_nova-3", "Deepgram Nova-3 (recommended)"),
    ("googlev2_telephony", "Google v2 telephony"),
    ("phone_call", "Google phone call (older)"),
    ("default", "Twilio picks (the old setting)"),
)
MENU_KEYS = tuple("23456789")              # 0 = a person and 1 = leave a message are taken

# The assistant's speaking voice (2026-11-27, David: "female and soft"). Twilio <Say voice=…>
# names; the Amazon Polly neural voices sound natural and cost Twilio a little more than the
# basic voice. RELAY_VOICES: the same voice for natural-voice calls (ConversationRelay).
VOICES = (
    ("Polly.Joanna-Neural", "Joanna — warm, friendly woman (default)"),
    ("Polly.Salli-Neural", "Salli — soft, gentle woman"),
    ("Polly.Kendra-Neural", "Kendra — calm, clear woman"),
    ("Polly.Ruth-Neural", "Ruth — relaxed, conversational woman"),
    ("Polly.Matthew-Neural", "Matthew — friendly man"),
    ("Polly.Joey-Neural", "Joey — casual man"),
    ("man", "Twilio basic voice (man — the old voice)"),
    ("woman", "Twilio basic voice (woman)"),
)
RELAY_VOICES = {v: ("Amazon", v.split(".", 1)[1]) for v, _l in VOICES if v.startswith("Polly.")}

CHOICES = {
    "voice_voice": tuple(v for v, _l in VOICES),
    "voice_mode": MODES,
    "voice_negotiation": NEGOTIATION,
    "voice_when_unsure": WHEN_UNSURE,
    "voice_whisper_model": ("tiny.en", "base.en", "small.en", "medium.en"),
    "voice_speech_model": tuple(m for m, _l in SPEECH_MODELS),
}
RANGES = {
    "voice_speech_wait": (1, 5),
    "voice_retries": (1, 5),
    "voice_negotiation_steps": (0, 5),
    "voice_transcript_days": (0, 3650),
    "voice_voicemail_seconds": (30, 600),
    "voice_max_call_minutes": (2, 60),
    "voice_calls_per_hour": (0, 60),
}

# The server's team: fn() -> [{"id","name","role","phone",...}], installed by ai_prowler_mcp
# (desk_alerts' team lookup is used when this is None). Tests set it.
team_fn = None

_PHONE_RE = re.compile(r"^\+?[0-9 ()\-.]{7,20}$")


def _team() -> list:
    if team_fn is not None:
        try:
            return list(team_fn() or [])
        except Exception:  # noqa: BLE001
            return []
    try:
        import desk_alerts
        return desk_alerts._team()
    except Exception:  # noqa: BLE001
        return []


def person(user_id: str) -> dict | None:
    return next((u for u in _team() if u.get("id") == user_id), None)


def _check_person(what: str, uid: str, *, need_phone: bool = True) -> None:
    team = _team()
    if not uid or not team:          # no team list to check against (not a server yet)
        return
    u = next((x for x in team if x.get("id") == uid), None)
    if not u:
        raise ValueError(f"{what}: {uid!r} isn't on the team list (Admin tab)")
    if need_phone and not (u.get("phone") or "").strip():
        raise ValueError(f"{what}: {u.get('name') or uid} has no mobile number in the team list, "
                         "so they can't get the text")


def validate(key: str, value, edition: str | None = None) -> None:
    """Extra checks for voice_* settings (desk_db does the type check). Raises ValueError."""
    if key in CHOICES and value not in CHOICES[key]:
        raise ValueError(f"{key} must be one of: {', '.join(CHOICES[key])}")
    if key in RANGES:
        lo, hi = RANGES[key]
        if not lo <= value <= hi:
            raise ValueError(f"{key} must be between {lo} and {hi}")
    if key == "voice_greeting" and len(value.strip()) > GREETING_MAX:
        raise ValueError(f"the greeting can be at most {GREETING_MAX} characters")
    if key == "voice_house_rules" and len(value.strip()) > HOUSE_RULES_MAX:
        raise ValueError(f"house rules can be at most {HOUSE_RULES_MAX:,} characters")
    if key == "voice_transfer_number" and value.strip() and not _PHONE_RE.match(value.strip()):
        raise ValueError("the transfer number doesn't look like a phone number")
    if key == "voice_transfer_hours":
        if (len(value) != 2 or not all(type(h) is int for h in value)
                or not 0 <= value[0] < value[1] <= 24):
            raise ValueError("transfer hours must be [start, end] with 0 <= start < end <= 24")
    business = edition == "business"
    if key == "voice_unrouted_to" and value.strip() and business:
        v = value.strip()
        if not v.startswith("queue:"):
            # No mobile needed (2026-12-02): a website-only business has no texting; tickets still land.
            _check_person("Default — no topic matched", v, need_phone=False)
    if key == "voice_urgent_to" and value.strip() and business:
        _check_person("Urgent messages also go to", value.strip())
    if key == "voice_topics":
        _check_topics(value, business)
    if key == "web_unrouted_to" and value.strip() and business and not value.strip().startswith("queue:"):
        _check_person("Website Default — nobody for the choice is free", value.strip(), need_phone=False)
    if key == "web_topics" and value:          # [] = not set up yet (the phone's copy is used)
        _check_web_topics(value, business)
    if key == "voice_services":
        _check_services(value)


def _check_topics(rows, business: bool) -> None:
    if len(rows) < MIN_TOPIC_ROWS:
        raise ValueError(f"the message topics table needs at least {MIN_TOPIC_ROWS} rows")
    if len(rows) > MAX_TOPIC_ROWS:
        raise ValueError(f"the message topics table can have at most {MAX_TOPIC_ROWS} rows")
    names, keys = set(), set()
    for i, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            raise ValueError(f"message topic {i} must be a row with name, listen, employee and backup")
        name = str(r.get("name") or "").strip()
        if not name or len(name) > 40:
            raise ValueError(f"message topic {i} needs a name of 1-40 characters")
        if name.lower() in names:
            raise ValueError(f"message topic {name!r} is listed twice")
        names.add(name.lower())
        if "on" in r and not isinstance(r["on"], bool):
            raise ValueError(f"message topic {name!r}: on must be yes or no")
        if len(str(r.get("listen") or "")) > 200:
            raise ValueError(f"message topic {name!r}: what to listen for can be at most 200 characters")
        key = str(r.get("key") or "").strip()            # 2026-12-01: the keypad menu
        if key:
            if key not in MENU_KEYS:
                raise ValueError(f"message topic {name!r}: the keypad key must be 2 to 9 (0 is a person, 1 a message)")
            if key in keys:
                raise ValueError(f"keypad key {key} is used by two topics")
            keys.add(key)
        if business:
            for field, what in (("employee", "employee"), ("backup", "backup")):
                uid = str(r.get(field) or "").strip()
                if uid:
                    _check_person(f"topic {name!r} {what}", uid, need_phone=False)


def _check_services(svc) -> None:
    if not isinstance(svc, dict) or len(svc) > 200:
        raise ValueError("phone quote rules must be a table of up to 200 services")
    for code, rule in svc.items():
        if not isinstance(rule, dict):
            raise ValueError(f"phone quote rules for {code}: must be a set of fields")
        for q in rule.get("questions", []) or []:
            if q.get("kind") not in QUESTION_KINDS:
                raise ValueError(f"{code}: question kind must be one of {', '.join(QUESTION_KINDS)}")
            if not str(q.get("ask") or "").strip():
                raise ValueError(f"{code}: every sizing question needs its wording")
        plans = rule.get("plans", {}) or {}
        for p, pct in plans.items():
            if p not in PLAN_KEYS:
                raise ValueError(f"{code}: plan must be one of {', '.join(PLAN_KEYS)}")
            if not 0 <= float(pct) <= 90:
                raise ValueError(f"{code}: a plan discount must be 0-90%")
        md = float(rule.get("max_discount_pct", 0) or 0)
        if not 0 <= md <= 90:
            raise ValueError(f"{code}: maximum discount must be 0-90%")
        if float(rule.get("floor_price", 0) or 0) < 0:
            raise ValueError(f"{code}: the floor price can't be negative")


def check_combo(s: dict, edition: str | None) -> None:
    """Rules across several settings, on the settings as they would be after a save."""
    mode = s.get("voice_mode", "off")
    if mode == "off":
        return
    business = edition == "business"
    takes_messages = mode == "messages" or bool(s.get("voice_voicemail"))
    if business and takes_messages and not str(s.get("voice_unrouted_to") or "").strip():
        raise ValueError("choose the Default person (Default — no topic matched, goes to) before turning "
                         "messages on: it's who gets a message no topic fits or nobody is free for")
    if mode == "assistant" and not str(s.get("voice_transfer_number") or "").strip():
        raise ValueError("set a transfer number before turning the phone assistant on, "
                         "so callers can always reach a person")


def apply_voice(twiml: str, s: dict) -> str:
    """Give every plain <Say> the chosen voice (done once, as each reply leaves the server)."""
    v = s.get("voice_voice") or DEFAULTS["voice_voice"]
    if v not in CHOICES["voice_voice"]:
        v = DEFAULTS["voice_voice"]
    twiml = (twiml or "").replace("<Say>", f'<Say voice="{v}">')
    # 2026-12-01: and every <Gather> its speech recogniser. A chosen model needs a fixed pause in seconds - Twilio:
    # "don't use auto for speechTimeout" with a speechModel.
    m = s.get("voice_speech_model", DEFAULTS["voice_speech_model"])
    if m in CHOICES["voice_speech_model"] and m != "default":
        try:
            wait = min(5, max(1, int(s.get("voice_speech_wait", DEFAULTS["voice_speech_wait"]))))
        except (TypeError, ValueError):
            wait = DEFAULTS["voice_speech_wait"]
        twiml = twiml.replace('speechTimeout="auto"', f'speechModel="{m}" speechTimeout="{wait}"')
    return twiml


def menu(s: dict) -> list:
    """The keypad menu: [(key, topic row)] for the switched-on topics given a key 2-9, in key order (2026-12-01)."""
    if not s.get("voice_menu"):
        return []
    rows = [(str(r.get("key") or "").strip(), r) for r in topics(s)]
    return sorted(((k, r) for k, r in rows if k in MENU_KEYS), key=lambda kr: kr[0])


def topics(s: dict) -> list:
    """The topic rows that are switched on and named (the AI may only answer one of these names).
    A topic switched off (2026-11-28, David) isn't offered to the AI, so its messages go to the
    Default person like any message no topic fits."""
    return [r for r in (s.get("voice_topics") or [])
            if str(r.get("name") or "").strip() and r.get("on", True) is not False]
