"""
desk_crm_agent.py — the CRM agent (CRM spec 9.15): the shared agent engine (desk_agent.py) working the CRM, kind
'crm', kept in its own database (desk_agent_crm_store.py). Five steps:

    intake      Speed to lead     a first reply to a new lead (stops the reply timer)
    qualify     Qualify           Hot / Maybe / Not for us, as a note on the lead
    followup    Follow up         quiet leads and deals: a check-in, or a call-back task for a person
    after_job   Reviews           a review request to a happy recent customer (your saved template and link)
    sources     Lead sources      a weekly note on what each source brings; keep / extend / stop an ended trial

The timer (scan) reads the CRM tables in the job database and queues an item once per version. The AI gets a context
pack and submits actions; desk_agent's policy decides (Off → rejected, practice → shown, a hard rule → a person, high
risk → a person, Suggest → a person, Auto → applied). Applying goes only through the CRM's own functions and the same
send_email / send_sms a chat uses (`ops`, set by ai_prowler_mcp.py; tests put fakes in).

Never, whatever the settings: buy or accept a paid lead, sign up or sign in anywhere, send a group message, change a
price, a deal's value or stage, convert / close / delete anything, or start / keep / extend a paid trial on its own
(cr_trial_decision is high risk — always a person). Marketplace leads are answered on that site, so a person sends them.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

import desk_agent as engine
import desk_agent_settings as das
from db_access import get_connection, utcnow_iso

CRM = "crm"
ACTOR = "assistant"
NEW_LEAD_DAYS = 2            # Speed to lead looks at leads that came in this recently
QUALIFY_DAYS = 14            # Qualify looks at leads this recent
FOLLOWUP_GAP_DAYS = 2        # never two follow-ups closer than this
PER_SCAN = 20                # at most this many new items per step per pass
RATINGS = ("hot", "maybe", "not")
RATING_WORDS = {"hot": "Hot", "maybe": "Maybe", "not": "Not for us"}
TRIAL_STEPS = ("keep", "extend", "stop")
EXTEND_DAYS = 14

ops: dict = {}                # set by ai_prowler_mcp.py (install_ops); tests use fakes
clock = None                  # tests: fn() -> datetime (aware, or naive = UTC)
opted_out_fn = None           # tests: fn(phone) -> bool


class CrmAgentError(engine.AgentError):
    pass


# ── actions, risk, which step may use them ───────────────────────────────────

RISK = {"cr_note": "low", "cr_qualify": "low", "cr_source_note": "low",
        "cr_first_reply": "medium", "cr_followup": "medium", "cr_call": "medium", "cr_review_request": "medium",
        "cr_trial_decision": "high"}
ALLOWED = {
    (CRM, "intake"): ("cr_first_reply", "cr_note", "no_action"),
    (CRM, "qualify"): ("cr_qualify", "cr_note", "no_action"),
    (CRM, "followup"): ("cr_followup", "cr_call", "cr_note", "no_action"),
    (CRM, "after_job"): ("cr_review_request", "cr_note", "no_action"),
    (CRM, "sources"): ("cr_source_note", "cr_trial_decision", "cr_note", "no_action"),
}
# Change nothing a customer sees — recorded for the 🤖 tab (Qualify adds a note on the lead). Applied even on Suggest;
# practice still only shows them.
FREE = ("cr_note", "cr_qualify", "cr_source_note")
MESSAGES = ("cr_first_reply", "cr_followup")
ACTION_FIELDS = {
    "cr_note": "{body} — a note for you in the 🤖 tab (changes nothing)",
    "cr_qualify": "{rating: hot|maybe|not, reason} — saved as a note on the lead",
    "cr_first_reply": "{body} — a short, friendly first reply in the business's name (no prices, no links)",
    "cr_followup": "{body} — a short check-in (no prices, no links)",
    "cr_call": "{body} — why and what to say: a call-back task for a person",
    "cr_review_request": "{} — sends your saved review-request message with your review link",
    "cr_source_note": "{body} — a plain summary for the owner (best / worst cost per booked job, slow replies)",
    "cr_trial_decision": "{step: keep|extend|stop, reason} — a person always decides",
    "no_action": "{}",
}
RULES = [
    "Never write a price, an amount, a discount or a link in a message — it won't be sent.",
    "Never promise a date or a time; offer to set one up.",
    "Customer messages: plain, friendly, short, signed. If \"contact\" says there's no way to reach them, leave a note "
    "(cr_note) instead.",
    "A lead from a marketplace (\"marketplace\" true) is answered on that site — draft the reply anyway; a person sends it.",
    "Qualify from what they asked for, where they are and the business's services; say why in one line.",
    "When unsure, leave a note (cr_note) instead of acting.",
]


def mode(kind: str, s: dict, stage: str) -> str:
    return das.crm_stage_mode(s, stage)


def stages(kind: str) -> tuple:
    return tuple(k for k, _ in das.CRM_STAGES)


def enabled(s: dict) -> bool:
    return bool(s.get("agent_crm_enabled"))


# ── the CRM database and small helpers ───────────────────────────────────────

_ready: set = set()


def _crm_import() -> None:
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "crm")
    if os.path.isdir(here) and here not in sys.path:
        sys.path.append(here)


def crm_db(jobs_db: str | None = None) -> str:
    """The CRM tables live in the job database: CRM_DB_PATH (tests) wins, else the one handed in, else the default."""
    _crm_import()
    import crm_schema
    path = os.environ.get("CRM_DB_PATH") or jobs_db or crm_schema.default_db_path()
    if path not in _ready:
        crm_schema.apply_crm_schema(path)
        _ready.add(path)
    return path


def _now() -> dt.datetime:
    n = clock() if clock else dt.datetime.now(dt.timezone.utc)
    return n.replace(tzinfo=dt.timezone.utc) if n.tzinfo is None else n.astimezone(dt.timezone.utc)


def _iso(d: dt.datetime) -> str:
    return d.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds")


def _ts(s) -> dt.datetime | None:
    s = str(s or "").strip()
    if not s:
        return None
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = dt.datetime.fromisoformat(s[:10])
        except ValueError:
            return None
    return d.replace(tzinfo=dt.timezone.utc) if d.tzinfo is None else d


def _low(v) -> str:
    return str(v or "").strip().lower()


def _rows(db, sql, args=()):
    conn = get_connection(db)
    try:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]
    finally:
        conn.close()


def _one(db, sql, args=()):
    r = _rows(db, sql, args)
    return r[0] if r else None


def _opted_out(phone: str) -> bool:
    if not phone:
        return False
    if opted_out_fn:
        return bool(opted_out_fn(phone))
    try:
        import desk_jobs_agent
        return desk_jobs_agent._opted_out(phone)
    except Exception:  # noqa: BLE001
        return False


def _ref_id(ref: str) -> str:
    return ref.split(":", 1)[1] if ":" in ref else ref


# ── the agent's own records (messages sent, leads rated) ─────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cr_messages (
  ref TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 1, sent_at TEXT NOT NULL,
  PRIMARY KEY (ref, kind, n)
);
"""


def _adb(adb):
    conn = get_connection(adb)
    conn.executescript(_SCHEMA)
    return conn


def _sent(adb, ref: str, kind: str) -> list:
    conn = _adb(adb)
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM cr_messages WHERE ref = ? AND kind = ? ORDER BY n",
                                              (ref, kind))]
    finally:
        conn.close()


def _mark(adb, ref: str, kind: str, n: int = 1) -> None:
    conn = _adb(adb)
    try:
        conn.execute("INSERT OR REPLACE INTO cr_messages (ref, kind, n, sent_at) VALUES (?, ?, ?, ?)",
                     (ref, kind, int(n), _iso(_now())))
    finally:
        conn.close()


# ── the timer's scan of the CRM ──────────────────────────────────────────────

def scan(adb: str, jobs_db: str | None, *, settings: dict | None = None, edition: str = "solo",
         now: dt.datetime | None = None) -> int:
    """Queue what needs doing. Never raises; returns how many items were newly queued."""
    s = settings if settings is not None else engine.desk_db.get_settings(adb)
    if not enabled(s):
        return 0
    try:
        db = crm_db(jobs_db)
    except Exception:  # noqa: BLE001 — no CRM here
        return 0
    n = 0
    for fn in (_scan_intake, _scan_qualify, _scan_followup, _scan_after_job, _scan_sources):
        try:
            n += fn(adb, db, s)
        except Exception:  # noqa: BLE001 — one bad check never stops the others
            pass
    return n


def _q(adb, ref, stage, reason, version, s) -> int:
    return 1 if engine.enqueue(adb, CRM, ref, stage, reason, version=version, settings=s) else 0


def _scan_intake(adb, db, s) -> int:
    since = _iso(_now() - dt.timedelta(days=NEW_LEAD_DAYS))
    n = 0
    for ld in _rows(db, "SELECT lead_id, received_at FROM crm_leads WHERE status = 'open' AND received_at IS NOT NULL "
                        "AND first_reply_at IS NULL AND received_at >= ? ORDER BY received_at", (since,)):
        n += _q(adb, f"lead:{ld['lead_id']}", "intake", "a new lead with no reply yet", f"new|{ld['received_at']}", s)
        if n >= PER_SCAN:
            break
    return n


def _scan_qualify(adb, db, s) -> int:
    since = _iso(_now() - dt.timedelta(days=QUALIFY_DAYS))
    n = 0
    for ld in _rows(db, "SELECT lead_id FROM crm_leads WHERE status = 'open' AND COALESCE(received_at, created_at) >= ? "
                        "ORDER BY lead_id", (since,)):
        ref = f"lead:{ld['lead_id']}"
        if _sent(adb, ref, "qualify"):
            continue
        n += _q(adb, ref, "qualify", "a new lead to rate", f"rate|{ld['lead_id']}", s)
        if n >= PER_SCAN:
            break
    return n


def _scan_followup(adb, db, s) -> int:
    now = _now()
    most = int(s.get("agent_crm_max_followups", 3))
    lead_cut = _iso(now - dt.timedelta(days=int(s.get("agent_crm_followup_days", 3))))
    n = 0
    for ld in _rows(db, "SELECT lead_id, COALESCE(last_contact_at, first_reply_at) AS last FROM crm_leads WHERE "
                        "status = 'open' AND first_reply_at IS NOT NULL AND COALESCE(last_contact_at, first_reply_at) <= ? "
                        "ORDER BY lead_id", (lead_cut,)):
        ref = f"lead:{ld['lead_id']}"
        if len(_sent(adb, ref, "followup")) >= most:
            continue
        n += _q(adb, ref, "followup", "a lead you answered went quiet", f"quiet|{ld['last']}", s)
        if n >= PER_SCAN:
            return n
    deal_cut = _iso(now - dt.timedelta(days=int(s.get("agent_crm_deal_quiet_days", 7))))
    for d in _rows(db, "SELECT deal_id, COALESCE(last_activity_at, created_at) AS last, next_step_at FROM crm_deals "
                       "WHERE status = 'open' AND (COALESCE(last_activity_at, created_at) <= ? OR "
                       "(next_step_at IS NOT NULL AND next_step_at <> '' AND next_step_at < ?)) ORDER BY deal_id",
                       (deal_cut, _iso(now))):
        ref = f"deal:{d['deal_id']}"
        if len(_sent(adb, ref, "followup")) >= most:
            continue
        past = d["next_step_at"] and str(d["next_step_at"]) < _iso(now)
        n += _q(adb, ref, "followup", "the next step is past" if past else "a deal with no activity",
                f"deal|{d['last']}|{d['next_step_at'] or ''}", s)
        if n >= PER_SCAN:
            break
    return n


def review_link(db: str) -> str:
    try:
        _crm_import()
        import crm_marketing
        return crm_marketing.get_review_link(db) or ""
    except Exception:  # noqa: BLE001
        return ""


def _scan_after_job(adb, db, s) -> int:
    if not review_link(db):
        return 0
    _crm_import()
    import crm_marketing
    n = 0
    for c in crm_marketing.review_candidates(db):
        n += _q(adb, f"cust:{c['customer_id']}", "after_job", c.get("why") or "a happy recent customer",
                f"rev|{c['ref']}", s)
        if n >= PER_SCAN:
            break
    return n


def _scan_sources(adb, db, s) -> int:
    n = 0
    today = _now().astimezone().date()
    if today.weekday() == int(s.get("agent_crm_summary_weekday", 0)):
        monday = (today - dt.timedelta(days=today.weekday())).isoformat()
        if _rows(db, "SELECT 1 FROM crm_leads LIMIT 1") or _rows(db, "SELECT 1 FROM crm_source_spend LIMIT 1"):
            n += _q(adb, f"week:{monday}", "sources", "the weekly lead-source summary", f"week|{monday}", s)
    for src in _rows(db, "SELECT source_key, trial_end FROM crm_lead_sources WHERE status = 'trying' AND trial_end IS NOT "
                         "NULL AND trial_end <> '' AND substr(trial_end, 1, 10) <= ?", (today.isoformat(),)):
        n += _q(adb, f"trial:{src['source_key']}", "sources", "a lead-source trial ended", f"trial|{src['trial_end']}", s)
    return n


# ── the context pack ─────────────────────────────────────────────────────────

def _texts_ok(lead: dict) -> bool:
    if "texts ok: yes" in _low(lead.get("notes")):
        return True
    try:
        x = json.loads(lead.get("extra") or "{}")
        return bool(x.get("consent_text") or x.get("sms_consent"))
    except (TypeError, ValueError):
        return False


def _lead_contact(lead: dict, s: dict) -> dict:
    phone = str(lead.get("phone") or "").strip()
    out = _opted_out(phone)
    can_text = bool(phone) and bool(s.get("agent_crm_texts", True)) and _texts_ok(lead) and not out
    return {"can_email": bool(str(lead.get("email") or "").strip()), "can_text": can_text, "opted_out": out,
            "do_not_contact": False}


def _customer(db, cid) -> dict | None:
    return _one(db, "SELECT c.*, p.crm_status FROM customers c LEFT JOIN crm_customer_profile p ON "
                    "p.customer_id = c.customer_id WHERE c.customer_id = ?", (cid,))


def _cust_name(c) -> str:
    if not c:
        return ""
    return (str(c.get("company_name") or "").strip()
            or " ".join(x for x in (c.get("first_name"), c.get("last_name")) if x).strip())


def _cust_contact(c: dict, s: dict) -> dict:
    phone = str(c.get("phone") or "").strip()
    out = _opted_out(phone)
    texts_on = _low(c.get("sms_messages") or "on") != "off"
    return {"can_email": bool(str(c.get("email") or "").strip()),
            "can_text": bool(phone) and texts_on and bool(s.get("agent_crm_texts", True)) and not out,
            "opted_out": out, "do_not_contact": c.get("crm_status") == "Do not contact"}


def _source(db, key) -> dict:
    return _one(db, "SELECT * FROM crm_lead_sources WHERE source_key = ?", (key or "other",)) or {}


def facts(adb, db, item, s) -> dict | None:
    ref, stage = item["ref"], item["stage"]
    f = {"ref": ref, "today": _now().astimezone().date().isoformat()}
    kind, _, key = ref.partition(":")
    if kind == "lead":
        ld = _one(db, "SELECT * FROM crm_leads WHERE lead_id = ?", (int(key),))
        if not ld or ld["status"] != "open":
            return None
        src = _source(db, ld.get("source_key"))
        f["lead"] = {k: ld.get(k) for k in ("name", "company", "interest", "received_at", "first_reply_at",
                                            "last_contact_at")} | {
            "source": src.get("name") or ld.get("source") or "", "notes": (ld.get("notes") or "")[:800]}
        f["marketplace"] = src.get("kind") == "marketplace"
        f["contact"] = _lead_contact(ld, s)
        f["who"] = ld.get("name") or ld.get("company") or f"Lead #{key}"
        f["followups_sent"] = len(_sent(adb, ref, "followup"))
        f["last_followup_at"] = (_sent(adb, ref, "followup") or [{}])[-1].get("sent_at", "")
        f["answered"] = bool(ld.get("first_reply_at")) or bool(_sent(adb, ref, "first_reply"))
        f["_lead"], f["_source"] = ld, src
        f["version"] = f"{ld['version']}|{ld.get('first_reply_at') or ''}|{ld.get('last_contact_at') or ''}"
        if stage == "qualify":
            f["services"] = _services(db)
    elif kind == "deal":
        d = _one(db, "SELECT d.*, st.name AS stage_name FROM crm_deals d LEFT JOIN crm_stages st ON "
                     "st.stage_id = d.stage_id WHERE d.deal_id = ?", (int(key),))
        if not d or d["status"] != "open":
            return None
        f["deal"] = {k: d.get(k) for k in ("title", "stage_name", "next_step", "next_step_at", "last_activity_at",
                                           "expected_close")}
        c = _customer(db, d["customer_id"]) if d.get("customer_id") else None
        ld = _one(db, "SELECT * FROM crm_leads WHERE lead_id = ?", (d["lead_id"],)) if d.get("lead_id") else None
        f["contact"] = _cust_contact(c, s) if c else _lead_contact(ld, s) if ld else {
            "can_email": False, "can_text": False, "opted_out": False, "do_not_contact": False}
        f["who"] = _cust_name(c) or (ld or {}).get("name") or d["title"]
        f["followups_sent"] = len(_sent(adb, ref, "followup"))
        f["last_followup_at"] = (_sent(adb, ref, "followup") or [{}])[-1].get("sent_at", "")
        f["_deal"], f["_customer"], f["_lead"] = d, c, ld
        f["version"] = f"{d['version']}|{d.get('last_activity_at') or ''}|{d.get('next_step_at') or ''}"
    elif kind == "cust":
        c = _customer(db, key)
        if not c:
            return None
        f["customer"] = {"name": _cust_name(c)}
        f["contact"] = _cust_contact(c, s)
        f["who"] = _cust_name(c)
        f["why_now"] = item.get("reason") or ""
        f["review_link_saved"] = bool(review_link(db))
        f["_customer"] = c
        f["version"] = f"{c.get('version', 1)}|{c.get('crm_status') or ''}"
    elif kind == "week":
        _crm_import()
        import crm_lead_intake as li
        rep = li.sources_report(db)
        f["report"] = {"start": rep["start"], "end": rep["end"], "totals": rep["totals"],
                       "sources": rep["sources"][:15]}
        f["who"] = f"Week of {key}"
        f["version"] = key
    elif kind == "trial":
        src = _source(db, key)
        if not src or src.get("status") != "trying":
            return None
        _crm_import()
        import crm_lead_intake as li
        start = str(src.get("trial_start") or "")[:10]
        try:
            rep = li.sources_report(db, start=start) if start else li.sources_report(db)
        except Exception:  # noqa: BLE001
            rep = {"sources": []}
        f["trial"] = {k: src.get(k) for k in ("name", "trial_start", "trial_end", "trial_budget", "trial_goal")}
        f["results"] = next((r for r in rep["sources"] if r["source_key"] == key), {"leads": 0, "booked_jobs": 0})
        f["who"] = src.get("name") or key
        f["_source"] = src
        f["version"] = f"{src.get('trial_end')}|{src.get('status')}"
    else:
        return None
    return f


def _services(db) -> list:
    try:
        _crm_import()
        import crm_request
        return [x if isinstance(x, str) else (x.get("name") or x.get("label") or "") for x in crm_request.services(db)][:30]
    except Exception:  # noqa: BLE001
        return []


def pack(adb, jobs_db, item, s, edition, business) -> dict | None:
    f = facts(adb, crm_db(jobs_db), item, s)
    if f is None:
        return None
    out = {k: v for k, v in f.items() if not k.startswith("_")}
    out["why_queued"] = item.get("reason") or ""
    out["rules"] = RULES
    out["action_fields"] = {a: ACTION_FIELDS[a] for a in ALLOWED[(CRM, item["stage"])]}
    if item["stage"] == "followup" and f.get("followups_sent", 0) + 1 >= int(s.get("agent_crm_max_followups", 3)):
        out["hint"] = "This is the last follow-up allowed — a call (cr_call) may be better."
    return out


def context(adb, jobs_db, item, s, edition, business) -> dict:
    f = facts(adb, crm_db(jobs_db), item, s)
    if f is None:
        return {"gone": True, "stale": False}
    f["stale"] = bool(item.get("read_version")) and str(f.get("version")) != str(item["read_version"])
    return f


# ── the policy's CRM rules ───────────────────────────────────────────────────

def holds(kind, stage, act, s, ctx, conf, mode_) -> tuple:
    name = act.get("action")
    out = []
    if ctx.get("gone"):
        out.append("it's no longer open in the CRM")
    contact = ctx.get("contact") or {}
    if name in MESSAGES or name == "cr_review_request":
        if name in MESSAGES:
            out += engine._text_problems(str(act.get("body") or ""))
        if contact.get("do_not_contact"):
            out.append("they're marked Do not contact")
        elif contact.get("opted_out") and not contact.get("can_email"):
            out.append("they texted STOP")
        elif not (contact.get("can_email") or contact.get("can_text")):
            out.append("no email, and no OK to text on file")
    if name in MESSAGES and ctx.get("marketplace"):
        out.append(f"reply on {((ctx.get('lead') or {}).get('source') or 'the marketplace')}'s own app — copy this in")
    if name == "cr_first_reply" and ctx.get("answered"):
        out.append("this lead was already answered")
    if name == "cr_followup":
        if ctx.get("followups_sent", 0) >= int(s.get("agent_crm_max_followups", 3)):
            out.append("the most follow-ups were already sent — call them")
        last = _ts(ctx.get("last_followup_at"))
        if last and (_now() - last) < dt.timedelta(days=FOLLOWUP_GAP_DAYS):
            out.append(f"the last follow-up went less than {FOLLOWUP_GAP_DAYS} days ago")
    if name == "cr_review_request" and not ctx.get("review_link_saved"):
        out.append("no review link saved (CRM → Marketing)")
    return out, None


def validate(item, act, ctx) -> None:
    name = act["action"]
    if ctx.get("gone"):
        raise CrmAgentError("it's no longer open in the CRM")
    kind = item["ref"].split(":", 1)[0]
    if name in ("cr_note", "cr_call", "cr_source_note", *MESSAGES) and not str(act.get("body") or "").strip():
        raise CrmAgentError(f"{name} needs a body")
    if name == "cr_qualify":
        if _low(act.get("rating")) not in RATINGS:
            raise CrmAgentError("rating must be hot, maybe or not")
        if kind != "lead":
            raise CrmAgentError("only a lead is rated")
        act["rating"] = _low(act["rating"])
    if name == "cr_first_reply" and kind != "lead":
        raise CrmAgentError("a first reply is for a new lead")
    if name == "cr_review_request" and kind != "cust":
        raise CrmAgentError("a review request is for a customer")
    if name == "cr_trial_decision":
        if kind != "trial":
            raise CrmAgentError("only an ended trial is decided")
        if _low(act.get("step")) not in TRIAL_STEPS:
            raise CrmAgentError("step must be keep, extend or stop")
        act["step"] = _low(act["step"])


# ── applying (only ever through here) ────────────────────────────────────────

def _op(name, *args, **kw) -> str:
    fn = ops.get(name)
    if not fn:
        raise CrmAgentError(f"'{name}' isn't available here (set up email or texting first)")
    r = str(fn(*args, **kw) or "")
    if r.lstrip().startswith("❌"):
        raise CrmAgentError(r.strip().splitlines()[0][:300])
    return r


def _person(ctx) -> dict:
    """The email / phone to use: the customer's, else the lead's."""
    p = ctx.get("_customer") or ctx.get("_lead") or {}
    return {"email": str(p.get("email") or "").strip(), "phone": str(p.get("phone") or "").strip()}


def _say(ctx, subject: str, body: str) -> str:
    c = ctx.get("contact") or {}
    if c.get("do_not_contact"):
        raise CrmAgentError("they're marked Do not contact — not sent")
    p = _person(ctx)
    if c.get("can_email") and p["email"]:
        _op("send_email", p["email"], subject, body)
        return "email"
    if c.get("can_text") and p["phone"] and not _opted_out(p["phone"]):
        _op("send_sms", p["phone"], body)
        return "sms"
    raise CrmAgentError("no email, and no OK to text on file")


def _log(db, ctx, ref, channel, summary) -> None:
    _crm_import()
    import crm_sales
    kind, _, key = ref.partition(":")
    try:
        if kind == "lead":
            crm_sales.log_lead_contact(db, int(key), channel, summary, actor=ACTOR)
        elif kind == "deal":
            crm_sales.log_deal_activity(db, int(key), channel, summary, actor=ACTOR)
        elif kind == "cust":
            import crm_db
            crm_db.add_interaction(db, key, "email" if channel == "email" else "sms" if channel == "sms" else "note",
                                   summary, direction="out" if channel in ("email", "sms") else "internal",
                                   actor=ACTOR)
    except Exception:  # noqa: BLE001 — the message went; the log line is best effort
        pass


def apply(adb, jobs_db, item, act, s, edition, business, *, approved_by: str) -> str:
    name = act["action"]
    db = crm_db(jobs_db)
    ctx = context(adb, jobs_db, item, s, edition, business)
    if ctx.get("gone"):
        raise CrmAgentError("it's no longer open in the CRM")
    ref = item["ref"]
    body = str(act.get("body") or "").strip()
    sig = engine._signature(s, business)
    signed = body if not body or sig in body else f"{body}\n\n{sig}"
    subject = (business or "").strip() or "Following up"
    if name in ("cr_note", "cr_source_note"):
        if name == "cr_source_note":
            _mark(adb, ref, "summary")
        return "noted in the 🤖 tab"
    if name == "cr_qualify":
        word = RATING_WORDS[act["rating"]]
        _log(db, ctx, ref, "note", f"🤖 Rated {word}: {str(act.get('reason') or '').strip()[:300]}")
        _mark(adb, ref, "qualify")
        return f"rated {word}"
    if name == "cr_first_reply":
        if ctx.get("marketplace"):
            _log(db, ctx, ref, "note", f"🤖 Reply drafted for {ctx['lead']['source']} — send it there:\n{signed}")
            return f"reply drafted — send it on {ctx['lead']['source']}"
        if ctx.get("answered"):
            raise CrmAgentError("this lead was already answered")
        how = _say(ctx, subject, signed)
        _crm_import()
        import crm_lead_intake
        crm_lead_intake.mark_replied(db, int(_ref_id(ref)), actor=ACTOR)
        _log(db, ctx, ref, how, f"🤖 First reply sent: {body[:300]}")
        _mark(adb, ref, "first_reply")
        return f"first reply sent by {'email' if how == 'email' else 'text'} — the timer stopped"
    if name == "cr_followup":
        if ctx.get("followups_sent", 0) >= int(s.get("agent_crm_max_followups", 3)):
            raise CrmAgentError("the most follow-ups were already sent")
        if ctx.get("marketplace"):
            _log(db, ctx, ref, "note", f"🤖 Follow-up drafted for {ctx['lead']['source']} — send it there:\n{signed}")
            _mark(adb, ref, "followup", ctx.get("followups_sent", 0) + 1)
            return f"follow-up drafted — send it on {ctx['lead']['source']}"
        how = _say(ctx, subject, signed)
        _log(db, ctx, ref, how, f"🤖 Follow-up sent: {body[:300]}")
        _mark(adb, ref, "followup", ctx.get("followups_sent", 0) + 1)
        return f"follow-up sent by {'email' if how == 'email' else 'text'}"
    if name == "cr_call":
        cid = (ctx.get("_customer") or {}).get("customer_id") or (ctx.get("_lead") or {}).get("customer_id")
        if cid:
            _crm_import()
            import crm_service
            due = (_now().astimezone() + dt.timedelta(days=1)).replace(hour=9, minute=0, second=0, microsecond=0)
            crm_service.schedule_followup(db, cid, due.isoformat(), kind="call_back", note=f"🤖 {body}", actor=ACTOR)
            return "call-back task added for tomorrow 9:00 (CRM → Today)"
        _log(db, ctx, ref, "note", f"📞 🤖 Call them: {body}")
        _mark(adb, ref, "followup", ctx.get("followups_sent", 0) + 1)
        return "noted: call them (on the lead)"
    if name == "cr_review_request":
        _crm_import()
        import crm_marketing
        cid = _ref_id(ref)
        c = ctx.get("contact") or {}
        chan = "email" if c.get("can_email") else "sms" if c.get("can_text") else ""
        if not chan:
            raise CrmAgentError("no email, and no OK to text on file")
        why_ref = ""
        try:
            why_ref = next((x["ref"] for x in crm_marketing.review_candidates(db) if x["customer_id"] == cid), "")
        except Exception:  # noqa: BLE001
            pass
        d = crm_marketing.draft_review_request(db, cid, ref=why_ref, channel=chan, actor=ACTOR)
        if not d.get("can_send"):
            raise CrmAgentError(d.get("blocked_reason") or "the review request can't be sent")
        if d["channel"] == "email":
            _op("send_email", d["to"], d.get("subject") or "How did we do?", d["body"])
        else:
            if _opted_out(d["to"]):
                raise CrmAgentError("they texted STOP — not sent")
            _op("send_sms", d["to"], d["body"])
        if d.get("review_request_id"):
            crm_marketing.mark_review_request(db, d["review_request_id"], "sent")
        _log(db, ctx, ref, d["channel"], "🤖 Review request sent")
        _mark(adb, ref, "review")
        return f"review request sent by {'email' if d['channel'] == 'email' else 'text'}"
    if name == "cr_trial_decision":
        _crm_import()
        import crm_pwa_leadsources
        step = act["step"]
        r = crm_pwa_leadsources.lead_source_trial(db, key=_ref_id(ref), step=step, days=EXTEND_DAYS,
                                                  user=approved_by or ACTOR)
        return {"keep": "kept — now Using", "extend": f"trial extended {EXTEND_DAYS} days",
                "stop": "stopped"}[step] + (f" ({r.get('message')})" if isinstance(r, dict) and r.get("message") else "")
    raise CrmAgentError(f"can't apply {name}")


# ── wiring ───────────────────────────────────────────────────────────────────

def install_ops(**fns) -> None:
    """ai_prowler_mcp.py hands over the senders a chat would use."""
    ops.update({k: v for k, v in fns.items() if v})


def label(db: str, ref: str) -> str:
    """'Lead: Pat Smith' — what a suggestion is about, for the 🤖 tab."""
    kind, _, key = ref.partition(":")
    try:
        if kind == "lead":
            r = _one(db, "SELECT name, company FROM crm_leads WHERE lead_id = ?", (int(key),)) or {}
            return f"Lead: {r.get('name') or r.get('company') or '#' + key}"
        if kind == "deal":
            r = _one(db, "SELECT title FROM crm_deals WHERE deal_id = ?", (int(key),)) or {}
            return f"Deal: {r.get('title') or '#' + key}"
        if kind == "cust":
            return f"Customer: {_cust_name(_customer(db, key)) or key}"
        if kind == "week":
            return f"Lead sources, week of {key}"
        if kind == "trial":
            return f"Trial: {(_source(db, key) or {}).get('name') or key}"
    except Exception:  # noqa: BLE001
        pass
    return ref


def _register() -> None:
    engine.RISK.update(RISK)
    engine.ALLOWED.update(ALLOWED)
    engine.KINDS[CRM] = sys.modules[__name__]
    if scan not in engine.SCANNERS:
        engine.SCANNERS.append(scan)


_register()
