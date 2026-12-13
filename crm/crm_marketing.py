"""
crm_marketing.py - AI Prowler CRM, Marketing: lists, campaigns, review
requests, referrals, marketing plans and results.

Rules (same as the rest of the CRM):
- The CRM never sends anything. A campaign makes one personal draft per
  person; a person reviews each one, sends it with AI Prowler's own
  send_sms / send_email (or their phone), then marks it sent.
- Opt-outs always win: Do not contact, text opt-outs and email opt-outs are
  checked for every draft (crm_messages.draft_message), and every campaign
  message carries an opt-out line.
- Writes go only to crm_ tables. Jobs, quotes and customers are only read.
- Nothing is deleted: lists, campaigns and plans are archived.
"""

import datetime
import json
import re
from typing import Optional

import crm_messages
from crm_db import CRMError, customer_display_name, reading, transaction
from crm_insights import CANCELLED_JOB, DONE_JOB
from crm_schema import utcnow_iso

LIST_KINDS = ("customers", "leads")
CUSTOMER_FILTERS = ("tags", "status", "health", "city", "service_type", "source",
                    "min_months_since_job", "max_months_since_job", "min_jobs", "has_email", "has_phone")
LEAD_FILTERS = ("status", "source", "interest", "has_email", "has_phone")
CAMPAIGN_STATUSES = ("draft", "drafted", "done", "archived")
PLAN_METRICS = ("jobs", "revenue", "leads", "deals_won", "reviews")
STEP_KINDS = ("campaign", "review_requests", "flyer", "ad", "event", "task")
REVIEW_GAP_DAYS = 90      # never ask the same customer for a review more often than this
REVIEW_LOOKBACK_DAYS = 14  # jobs completed / requests rated in this window can get a review request
RESULT_WINDOW_DAYS = 60    # jobs on the calendar within this many days after a message count for it
REPLY_WINDOW_DAYS = 14

SMS_OPT_OUT = " Reply STOP to opt out."
EMAIL_OPT_OUT = "\n\n{business_name}\nDon't want these emails? Reply STOP and we'll take you off the list."

MARKETING_TEMPLATES = {
    "review_request": ("any", "How did we do?",
        "Hi {first_name}, thank you for choosing {business_name}! If you were happy with our work, "
        "would you leave us a quick review? It really helps. {review_link}"),
    "referral_thanks": ("any", "Thank you for the referral",
        "Hi {first_name}, thank you for sending {referred_name} our way! We really appreciate it. "
        "- {business_name}"),
    "seasonal_reminder": ("any", "Time for your {service_type}?",
        "Hi {first_name}, it's that time of year again. Would you like us to schedule your "
        "{service_type}? Reply and we'll find a time. - {business_name}"),
    "trial_check_in": ("email", "How is your AI Prowler trial going?",
        "Hi {first_name}, you're a few days into your AI Prowler trial. Want a quick walkthrough "
        "of jobs, routes and invoices on your phone? Reply with a good time. - {business_name}"),
    # Ready-made AI Prowler sales messages (2026-12-06, Jamie: "make this easy").
    "trial_welcome": ("any", "Welcome to your AI Prowler free trial",
        "Hi {first_name}, welcome to AI Prowler! Your free trial is ready. A good first step: add one "
        "customer and one job, then open the Jobs app on your phone. Want a free 15-minute walkthrough? "
        "Just reply with a good time. - {business_name}"),
    "trial_ending": ("any", "Your AI Prowler trial ends soon",
        "Hi {first_name}, your AI Prowler trial ends in a few days. To keep your customers, jobs and "
        "invoices, reply and we'll help you pick a plan. Questions? We're happy to help. - {business_name}"),
    "setup_check_in": ("any", "How is AI Prowler working for you?",
        "Hi {first_name}, you've been on AI Prowler for a couple of weeks. Is everything set up the way "
        "you want? If anything is confusing, reply and we'll sort it out together. - {business_name}"),
    "renewal_coming": ("any", "Your AI Prowler renewal is coming up",
        "Hi {first_name}, your AI Prowler plan renews next month. Nothing to do if you're happy. If you'd "
        "like to change your plan or add people, just reply. Thank you for being a customer! - {business_name}"),
    "new_feature": ("any", "New in AI Prowler",
        "Hi {first_name}, we've added something new to AI Prowler: a built-in CRM to keep track of your "
        "customers, sales and marketing in one place. Reply if you'd like a quick tour. - {business_name}"),
    "we_miss_you": ("any", "We'd love to have you back",
        "Hi {first_name}, it's been a while! AI Prowler has improved a lot since you tried it. Would you "
        "like a fresh free trial or a quick look at what's new? Just reply. - {business_name}"),
}
# Shown first in the template lists when the CRM is set up for Software sales.
SOFTWARE_TEMPLATES = ("trial_welcome", "trial_check_in", "trial_ending", "setup_check_in", "renewal_coming",
                      "new_feature", "we_miss_you")

# Ready-made plans. Steps: (day offset from start, kind, title, list preset or None, template or None).
LIST_PRESETS = {
    "win_back": ("Win back: no job in 12+ months", "customers", {"min_months_since_job": 12, "min_jobs": 1}),
    "recent_customers": ("Customers with a job in the last 12 months", "customers",
                         {"max_months_since_job": 12, "min_jobs": 1}),
    "open_leads": ("Open leads", "leads", {"status": "open"}),
    "trial_leads": ("Leads on a trial", "leads", {"status": "open", "interest": "trial"}),
}
PLAN_TEMPLATES = {
    "spring_kickoff": {
        "label": "Spring kickoff", "metric": "jobs", "target": 20, "days": 60,
        "goal": "Fill the spring schedule with jobs from past customers",
        "steps": [(0, "campaign", "Spring reminder to last year's customers", "recent_customers", "seasonal_reminder"),
                  (7, "flyer", "Door hangers in the best neighborhoods", None, None),
                  (21, "campaign", "Second reminder to anyone who did not book", "recent_customers", "seasonal_reminder"),
                  (30, "review_requests", "Ask spring customers for reviews", None, None)],
    },
    "win_back": {
        "label": "Win back last year's customers", "metric": "jobs", "target": 10, "days": 45,
        "goal": "Bring back customers who have not booked in over a year",
        "steps": [(0, "campaign", "We'd love to help again", "win_back", "win_back"),
                  (14, "task", "Call the best win-back customers who did not reply", None, None),
                  (30, "campaign", "Last reminder before the season fills up", "win_back", "win_back")],
    },
    "ask_for_reviews": {
        "label": "Ask for reviews", "metric": "reviews", "target": 15, "days": 30,
        "goal": "Get more online reviews from happy customers",
        "steps": [(0, "review_requests", "Review requests for recent jobs", None, None),
                  (14, "review_requests", "Review requests for recent jobs", None, None),
                  (28, "review_requests", "Review requests for recent jobs", None, None)],
    },
    "trial_to_paid": {
        "label": "Trial to paid (AI Prowler sales)", "metric": "deals_won", "target": 5, "days": 30,
        "goal": "Turn AI Prowler trials into paying customers",
        "steps": [(2, "campaign", "Trial check-in and walkthrough offer", "trial_leads", "trial_check_in"),
                  (10, "task", "Call every trial that has not entered a job yet", None, None),
                  (25, "campaign", "Trial ends soon: pick a plan", "trial_leads", None)],
    },
}


# -- small helpers ----------------------------------------------------------------------------

class _Blank(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def _today() -> datetime.date:
    return datetime.date.today()


def _day(value, required: bool = True) -> Optional[str]:
    """YYYY-MM-DD from '2026-03-01', 'today', 'tomorrow', 'in 2 weeks'."""
    if value in (None, ""):
        if required:
            raise CRMError("A date is required.")
        return None
    if isinstance(value, datetime.date):
        return value.isoformat()[:10]
    s = str(value).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            datetime.date.fromisoformat(s)
        except ValueError:
            raise CRMError(f"{s!r} is not a real date.")
        return s
    import crm_service
    return crm_service.parse_when(s).astimezone().date().isoformat()


def _date(value) -> Optional[datetime.date]:
    try:
        return datetime.date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def _money(v) -> float:
    try:
        return round(float(str(v).replace("$", "").replace(",", "") or 0), 2)
    except ValueError:
        raise CRMError(f"{v!r} is not an amount of money.")


def _has_table(conn, name) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def _meta(db_path, key, default=""):
    with reading(db_path) as conn:
        row = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row and row["value"] else default


def _set_meta(db_path, key, value):
    with transaction(db_path) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def seed_templates(db_path: str) -> None:
    """Add the marketing message templates once (never overwrites edits)."""
    crm_messages.seed_templates(db_path)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        for name, (channel, subject, body) in MARKETING_TEMPLATES.items():
            conn.execute("INSERT OR IGNORE INTO crm_templates (name, channel, subject, body, created_at, "
                         "last_edited_by, last_edited_at) VALUES (?,?,?,?,?, 'crm', ?)",
                         (name, channel, subject, body, now, now))


def get_review_link(db_path: str) -> str:
    return _meta(db_path, "review_link")


def set_review_link(db_path: str, link: str) -> str:
    link = (link or "").strip()
    if link and not re.match(r"^https?://", link):
        raise CRMError("The review link should start with https://")
    _set_meta(db_path, "review_link", link)
    return link


# -- lists ------------------------------------------------------------------------------------

def _clean_filters(kind: str, filters: dict) -> dict:
    allowed = CUSTOMER_FILTERS if kind == "customers" else LEAD_FILTERS
    bad = set(filters) - set(allowed)
    if bad:
        raise CRMError(f"Unknown filter(s) for {kind}: {', '.join(sorted(bad))}. Use: {', '.join(allowed)}.")
    out = {}
    for k, v in filters.items():
        if v in (None, "", [], False):
            continue
        if k in ("min_months_since_job", "max_months_since_job", "min_jobs"):
            v = int(v)
        elif k == "tags":
            v = [t.strip().lower() for t in (v.split(",") if isinstance(v, str) else v) if str(t).strip()]
        elif k in ("has_email", "has_phone"):
            v = bool(v)
        else:
            v = str(v).strip()
        out[k] = v
    return out


def save_list(db_path: str, name: str, kind: str = "customers", filters: Optional[dict] = None,
              list_id: int = 0, active: Optional[bool] = None, actor: str = "assistant") -> dict:
    """Add a list (list_id 0) or change one. filters replace the old ones when given."""
    if kind not in LIST_KINDS:
        raise CRMError("A list is of customers or leads.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if not list_id:
            if not (name or "").strip():
                raise CRMError("A list needs a name.")
            f = _clean_filters(kind, filters or {})
            list_id = conn.execute(
                "INSERT INTO crm_lists (name, kind, filters, created_by, created_at, last_edited_by, last_edited_at) "
                "VALUES (?,?,?,?,?,?,?)", (name.strip(), kind, json.dumps(f, sort_keys=True), actor, now, actor, now)).lastrowid
        else:
            row = conn.execute("SELECT * FROM crm_lists WHERE list_id = ?", (list_id,)).fetchone()
            if row is None:
                raise CRMError(f"No list #{list_id}.")
            f = _clean_filters(row["kind"], filters) if filters is not None else json.loads(row["filters"])
            conn.execute("UPDATE crm_lists SET name = ?, filters = ?, is_active = ?, last_edited_by = ?, "
                         "last_edited_at = ? WHERE list_id = ?",
                         ((name or row["name"]).strip(), json.dumps(f, sort_keys=True),
                          row["is_active"] if active is None else int(bool(active)), actor, now, list_id))
    return get_list(db_path, list_id)


def preset_list(db_path: str, preset: str, actor: str = "assistant") -> dict:
    """Find or make one of the ready-made lists (win_back, recent_customers, open_leads, trial_leads)."""
    if preset not in LIST_PRESETS:
        raise CRMError(f"No ready-made list {preset!r}. Choose: {', '.join(LIST_PRESETS)}.")
    name, kind, filters = LIST_PRESETS[preset]
    with reading(db_path) as conn:
        row = conn.execute("SELECT list_id FROM crm_lists WHERE name = ? AND is_active = 1", (name,)).fetchone()
    if row:
        return get_list(db_path, row["list_id"], members=False)
    return save_list(db_path, name, kind, filters, actor=actor)


def get_list(db_path: str, list_id: int, members: bool = True) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_lists WHERE list_id = ?", (list_id,)).fetchone()
    if row is None:
        raise CRMError(f"No list #{list_id}.")
    out = dict(row)
    out["filters"] = json.loads(out["filters"] or "{}")
    if members:
        out["members"] = list_members(db_path, list_id)
        out["count"] = len(out["members"])
    return out


def list_lists(db_path: str, include_inactive: bool = False) -> list:
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_lists" + ("" if include_inactive else " WHERE is_active = 1") + " ORDER BY name")]
    for r in rows:
        r["filters"] = json.loads(r["filters"] or "{}")
        r["count"] = len(_members(db_path, r["kind"], r["filters"]))
    return rows


def list_members(db_path: str, list_id: int) -> list:
    with reading(db_path) as conn:
        row = conn.execute("SELECT kind, filters FROM crm_lists WHERE list_id = ?", (list_id,)).fetchone()
    if row is None:
        raise CRMError(f"No list #{list_id}.")
    return _members(db_path, row["kind"], json.loads(row["filters"] or "{}"))


def preview_members(db_path: str, kind: str = "customers", filters: Optional[dict] = None) -> list:
    if kind not in LIST_KINDS:
        raise CRMError("A list is of customers or leads.")
    return _members(db_path, kind, _clean_filters(kind, filters or {}))


def _members(db_path: str, kind: str, f: dict) -> list:
    if kind == "leads":
        return _lead_members(db_path, f)
    today = _today()
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT c.*, p.crm_status, p.tags, p.health_score FROM customers c "
            "LEFT JOIN crm_customer_profile p ON p.customer_id = c.customer_id")]
        jobs = {}
        if _has_table(conn, "jobs"):
            for j in conn.execute("SELECT customer_id, service_date, service_type, job_status FROM jobs "
                                  "WHERE customer_id IS NOT NULL"):
                st = (j["job_status"] or "").lower()
                if st in CANCELLED_JOB:
                    continue
                d = _date(j["service_date"])
                info = jobs.setdefault(j["customer_id"], {"done": 0, "last": None, "services": set()})
                if j["service_type"]:
                    info["services"].add(j["service_type"].strip().lower())
                if d and (st in DONE_JOB or d < today):
                    info["done"] += 1 if st in DONE_JOB else 0
                    info["last"] = max(filter(None, (info["last"], d)))
    out = []
    for c in rows:
        status = c["crm_status"] or ("Inactive" if (c.get("status") or "").lower() == "inactive" else "Active")
        tags = [t for t in (c.get("tags") or "").split(",") if t]
        j = jobs.get(c["customer_id"], {"done": 0, "last": None, "services": set()})
        months = (today - j["last"]).days / 30.44 if j["last"] else None
        if "status" in f:
            if status.lower() != f["status"].lower():
                continue
        elif status in ("Inactive", "Do not contact"):
            continue          # unless asked for by status, lists leave these out
        if "tags" in f and not set(f["tags"]) & set(tags):
            continue
        if "source" in f and f"source:{f['source'].lower()}" not in tags:
            continue
        if "health" in f and (c.get("health_score") or "").lower() != f["health"].lower():
            continue
        if "city" in f and (c.get("city") or "").strip().lower() != f["city"].lower():
            continue
        if "service_type" in f and not any(f["service_type"].lower() in s for s in j["services"]):
            continue
        if "min_jobs" in f and j["done"] < f["min_jobs"]:
            continue
        if "min_months_since_job" in f and (months is None or months < f["min_months_since_job"]):
            continue
        if "max_months_since_job" in f and (months is None or months > f["max_months_since_job"]):
            continue
        if f.get("has_email") and not c.get("email"):
            continue
        if f.get("has_phone") and not c.get("phone"):
            continue
        out.append({"customer_id": c["customer_id"], "lead_id": None, "name": customer_display_name(c),
                    "phone": c.get("phone"), "email": c.get("email"), "status": status,
                    "last_job": j["last"].isoformat() if j["last"] else None, "jobs_done": j["done"]})
    out.sort(key=lambda r: r["name"].lower())
    return out


def _lead_members(db_path: str, f: dict) -> list:
    sql, args = "SELECT * FROM crm_leads WHERE 1 = 1", []
    sql += " AND status = ?"
    args.append(f.get("status") or "open")
    if f.get("source"):
        sql += " AND source = ?"
        args.append(f["source"].lower())
    if f.get("interest"):
        sql += " AND lower(COALESCE(interest,'') || ' ' || COALESCE(extra,'')) LIKE ?"
        args.append(f"%{f['interest'].lower()}%")
    if f.get("has_email"):
        sql += " AND COALESCE(email,'') <> ''"
    if f.get("has_phone"):
        sql += " AND COALESCE(phone,'') <> ''"
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY name", args)]
    return [{"customer_id": None, "lead_id": r["lead_id"], "name": r["name"], "phone": r["phone"],
             "email": r["email"], "status": r["status"], "source": r["source"]} for r in rows]


# -- campaigns --------------------------------------------------------------------------------

def _template(db_path, name):
    seed_templates(db_path)
    tmap = {t["name"]: t for t in crm_messages.list_templates(db_path)}
    t = tmap.get((name or "").strip().lower())
    if not t:
        raise CRMError(f"No template named {name!r}. Templates: {', '.join(sorted(tmap))}.")
    return t


def save_campaign(db_path: str, name: str = "", list_id: int = 0, text: str = "", template: str = "",
                  channel: str = "", subject: str = "", send_on: str = "", cost=None, plan_id: int = 0,
                  campaign_id: int = 0, status: str = "", actor: str = "assistant") -> dict:
    """Add a campaign (campaign_id 0) or change one. text or template gives
    the message; placeholders: {first_name}, {name}, {company},
    {business_name}, {review_link}, {service_type}."""
    if template:
        t = _template(db_path, template)
        text, subject = t["body"], subject or t["subject"]
        channel = channel or t["channel"]
    if channel and channel not in ("sms", "email", "any"):
        raise CRMError("Channel must be sms, email or any (each person's preferred way).")
    if status and status not in CAMPAIGN_STATUSES:
        raise CRMError(f"Campaign status must be one of: {', '.join(CAMPAIGN_STATUSES)}.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if list_id and conn.execute("SELECT 1 FROM crm_lists WHERE list_id = ?", (list_id,)).fetchone() is None:
            raise CRMError(f"No list #{list_id}.")
        if plan_id and conn.execute("SELECT 1 FROM crm_plans WHERE plan_id = ?", (plan_id,)).fetchone() is None:
            raise CRMError(f"No plan #{plan_id}.")
        if not campaign_id:
            if not (name or "").strip():
                raise CRMError("A campaign needs a name.")
            if not (text or "").strip():
                raise CRMError("A campaign needs a message: give text or a template.")
            campaign_id = conn.execute(
                "INSERT INTO crm_campaigns (name, list_id, plan_id, channel, subject, body, send_on, cost, status, "
                "created_by, created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?, 'draft', ?,?,?,?)",
                (name.strip(), list_id or None, plan_id or None, channel or "any", subject or None, text.strip(),
                 _day(send_on, required=False), _money(cost or 0), actor, now, actor, now)).lastrowid
        else:
            row = conn.execute("SELECT * FROM crm_campaigns WHERE campaign_id = ?", (campaign_id,)).fetchone()
            if row is None:
                raise CRMError(f"No campaign #{campaign_id}.")
            if row["status"] in ("drafted", "done") and (text or list_id or channel):
                raise CRMError("Drafts are already made for this campaign. Start a new campaign to change "
                               "the message, list or channel.")
            conn.execute(
                "UPDATE crm_campaigns SET name = ?, list_id = ?, plan_id = ?, channel = ?, subject = ?, body = ?, "
                "send_on = ?, cost = ?, status = ?, last_edited_by = ?, last_edited_at = ? WHERE campaign_id = ?",
                ((name or row["name"]).strip(), list_id or row["list_id"], plan_id or row["plan_id"],
                 channel or row["channel"], subject or row["subject"], (text or row["body"]).strip(),
                 _day(send_on, required=False) if send_on else row["send_on"],
                 _money(cost) if cost not in (None, "") else row["cost"], status or row["status"],
                 actor, now, campaign_id))
    return get_campaign(db_path, campaign_id)


def get_campaign(db_path: str, campaign_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT c.*, l.name AS list_name FROM crm_campaigns c "
                           "LEFT JOIN crm_lists l ON l.list_id = c.list_id WHERE c.campaign_id = ?",
                           (campaign_id,)).fetchone()
        if row is None:
            raise CRMError(f"No campaign #{campaign_id}.")
        out = dict(row)
        out["counts"] = {r["status"]: r["n"] for r in conn.execute(
            "SELECT status, COUNT(*) AS n FROM crm_campaign_drafts WHERE campaign_id = ? GROUP BY status",
            (campaign_id,))}
    return out


def list_campaigns(db_path: str, status: str = "", plan_id: int = 0) -> list:
    sql, args = "SELECT campaign_id FROM crm_campaigns WHERE 1 = 1", []
    if status:
        sql += " AND status = ?"
        args.append(status)
    else:
        sql += " AND status <> 'archived'"
    if plan_id:
        sql += " AND plan_id = ?"
        args.append(plan_id)
    with reading(db_path) as conn:
        ids = [r[0] for r in conn.execute(sql + " ORDER BY COALESCE(send_on, '9999'), campaign_id", args)]
    return [get_campaign(db_path, i) for i in ids]


def _with_opt_out(body: str, channel: str, business: str) -> str:
    if channel == "email":
        return body.rstrip() + EMAIL_OPT_OUT.replace("{business_name}", business)
    if "stop" not in body.lower():
        return body.rstrip() + SMS_OPT_OUT
    return body


def _lead_draft(db_path: str, lead_id: int, text: str, subject: Optional[str], channel: str, extra: dict) -> dict:
    import crm_sales
    lead = crm_sales.get_lead(db_path, lead_id)
    values = _Blank(first_name=(lead["name"] or "").split(" ")[0] or lead["name"], name=lead["name"],
                    last_name=" ".join((lead["name"] or "").split(" ")[1:]), company=lead.get("company") or "",
                    business_name=crm_messages.get_business_name(db_path))
    values.update(extra)
    body = text.format_map(values)
    subject = subject.format_map(values) if subject else None
    if channel in ("", "any", None):
        channel = "sms" if lead.get("phone") else "email"
    to = lead.get("email") if channel == "email" else lead.get("phone")
    blocked = None
    if lead["status"] != "open":
        blocked = f"This lead is {lead['status']}."
    elif lead["extra"].get("do_not_contact"):
        blocked = "This lead asked not to be contacted."
    elif not to:
        blocked = f"This lead has no {'email address' if channel == 'email' else 'phone number'}."
    elif re.search(r"\{[a-z_]+\}", body):
        blocked = "Some placeholders could not be filled in: " + ", ".join(sorted(set(re.findall(r"\{[a-z_]+\}", body))))
    return {"channel": channel, "to": to, "subject": subject, "body": body, "can_send": blocked is None,
            "blocked_reason": blocked}


def build_drafts(db_path: str, campaign_id: int, actor: str = "assistant") -> dict:
    """Make one personal draft for each person on the campaign's list.
    Running it again only adds people who joined the list since; existing
    drafts are kept. Returns counts."""
    camp = get_campaign(db_path, campaign_id)
    if camp["status"] == "archived":
        raise CRMError("This campaign is archived.")
    if not camp["list_id"]:
        raise CRMError("Pick a list for this campaign first.")
    seed_templates(db_path)
    business = crm_messages.get_business_name(db_path)
    extra = {"review_link": get_review_link(db_path) or "{review_link}"}
    members = list_members(db_path, camp["list_id"])
    with reading(db_path) as conn:
        have = {(r["customer_id"] or "", r["lead_id"] or 0) for r in conn.execute(
            "SELECT customer_id, lead_id FROM crm_campaign_drafts WHERE campaign_id = ?", (campaign_id,))}
        services = {}
        if _has_table(conn, "jobs"):
            for j in conn.execute("SELECT customer_id, service_type FROM jobs WHERE customer_id IS NOT NULL "
                                  "AND COALESCE(service_type,'') <> '' ORDER BY service_date"):
                services[j["customer_id"]] = j["service_type"]
    added = {"ready": 0, "blocked": 0}
    rows = []
    for m in members:
        key = (m["customer_id"] or "", m["lead_id"] or 0)
        if key in have:
            continue
        ex = dict(extra, service_type=services.get(m["customer_id"], "service"))
        try:
            if m["customer_id"]:
                d = crm_messages.draft_message(db_path, m["customer_id"], text=camp["body"],
                                               channel=None if camp["channel"] == "any" else camp["channel"],
                                               extra=ex)
                if d.get("subject") is None and camp["subject"]:
                    d["subject"] = camp["subject"].format_map(_Blank(ex, first_name=m["name"].split(" ")[0],
                                                                     business_name=business))
            else:
                d = _lead_draft(db_path, m["lead_id"], camp["body"], camp["subject"], camp["channel"], ex)
        except CRMError as e:
            d = {"channel": camp["channel"], "to": None, "subject": camp["subject"], "body": camp["body"],
                 "can_send": False, "blocked_reason": str(e)}
        if d["channel"] == "email" and not d.get("subject"):
            d["subject"] = (camp["subject"] or camp["name"]).format_map(_Blank(ex, business_name=business))
        body = _with_opt_out(d["body"], d["channel"], business)
        status = "ready" if d["can_send"] else "blocked"
        added[status] += 1
        rows.append((campaign_id, m["customer_id"], m["lead_id"], d["channel"], d.get("to"), d.get("subject"), body,
                     status, d.get("blocked_reason")))
    now = utcnow_iso()
    with transaction(db_path) as conn:
        for r in rows:
            conn.execute("INSERT OR IGNORE INTO crm_campaign_drafts (campaign_id, customer_id, lead_id, channel, to_addr, "
                         "subject, body, status, blocked_reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)", (*r, now))
        conn.execute("UPDATE crm_campaigns SET status = CASE WHEN status = 'draft' THEN 'drafted' ELSE status END, "
                     "drafted_at = COALESCE(drafted_at, ?), last_edited_by = ?, last_edited_at = ? WHERE campaign_id = ?",
                     (now, actor, now, campaign_id))
    return {"campaign_id": campaign_id, "added_ready": added["ready"], "added_blocked": added["blocked"],
            "already_had": len(have), "list_size": len(members)}


def list_drafts(db_path: str, campaign_id: int, status: str = "", limit: int = 500) -> list:
    sql = ("SELECT d.*, TRIM(COALESCE(c.first_name,'') || ' ' || COALESCE(c.last_name,'')) AS person, "
           "c.company_name, l.name AS lead_name FROM crm_campaign_drafts d "
           "LEFT JOIN customers c ON c.customer_id = d.customer_id "
           "LEFT JOIN crm_leads l ON l.lead_id = d.lead_id WHERE d.campaign_id = ?")
    args = [campaign_id]
    if status:
        sql += " AND d.status = ?"
        args.append(status)
    sql += " ORDER BY CASE d.status WHEN 'ready' THEN 0 WHEN 'blocked' THEN 1 ELSE 2 END, d.draft_id LIMIT ?"
    args.append(int(limit))
    with reading(db_path) as conn:
        out = []
        for r in conn.execute(sql, args):
            r = dict(r)
            person, company = r.pop("person") or "", r.pop("company_name") or ""
            r["who"] = r.pop("lead_name") or (f"{person} ({company})" if person and company else company or person)
            out.append(r)
    return out


def mark_draft(db_path: str, draft_id: int, status: str, actor: str = "assistant") -> dict:
    """After a person sends a draft (or decides not to), mark it sent or
    skipped. A sent draft is logged on the customer's timeline. A blocked
    draft can only be skipped."""
    if status not in ("sent", "skipped", "ready"):
        raise CRMError("Mark a draft sent, skipped, or ready (undo a skip).")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        d = conn.execute("SELECT d.*, c.name AS campaign FROM crm_campaign_drafts d JOIN crm_campaigns c "
                         "ON c.campaign_id = d.campaign_id WHERE d.draft_id = ?", (draft_id,)).fetchone()
        if d is None:
            raise CRMError(f"No draft #{draft_id}.")
        if d["status"] == "blocked" and status != "skipped":
            raise CRMError(f"This draft is blocked: {d['blocked_reason']}")
        if d["status"] == "sent" and status != "sent":
            raise CRMError("This draft is already marked sent.")
        conn.execute("UPDATE crm_campaign_drafts SET status = ?, sent_at = ?, marked_by = ? WHERE draft_id = ?",
                     (status, now if status == "sent" else None, actor, draft_id))
        if status == "sent" and d["lead_id"]:
            conn.execute("UPDATE crm_leads SET last_contact_at = ? WHERE lead_id = ?", (now, d["lead_id"]))
            conn.execute("INSERT INTO crm_sales_events (lead_id, kind, summary, user_id, occurred_at) "
                         "VALUES (?, ?, ?, ?, ?)", (d["lead_id"], d["channel"] or "note",
                                                    f"Campaign sent: {d['campaign']}", actor, now))
    if status == "sent" and d["customer_id"] and d["status"] != "sent":
        import crm_db
        crm_db.add_interaction(db_path, d["customer_id"], d["channel"] if d["channel"] in ("sms", "email", "whatsapp")
                               else "note", f"Campaign: {d['campaign']}", direction="out", body=d["body"],
                               source_ref=f"campaign_draft:{draft_id}", actor=actor)
    with reading(db_path) as conn:
        left = conn.execute("SELECT COUNT(*) FROM crm_campaign_drafts WHERE campaign_id = ? AND status = 'ready'",
                            (d["campaign_id"],)).fetchone()[0]
    if left == 0:
        with transaction(db_path) as conn:
            conn.execute("UPDATE crm_campaigns SET status = 'done', last_edited_at = ? "
                         "WHERE campaign_id = ? AND status = 'drafted'", (now, d["campaign_id"]))
    with reading(db_path) as conn:
        return dict(conn.execute("SELECT * FROM crm_campaign_drafts WHERE draft_id = ?", (draft_id,)).fetchone())


# -- review requests and referrals -------------------------------------------------------------

def review_candidates(db_path: str, days: int = REVIEW_LOOKBACK_DAYS) -> list:
    """Happy recent customers to ask for a review: a job completed in the last
    `days` days, or a request rated 4 or 5. Leaves out anyone asked in the
    last 90 days, anyone with a 1-2 rating lately, and Do not contact."""
    today = _today()
    since = (today - datetime.timedelta(days=int(days))).isoformat()
    gap = (today - datetime.timedelta(days=REVIEW_GAP_DAYS)).isoformat()
    found = {}
    with reading(db_path) as conn:
        if _has_table(conn, "jobs"):
            for j in conn.execute("SELECT job_id, customer_id, service_date, service_type, job_status FROM jobs "
                                  "WHERE customer_id IS NOT NULL AND substr(service_date, 1, 10) BETWEEN ? AND ?",
                                  (since, today.isoformat())):
                if (j["job_status"] or "").lower() in DONE_JOB:
                    found.setdefault(j["customer_id"], (f"job:{j['job_id']}",
                                                        f"{j['service_type'] or 'Job'} on {j['service_date'][:10]}"))
        for r in conn.execute("SELECT request_id, customer_id, title, satisfaction_score FROM crm_service_requests "
                              "WHERE satisfaction_score >= 4 AND substr(COALESCE(satisfaction_at, last_edited_at), 1, 10) >= ?", (since,)):
            found.setdefault(r["customer_id"], (f"request:{r['request_id']}",
                                                f"Rated {r['satisfaction_score']}/5: {r['title']}"))
        asked = {r[0] for r in conn.execute("SELECT customer_id FROM crm_review_requests "
                                            "WHERE substr(drafted_at, 1, 10) >= ? AND status <> 'skipped'", (gap,))}
        unhappy = {r[0] for r in conn.execute("SELECT customer_id FROM crm_service_requests WHERE satisfaction_score "
                                              "BETWEEN 1 AND 2 AND substr(COALESCE(satisfaction_at, last_edited_at), 1, 10) >= ?", (gap,))}
        people = {r["customer_id"]: r for r in conn.execute(
            "SELECT c.*, p.crm_status FROM customers c LEFT JOIN crm_customer_profile p "
            "ON p.customer_id = c.customer_id")}
    out = []
    for cid, (ref, why) in found.items():
        c = people.get(cid)
        if c is None or cid in asked or cid in unhappy or c["crm_status"] == "Do not contact":
            continue
        out.append({"customer_id": cid, "name": customer_display_name(c), "ref": ref, "why": why})
    out.sort(key=lambda r: r["name"].lower())
    return out


def draft_review_request(db_path: str, customer_id: str, ref: str = "", channel: str = "",
                         actor: str = "assistant") -> dict:
    """Draft the review request for one customer and remember it was asked."""
    link = get_review_link(db_path)
    if not link:
        raise CRMError("Add your review link first (for example your Google review page).")
    seed_templates(db_path)
    d = crm_messages.draft_message(db_path, customer_id, template="review_request", channel=channel or None,
                                   extra={"review_link": link})
    if d["can_send"]:
        now = utcnow_iso()
        with transaction(db_path) as conn:
            d["review_request_id"] = conn.execute(
                "INSERT INTO crm_review_requests (customer_id, ref, drafted_by, drafted_at) VALUES (?,?,?,?)",
                (customer_id, ref or None, actor, now)).lastrowid
    return d


def mark_review_request(db_path: str, review_request_id: int, status: str = "sent") -> dict:
    if status not in ("sent", "skipped"):
        raise CRMError("Mark a review request sent or skipped.")
    with transaction(db_path) as conn:
        cur = conn.execute("UPDATE crm_review_requests SET status = ?, sent_at = ? WHERE review_request_id = ?",
                           (status, utcnow_iso() if status == "sent" else None, review_request_id))
        if cur.rowcount == 0:
            raise CRMError(f"No review request #{review_request_id}.")
    return {"review_request_id": review_request_id, "status": status}


def add_referral(db_path: str, referrer_id: str, referred_customer_id: str = "", referred_lead_id: int = 0,
                 note: str = "", actor: str = "assistant") -> dict:
    """Record who referred whom and draft a thank-you to the referrer."""
    if bool(referred_customer_id) == bool(referred_lead_id):
        raise CRMError("Give the new customer's id or the lead's number (one of them).")
    if referred_customer_id == referrer_id:
        raise CRMError("A customer cannot refer themselves.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        ref = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (referrer_id,)).fetchone()
        if ref is None:
            raise CRMError(f"No customer with id {referrer_id!r}.")
        if referred_customer_id:
            row = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (referred_customer_id,)).fetchone()
            if row is None:
                raise CRMError(f"No customer with id {referred_customer_id!r}.")
            referred_name = customer_display_name(row)
        else:
            row = conn.execute("SELECT name FROM crm_leads WHERE lead_id = ?", (referred_lead_id,)).fetchone()
            if row is None:
                raise CRMError(f"No lead #{referred_lead_id}.")
            referred_name = row["name"]
            conn.execute("UPDATE crm_leads SET source = COALESCE(source, 'referral') WHERE lead_id = ?",
                         (referred_lead_id,))
        rid = conn.execute("INSERT INTO crm_referrals (referrer_id, referred_customer_id, referred_lead_id, note, "
                           "created_by, created_at) VALUES (?,?,?,?,?,?)",
                           (referrer_id, referred_customer_id or None, referred_lead_id or None, note or None,
                            actor, now)).lastrowid
    seed_templates(db_path)
    draft = crm_messages.draft_message(db_path, referrer_id, template="referral_thanks",
                                       extra={"referred_name": referred_name.split(" (")[0]})
    return {"referral_id": rid, "referrer": customer_display_name(ref), "referred": referred_name, "thank_you": draft}


def list_referrals(db_path: str, customer_id: str = "") -> list:
    sql = ("SELECT r.*, a.first_name AS a_first, a.last_name AS a_last, a.company_name AS a_company, "
           "b.first_name AS b_first, b.last_name AS b_last, b.company_name AS b_company, l.name AS lead_name "
           "FROM crm_referrals r JOIN customers a ON a.customer_id = r.referrer_id "
           "LEFT JOIN customers b ON b.customer_id = r.referred_customer_id "
           "LEFT JOIN crm_leads l ON l.lead_id = r.referred_lead_id WHERE r.is_active = 1")
    args = []
    if customer_id:
        sql += " AND (r.referrer_id = ? OR r.referred_customer_id = ?)"
        args = [customer_id, customer_id]
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY r.created_at DESC", args)]
    out = []
    for r in rows:
        out.append({"referral_id": r["referral_id"], "referrer_id": r["referrer_id"],
                    "referrer": customer_display_name({"first_name": r["a_first"], "last_name": r["a_last"],
                                                       "company_name": r["a_company"]}),
                    "referred_customer_id": r["referred_customer_id"], "referred_lead_id": r["referred_lead_id"],
                    "referred": r["lead_name"] or customer_display_name(
                        {"first_name": r["b_first"], "last_name": r["b_last"], "company_name": r["b_company"],
                         "customer_id": r["referred_customer_id"]}),
                    "note": r["note"], "created_at": r["created_at"]})
    return out


# -- marketing plans --------------------------------------------------------------------------

def create_plan(db_path: str, name: str = "", goal: str = "", metric: str = "", target=None, start: str = "",
                end: str = "", budget=0, template: str = "", notes: str = "", actor: str = "assistant") -> dict:
    """Make a plan (status draft). With a template, its steps, lists and
    campaign messages are filled in; everything can be changed before the
    owner approves it."""
    t = None
    if template:
        t = PLAN_TEMPLATES.get(template)
        if t is None:
            raise CRMError(f"No plan template {template!r}. Choose: {', '.join(PLAN_TEMPLATES)}.")
    metric = metric or (t["metric"] if t else "")
    if metric and metric not in PLAN_METRICS:
        raise CRMError(f"Goal measure must be one of: {', '.join(PLAN_METRICS)}.")
    start_d = _day(start, required=False) or _today().isoformat()
    end_d = _day(end, required=False) or (datetime.date.fromisoformat(start_d) +
                                          datetime.timedelta(days=t["days"] if t else 30)).isoformat()
    if end_d < start_d:
        raise CRMError("The plan ends before it starts.")
    name = (name or "").strip() or (t["label"] if t else "")
    if not name:
        raise CRMError("A plan needs a name.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        plan_id = conn.execute(
            "INSERT INTO crm_plans (name, goal, goal_metric, goal_target, start_date, end_date, budget, template, notes, "
            "created_by, created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, goal or (t["goal"] if t else None), metric or None,
             float(target) if target not in (None, "") else (t["target"] if t else None), start_d, end_d,
             _money(budget or 0), template or None, notes or None, actor, now, actor, now)).lastrowid
    if t:
        s0 = datetime.date.fromisoformat(start_d)
        for offset, kind, title, preset, tmpl in t["steps"]:
            due = min(s0 + datetime.timedelta(days=offset), datetime.date.fromisoformat(end_d)).isoformat()
            campaign_id = 0
            if kind == "campaign":
                lst = preset_list(db_path, preset, actor=actor) if preset else None
                if tmpl:
                    c = save_campaign(db_path, title, list_id=lst["list_id"] if lst else 0, template=tmpl,
                                      send_on=due, plan_id=plan_id, actor=actor)
                else:
                    c = save_campaign(db_path, title, list_id=lst["list_id"] if lst else 0, send_on=due,
                                      plan_id=plan_id, actor=actor,
                                      text="Hi {first_name}, " + title.lower() + ". Reply with any questions. "
                                           "- {business_name}")
                campaign_id = c["campaign_id"]
            add_step(db_path, plan_id, due, title, kind=kind, campaign_id=campaign_id, actor=actor)
    return get_plan(db_path, plan_id)


def get_plan(db_path: str, plan_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_plans WHERE plan_id = ?", (plan_id,)).fetchone()
        if row is None:
            raise CRMError(f"No plan #{plan_id}.")
        plan = dict(row)
        plan["steps"] = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_plan_steps WHERE plan_id = ? ORDER BY due_date, step_id", (plan_id,))]
    return plan


def list_plans(db_path: str, status: str = "") -> list:
    with reading(db_path) as conn:
        if status:
            rows = conn.execute("SELECT plan_id FROM crm_plans WHERE status = ? ORDER BY start_date", (status,))
        else:
            rows = conn.execute("SELECT plan_id FROM crm_plans WHERE status <> 'archived' ORDER BY start_date")
        ids = [r[0] for r in rows]
    return [get_plan(db_path, i) for i in ids]


def update_plan(db_path: str, plan_id: int, actor: str = "assistant", **fields) -> dict:
    """Change a plan. status: approved (the owner's go-ahead: due steps then
    show on Today), done, archived, or draft (take approval back)."""
    allowed = {"name", "goal", "goal_metric", "goal_target", "start_date", "end_date", "budget", "notes", "status"}
    bad = set(fields) - allowed
    if bad:
        raise CRMError(f"Cannot change {', '.join(sorted(bad))} on a plan.")
    if "status" in fields and fields["status"] not in ("draft", "approved", "done", "archived"):
        raise CRMError("Plan status must be draft, approved, done or archived.")
    if fields.get("goal_metric") and fields["goal_metric"] not in PLAN_METRICS:
        raise CRMError(f"Goal measure must be one of: {', '.join(PLAN_METRICS)}.")
    for k in ("start_date", "end_date"):
        if k in fields:
            fields[k] = _day(fields[k])
    if "budget" in fields:
        fields["budget"] = _money(fields["budget"])
    if not fields:
        raise CRMError("Nothing to change.")
    get_plan(db_path, plan_id)
    now = utcnow_iso()
    if fields.get("status") == "approved":
        fields["approved_by"], fields["approved_at"] = actor, now
    sets = ", ".join(f"{k} = ?" for k in fields)
    with transaction(db_path) as conn:
        conn.execute(f"UPDATE crm_plans SET {sets}, last_edited_by = ?, last_edited_at = ? WHERE plan_id = ?",
                     (*fields.values(), actor, now, plan_id))
    return get_plan(db_path, plan_id)


def add_step(db_path: str, plan_id: int, due: str, title: str, kind: str = "task", owner: str = "",
             cost=0, campaign_id: int = 0, notes: str = "", actor: str = "assistant") -> dict:
    if kind not in STEP_KINDS:
        raise CRMError(f"Step kind must be one of: {', '.join(STEP_KINDS)}.")
    if not (title or "").strip():
        raise CRMError("A step needs a title.")
    get_plan(db_path, plan_id)
    now = utcnow_iso()
    with transaction(db_path) as conn:
        step_id = conn.execute(
            "INSERT INTO crm_plan_steps (plan_id, due_date, kind, title, owner, campaign_id, cost, notes, created_at, "
            "last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (plan_id, _day(due), kind, title.strip(), owner or None, campaign_id or None, _money(cost or 0),
             notes or None, now, actor, now)).lastrowid
    return get_step(db_path, step_id)


def get_step(db_path: str, step_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT s.*, p.name AS plan FROM crm_plan_steps s JOIN crm_plans p ON p.plan_id = s.plan_id "
                           "WHERE s.step_id = ?", (step_id,)).fetchone()
    if row is None:
        raise CRMError(f"No plan step #{step_id}.")
    return dict(row)


def update_step(db_path: str, step_id: int, actor: str = "assistant", **fields) -> dict:
    allowed = {"due_date", "kind", "title", "owner", "cost", "status", "notes", "campaign_id"}
    bad = set(fields) - allowed
    if bad:
        raise CRMError(f"Cannot change {', '.join(sorted(bad))} on a step.")
    if "status" in fields and fields["status"] not in ("open", "done", "skipped"):
        raise CRMError("Step status must be open, done or skipped.")
    if "kind" in fields and fields["kind"] not in STEP_KINDS:
        raise CRMError(f"Step kind must be one of: {', '.join(STEP_KINDS)}.")
    if "due_date" in fields:
        fields["due_date"] = _day(fields["due_date"])
    if "cost" in fields:
        fields["cost"] = _money(fields["cost"])
    if not fields:
        raise CRMError("Nothing to change.")
    get_step(db_path, step_id)
    now = utcnow_iso()
    if "status" in fields:
        fields["done_at"] = now if fields["status"] == "done" else None
    sets = ", ".join(f"{k} = ?" for k in fields)
    with transaction(db_path) as conn:
        conn.execute(f"UPDATE crm_plan_steps SET {sets}, last_edited_by = ?, last_edited_at = ? WHERE step_id = ?",
                     (*fields.values(), actor, now, step_id))
    return get_step(db_path, step_id)


def calendar(db_path: str, start: str = "", end: str = "", include_draft_plans: bool = True) -> list:
    """Plan steps and campaigns on dates, oldest first."""
    start = _day(start, required=False) or (_today() - datetime.timedelta(days=7)).isoformat()
    end = _day(end, required=False) or (_today() + datetime.timedelta(days=60)).isoformat()
    plan_states = ("draft", "approved") if include_draft_plans else ("approved",)
    q = ",".join("?" * len(plan_states))
    with reading(db_path) as conn:
        steps = [dict(r) for r in conn.execute(
            "SELECT s.*, p.name AS plan, p.status AS plan_status FROM crm_plan_steps s JOIN crm_plans p "
            f"ON p.plan_id = s.plan_id WHERE p.status IN ({q}) AND s.due_date BETWEEN ? AND ? "
            "ORDER BY s.due_date, s.step_id", (*plan_states, start, end))]
        linked = {s["campaign_id"] for s in steps if s["campaign_id"]}
        camps = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_campaigns WHERE status IN ('draft','drafted') AND send_on BETWEEN ? AND ? "
            "ORDER BY send_on", (start, end))]
    items = [{"date": s["due_date"], "type": "step", "id": s["step_id"], "title": s["title"], "kind": s["kind"],
              "plan": s["plan"], "plan_status": s["plan_status"], "status": s["status"], "owner": s["owner"],
              "campaign_id": s["campaign_id"], "plan_id": s["plan_id"]} for s in steps]
    items += [{"date": c["send_on"], "type": "campaign", "id": c["campaign_id"], "title": c["name"],
               "kind": "campaign", "plan": None, "plan_status": None, "status": c["status"], "owner": None,
               "campaign_id": c["campaign_id"], "plan_id": c["plan_id"]} for c in camps if c["campaign_id"] not in linked]
    items.sort(key=lambda i: (i["date"] or "", i["type"], i["id"]))
    return items


def marketing_today(db_path: str) -> dict:
    """What marketing needs doing today: open steps of approved plans that are
    due, campaigns whose send date has come (drafts to make or send), and
    happy customers to ask for a review."""
    today = _today().isoformat()
    with reading(db_path) as conn:
        steps = [dict(r) for r in conn.execute(
            "SELECT s.*, p.name AS plan FROM crm_plan_steps s JOIN crm_plans p ON p.plan_id = s.plan_id "
            "WHERE p.status = 'approved' AND s.status = 'open' AND s.due_date <= ? ORDER BY s.due_date", (today,))]
        camp_ids = [r[0] for r in conn.execute(
            "SELECT c.campaign_id FROM crm_campaigns c LEFT JOIN crm_plans p ON p.plan_id = c.plan_id "
            "WHERE c.status IN ('draft','drafted') AND c.send_on IS NOT NULL AND c.send_on <= ? "
            "AND (c.plan_id IS NULL OR p.status = 'approved') ORDER BY c.send_on", (today,))]
    return {"steps_due": steps, "campaigns_due": [get_campaign(db_path, i) for i in camp_ids],
            "review_candidates": review_candidates(db_path) if get_review_link(db_path) else []}


# -- results ----------------------------------------------------------------------------------

def _jobs_by_customer(conn) -> dict:
    out = {}
    if not _has_table(conn, "jobs"):
        return out
    for j in conn.execute("SELECT customer_id, service_date, job_status, quote_amount FROM jobs "
                          "WHERE customer_id IS NOT NULL"):
        if (j["job_status"] or "").lower() in CANCELLED_JOB or not _date(j["service_date"]):
            continue
        out.setdefault(j["customer_id"], []).append((_date(j["service_date"]), float(j["quote_amount"] or 0)))
    return out


def campaign_results(db_path: str, campaign_id: int = 0, plan_id: int = 0) -> list:
    """Per campaign: drafts, sent, replies within 14 days, jobs on the
    calendar within 60 days after a message was sent (and their value),
    leads who became customers, cost."""
    camps = [get_campaign(db_path, campaign_id)] if campaign_id else \
        [c for c in list_campaigns(db_path, plan_id=plan_id)] + \
        ([] if plan_id else [c for c in list_campaigns(db_path, status="archived")])
    out = []
    with reading(db_path) as conn:
        jobs = _jobs_by_customer(conn)
        for c in camps:
            sent = [dict(r) for r in conn.execute(
                "SELECT * FROM crm_campaign_drafts WHERE campaign_id = ? AND status = 'sent'", (c["campaign_id"],))]
            replies = jobs_n = converted = 0
            revenue = 0.0
            for d in sent:
                when = _date(d["sent_at"])
                if d["customer_id"]:
                    stop = (when + datetime.timedelta(days=REPLY_WINDOW_DAYS)).isoformat()
                    if conn.execute("SELECT 1 FROM crm_interactions WHERE customer_id = ? AND direction = 'in' "
                                    "AND occurred_at >= ? AND substr(occurred_at, 1, 10) <= ? LIMIT 1",
                                    (d["customer_id"], d["sent_at"], stop)).fetchone():
                        replies += 1
                    for jd, amt in jobs.get(d["customer_id"], []):
                        if when <= jd <= when + datetime.timedelta(days=RESULT_WINDOW_DAYS):
                            jobs_n += 1
                            revenue += amt
                elif d["lead_id"]:
                    lead = conn.execute("SELECT status, customer_id FROM crm_leads WHERE lead_id = ?",
                                        (d["lead_id"],)).fetchone()
                    if lead and lead["status"] == "converted":
                        converted += 1
                    if conn.execute("SELECT 1 FROM crm_sales_events WHERE lead_id = ? AND kind IN ('call','sms','email',"
                                    "'text','visit') AND occurred_at > ? AND summary NOT LIKE 'Campaign sent:%' LIMIT 1",
                                    (d["lead_id"], d["sent_at"])).fetchone():
                        replies += 1
            out.append({"campaign_id": c["campaign_id"], "name": c["name"], "status": c["status"],
                        "drafted": sum(c["counts"].values()), "sent": len(sent),
                        "blocked": c["counts"].get("blocked", 0), "replies": replies, "jobs": jobs_n,
                        "revenue": round(revenue, 2), "leads_converted": converted, "cost": c["cost"]})
    return out


def source_results(db_path: str, start: str = "", end: str = "") -> list:
    """Per lead source: leads, became customers, deals won and their value."""
    start = _day(start, required=False) or (_today() - datetime.timedelta(days=365)).isoformat()
    end = _day(end, required=False) or (_today() + datetime.timedelta(days=1)).isoformat()
    by = {}
    with reading(db_path) as conn:
        for l in conn.execute("SELECT lead_id, source, status FROM crm_leads WHERE substr(created_at, 1, 10) "
                              "BETWEEN ? AND ?", (start, end)):
            b = by.setdefault(l["source"] or "unknown", [0, 0, 0, 0.0])
            b[0] += 1
            b[1] += l["status"] == "converted"
            won = conn.execute("SELECT COUNT(*), COALESCE(SUM(value), 0) FROM crm_deals WHERE lead_id = ? "
                               "AND status = 'won'", (l["lead_id"],)).fetchone()
            b[2] += won[0]
            b[3] += won[1]
    return [{"source": k, "leads": v[0], "customers": v[1], "deals_won": v[2], "won_value": round(v[3], 2)}
            for k, v in sorted(by.items(), key=lambda x: -x[1][0])]


def plan_results(db_path: str, plan_id: int) -> dict:
    """Progress toward the plan's goal, spending against budget, and each
    campaign's results."""
    plan = get_plan(db_path, plan_id)
    camps = campaign_results(db_path, plan_id=plan_id)
    spent = round(sum(s["cost"] for s in plan["steps"]) +
                  sum(c["cost"] for c in camps if c["campaign_id"] not in
                      {s["campaign_id"] for s in plan["steps"] if s["campaign_id"]}), 2)
    start, end = plan["start_date"], plan["end_date"]
    metric, actual = plan["goal_metric"], None
    with reading(db_path) as conn:
        if metric == "jobs":
            actual = sum(c["jobs"] for c in camps)
        elif metric == "revenue":
            actual = round(sum(c["revenue"] for c in camps), 2)
        elif metric == "leads":
            actual = conn.execute("SELECT COUNT(*) FROM crm_leads WHERE substr(created_at, 1, 10) BETWEEN ? AND ?",
                                  (start, end)).fetchone()[0]
        elif metric == "deals_won":
            actual = conn.execute("SELECT COUNT(*) FROM crm_deals WHERE status = 'won' AND substr(won_at, 1, 10) "
                                  "BETWEEN ? AND ?", (start, end)).fetchone()[0]
        elif metric == "reviews":
            actual = conn.execute("SELECT COUNT(*) FROM crm_review_requests WHERE status = 'sent' AND "
                                  "substr(sent_at, 1, 10) BETWEEN ? AND ?", (start, end)).fetchone()[0]
    steps_done = sum(1 for s in plan["steps"] if s["status"] == "done")
    return {"plan": plan, "campaigns": camps, "spent": spent, "budget": plan["budget"],
            "goal_metric": metric, "goal_target": plan["goal_target"], "actual": actual,
            "steps_done": steps_done, "steps_total": len(plan["steps"]),
            "note": "Reviews count review requests marked sent." if metric == "reviews" else
                    f"Jobs count jobs on the calendar within {RESULT_WINDOW_DAYS} days after a campaign message."
                    if metric in ("jobs", "revenue") else ""}


def plan_builder_facts(db_path: str) -> dict:
    """The business's own numbers for drafting a marketing plan: jobs and
    revenue by month (last 24 months), best-selling services, slowest months,
    customer counts, win-back size, lead sources and past campaign results."""
    today = _today()
    since = today.replace(day=1) - datetime.timedelta(days=730)
    months, services = {}, {}
    with reading(db_path) as conn:
        if _has_table(conn, "jobs"):
            for j in conn.execute("SELECT service_date, service_type, job_status, quote_amount FROM jobs "
                                  "WHERE substr(service_date, 1, 10) >= ?", (since.isoformat(),)):
                if (j["job_status"] or "").lower() in CANCELLED_JOB or not _date(j["service_date"]):
                    continue
                m = j["service_date"][:7]
                b = months.setdefault(m, [0, 0.0])
                b[0] += 1
                b[1] += float(j["quote_amount"] or 0)
                s = services.setdefault((j["service_type"] or "Other").strip(), [0, 0.0])
                s[0] += 1
                s[1] += float(j["quote_amount"] or 0)
        customers = conn.execute("SELECT COUNT(*) FROM customers WHERE COALESCE(status,'Active') <> 'Inactive'").fetchone()[0]
    by_cal_month = {}
    for m, (n, _) in months.items():
        by_cal_month.setdefault(int(m[5:7]), []).append(n)
    avg = {k: sum(v) / len(v) for k, v in by_cal_month.items()}
    slow = [datetime.date(2000, k, 1).strftime("%B") for k, _ in sorted(avg.items(), key=lambda x: x[1])[:3]]
    busy = [datetime.date(2000, k, 1).strftime("%B") for k, _ in sorted(avg.items(), key=lambda x: -x[1])[:3]]
    import crm_insights
    return {
        "jobs_by_month": [{"month": m, "jobs": v[0], "revenue": round(v[1], 2)} for m, v in sorted(months.items())],
        "slowest_months": slow, "busiest_months": busy,
        "top_services": [{"service": k, "jobs": v[0], "revenue": round(v[1], 2)}
                         for k, v in sorted(services.items(), key=lambda x: -x[1][1])[:8]],
        "active_customers": customers,
        "winback_customers": len(crm_insights.winback_list(db_path, limit=1000)),
        "lead_sources": source_results(db_path),
        "past_campaigns": campaign_results(db_path)[:10],
        "templates": {k: v["label"] for k, v in PLAN_TEMPLATES.items()},
        "review_link_set": bool(get_review_link(db_path)),
    }
