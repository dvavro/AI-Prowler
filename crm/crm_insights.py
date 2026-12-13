"""
crm_insights.py - AI Prowler CRM, Phase 4: customer health, the Needs
attention and Win-back lists, automatic follow-up rules, and reports.

Reads AI Prowler's jobs, quotes and invoices; writes only crm_ tables.
Report CSV files go to ~/.ai-prowler/crm_reports/.
"""

import csv
import datetime
import json
import os
from pathlib import Path
from typing import Optional

from crm_db import CRMError, customer_display_name, reading, transaction
from crm_schema import utcnow_iso

DONE_JOB = ("complete", "completed")
CANCELLED_JOB = ("cancelled", "canceled")
PAID = ("paid", "paid in full")

HEALTH_DEFAULTS = {
    "no_contact_days": 180,      # Watch: an active customer we haven't heard from in this long
    "overdue_invoice_days": 30,  # At risk: an invoice this many days past due
    "low_rating_days": 90,       # At risk: a 1 or 2 rating in this window
    "winback_months": 12,        # Win-back: no job in this many months
}

DEFAULT_RULES = (
    # name, trigger, delay_days, action (follow-up kind)
    ("Check in after a completed job", "job_completed", 3, "check_in"),
    ("Follow up on an unanswered quote", "quote_open", 7, "follow_up_quote"),
)
RULE_LOOKBACK_DAYS = {"job_completed": 30, "quote_open": 60}   # never act on old history


def _today(now: Optional[datetime.datetime] = None) -> datetime.date:
    return (now or datetime.datetime.now(datetime.timezone.utc)).astimezone().date()


def _date(value) -> Optional[datetime.date]:
    if not value:
        return None
    try:
        return datetime.date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _has_table(conn, name) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


# -- settings ----------------------------------------------------------------------

def get_settings(db_path: str) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT value FROM crm_meta WHERE key = 'insight_settings'").fetchone()
    s = dict(HEALTH_DEFAULTS)
    if row:
        try:
            s.update({k: int(v) for k, v in json.loads(row["value"]).items() if k in HEALTH_DEFAULTS})
        except (ValueError, TypeError):
            pass
    return s


def set_settings(db_path: str, **values) -> dict:
    bad = set(values) - set(HEALTH_DEFAULTS)
    if bad:
        raise CRMError(f"Unknown setting: {', '.join(sorted(bad))}.")
    for k, v in values.items():
        if not isinstance(v, int) or v <= 0:
            raise CRMError(f"{k} must be a whole number above 0.")
    s = get_settings(db_path)
    s.update(values)
    with transaction(db_path) as conn:
        conn.execute("INSERT INTO crm_meta (key, value) VALUES ('insight_settings', ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (json.dumps(s),))
    return s


# -- per-customer facts ------------------------------------------------------------

def _facts(conn, today: datetime.date, settings: dict, now: Optional[datetime.datetime] = None) -> dict:
    """One pass over the database: what we know about every customer."""
    facts = {}
    for c in conn.execute(
        "SELECT c.*, p.crm_status, p.last_contact_at FROM customers c "
        "LEFT JOIN crm_customer_profile p ON p.customer_id = c.customer_id"
    ):
        status = c["crm_status"] or ("Inactive" if (c["status"] or "").lower() == "inactive" else "Active")
        facts[c["customer_id"]] = {
            "customer_id": c["customer_id"], "name": customer_display_name(c), "phone": c["phone"],
            "crm_status": status, "last_contact": _date(c["last_contact_at"]),
            "last_job": None, "first_job": None, "next_job": None, "jobs_done": 0,
            "paid": 0.0, "overdue_balance": 0.0, "worst_days_overdue": 0,
            "open_requests": 0, "late_requests": 0, "low_ratings": 0, "open_quotes": 0,
        }
    if _has_table(conn, "jobs"):
        for j in conn.execute("SELECT customer_id, service_date, job_status FROM jobs WHERE customer_id IS NOT NULL"):
            f, d = facts.get(j["customer_id"]), _date(j["service_date"])
            if not f or not d:
                continue
            st = (j["job_status"] or "").lower()
            if st in CANCELLED_JOB:
                continue
            if st in DONE_JOB or d < today:
                if st in DONE_JOB:
                    f["jobs_done"] += 1
                f["last_job"] = max(filter(None, (f["last_job"], d)))
                f["first_job"] = min(filter(None, (f["first_job"], d)))
            else:
                f["next_job"] = min(filter(None, (f["next_job"], d)))
    if _has_table(conn, "invoices"):
        for i in conn.execute("SELECT customer_id, due_date, amount_paid, balance_due, payment_status "
                              "FROM invoices WHERE customer_id IS NOT NULL"):
            f = facts.get(i["customer_id"])
            if not f:
                continue
            f["paid"] += float(i["amount_paid"] or 0)
            due, bal = _date(i["due_date"]), float(i["balance_due"] or 0)
            if bal > 0.005 and due and due < today and (i["payment_status"] or "").lower() not in PAID:
                f["overdue_balance"] += bal
                f["worst_days_overdue"] = max(f["worst_days_overdue"], (today - due).days)
    if _has_table(conn, "quotes"):
        for q in conn.execute("SELECT customer_id FROM quotes WHERE COALESCE(status,'Open') = 'Open' "
                              "AND customer_id IS NOT NULL"):
            if q["customer_id"] in facts:
                facts[q["customer_id"]]["open_quotes"] += 1
    import crm_service
    targets = crm_service.get_response_targets_conn(conn)
    for r in conn.execute("SELECT * FROM crm_service_requests"):
        f = facts.get(r["customer_id"])
        if not f:
            continue
        r = dict(r)
        if r["status"] in crm_service.OPEN_STATUSES:
            f["open_requests"] += 1
            if crm_service.response_state(r, targets, now)["state"] == "overdue":
                f["late_requests"] += 1
        # When the rating came in (not the request's last edit - see crm_service.set_satisfaction).
        rated = _date(r.get("satisfaction_at") or r["last_edited_at"])
        if r["satisfaction_score"] and r["satisfaction_score"] <= 2 and rated and \
                (today - rated).days <= settings["low_rating_days"]:
            f["low_ratings"] += 1
    return facts


def _health(f: dict, today: datetime.date, s: dict):
    risk, watch = [], []
    if f["late_requests"]:
        risk.append(f"{f['late_requests']} request(s) past the response target")
    if f["low_ratings"]:
        risk.append(f"rated us 1 or 2 in the last {s['low_rating_days']} days")
    if f["worst_days_overdue"] > s["overdue_invoice_days"]:
        risk.append(f"${f['overdue_balance']:,.2f} overdue, oldest {f['worst_days_overdue']} days")
    if f["open_requests"] >= 2:
        risk.append(f"{f['open_requests']} open service requests")
    elif f["open_requests"] == 1 and not f["late_requests"]:
        watch.append("1 open service request")
    if f["overdue_balance"] > 0 and f["worst_days_overdue"] <= s["overdue_invoice_days"]:
        watch.append(f"${f['overdue_balance']:,.2f} past due")
    last = max(filter(None, (f["last_contact"], f["last_job"])), default=None)
    if f["crm_status"] in ("Active", "At risk") and not f["next_job"] and last and \
            (today - last).days > s["no_contact_days"]:
        watch.append(f"no contact or job in {(today - last).days} days")
    if risk:
        return "At risk", "; ".join(risk + watch)
    if watch:
        return "Watch", "; ".join(watch)
    return "Good", ""


def refresh_health(db_path: str, now: Optional[datetime.datetime] = None) -> dict:
    """Score every customer Good, Watch or At risk and save it on their CRM
    profile. Returns {"Good": n, "Watch": n, "At risk": n}."""
    today, s = _today(now), get_settings(db_path)
    with reading(db_path) as conn:
        facts = _facts(conn, today, s, now)
    counts = {"Good": 0, "Watch": 0, "At risk": 0}
    stamp = utcnow_iso()
    with transaction(db_path) as conn:
        for cid, f in facts.items():
            score, reason = _health(f, today, s)
            counts[score] += 1
            conn.execute(
                "INSERT INTO crm_customer_profile (customer_id, crm_status, health_score, health_reason, "
                "created_by, created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?, 'crm', ?, 'crm', ?) "
                "ON CONFLICT(customer_id) DO UPDATE SET health_score = excluded.health_score, "
                "health_reason = excluded.health_reason",
                (cid, f["crm_status"], score, reason, stamp, stamp))
    return counts


def needs_attention(db_path: str, now: Optional[datetime.datetime] = None, limit: int = 50) -> list:
    """At risk customers first, then Watch, with the reasons. Skips Inactive
    and Do not contact customers."""
    refresh_health(db_path, now)
    with reading(db_path) as conn:
        rows = conn.execute(
            "SELECT c.*, p.health_score, p.health_reason, p.crm_status FROM crm_customer_profile p "
            "JOIN customers c ON c.customer_id = p.customer_id "
            "WHERE p.health_score IN ('At risk','Watch') AND p.crm_status NOT IN ('Inactive','Do not contact') "
            "ORDER BY CASE p.health_score WHEN 'At risk' THEN 0 ELSE 1 END, c.last_name, c.company_name "
            "LIMIT ?", (int(limit),)).fetchall()
    return [{"customer_id": r["customer_id"], "name": customer_display_name(r), "phone": r["phone"],
             "health": r["health_score"], "reason": r["health_reason"]} for r in rows]


def winback_list(db_path: str, months: Optional[int] = None, now: Optional[datetime.datetime] = None,
                 limit: int = 50) -> list:
    """Good past customers: at least one completed job, nothing in the last
    `months` months, nothing scheduled, not Do not contact. Best customers
    (most paid) first."""
    today, s = _today(now), get_settings(db_path)
    months = int(months or s["winback_months"])
    cutoff = today - datetime.timedelta(days=round(months * 30.44))
    with reading(db_path) as conn:
        facts = _facts(conn, today, s, now)
    out = []
    for f in facts.values():
        if f["crm_status"] == "Do not contact" or f["jobs_done"] == 0 or f["next_job"]:
            continue
        if f["last_job"] and f["last_job"] < cutoff and f["late_requests"] == 0 and f["low_ratings"] == 0:
            out.append({"customer_id": f["customer_id"], "name": f["name"], "phone": f["phone"],
                        "last_job": f["last_job"].isoformat(), "jobs_done": f["jobs_done"],
                        "paid": round(f["paid"], 2), "months_since": (today - f["last_job"]).days // 30})
    out.sort(key=lambda r: (-r["paid"], r["last_job"]))
    return out[: int(limit)]


# -- automatic follow-up rules -------------------------------------------------------

def seed_rules(db_path: str) -> None:
    with transaction(db_path) as conn:
        if conn.execute("SELECT COUNT(*) FROM crm_rules").fetchone()[0]:
            return
        for name, trigger, delay, action in DEFAULT_RULES:
            conn.execute("INSERT INTO crm_rules (name, trigger, delay_days, action, enabled, created_at, "
                         "last_edited_at) VALUES (?,?,?,?,1,?,?)",
                         (name, trigger, delay, action, utcnow_iso(), utcnow_iso()))


def list_rules(db_path: str) -> list:
    seed_rules(db_path)
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM crm_rules ORDER BY rule_id")]


def update_rule(db_path: str, rule_id: int, enabled: Optional[bool] = None,
                delay_days: Optional[int] = None) -> dict:
    seed_rules(db_path)
    if delay_days is not None and (not isinstance(delay_days, int) or delay_days < 0):
        raise CRMError("delay_days must be 0 or more.")
    with transaction(db_path) as conn:
        if conn.execute("SELECT 1 FROM crm_rules WHERE rule_id = ?", (rule_id,)).fetchone() is None:
            raise CRMError(f"No rule #{rule_id}.")
        if enabled is not None:
            conn.execute("UPDATE crm_rules SET enabled = ?, last_edited_at = ? WHERE rule_id = ?",
                         (1 if enabled else 0, utcnow_iso(), rule_id))
        if delay_days is not None:
            conn.execute("UPDATE crm_rules SET delay_days = ?, last_edited_at = ? WHERE rule_id = ?",
                         (delay_days, utcnow_iso(), rule_id))
        return dict(conn.execute("SELECT * FROM crm_rules WHERE rule_id = ?", (rule_id,)).fetchone())


def run_rules(db_path: str, now: Optional[datetime.datetime] = None) -> int:
    """Create the follow-ups the enabled rules call for. Each job or quote is
    handled once per rule. Only recent history is considered (30 days of
    completed jobs, 60 days of open quotes). Returns follow-ups created."""
    import crm_service
    seed_rules(db_path)
    today = _today(now)
    created = 0
    with reading(db_path) as conn:
        rules = [dict(r) for r in conn.execute("SELECT * FROM crm_rules WHERE enabled = 1")]
        done = {(r["rule_id"], r["subject_ref"]) for r in conn.execute("SELECT * FROM crm_rule_runs")}
        known = {r[0] for r in conn.execute("SELECT customer_id FROM customers")}
        jobs = [dict(r) for r in conn.execute(
            "SELECT job_id, customer_id, service_date, service_type, job_status FROM jobs "
            "WHERE customer_id IS NOT NULL")] if _has_table(conn, "jobs") else []
        quotes = [dict(r) for r in conn.execute(
            "SELECT quote_id, customer_id, quote_date, service_type, status FROM quotes "
            "WHERE customer_id IS NOT NULL AND COALESCE(status,'Open') = 'Open'")] if _has_table(conn, "quotes") else []
    for rule in rules:
        if rule["trigger"] == "job_completed":
            subjects = [(f"job:{j['job_id']}", j["customer_id"], _date(j["service_date"]),
                         f"Job {j['job_id']} ({j['service_type'] or 'service'})") for j in jobs
                        if (j["job_status"] or "").lower() in DONE_JOB]
        elif rule["trigger"] == "quote_open":
            subjects = [(f"quote:{q['quote_id']}", q["customer_id"], _date(q["quote_date"]),
                         f"Quote {q['quote_id']} ({q['service_type'] or 'service'})") for q in quotes]
        else:
            continue
        lookback = RULE_LOOKBACK_DAYS.get(rule["trigger"], 30)
        for ref, cid, when, label in subjects:
            if not when or cid not in known or (rule["rule_id"], ref) in done:
                continue
            if (today - when).days > lookback:
                continue
            due = when + datetime.timedelta(days=rule["delay_days"])
            if due > today:
                continue          # not yet; a later run will pick it up
            f = crm_service.schedule_followup(db_path, cid, due.isoformat(), kind=rule["action"],
                                              note=f"{rule['name']}: {label}", actor="rule")
            with transaction(db_path) as conn:
                conn.execute("INSERT OR IGNORE INTO crm_rule_runs (rule_id, subject_ref, followup_id, created_at) "
                             "VALUES (?,?,?,?)", (rule["rule_id"], ref, f["followup_id"], utcnow_iso()))
            done.add((rule["rule_id"], ref))
            created += 1
    return created


# -- reports -------------------------------------------------------------------------

REPORTS = ("requests", "response_times", "satisfaction", "customers")


def _week(d: datetime.date) -> str:
    return (d - datetime.timedelta(days=d.weekday())).isoformat()


def report(db_path: str, kind: str, start: Optional[str] = None, end: Optional[str] = None,
           now: Optional[datetime.datetime] = None) -> dict:
    """Returns {"title", "columns", "rows", "note"}. Dates are YYYY-MM-DD;
    default range is the last 90 days."""
    if kind not in REPORTS:
        raise CRMError(f"Report must be one of: {', '.join(REPORTS)}.")
    today = _today(now)
    end_d = _date(end) or today
    start_d = _date(start) or end_d - datetime.timedelta(days=90)
    if start_d > end_d:
        raise CRMError("The start date is after the end date.")
    import crm_service

    def in_range(v):
        d = _date(v)
        return d is not None and start_d <= d <= end_d

    with reading(db_path) as conn:
        reqs = [dict(r) for r in conn.execute(
            "SELECT r.*, c.first_name, c.last_name, c.company_name FROM crm_service_requests r "
            "JOIN customers c ON c.customer_id = r.customer_id")]
        span = f"{start_d.isoformat()} to {end_d.isoformat()}"
        if kind == "requests":
            open_reqs = [r for r in reqs if r["status"] in crm_service.OPEN_STATUSES]
            counts = {}
            for r in open_reqs:
                key = (r["status"], r["priority"], r["assigned_to"] or "unassigned")
                counts[key] = counts.get(key, 0) + 1
            rows = [list(k) + [v] for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
            return {"title": f"Open service requests ({len(open_reqs)}) as of {today.isoformat()}",
                    "columns": ["status", "priority", "assigned to", "count"], "rows": rows, "note": ""}
        if kind == "response_times":
            weeks = {}
            for r in reqs:
                if not in_range(r["created_at"]):
                    continue
                w = weeks.setdefault(_week(_date(r["created_at"])), {"opened": 0, "first": [], "resolve": []})
                w["opened"] += 1
                opened = crm_service.parse_when(r["created_at"])
                if r["first_response_at"]:
                    w["first"].append((crm_service.parse_when(r["first_response_at"]) - opened).total_seconds() / 3600)
                if r["resolved_at"]:
                    w["resolve"].append((crm_service.parse_when(r["resolved_at"]) - opened).total_seconds() / 3600)
            avg = lambda xs: round(sum(xs) / len(xs), 1) if xs else ""
            rows = [[wk, v["opened"], avg(v["first"]), avg(v["resolve"])] for wk, v in sorted(weeks.items())]
            return {"title": f"Response times by week, {span}",
                    "columns": ["week of", "opened", "avg hours to first response", "avg hours to resolve"],
                    "rows": rows, "note": "Hours are clock hours."}
        if kind == "satisfaction":
            # Grouped by when the request was resolved (the report's "resolved" column); the rating date is the fallback.
            scored = [r for r in reqs if r["satisfaction_score"] and
                      in_range(r["resolved_at"] or r.get("satisfaction_at") or r["last_edited_at"])]
            avg = round(sum(r["satisfaction_score"] for r in scored) / len(scored), 2) if scored else None
            low = sorted((r for r in scored if r["satisfaction_score"] <= 2),
                         key=lambda r: r["resolved_at"] or "", reverse=True)
            rows = [[(r["resolved_at"] or "")[:10], customer_display_name(r), r["title"], r["satisfaction_score"],
                     r["satisfaction_comment"] or ""] for r in low]
            note = (f"{len(scored)} rating(s), average {avg} out of 5." if scored else "No ratings in this range.")
            return {"title": f"Satisfaction, {span}", "columns": ["resolved", "customer", "request", "score", "comment"],
                    "rows": rows, "note": note + (" Rows are the 1 and 2 ratings." if rows else "")}
        # customers: new (first job) and active (any job) by month
        months = {}
        firsts = {}
        if _has_table(conn, "jobs"):
            for j in conn.execute("SELECT customer_id, service_date, job_status FROM jobs WHERE customer_id IS NOT NULL"):
                d = _date(j["service_date"])
                if not d or (j["job_status"] or "").lower() in CANCELLED_JOB or d > today:
                    continue
                firsts[j["customer_id"]] = min(filter(None, (firsts.get(j["customer_id"]), d)))
                if start_d <= d <= end_d:
                    months.setdefault(d.strftime("%Y-%m"), {"active": set(), "new": 0})["active"].add(j["customer_id"])
        for cid, d in firsts.items():
            if start_d <= d <= end_d:
                months.setdefault(d.strftime("%Y-%m"), {"active": set(), "new": 0})["new"] += 1
    win = len(winback_list(db_path, now=now, limit=100000))
    rows = [[m, v["new"], len(v["active"])] for m, v in sorted(months.items())]
    return {"title": f"Customers by month, {span}", "columns": ["month", "new customers", "active customers"],
            "rows": rows, "note": f"{win} past customer(s) are on the win-back list right now."}


def reports_dir() -> Path:
    override = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
    base = Path(override) if override else Path.home() / ".ai-prowler"
    return base / "crm_reports"


def export_csv(rep: dict, name: str) -> str:
    folder = reports_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(rep["columns"])
        w.writerows(rep["rows"])
    return str(path)
