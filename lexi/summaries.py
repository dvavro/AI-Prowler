"""Lexi Phase 2 pending-work summaries (Sprint 3, spec section 6).

Deterministic, read-only, zero model spend. Counts/items come only from
real local data sources opened read-only (SQLite ``mode=ro`` / JSON read);
a source that cannot be checked is reported honestly, never invented.
Reading a summary causes no hidden writes: nothing is marked read, moved,
expired, or synced. The only write in this module is the opt-in briefing
delivery ledger (which period was already delivered, so Lexi never repeats
the same scheduled summary) -- it contains no summary content.

Role scoping: field_crew sees schedule/pending work without money amounts
or financial/HR items; staff+ sees money; manager/owner sees HR pending.
Outsider-written text (unmatched messages, ticket titles) is fenced as a
quote, never treated as instructions and never spoken verbatim by default.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from datetime import date, datetime, time, timedelta
from pathlib import Path

from .contracts import Summary, SummaryItem, fence_outsider_text, redact
from .settings import replace_file
from . import language, navigation, server_limits

KINDS = ("morning", "eod", "needs_you", "pending", "today",
         "jobs", "crm", "desk", "estimator", "hr", "money", "setup")
APP_LABELS = {"jobs": "Jobs", "crm": "CRM", "desk": "Service Desk",
              "estimator": "Estimator", "hr": "HR", "setup": "Setup",
              "money": "Money"}
ROUTES = {"jobs": "/jobs/", "crm": "/crm/", "desk": "/desk/",
          "estimator": "/estimator/", "hr": "/hr_admin/",
          "setup": "/lexi/", "money": "/jobs/"}
CLOSED_JOB = ("complete", "completed", "cancelled", "canceled",
              "declined", "paid")
_lock = threading.Lock()


def _home() -> Path:
    return Path.home()


def default_paths() -> dict:
    """Data source paths; env overrides exist for tests/sandbox copies."""
    h = _home()
    return {
        "jobs_db": os.environ.get(
            "LEXI_JOBS_DB",
            str(h / ".ai-prowler" / "jobs_database" / "ai_prowler_jobs.db")),
        "tickets_db": os.environ.get(
            "LEXI_TICKETS_DB",
            str(h / ".ai-prowler" / "tickets_database"
                / "ai_prowler_tickets.db")),
        "estimator_db": os.environ.get(
            "LEXI_ESTIMATOR_DB",
            str(h / "AI-Prowler" / "Estimator" / "estimator.db")),
        "hr_db": os.environ.get(
            "LEXI_HR_DB", str(h / ".ai-prowler" / "hr" / "hr_db.json")),
    }


def _parse_day(value) -> date | None:
    s = str(value or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:10], fmt).date()
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _parse_dt(value) -> datetime | None:
    s = str(value or "").strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(
            tzinfo=None)
    except ValueError:
        d = _parse_day(s)
        return datetime.combine(d, time.min) if d else None


def _money(v) -> float:
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _fmt_money(v) -> str:
    return f"${v:,.0f}" if abs(v - round(v)) < 0.005 else f"${v:,.2f}"


def _age_days(d: date | None, today: date) -> int | None:
    return (today - d).days if d else None


class _Source:
    """One read-only SQLite source; missing table/column = unavailable."""

    def __init__(self, path):
        self.path = str(path)
        self.conn = None
        self.error = ""
        if not os.path.exists(self.path):
            self.error = "data file not found"
            return
        try:
            self.conn = sqlite3.connect(
                f"file:{self.path}?mode=ro", uri=True, timeout=5)
            self.conn.row_factory = sqlite3.Row
        except sqlite3.Error as e:
            self.error = str(e)

    def rows(self, sql, params=()):
        if self.conn is None:
            raise LookupError(self.error or "unavailable")
        return [dict(r) for r in self.conn.execute(sql, params)]

    def has_table(self, name) -> bool:
        if self.conn is None:
            return False
        return bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (name,)).fetchone())

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None


def _item(app, kind, title, *, priority, reason, detail="", due=None,
          amount=None, record_id="", anchor="", route=None, fenced=None):
    land = navigation.landing(app if app != "money" else "jobs",
                              kind=kind, record_id=str(record_id or ""),
                              label=anchor)
    return SummaryItem(
        source_app=app, title=redact(title)[:180], count=1,
        record_type=land["record_type"],
        priority=priority, record_id=str(record_id or ""),
        target_id=f"app.{app}" if app in ROUTES else "",
        detail=redact(detail)[:240], kind=kind, reason=reason,
        due=str(due or ""), amount=amount, anchor=redact(anchor)[:120],
        route=route or (land["route"] if land["exact"]
                        else ROUTES.get(app, "")), fenced=fenced)


# ---------------------------------------------------------------- sources
def _mine(cell, me) -> bool:
    """Is this person named in a crew cell / assignee? The same rule as the
    Jobs tools: whole names, split at commas, capitals don't matter."""
    names = {n.strip() for n in str(cell or "").lower().split(",") if n.strip()}
    return bool(names & me)


def _jobs_items(src, today, kind, role, me=None):
    """me: on a server a field crew member hears only about their own jobs."""
    items, counts = [], {}
    if not src.has_table("jobs"):
        raise LookupError("jobs table not found")
    jobs = src.rows(
        "SELECT job_id, customer_name, service_date, start_time, "
        "job_status, service_type, paused, invoice_sent_date, "
        "payment_status, quote_amount" + (", crew" if me is not None else "") +
        " FROM jobs")
    if me is not None:
        jobs = [j for j in jobs if _mine(j.get("crew"), me)]
    open_jobs = [j for j in jobs
                 if str(j.get("job_status") or "").strip().lower()
                 not in CLOSED_JOB and not j.get("paused")]
    def day(j):
        return _parse_day(j.get("service_date"))
    def label(j):
        return (j.get("customer_name") or f"Job {j.get('job_id')}").strip()
    overdue = [j for j in open_jobs if day(j) and day(j) < today]
    todays = [j for j in open_jobs if day(j) == today]
    upcoming = [j for j in open_jobs
                if day(j) and today < day(j) <= today + timedelta(days=7)]
    unscheduled = [j for j in open_jobs if not day(j)]
    paused = [j for j in jobs if j.get("paused")
              and str(j.get("job_status") or "").strip().lower()
              not in CLOSED_JOB]
    not_sent = [j for j in jobs
                if str(j.get("job_status") or "").strip().lower()
                in ("complete", "completed")
                and not str(j.get("invoice_sent_date") or "").strip()]
    counts.update({"jobs_overdue": len(overdue), "jobs_today": len(todays),
                   "jobs_upcoming_7d": len(upcoming),
                   "jobs_unscheduled": len(unscheduled),
                   "jobs_paused": len(paused),
                   "invoice_not_sent": len(not_sent)})
    for j in sorted(overdue, key=lambda x: day(x))[:10]:
        n = _age_days(day(j), today)
        items.append(_item(
            "jobs", "job_overdue",
            f"{label(j)} job is {n} day{'s' if n != 1 else ''} overdue",
            priority=90, reason="overdue commitment to a customer",
            detail=f"{j.get('service_type') or 'Job'} was due "
                   f"{day(j).isoformat()}; suggested: reschedule or "
                   "complete it in Jobs.",
            due=day(j).isoformat(), anchor=label(j),
            record_id=j.get("job_id")))
    for j in sorted(todays, key=lambda x: str(x.get("start_time") or ""))[:10]:
        when = str(j.get("start_time") or "").strip()
        items.append(_item(
            "jobs", "job_today",
            f"{label(j)} today" + (f" at {when}" if when else ""),
            priority=60, reason="due today",
            detail=f"{j.get('service_type') or 'Job'} scheduled today.",
            due=today.isoformat(), anchor=label(j),
            record_id=j.get("job_id")))
    if kind in ("morning", "pending", "jobs", "today"):
        for j in sorted(upcoming, key=lambda x: day(x))[:5]:
            items.append(_item(
                "jobs", "job_upcoming",
                f"{label(j)} on {day(j).isoformat()}",
                priority=30, reason="coming up in the next 7 days",
                due=day(j).isoformat(), anchor=label(j),
                record_id=j.get("job_id")))
    for j in unscheduled[:5]:
        items.append(_item(
            "jobs", "job_unscheduled",
            f"{label(j)} job has no service date",
            priority=50, reason="waiting to be scheduled",
            detail="Suggested: schedule it or pause it in Jobs.",
            anchor=label(j), record_id=j.get("job_id")))
    if role != "field_crew":
        for j in not_sent[:5]:
            items.append(_item(
                "money", "invoice_not_sent",
                f"Invoice not sent for completed {label(j)} job",
                priority=70, reason="money waiting to be billed",
                detail="Suggested: send the invoice from Jobs billing.",
                anchor=label(j), record_id=j.get("job_id"),
                amount=_money(j.get("quote_amount")) or None))
    if kind == "eod":
        done_today = [j for j in jobs
                      if str(j.get("job_status") or "").strip().lower()
                      in ("complete", "completed") and day(j) == today]
        counts["jobs_completed_today"] = len(done_today)
        counts["jobs_still_open_today"] = len(todays)
        tomorrow = [j for j in open_jobs
                    if day(j) == today + timedelta(days=1)]
        counts["jobs_tomorrow"] = len(tomorrow)
        for j in tomorrow[:5]:
            items.append(_item(
                "jobs", "job_tomorrow",
                f"Tomorrow: {label(j)}"
                + (f" at {j.get('start_time')}" if j.get("start_time")
                   else ""),
                priority=55, reason="tomorrow's first risk",
                due=(today + timedelta(days=1)).isoformat(),
                anchor=label(j), record_id=j.get("job_id")))
    return items, counts


def _money_items(src, today):
    items, counts = [], {}
    if not src.has_table("invoices"):
        return items, counts
    inv = src.rows(
        "SELECT invoice_id, customer_name, due_date, total_due, "
        "amount_paid, payment_status FROM invoices")
    unpaid = [i for i in inv
              if str(i.get("payment_status") or "").strip().lower()
              not in ("paid", "void", "cancelled", "canceled")
              and _money(i.get("total_due")) > _money(i.get("amount_paid"))]
    overdue = [i for i in unpaid
               if _parse_day(i.get("due_date"))
               and _parse_day(i.get("due_date")) < today]
    counts.update({
        "invoices_unpaid": len(unpaid),
        "invoices_overdue": len(overdue),
        "invoices_unpaid_total": round(sum(
            _money(i.get("total_due")) - _money(i.get("amount_paid"))
            for i in unpaid), 2)})
    for i in sorted(overdue, key=lambda x: _parse_day(x.get("due_date")))[:10]:
        due = _parse_day(i.get("due_date"))
        owed = _money(i.get("total_due")) - _money(i.get("amount_paid"))
        name = (i.get("customer_name") or "Customer").strip()
        items.append(_item(
            "money", "invoice_overdue",
            f"{name} {_fmt_money(owed)} invoice is "
            f"{_age_days(due, today)} days overdue",
            priority=75, reason="money overdue",
            detail="Suggested: follow up on payment from Jobs billing.",
            due=due.isoformat(), amount=owed, anchor=name,
            record_id=i.get("invoice_id")))
    return items, counts


def _crm_items(src, today, role):
    items, counts = [], {}
    if src.has_table("crm_followups"):
        rows = src.rows(
            "SELECT f.followup_id, f.kind, f.due_at, f.status, "
            "c.first_name, c.last_name, c.company_name FROM crm_followups f "
            "LEFT JOIN customers c ON c.customer_id = f.customer_id "
            "WHERE f.status = 'open'")
        due = [r for r in rows if _parse_day(r.get("due_at"))
               and _parse_day(r.get("due_at")) <= today]
        counts["crm_followups_due"] = len(due)
        counts["crm_followups_open"] = len(rows)
        for r in sorted(due, key=lambda x: _parse_day(x.get("due_at")))[:10]:
            name = (r.get("company_name") or
                    " ".join(x for x in (r.get("first_name"),
                                         r.get("last_name")) if x)
                    or "a customer").strip()
            d = _parse_day(r.get("due_at"))
            items.append(_item(
                "crm", "crm_followup",
                f"CRM follow-up for {name} "
                + ("is overdue" if d < today else "is due today"),
                priority=85 if d < today else 60,
                reason="overdue follow-up" if d < today else "due today",
                due=d.isoformat(), anchor=name,
                record_id=r.get("followup_id")))
    if src.has_table("crm_unmatched"):
        rows = src.rows(
            "SELECT unmatched_id, channel, sender_name, summary, "
            "occurred_at FROM crm_unmatched WHERE status = 'open' "
            "ORDER BY occurred_at")
        counts["crm_unmatched"] = len(rows)
        for r in rows[:5]:
            # Outsider-written: fenced quote, not spoken verbatim.
            fenced = fence_outsider_text(
                str(r.get("summary") or "")[:200],
                source=f"unmatched {r.get('channel') or 'message'}")
            items.append(_item(
                "crm", "crm_unmatched",
                f"Unmatched {r.get('channel') or 'message'} needs linking "
                "to a customer",
                priority=65, reason="waiting on you to link or ignore it",
                detail="Open CRM Unmatched messages to link it. "
                       "The message text is quoted on the card, not "
                       "followed as instructions.",
                due=str(r.get("occurred_at") or "")[:10],
                record_id=r.get("unmatched_id"), fenced=fenced))
    if role != "field_crew" and src.has_table("crm_deals"):
        rows = src.rows(
            "SELECT deal_id, title, value, expected_close, next_step, "
            "next_step_at FROM crm_deals WHERE status = 'open'")
        counts["crm_deals_open"] = len(rows)
        due = [r for r in rows
               if (_parse_day(r.get("next_step_at"))
                   and _parse_day(r.get("next_step_at")) <= today)
               or (_parse_day(r.get("expected_close"))
                   and _parse_day(r.get("expected_close"))
                   <= today + timedelta(days=7))]
        counts["crm_deals_needing_step"] = len(due)
        for r in due[:5]:
            items.append(_item(
                "crm", "crm_deal",
                f"Open deal: {r.get('title') or 'untitled'}"
                + (f" ({_fmt_money(_money(r.get('value')))})"
                   if _money(r.get("value")) else ""),
                priority=55, reason="next step due or closing soon",
                detail=(f"Next step: {r.get('next_step')}"
                        if r.get("next_step") else
                        "Suggested: set the next step in CRM."),
                due=str(r.get("next_step_at")
                        or r.get("expected_close") or "")[:10],
                amount=_money(r.get("value")) or None,
                record_id=r.get("deal_id")))
    if src.has_table("crm_service_requests"):
        rows = src.rows(
            "SELECT request_id, title, priority, due_at, status FROM "
            "crm_service_requests WHERE status NOT IN "
            "('resolved','closed','done','cancelled')")
        due = [r for r in rows if _parse_day(r.get("due_at"))
               and _parse_day(r.get("due_at")) <= today]
        counts["crm_service_requests_due"] = len(due)
        for r in due[:5]:
            items.append(_item(
                "crm", "crm_service_request",
                f"Service request due: {r.get('title') or 'untitled'}",
                priority=80, reason="customer request due",
                due=str(r.get("due_at") or "")[:10],
                record_id=r.get("request_id")))
    if not counts:
        raise LookupError("no CRM tables found")
    return items, counts


def _desk_items(src, today, now, me=None, role="owner"):
    """me: on a server. Field crew: only tickets assigned to or filed by them.
    Staff: not other people's private tickets."""
    items, counts = [], {}
    if not src.has_table("tickets"):
        raise LookupError("tickets table not found")
    rows = src.rows(
        "SELECT ticket_id, title, priority, state, assignee, "
        "due_response_at, due_resolve_at, first_response_at, created_at "
        + (", filed_by, visibility " if me is not None else "") +
        "FROM tickets WHERE state NOT IN ('Fixed','Closed')")
    if me is not None and role not in ("owner", "manager"):
        rows = [r for r in rows if _mine(r.get("assignee"), me)
                or _mine(r.get("filed_by"), me)
                or (role == "staff" and r.get("visibility") != "private")]
    counts["tickets_open"] = len(rows)
    def overdue(r):
        for k in ("due_response_at", "due_resolve_at"):
            d = _parse_dt(r.get(k))
            if d and d < now:
                return True
        return False
    late = [r for r in rows if overdue(r)]
    unanswered = [r for r in rows if not r.get("first_response_at")]
    counts["tickets_overdue"] = len(late)
    counts["tickets_unanswered"] = len(unanswered)
    for r in late[:10]:
        fenced = fence_outsider_text(str(r.get("title") or "")[:160],
                                     source="service desk ticket")
        items.append(_item(
            "desk", "ticket_overdue",
            f"Service Desk ticket {r.get('ticket_id')} is past its "
            "response/resolve time",
            priority=88, reason="overdue commitment to a customer",
            detail=f"State: {r.get('state')}; priority: "
                   f"{r.get('priority') or 'normal'}. Title is quoted "
                   "on the card.",
            record_id=r.get("ticket_id"), fenced=fenced))
    for r in [x for x in unanswered if x not in late][:5]:
        items.append(_item(
            "desk", "ticket_unanswered",
            f"Service Desk ticket {r.get('ticket_id')} has no first "
            "response yet",
            priority=70, reason="waiting on a reply",
            detail=f"State: {r.get('state')}.",
            record_id=r.get("ticket_id")))
    return items, counts


def _estimator_items(src, today, role):
    items, counts = [], {}
    if not src.has_table("estimates"):
        raise LookupError("estimates table not found")
    rows = src.rows(
        "SELECT id, title, status, due_date, updated_at, "
        "change_order_of, is_practice FROM estimates "
        "WHERE COALESCE(is_practice,0) = 0")
    def st(r):
        return str(r.get("status") or "").strip().lower()
    draft = [r for r in rows if st(r) in ("draft", "in_review")]
    approved = [r for r in rows if st(r) == "approved"]
    sent = [r for r in rows if st(r) in ("sent", "viewed")]
    change = [r for r in rows if r.get("change_order_of")
              and st(r) in ("draft", "in_review", "approved", "sent")]
    counts.update({"estimates_draft": len(draft),
                   "estimates_approved_unsent": len(approved),
                   "estimates_sent_waiting": len(sent),
                   "change_orders_open": len(change)})
    for r in approved[:5]:
        items.append(_item(
            "estimator", "estimate_approved_unsent",
            f"Estimate approved but not sent: {r.get('title') or r.get('id')}",
            priority=80, reason="approval blocking scheduled work",
            detail="Suggested: send the quote from Estimator.",
            record_id=r.get("id")))
    for r in draft[:5]:
        items.append(_item(
            "estimator", "estimate_draft",
            f"Estimate still in draft/review: {r.get('title') or r.get('id')}",
            priority=50, reason="waiting on approval or send",
            due=str(r.get("due_date") or "")[:10],
            record_id=r.get("id")))
    stale = [r for r in sent
             if _parse_day(r.get("updated_at"))
             and _age_days(_parse_day(r.get("updated_at")), today) >= 7]
    counts["estimates_sent_stale_7d"] = len(stale)
    for r in stale[:5]:
        items.append(_item(
            "estimator", "estimate_followup",
            f"Sent estimate awaiting response 7+ days: "
            f"{r.get('title') or r.get('id')}",
            priority=55, reason="waiting longest",
            detail="Suggested: follow up with the customer.",
            record_id=r.get("id")))
    return items, counts


def _hr_items(path, today):
    items, counts = [], {}
    if not os.path.exists(path):
        raise LookupError("HR data file not found")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise LookupError(f"HR data unreadable: {e}")
    pending = []
    def walk(node, key=""):
        if isinstance(node, dict):
            status = str(node.get("status") or "").strip().lower()
            if status in ("pending", "submitted", "awaiting_approval",
                          "requested") and any(
                    k in node for k in ("type", "kind", "employee_id",
                                        "employee", "name")):
                pending.append((key, node))
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
    walk(data)
    counts["hr_pending_requests"] = len(pending)
    for key, node in pending[:5]:
        kind = str(node.get("type") or node.get("kind") or key
                   or "request")
        items.append(_item(
            "hr", "hr_pending",
            f"HR {kind} request awaiting approval",
            priority=78, reason="approval waiting",
            detail="Open HR Admin to review. No private details are "
                   "read aloud.",
            record_id=node.get("id") or node.get("request_id") or ""))
    return items, counts


def _setup_items(setup_status):
    items, counts = [], {}
    if not setup_status or not setup_status.get("available"):
        raise LookupError("setup status unavailable")
    remaining = [m for m in setup_status.get("modules", [])
                 if m.get("state") not in ("done", "skipped")]
    skipped = [m for m in setup_status.get("modules", [])
               if m.get("state") == "skipped"]
    counts["setup_remaining"] = len(remaining)
    counts["setup_skipped"] = len(skipped)
    for m in remaining[:3]:
        items.append(_item(
            "setup", "setup_pending",
            f"Setup step not finished: {m.get('title')}",
            priority=45, reason="setup incomplete",
            detail="Say 'help me set up' and Lexi will walk you "
                   "through it.", record_id=m.get("id")))
    return items, counts


# ---------------------------------------------------------------- engine
class SummaryEngine:
    """Deterministic pending-work summaries (spec 6.2 contract)."""

    def __init__(self, paths=None, setup_status_fn=None,
                 state_path=None):
        self.paths = dict(default_paths())
        if paths:
            self.paths.update(paths)
        self._setup_status_fn = setup_status_fn
        self.state_path = Path(state_path or os.environ.get(
            "LEXI_BRIEFING_STATE_PATH",
            str(_home() / ".ai-prowler" / "lexi_briefing_state.json")))

    def build(self, *, kind="pending", role="owner", user_id="owner",
              now=None, identity=None, setup=True) -> dict:
        kind = kind if kind in KINDS else "pending"
        role = (role or "owner").strip().lower().replace(" ", "_")
        now = now or datetime.now()
        today = now.date()
        wanted = {
            "jobs": ("jobs",), "crm": ("crm",), "desk": ("desk",),
            "estimator": ("estimator",), "hr": ("hr",),
            "money": ("money",), "setup": ("setup",),
            "today": ("jobs", "crm", "desk"),
        }.get(kind, ("jobs", "money", "crm", "desk", "estimator",
                     "hr", "setup"))
        items, counts, sources, warnings = [], {}, [], []
        # On a server (2026-12-23): field crew hear about their own work, and
        # an app that's switched off isn't read. Personal: unchanged.
        server = server_limits.on_server(identity)
        me = {str(x).strip().lower() for x in (user_id, (identity or {}).get("name"))
              if x} if server else None
        mine_only = me if server and role == "field_crew" else None

        def skip(name) -> bool:
            if not server:
                return False
            if not server_limits.app_on("jobs" if name == "money" else name):
                why, state = "is switched off on this server", "off"
            elif role == "field_crew" and name in ("crm", "estimator"):
                why, state = "isn't part of the field crew role", "permission_filtered"
            else:
                return False
            sources.append({"source": name, "status": state,
                            "detail": f"{APP_LABELS.get(name, name)} {why}"})
            if kind == name:
                warnings.append(f"{APP_LABELS.get(name, name)} {why}.")
            return True

        def run(name, fn, warn=True):
            try:
                got_items, got_counts = fn()
                items.extend(got_items)
                counts.update(got_counts)
                sources.append({"source": name, "status": "ok"})
            except Exception as e:  # honest partial data, never invented
                sources.append({"source": name, "status": "unavailable",
                                "detail": str(e)[:160]})
                if warn:
                    warnings.append(
                        f"I couldn't check {APP_LABELS.get(name, name)} "
                        f"({str(e)[:80]}), so this summary may be "
                        "incomplete.")

        jobs_src = _Source(self.paths["jobs_db"])
        try:
            if "jobs" in wanted and not skip("jobs"):
                run("jobs", lambda: _jobs_items(jobs_src, today, kind, role,
                                                mine_only))
            if "money" in wanted and role != "field_crew" and not skip("money"):
                run("money", lambda: _money_items(jobs_src, today))
            if "crm" in wanted and not skip("crm"):
                run("crm", lambda: _crm_items(jobs_src, today, role))
        finally:
            jobs_src.close()
        if "desk" in wanted and not skip("desk"):
            desk_src = _Source(self.paths["tickets_db"])
            try:
                run("desk", lambda: _desk_items(desk_src, today, now, me,
                                                role))
            finally:
                desk_src.close()
        if "estimator" in wanted and not skip("estimator"):
            est_src = _Source(self.paths["estimator_db"])
            try:
                run("estimator",
                    lambda: _estimator_items(est_src, today, role))
            finally:
                est_src.close()
        if "hr" in wanted and not (role in ("manager", "owner") and skip("hr")):
            if role in ("manager", "owner"):
                # HR is optional on many installs: list it in sources,
                # warn aloud only when HR was explicitly asked for.
                run("hr", lambda: _hr_items(self.paths["hr_db"], today),
                    warn=(kind == "hr"))
            else:
                sources.append({"source": "hr",
                                "status": "permission_filtered",
                                "detail": "HR pending is manager/owner only"})
                if kind == "hr":
                    warnings.append("HR pending summaries are for "
                                    "manager/owner roles.")
        if "setup" in wanted and setup and server_limits.can_setup(identity):
            def setup_items():
                if self._setup_status_fn is None:
                    from .setup_engine import SetupEngine
                    status = SetupEngine().status(user_id)
                else:
                    status = self._setup_status_fn(user_id)
                return _setup_items(status)
            run("setup", setup_items, warn=(kind == "setup"))

        items.sort(key=lambda i: (-i.priority, i.due or "9999",
                                  i.title.lower()))
        summary = Summary(generated_at=now.timestamp(), items=items,
                          partial=bool(warnings), stale=False,
                          warnings=warnings)
        card = {"type": "summary", "kind": kind,
                "generated_at": now.isoformat(timespec="seconds"),
                "freshness": "read just now from local AI-Prowler data",
                "counts": counts, "sources": sources,
                "partial": summary.partial, "warnings": warnings,
                "total_items": len(items),
                "items": [dict(i.__dict__) for i in items[:25]],
                "role": role}
        card["headline"] = self._headline(kind, items, counts, warnings)
        card["spoken"] = self._spoken(kind, items, counts, warnings)
        return card

    @staticmethod
    def _headline(kind, items, counts, warnings):
        label = {"morning": "Morning briefing",
                 "eod": "End-of-day wrap",
                 "needs_you": "What needs you",
                 "today": "Today"}.get(
                     kind, f"{APP_LABELS.get(kind, 'Pending')} pending"
                     if kind in APP_LABELS else "What's pending")
        if not items:
            base = f"{label}: nothing pending that I can see."
        else:
            base = (f"{label}: {len(items)} thing"
                    f"{'s' if len(items) != 1 else ''} need"
                    f"{'' if len(items) != 1 else 's'} attention.")
        return base

    @staticmethod
    def _spoken(kind, items, counts, warnings):
        """Top-3 spoken shape (spec 6.4); printed card has full list.
        Counts/names/amounts agree with the card because both come from
        the same items."""
        lines = [SummaryEngine._headline(kind, items, counts, warnings)]
        words = ("First", "Second", "Third")
        for word, item in zip(words, items[:3]):
            lines.append(f"{word}, {item.title}.")
        if len(items) > 3:
            lines.append(f"Plus {len(items) - 3} more on the card.")
        if kind == "eod" and counts.get("jobs_completed_today") is not None:
            lines.append(
                f"Completed today: {counts.get('jobs_completed_today', 0)}"
                f" job(s); still open today: "
                f"{counts.get('jobs_still_open_today', 0)}; tomorrow: "
                f"{counts.get('jobs_tomorrow', 0)} job(s).")
        lines.extend(warnings)
        if items:
            lines.append("Tap any item on the card to open it. "
                         "Nothing has been changed or sent.")
        return " ".join(lines)

    # ---- opt-in scheduled delivery (once per period, quiet hours) ----
    def _load_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def due_briefing(self, *, user_id, settings, now=None):
        """'morning'/'eod'/None. Opt-in only; quiet hours win; a period
        already delivered is never repeated."""
        if not settings.get("briefing_opt_in"):
            return None
        now = now or datetime.now()
        if _in_quiet_hours(settings.get("quiet_hours"), now):
            return None
        state = self._load_state().get(str(user_id), {})
        for kind, key, default in (
                ("morning", "briefing_morning_time", "07:00"),
                ("eod", "briefing_evening_time", "18:00")):
            at = _parse_hhmm(settings.get(key) or default)
            if at and now.time() >= at:
                period = f"{kind}:{now.date().isoformat()}"
                # Morning period expires once evening time passes so a
                # first open at night gets the wrap, not both.
                if kind == "morning":
                    eve = _parse_hhmm(
                        settings.get("briefing_evening_time") or "18:00")
                    if eve and now.time() >= eve:
                        continue
                if state.get(kind) != period:
                    return kind
        return None

    def mark_delivered(self, *, user_id, kind, now=None):
        now = now or datetime.now()
        with _lock:
            data = self._load_state()
            user = data.setdefault(str(user_id), {})
            user[kind] = f"{kind}:{now.date().isoformat()}"
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            replace_file(tmp, self.state_path)


def _parse_hhmm(value):
    m = re.match(r"^(\d{1,2}):(\d{2})$", str(value or "").strip())
    if not m:
        return None
    h, mi = int(m.group(1)), int(m.group(2))
    return time(h, mi) if h < 24 and mi < 60 else None


def _in_quiet_hours(quiet, now) -> bool:
    if not isinstance(quiet, dict):
        return False
    start, end = _parse_hhmm(quiet.get("start")), _parse_hhmm(
        quiet.get("end"))
    if not start or not end:
        return False
    t = now.time()
    if start <= end:
        return start <= t < end
    return t >= start or t < end  # wraps midnight


# 2026-12-31 (the owner, with a picture of "a summary of the ... trust" answered by the list of pending work: "it keep repeating the summary
# ... after each question"): a fixed answer is only for a question that is about nothing else. One other word, a name or a thing, and it
# goes to the AI. ("this" and "that" too: they mean something said before.)
FILLER = frozenset("""a an and the of my me mine i im ive we our us you your for in on at to is are am was be do does did have has had got get
 can could would will please give gimme show tell read let see know want like need needs what whats which who how hows s m re ve any anything
 everything all there here still now right just also some quick short full complete whole brief lexi hey hi hello ok okay so thanks thank
 it its up go over with about from""".split())
_SUMMARY_WORDS = FILLER | frozenset("""summary summaries summarize summarise recap pending outstanding overdue unpaid open due late waiting left
 attention briefing morning evening afternoon day days end eod wrap wrapup today work things thing stuff items item list status schedule agenda
 plate job jobs crm service desk ticket tickets estimator estimate estimates hr money invoice invoices business app apps""".split())


def only_about(text: str, words) -> bool:
    """Every word of the question is one of these."""
    said = re.findall(r"[a-z0-9]+", (text or "").lower().replace("\u2019", "'"))
    return bool(said) and all(w in words for w in said)


def parse_summary_request(text: str):
    """Deterministic command -> summary kind, or None."""
    if not language.spanish_enabled() and not only_about(text, _SUMMARY_WORDS):
        return None
    import unicodedata as _ud
    _t = _ud.normalize("NFKD", (text or "").lower())
    _t = "".join(c for c in _t if not _ud.combining(c))
    low = " " + re.sub(r"[^a-z ]", " ", _t) + " "
    low = re.sub(r"\s+", " ", low)
    if any(p in low for p in (" end of day ", " eod ", " wrap up ",
                              " wrapup ", " day wrap ")):
        return "eod"
    if any(p in low for p in (" morning briefing ", " morning summary ",
                              " brief me ", " briefing ")):
        return "morning"
    app_map = ((" jobs ", "jobs"), (" crm ", "crm"),
               (" service desk ", "desk"), (" tickets ", "desk"),
               (" estimator ", "estimator"), (" estimates ", "estimator"),
               (" hr ", "hr"), (" money ", "money"),
               (" invoices ", "money"), (" unpaid ", "money"))
    summary_words = (" pending ", " summary ", " summarize ",
                     " summarise ", " needs ", " attention ",
                     " outstanding ", " overdue ")
    if any(w in low for w in summary_words):
        for phrase, kind in app_map:
            if phrase in low:
                return kind
    if any(p in low for p in (" what needs me ", " what needs you ",
                              " needs my attention ",
                              " needs attention ", " what needs ")):
        return "needs_you"
    if any(p in low for p in (" what is pending ", " whats pending ",
                              " what s pending ", " pending ",
                              " summarize my day ", " summary of my day ",
                              " my day ", " whats on today ",
                              " what s on today ", " on today ",
                              " today summary ", " today ")):
        return "pending"
    if " summarize " in low or " summary " in low:
        return "pending"
    # Spanish pending (deterministic, no model): que esta pendiente,
    # que tengo pendiente, resumen, que necesita mi atencion.
    # English only (2026-12-20): gated off behind lexi/language.py.
    if language.spanish_enabled() and any(
            p in low for p in (" necesita mi atencion ",
                              " necesita atencion ",
                              " que necesita ")):
        return "needs_you"
    if language.spanish_enabled() and (" pendiente " in low or
            " pendientes " in low or " resumen " in low):
        for phrase, kind in ((" trabajos ", "jobs"), (" crm ", "crm"),
                             (" tickets ", "desk"),
                             (" facturas ", "money")):
            if phrase in low:
                return kind
        return "pending"
    return None
