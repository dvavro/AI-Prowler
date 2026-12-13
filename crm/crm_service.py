"""
crm_service.py - AI Prowler CRM, Phase 2: service requests, follow-ups and
the Today list.

Writes only to crm_ tables. Nothing is hard-deleted: a request ends as
Closed, a follow-up as done or skipped.

Response-time targets (hours from when a request is opened until someone
first responds) default to Urgent 1, High 4, Normal 24, Low 72 and can be
changed with set_response_targets(); they are stored in crm_meta.
"""

import datetime
import re
import json
from typing import Optional

from crm_db import CRMError, _ensure_profile, _require_customer, check_version, reading, transaction
from crm_schema import FOLLOWUP_STATUSES, REQUEST_PRIORITIES, REQUEST_STATUSES

DEFAULT_RESPONSE_HOURS = {"Urgent": 1, "High": 4, "Normal": 24, "Low": 72}
NEAR_MISS_FRACTION = 0.25        # "close to missing" = within the last 25% of the target
MERGE_WINDOW_DAYS = 7            # a new message joins an open request from the last 7 days
CHECK_IN_DAYS_AFTER_RESOLVE = 3  # follow-up "make sure the customer is happy"
OPEN_STATUSES = ("New", "In progress", "Waiting on customer")


# -- time helpers ------------------------------------------------------------------

def _now(now: Optional[datetime.datetime] = None) -> datetime.datetime:
    return (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)


def _iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).isoformat(timespec="milliseconds")


def parse_when(value: str, end_of_day: bool = True) -> datetime.datetime:
    """Accept '2026-12-08', '2026-12-08T14:00', a full ISO string, or the
    words 'today', 'tomorrow', 'in 3 days', 'in 2 weeks'. A date with no time
    means the end of that day in the PC's local time zone."""
    if not value or not str(value).strip():
        raise CRMError("A date is required.")
    words = str(value).strip().lower()
    m = re.fullmatch(r"(today|tomorrow|in (\d{1,3}) (day|days|week|weeks))", words)
    if m:
        days = 0 if words == "today" else 1 if words == "tomorrow" else \
            int(m.group(2)) * (7 if m.group(3).startswith("week") else 1)
        value = (datetime.date.today() + datetime.timedelta(days=days)).isoformat()
    text = str(value).strip().replace(" ", "T", 1)
    try:
        if len(text) == 10:
            d = datetime.date.fromisoformat(text)
            t = datetime.time(23, 59, 59) if end_of_day else datetime.time(0, 0)
            local = datetime.datetime.combine(d, t).astimezone()
            return local.astimezone(datetime.timezone.utc)
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        raise CRMError(f"Could not read the date {value!r}. Use YYYY-MM-DD or YYYY-MM-DDTHH:MM.")
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.astimezone(datetime.timezone.utc)


def _dt(value: Optional[str]) -> Optional[datetime.datetime]:
    return parse_when(value) if value else None


# -- response-time targets ------------------------------------------------------------

def get_response_targets(db_path: str) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT value FROM crm_meta WHERE key = 'response_hours'").fetchone()
    targets = dict(DEFAULT_RESPONSE_HOURS)
    if row:
        try:
            targets.update({k: float(v) for k, v in json.loads(row["value"]).items()
                            if k in DEFAULT_RESPONSE_HOURS})
        except (ValueError, TypeError):
            pass
    return targets


def get_response_targets_conn(conn) -> dict:
    """Same as get_response_targets, on a connection the caller already has open."""
    row = conn.execute("SELECT value FROM crm_meta WHERE key = 'response_hours'").fetchone()
    targets = dict(DEFAULT_RESPONSE_HOURS)
    if row:
        try:
            targets.update({k: float(v) for k, v in json.loads(row["value"]).items()
                            if k in DEFAULT_RESPONSE_HOURS})
        except (ValueError, TypeError):
            pass
    return targets


def set_response_targets(db_path: str, **hours) -> dict:
    bad = set(hours) - set(DEFAULT_RESPONSE_HOURS)
    if bad:
        raise CRMError(f"Unknown priority: {', '.join(sorted(bad))}.")
    for k, v in hours.items():
        if not isinstance(v, (int, float)) or v <= 0:
            raise CRMError(f"The {k} target must be a positive number of hours.")
    targets = get_response_targets(db_path)
    targets.update({k: float(v) for k, v in hours.items()})
    with transaction(db_path) as conn:
        conn.execute(
            "INSERT INTO crm_meta (key, value) VALUES ('response_hours', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (json.dumps(targets),),
        )
    return targets


def response_state(request: dict, targets: dict, now: Optional[datetime.datetime] = None) -> dict:
    """How a request is doing against its first-response target.
    state: responded, ok, due_soon, overdue (or closed)."""
    now = _now(now)
    if request["status"] not in OPEN_STATUSES:
        return {"state": "closed", "respond_by": None}
    hours = targets.get(request["priority"], DEFAULT_RESPONSE_HOURS["Normal"])
    opened = _dt(request["created_at"])
    respond_by = opened + datetime.timedelta(hours=hours)
    if request.get("first_response_at"):
        return {"state": "responded", "respond_by": _iso(respond_by)}
    if now >= respond_by:
        state = "overdue"
    elif now >= respond_by - datetime.timedelta(hours=hours * NEAR_MISS_FRACTION):
        state = "due_soon"
    else:
        state = "ok"
    return {"state": state, "respond_by": _iso(respond_by)}


# -- service requests ---------------------------------------------------------------

def _get_request(conn, request_id: int) -> dict:
    row = conn.execute("SELECT * FROM crm_service_requests WHERE request_id = ?", (request_id,)).fetchone()
    if row is None:
        raise CRMError(f"No service request #{request_id}.")
    return dict(row)


def get_request(db_path: str, request_id: int, now: Optional[datetime.datetime] = None) -> dict:
    with reading(db_path) as conn:
        r = _get_request(conn, request_id)
    r.update(response_state(r, get_response_targets(db_path), now))
    return r


def create_request(db_path: str, customer_id: str, title: str, priority: str = "Normal",
                   request_type: Optional[str] = None, assigned_to: Optional[str] = None,
                   due_at: Optional[str] = None, ticket_id: Optional[str] = None,
                   merge_recent: bool = False, actor: str = "crm",
                   now: Optional[datetime.datetime] = None) -> dict:
    """Open a service request. With merge_recent=True (used for incoming
    messages), an open request for the same customer from the last 7 days is
    returned instead of opening a second one; the result has "merged": True."""
    if not title or not title.strip():
        raise CRMError("A service request needs a short title.")
    priority = (priority or "Normal").strip().capitalize()
    if priority not in REQUEST_PRIORITIES:
        raise CRMError(f"Priority must be one of: {', '.join(REQUEST_PRIORITIES)}.")
    now = _now(now)
    due_iso = _iso(parse_when(due_at)) if due_at else None
    with transaction(db_path) as conn:
        _ensure_profile(conn, customer_id, actor)
        if merge_recent:
            since = _iso(now - datetime.timedelta(days=MERGE_WINDOW_DAYS))
            row = conn.execute(
                "SELECT request_id FROM crm_service_requests WHERE customer_id = ? AND status IN "
                "('New','In progress','Waiting on customer') AND created_at >= ? "
                "ORDER BY created_at DESC LIMIT 1",
                (customer_id, since),
            ).fetchone()
            if row:
                existing = _get_request(conn, row["request_id"])
                existing["merged"] = True
                return existing
        cur = conn.execute(
            "INSERT INTO crm_service_requests (customer_id, ticket_id, title, request_type, priority, "
            "status, assigned_to, due_at, created_by, created_at, last_edited_by, last_edited_at) "
            "VALUES (?,?,?,?,?, 'New', ?,?,?,?,?,?)",
            (customer_id, ticket_id, title.strip(), request_type, priority, assigned_to, due_iso,
             actor, _iso(now), actor, _iso(now)),
        )
        created = _get_request(conn, cur.lastrowid)
    created["merged"] = False
    return created


_REQUEST_FIELDS = ("title", "request_type", "priority", "status", "assigned_to", "due_at",
                   "ticket_id", "job_id")


def update_request(db_path: str, request_id: int, actor: str = "crm",
                   now: Optional[datetime.datetime] = None, expected_version: Optional[int] = None,
                   **fields) -> dict:
    """Change a request. Setting status stamps the right times:
    In progress / Waiting on customer count as the first response;
    Resolved stamps resolved_at and schedules a 3-day check-in follow-up.
    expected_version: see crm_db.check_version."""
    unknown = set(fields) - set(_REQUEST_FIELDS)
    if unknown:
        raise CRMError(f"Unknown request field(s): {', '.join(sorted(unknown))}.")
    if "priority" in fields:
        fields["priority"] = str(fields["priority"]).strip().capitalize()
        if fields["priority"] not in REQUEST_PRIORITIES:
            raise CRMError(f"Priority must be one of: {', '.join(REQUEST_PRIORITIES)}.")
    if "status" in fields and fields["status"] not in REQUEST_STATUSES:
        raise CRMError(f"Status must be one of: {', '.join(REQUEST_STATUSES)}.")
    if fields.get("due_at"):
        fields["due_at"] = _iso(parse_when(fields["due_at"]))
    now = _now(now)
    stamp = _iso(now)
    with transaction(db_path) as conn:
        current = _get_request(conn, request_id)
        check_version(conn, "crm_service_requests", "request_id", request_id, expected_version)
        status = fields.get("status")
        if status in ("In progress", "Waiting on customer", "Resolved") and not current["first_response_at"]:
            fields["first_response_at"] = stamp
        if status == "Resolved" and current["status"] != "Resolved":
            fields["resolved_at"] = stamp
            conn.execute(
                "INSERT INTO crm_followups (customer_id, request_id, kind, due_at, assigned_to, "
                "status, note, created_by, created_at, last_edited_by, last_edited_at) "
                "VALUES (?,?, 'check_in', ?, ?, 'open', ?, ?,?,?,?)",
                (current["customer_id"], request_id,
                 _iso(now + datetime.timedelta(days=CHECK_IN_DAYS_AFTER_RESOLVE)),
                 current["assigned_to"], f"Check the customer is happy: {current['title']}",
                 actor, stamp, actor, stamp),
            )
        if status in OPEN_STATUSES and current["status"] in ("Resolved", "Closed"):
            fields["resolved_at"] = None
        if fields:
            cols = ", ".join(f"{k} = ?" for k in fields)
            conn.execute(
                f"UPDATE crm_service_requests SET {cols}, version = version + 1, "
                f"last_edited_by = ?, last_edited_at = ? WHERE request_id = ?",
                (*fields.values(), actor, stamp, request_id),
            )
    return get_request(db_path, request_id, now)


def record_response(db_path: str, request_id: int, actor: str = "crm",
                    now: Optional[datetime.datetime] = None) -> dict:
    """Mark that someone has answered the customer. Moves New to In progress."""
    with reading(db_path) as conn:
        current = _get_request(conn, request_id)
    if current["status"] == "New":
        return update_request(db_path, request_id, actor=actor, now=now, status="In progress")
    if current["first_response_at"]:
        return get_request(db_path, request_id, now)
    stamp = _iso(_now(now))
    with transaction(db_path) as conn:
        conn.execute(
            "UPDATE crm_service_requests SET first_response_at = ?, version = version + 1, "
            "last_edited_by = ?, last_edited_at = ? WHERE request_id = ?",
            (stamp, actor, stamp, request_id),
        )
    return get_request(db_path, request_id, now)


def set_satisfaction(db_path: str, request_id: int, score: int, comment: Optional[str] = None,
                     actor: str = "crm") -> dict:
    try:
        score = int(score)
    except (TypeError, ValueError):
        raise CRMError("Satisfaction score must be a whole number from 1 to 5.")
    if not 1 <= score <= 5:
        raise CRMError("Satisfaction score must be from 1 to 5.")
    stamp = _iso(_now())
    with transaction(db_path) as conn:
        _get_request(conn, request_id)
        # satisfaction_at is when the rating came in. Health scoring, the
        # satisfaction report and review requests go by it, so a later edit to
        # the request (assignment, status) can't make an old rating look new.
        conn.execute(
            "UPDATE crm_service_requests SET satisfaction_score = ?, satisfaction_comment = ?, satisfaction_at = ?, "
            "version = version + 1, last_edited_by = ?, last_edited_at = ? WHERE request_id = ?",
            (score, comment, stamp, actor, stamp, request_id),
        )
    return get_request(db_path, request_id)


def list_requests(db_path: str, status: Optional[str] = None, customer_id: Optional[str] = None,
                  assigned_to: Optional[str] = None, priority: Optional[str] = None,
                  open_only: bool = True, limit: int = 100,
                  now: Optional[datetime.datetime] = None) -> list:
    """Requests for the board. Most urgent first: overdue responses, then by
    priority, then oldest."""
    where, params = [], []
    if status:
        where.append("r.status = ?")
        params.append(status)
    elif open_only:
        where.append("r.status IN ('New','In progress','Waiting on customer')")
    if customer_id:
        where.append("r.customer_id = ?")
        params.append(customer_id)
    if assigned_to:
        where.append("r.assigned_to = ?")
        params.append(assigned_to)
    if priority:
        where.append("r.priority = ?")
        params.append(priority.capitalize())
    sql = ("SELECT r.*, c.first_name, c.last_name, c.company_name FROM crm_service_requests r "
           "JOIN customers c ON c.customer_id = r.customer_id")
    if where:
        sql += " WHERE " + " AND ".join(where)
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(sql, params)]
    targets = get_response_targets(db_path)
    rank_state = {"overdue": 0, "due_soon": 1, "ok": 2, "responded": 3, "closed": 4}
    rank_pri = {"Urgent": 0, "High": 1, "Normal": 2, "Low": 3}
    from crm_db import customer_display_name
    for r in rows:
        r.update(response_state(r, targets, now))
        r["customer_name"] = customer_display_name(r)
    rows.sort(key=lambda r: (rank_state[r["state"]], rank_pri.get(r["priority"], 9), r["created_at"]))
    return rows[: int(limit)]


# -- follow-ups ----------------------------------------------------------------------

def schedule_followup(db_path: str, customer_id: str, due_at: str, kind: str = "call_back",
                      note: Optional[str] = None, assigned_to: Optional[str] = None,
                      request_id: Optional[int] = None, actor: str = "crm") -> dict:
    if not kind or not kind.strip():
        raise CRMError("A follow-up needs a kind, for example call_back or send_quote.")
    due_iso = _iso(parse_when(due_at))
    stamp = _iso(_now())
    with transaction(db_path) as conn:
        _ensure_profile(conn, customer_id, actor)
        if request_id is not None:
            req = _get_request(conn, request_id)
            if req["customer_id"] != customer_id:
                raise CRMError("That service request belongs to a different customer.")
        cur = conn.execute(
            "INSERT INTO crm_followups (customer_id, request_id, kind, due_at, assigned_to, status, "
            "note, created_by, created_at, last_edited_by, last_edited_at) "
            "VALUES (?,?,?,?,?, 'open', ?,?,?,?,?)",
            (customer_id, request_id, kind.strip().lower().replace(" ", "_"), due_iso, assigned_to,
             note, actor, stamp, actor, stamp),
        )
        row = conn.execute("SELECT * FROM crm_followups WHERE followup_id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def set_followup_status(db_path: str, followup_id: int, status: str, note: Optional[str] = None,
                        actor: str = "crm") -> dict:
    status = (status or "").lower().strip()
    if status not in FOLLOWUP_STATUSES:
        raise CRMError(f"Follow-up status must be one of: {', '.join(FOLLOWUP_STATUSES)}.")
    with transaction(db_path) as conn:
        cur = conn.execute(
            "UPDATE crm_followups SET status = ?, note = COALESCE(?, note), version = version + 1, "
            "last_edited_by = ?, last_edited_at = ? WHERE followup_id = ?",
            (status, note, actor, _iso(_now()), followup_id),
        )
        if cur.rowcount == 0:
            raise CRMError(f"No follow-up #{followup_id}.")
        row = conn.execute("SELECT * FROM crm_followups WHERE followup_id = ?", (followup_id,)).fetchone()
    return dict(row)


def reschedule_followup(db_path: str, followup_id: int, due_at: str, actor: str = "crm") -> dict:
    due_iso = _iso(parse_when(due_at))
    with transaction(db_path) as conn:
        cur = conn.execute(
            "UPDATE crm_followups SET due_at = ?, status = 'open', version = version + 1, "
            "last_edited_by = ?, last_edited_at = ? WHERE followup_id = ?",
            (due_iso, actor, _iso(_now()), followup_id),
        )
        if cur.rowcount == 0:
            raise CRMError(f"No follow-up #{followup_id}.")
        row = conn.execute("SELECT * FROM crm_followups WHERE followup_id = ?", (followup_id,)).fetchone()
    return dict(row)


# -- Today list ------------------------------------------------------------------------

def today(db_path: str, assigned_to: Optional[str] = None,
          now: Optional[datetime.datetime] = None) -> dict:
    """Everything that needs attention today, most urgent first:
    overdue follow-ups, follow-ups due today, requests that missed or are about
    to miss their response target, and other open requests nobody has answered."""
    now = _now(now)
    local_now = now.astimezone()
    end_of_today = datetime.datetime.combine(local_now.date(), datetime.time(23, 59, 59)).astimezone()
    from crm_db import customer_display_name
    params = []
    sql = ("SELECT f.*, c.first_name, c.last_name, c.company_name, c.phone FROM crm_followups f "
           "JOIN customers c ON c.customer_id = f.customer_id WHERE f.status = 'open' AND f.due_at <= ?")
    params.append(_iso(end_of_today))
    if assigned_to:
        sql += " AND (f.assigned_to = ? OR f.assigned_to IS NULL)"
        params.append(assigned_to)
    sql += " ORDER BY f.due_at"
    with reading(db_path) as conn:
        fups = [dict(r) for r in conn.execute(sql, params)]
    overdue, due_today = [], []
    for f in fups:
        f["customer_name"] = customer_display_name(f)
        (overdue if _dt(f["due_at"]) < now else due_today).append(f)

    requests = list_requests(db_path, assigned_to=assigned_to, now=now)
    if assigned_to:
        requests += [r for r in list_requests(db_path, now=now) if not r["assigned_to"]]
    late = [r for r in requests if r["state"] == "overdue"]
    soon = [r for r in requests if r["state"] == "due_soon"]
    unanswered = [r for r in requests if r["state"] == "ok"]
    with reading(db_path) as conn:
        has_unmatched = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='crm_unmatched'").fetchone()
        unmatched = conn.execute(
            "SELECT COUNT(*) FROM crm_unmatched WHERE status = 'open'").fetchone()[0] if has_unmatched else 0
    return {
        "as_of": _iso(now),
        "overdue_followups": overdue,
        "followups_due_today": due_today,
        "requests_past_target": late,
        "requests_due_soon": soon,
        "requests_unanswered": unanswered,
        "counts": {"overdue_followups": len(overdue), "followups_due_today": len(due_today),
                   "requests_past_target": len(late), "requests_due_soon": len(soon),
                   "requests_unanswered": len(unanswered), "unmatched_messages": unmatched},
    }
