"""
crm_lead_intake.py - AI Prowler CRM: one way in for every lead, the reply
timer, ad spend and the "Where my jobs come from" report (2026-12-09, spec
9.4-9.6 and 9.10).

ingest() takes a lead (or a message / review) from any source - a lead
email, the Thumbtack webhook, a bid the owner goes after, a lead typed in -
and:
  * ignores repeats: (source_key, external_id, event_type) is unique;
  * a known customer (same phone or email) gets an interaction on their
    timeline and a service request - no duplicate lead;
  * a known lead gets a note; anyone else becomes a new lead with its source,
    the time it came in and when a reply is due (the source's reply minutes);
  * the raw event is kept in crm_inbound_events (ok / duplicate / error).

The reply timer: leads not answered yet show on Today counting down to
reply_due_at. A text or email to the lead's number / address after it came in
(seen by the message sync), or "Replied outside the app", stops the timer.

Rules as in the rest of the CRM: writes only to crm_ tables, nothing deleted.
"""

from __future__ import annotations

import datetime
import json
import re
import sqlite3
from typing import Optional

from crm_db import CRMError, reading, transaction
from crm_schema import utcnow_iso

EVENT_TYPES = ("lead", "message", "review")
KINDS = ("marketplace", "ad", "organic", "referral", "bid", "existing", "other")
BOOKED_WINDOW_DAYS = 90
NOTIFY = None          # optional fn(subject, body) - the owner alert when a marketplace lead arrives


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _digits(v) -> str:
    d = re.sub(r"\D", "", _s(v))
    if len(d) == 11 and d.startswith("1"):
        d = d[1:]
    return d[-10:] if len(d) >= 7 else ""


def _local_day(v) -> str:
    """A stored UTC time as the owner's local date, YYYY-MM-DD."""
    return _parse_ts(v).astimezone().date().isoformat()


def _parse_ts(v) -> datetime.datetime:
    if isinstance(v, datetime.datetime):
        dt = v
    else:
        try:
            dt = datetime.datetime.fromisoformat(_s(v).replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.datetime.now(datetime.timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).isoformat(timespec="milliseconds")


# -- sources ---------------------------------------------------------------------------------

def _public(r) -> dict:
    """A source row without its encrypted password / API key (schema 10) - only whether each is saved."""
    d = dict(r)
    d["has_password"] = bool(d.pop("login_secret", None))
    d["has_api_key"] = bool(d.pop("api_key_secret", None))
    return d


def list_sources(db: str, include_inactive: bool = False) -> list:
    with reading(db) as conn:
        sql = "SELECT * FROM crm_lead_sources" + ("" if include_inactive else " WHERE is_active = 1")
        return [_public(r) for r in conn.execute(sql + " ORDER BY name")]


def get_source(db: str, key: str) -> dict:
    with reading(db) as conn:
        r = conn.execute("SELECT * FROM crm_lead_sources WHERE source_key = ?", (_s(key).lower(),)).fetchone()
    if r is None:
        raise CRMError(f"No lead source '{key}'. Add it first (crm_lead_sources action=save).")
    return _public(r)


def save_source(db: str, key: str, name: str = "", kind: str = "", reply_minutes: Optional[int] = None,
                active: Optional[bool] = None) -> dict:
    key = re.sub(r"[^a-z0-9_]+", "_", _s(key).lower()).strip("_")
    if not key:
        raise CRMError("A source needs a short key, for example 'home_show'.")
    if kind and kind not in KINDS:
        raise CRMError(f"Kind must be one of: {', '.join(KINDS)}.")
    if reply_minutes is not None and not 1 <= int(reply_minutes) <= 7 * 24 * 60:
        raise CRMError("Reply minutes must be between 1 and 10080 (a week).")
    now = utcnow_iso()
    with transaction(db) as conn:
        row = conn.execute("SELECT * FROM crm_lead_sources WHERE source_key = ?", (key,)).fetchone()
        if row is None:
            if not _s(name):
                raise CRMError("A new source needs a name.")
            conn.execute("INSERT INTO crm_lead_sources (source_key, name, kind, reply_minutes, is_active, created_at,"
                         " last_edited_at) VALUES (?,?,?,?,?,?,?)",
                         (key, _s(name), kind or "other", int(reply_minutes or 60),
                          1 if active is None else int(bool(active)), now, now))
        else:
            conn.execute("UPDATE crm_lead_sources SET name = ?, kind = ?, reply_minutes = ?, is_active = ?,"
                         " last_edited_at = ? WHERE source_key = ?",
                         (_s(name) or row["name"], kind or row["kind"],
                          row["reply_minutes"] if reply_minutes is None else int(reply_minutes),
                          row["is_active"] if active is None else int(bool(active)), now, key))
    return get_source(db, key)


# -- ingest ----------------------------------------------------------------------------------

def _find_lead(conn, phone: str, email: str, external_id: str, source_key: str):
    if external_id:
        r = conn.execute("SELECT * FROM crm_leads WHERE source_key = ? AND external_id = ?",
                         (source_key, external_id)).fetchone()
        if r:
            return r
    ph, em = _digits(phone), _s(email).lower()
    for r in conn.execute("SELECT * FROM crm_leads WHERE status = 'open' ORDER BY lead_id DESC"):
        if (em and _s(r["email"]).lower() == em) or (ph and _digits(r["phone"]) == ph):
            return r
    return None


def ingest(db: str, source_key: str, external_id: str, fields: dict, raw=None, received_at=None,
           event_type: str = "lead", cost: Optional[float] = None, actor: str = "intake") -> dict:
    """Bring one lead / message / review in. Returns {status, event_id, lead_id, customer_id, request_id, message}.
    status: new_lead / known_lead / customer / message / review / duplicate."""
    import crm_comm_sync
    if event_type not in EVENT_TYPES:
        raise CRMError(f"event_type must be one of {', '.join(EVENT_TYPES)}")
    src = get_source(db, source_key)
    key = src["source_key"]
    external_id = _s(external_id) or None
    f = {k: _s(v) for k, v in (fields or {}).items() if v not in (None, "")}
    if not external_id:
        basis = "|".join([f.get("phone", ""), f.get("email", ""), f.get("name", ""), f.get("message", "")[:200],
                          _s(received_at)])
        import hashlib
        external_id = "h:" + hashlib.sha1(basis.encode("utf-8")).hexdigest()[:20]
    received = _parse_ts(received_at or utcnow_iso())
    payload = raw if isinstance(raw, str) else json.dumps(raw if raw is not None else f, default=str)
    try:
        with transaction(db) as conn:
            event_id = conn.execute(
                "INSERT INTO crm_inbound_events (source_key, external_id, event_type, payload, status, received_at)"
                " VALUES (?,?,?,?, 'new', ?)", (key, external_id, event_type, (payload or "")[:20000],
                                                _iso(received))).lastrowid
    except sqlite3.IntegrityError:
        with reading(db) as conn:
            r = conn.execute("SELECT * FROM crm_inbound_events WHERE source_key = ? AND external_id = ? AND"
                             " event_type = ?", (key, external_id, event_type)).fetchone()
        return {"status": "duplicate", "event_id": r["event_id"], "lead_id": r["lead_id"],
                "customer_id": r["customer_id"], "message": "Already brought in - nothing changed."}
    try:
        out = _apply(db, src, event_id, external_id, f, received, event_type, cost, actor, crm_comm_sync)
    except Exception as e:  # noqa: BLE001 - the raw event is kept so nothing is lost
        with transaction(db) as conn:
            conn.execute("UPDATE crm_inbound_events SET status = 'error', error = ? WHERE event_id = ?",
                         (str(e)[:500], event_id))
        raise
    with transaction(db) as conn:
        conn.execute("UPDATE crm_inbound_events SET status = 'ok', lead_id = ?, customer_id = ? WHERE event_id = ?",
                     (out.get("lead_id"), out.get("customer_id"), event_id))
    out["event_id"] = event_id
    if out["status"] in ("new_lead", "customer") and src["kind"] == "marketplace" and NOTIFY:
        try:
            NOTIFY(f"New {src['name']} lead: {f.get('name') or 'someone'}",
                   f"{f.get('service') or f.get('message') or ''} - reply within {src['reply_minutes']} minutes.")
        except Exception:  # noqa: BLE001
            pass
    return out


def _apply(db, src, event_id, external_id, f, received, event_type, cost, actor, crm_comm_sync) -> dict:
    import crm_db
    import crm_sales
    key = src["source_key"]
    what = f.get("service") or f.get("message") or "new request"
    summary = f"{src['name']}: {what}"[:300]
    body = "\n".join(f"{k}: {v}" for k, v in f.items())
    if event_type == "review":
        cid, _why = crm_comm_sync.Matcher(db).match(f.get("phone"), f.get("email"))
        with transaction(db) as conn:
            conn.execute("INSERT OR IGNORE INTO crm_reviews (source_key, external_id, customer_id, reviewer_name, rating,"
                         " body, posted_at, created_at) VALUES (?,?,?,?,?,?,?,?)",
                         (key, external_id, cid, f.get("name"), int(f["rating"]) if _s(f.get("rating")).isdigit() else None,
                          f.get("message"), _iso(received), utcnow_iso()))
        return {"status": "review", "customer_id": cid, "message": f"Review from {f.get('name') or 'a customer'} saved."}
    cid, why = crm_comm_sync.Matcher(db).match(f.get("phone"), f.get("email"))
    if cid:
        crm_db.add_interaction(db, cid, "note", summary, direction="in", body=body or None,
                               occurred_at=_iso(received), source_ref=f"lead:{key}:{external_id}", actor=actor)
        rid = None
        if event_type == "lead":
            import crm_service
            r = crm_service.create_request(db, cid, f"{src['name']} request: {what}"[:200], request_type="lead",
                                           merge_recent=True, actor=actor)
            rid = r.get("request_id")
        return {"status": "customer", "customer_id": cid, "request_id": rid,
                "message": f"{cid} is already a customer - logged on their timeline" + (" with a request." if rid else ".")}
    with reading(db) as conn:
        lead = _find_lead(conn, f.get("phone"), f.get("email"), external_id if event_type == "lead" else
                          f.get("thread_id") or "", key)
    if lead is not None:
        with transaction(db) as conn:
            crm_sales._event(conn, "note", f"{'Message' if event_type == 'message' else 'Lead again'} from "
                             f"{src['name']}: {what}"[:300], actor, lead_id=lead["lead_id"])
        return {"status": "known_lead" if event_type == "lead" else "message", "lead_id": lead["lead_id"],
                "message": f"Added to lead #{lead['lead_id']} ({lead['name']})."}
    if event_type == "message":
        return {"status": "message", "message": "A message from someone who isn't a lead yet - kept in the event log."}
    name = f.get("name") or f.get("company") or f"{src['name']} lead"
    now = utcnow_iso()
    due = received + datetime.timedelta(minutes=int(src["reply_minutes"] or 60))
    notes = f.get("message") or ""
    if not (f.get("phone") or f.get("email")):
        notes = (notes + f"\n(No phone or email given - reply through {src['name']}.)").strip()
    extra = {k: f[k] for k in ("service", "city", "zip", "address", "url") if f.get(k)}
    with transaction(db) as conn:
        lead_id = conn.execute(
            "INSERT INTO crm_leads (name, company, phone, email, source, interest, notes, extra, created_by, created_at,"
            " last_edited_by, last_edited_at, source_key, external_id, received_at, reply_due_at, lead_cost)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (name, f.get("company") or None, f.get("phone") or None, f.get("email") or None, key,
             f.get("service") or None, notes or None, json.dumps(extra, sort_keys=True) if extra else None, actor, now,
             actor, now, key, external_id, _iso(received), _iso(due),
             float(cost) if cost not in (None, "") else None)).lastrowid
        crm_sales._event(conn, "created", f"Lead from {src['name']}", actor, lead_id=lead_id)
    return {"status": "new_lead", "lead_id": lead_id, "reply_due_at": _iso(due),
            "message": f"New lead #{lead_id} {name} from {src['name']} - reply within {src['reply_minutes']} minutes."}


def events(db: str, status: str = "", limit: int = 50) -> list:
    sql, args = "SELECT event_id, source_key, external_id, event_type, status, error, lead_id, customer_id," \
                " received_at FROM crm_inbound_events", []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    with reading(db) as conn:
        return [dict(r) for r in conn.execute(sql + " ORDER BY event_id DESC LIMIT ?", (*args, int(limit)))]


# -- reply timer -----------------------------------------------------------------------------

def mark_replied(db: str, lead_id: int, when=None, actor: str = "crm") -> dict:
    with transaction(db) as conn:
        r = conn.execute("SELECT * FROM crm_leads WHERE lead_id = ?", (int(lead_id),)).fetchone()
        if r is None:
            raise CRMError(f"No lead #{lead_id}.")
        if not r["first_reply_at"]:
            at = _iso(_parse_ts(when)) if when else utcnow_iso()
            conn.execute("UPDATE crm_leads SET first_reply_at = ?, last_contact_at = COALESCE(last_contact_at, ?),"
                         " last_edited_by = ?, last_edited_at = ? WHERE lead_id = ?",
                         (at, at, actor, utcnow_iso(), int(lead_id)))
    return {"lead_id": int(lead_id), "message": "Reply noted - the timer stopped."}


def _auto_replies(db: str) -> int:
    """A text / email to a waiting lead after it came in (the message sync keeps outbound messages to people who
    aren't customers in crm_unmatched), or a contact logged on the lead, stops its timer."""
    stopped = 0
    with reading(db) as conn:
        waiting = [dict(r) for r in conn.execute("SELECT lead_id, phone, email, received_at, last_contact_at FROM"
                                                 " crm_leads WHERE status = 'open' AND received_at IS NOT NULL AND"
                                                 " first_reply_at IS NULL")]
        if not waiting:
            return 0
        outs = [dict(r) for r in conn.execute("SELECT address, occurred_at FROM crm_unmatched WHERE direction = 'out'")]
    for ld in waiting:
        at = None
        if ld["last_contact_at"] and ld["last_contact_at"] >= ld["received_at"]:
            at = ld["last_contact_at"]
        ph, em = _digits(ld["phone"]), _s(ld["email"]).lower()
        for o in outs:
            addr = _s(o["address"])
            hit = (ph and _digits(addr) == ph) or (em and addr.lower() == em)
            if hit and (o["occurred_at"] or "") >= ld["received_at"] and (at is None or o["occurred_at"] < at):
                at = o["occurred_at"]
        if at:
            mark_replied(db, ld["lead_id"], when=at, actor="sync")
            stopped += 1
    return stopped


def reply_items(db: str, now: Optional[datetime.datetime] = None) -> list:
    """Leads waiting for a first reply, soonest due first: [{lead_id, name, source, minutes_left, late, ...}]."""
    try:
        _auto_replies(db)
    except sqlite3.Error:
        pass
    now = now or datetime.datetime.now(datetime.timezone.utc)
    with reading(db) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT l.lead_id, l.name, l.phone, l.email, l.interest, l.received_at, l.reply_due_at, l.source_key,"
            " COALESCE(s.name, l.source_key) AS source_name FROM crm_leads l LEFT JOIN crm_lead_sources s ON"
            " s.source_key = l.source_key WHERE l.status = 'open' AND l.reply_due_at IS NOT NULL AND"
            " l.first_reply_at IS NULL ORDER BY l.reply_due_at")]
    for r in rows:
        left = (_parse_ts(r["reply_due_at"]) - now).total_seconds() / 60
        r["minutes_left"] = int(left)
        r["late"] = left < 0
    return rows


def today_items(db: str) -> list:
    out = []
    for r in reply_items(db):
        when = (f"{abs(r['minutes_left'])} min late" if r["late"] else f"{r['minutes_left']} min left")
        out.append({"type": "lead_reply", "id": r["lead_id"], "label": "Reply to new lead",
                    "title": f"Reply to {r['name']} from {r['source_name']} - {when}", "name": r["name"],
                    "phone": r["phone"], "due": r["reply_due_at"], "overdue": r["late"],
                    "note": r.get("interest") or ""})
    return out


# -- spend and the sources report --------------------------------------------------------------

def add_spend(db: str, source_key: str, month: str, amount, note: str = "", how: str = "manual",
              actor: str = "crm") -> dict:
    src = get_source(db, source_key)
    if not re.fullmatch(r"\d{4}-\d{2}", _s(month)):
        raise CRMError("Month is YYYY-MM, for example 2026-12.")
    try:
        amt = round(float(amount), 2)
    except (TypeError, ValueError):
        raise CRMError(f"{amount!r} is not an amount of money.") from None
    if amt < 0:
        raise CRMError("Spend can't be negative.")
    with transaction(db) as conn:
        conn.execute("INSERT INTO crm_source_spend (source_key, month, amount, how, note, created_by, created_at)"
                     " VALUES (?,?,?,?,?,?,?) ON CONFLICT (source_key, month, how) DO UPDATE SET amount = excluded.amount,"
                     " note = excluded.note", (src["source_key"], month, amt, how, note or None, actor, utcnow_iso()))
    return {"source_key": src["source_key"], "month": month, "amount": amt}


def _months(start: str, end: str) -> list:
    y, m = int(start[:4]), int(start[5:7])
    out = []
    while f"{y:04d}-{m:02d}" <= end[:7]:
        out.append(f"{y:04d}-{m:02d}")
        m += 1
        if m > 12:
            y, m = y + 1, 1
    return out


def sources_report(db: str, start: str = "", end: str = "") -> dict:
    """Per source for leads that came in from start to end (YYYY-MM-DD, default the last 90 days): leads, replied in
    time, median reply minutes, booked jobs (jobs for the converted customer within 90 days), revenue (paid on their
    invoices in that window), spend (monthly spend + lead costs), cost per booked job and return."""
    today = datetime.date.today()
    end = _s(end)[:10] or today.isoformat()
    start = _s(start)[:10] or (today - datetime.timedelta(days=90)).isoformat()
    if start > end:
        raise CRMError("The start date is after the end date.")
    with reading(db) as conn:
        names = {r["source_key"]: r["name"] for r in conn.execute("SELECT source_key, name FROM crm_lead_sources")}
        # Times are stored in UTC; the dates the owner picks are local (2026-12-09: a lead that came in after 7 pm
        # Eastern was left out of "today" because its UTC date was already tomorrow). Pick a day either side, then
        # keep the leads whose LOCAL date is in range.
        pad_lo = (datetime.date.fromisoformat(start) - datetime.timedelta(days=1)).isoformat()
        pad_hi = (datetime.date.fromisoformat(end) + datetime.timedelta(days=1)).isoformat()
        leads = [dict(r) for r in conn.execute(
            "SELECT lead_id, COALESCE(source_key, 'other') AS source_key, COALESCE(received_at, created_at) AS came,"
            " reply_due_at, first_reply_at, customer_id, lead_cost FROM crm_leads WHERE substr(COALESCE(received_at,"
            " created_at), 1, 10) BETWEEN ? AND ?", (pad_lo, pad_hi))]
        leads = [ld for ld in leads if start <= _local_day(ld["came"]) <= end]
        spend = {}
        for r in conn.execute("SELECT source_key, SUM(amount) a FROM crm_source_spend WHERE month IN (%s) GROUP BY"
                              " source_key" % ",".join("?" * len(_months(start, end))), _months(start, end)):
            spend[r["source_key"]] = float(r["a"] or 0)
        rows = {}
        for ld in leads:
            k = ld["source_key"]
            row = rows.setdefault(k, {"source_key": k, "source": names.get(k, k), "leads": 0, "replied_in_time": 0,
                                      "reply_minutes": [], "booked_jobs": 0, "revenue": 0.0,
                                      "spend": spend.get(k, 0.0)})
            row["leads"] += 1
            if ld["first_reply_at"]:
                mins = (_parse_ts(ld["first_reply_at"]) - _parse_ts(ld["came"])).total_seconds() / 60
                row["reply_minutes"].append(max(mins, 0))
                if ld["reply_due_at"] and ld["first_reply_at"] <= ld["reply_due_at"]:
                    row["replied_in_time"] += 1
            if ld["lead_cost"]:
                row["spend"] += float(ld["lead_cost"])
            if ld["customer_id"]:
                d0 = _local_day(ld["came"])
                d1 = (datetime.date.fromisoformat(d0) + datetime.timedelta(days=BOOKED_WINDOW_DAYS)).isoformat()
                try:
                    row["booked_jobs"] += conn.execute("SELECT COUNT(*) FROM jobs WHERE customer_id = ? AND"
                                                       " substr(service_date, 1, 10) BETWEEN ? AND ?",
                                                       (ld["customer_id"], d0, d1)).fetchone()[0]
                    row["revenue"] += float(conn.execute("SELECT COALESCE(SUM(amount_paid), 0) FROM invoices WHERE"
                                                         " customer_id = ? AND substr(invoice_date, 1, 10) BETWEEN ? AND"
                                                         " ?", (ld["customer_id"], d0, d1)).fetchone()[0] or 0)
                except sqlite3.Error:
                    pass
        for k, a in spend.items():                # spend on a source that brought no leads still shows
            rows.setdefault(k, {"source_key": k, "source": names.get(k, k), "leads": 0, "replied_in_time": 0,
                                "reply_minutes": [], "booked_jobs": 0, "revenue": 0.0, "spend": a})
    out = []
    for row in rows.values():
        mins = sorted(row.pop("reply_minutes"))
        row["median_reply_minutes"] = (round(mins[len(mins) // 2], 1) if mins else None)
        row["revenue"] = round(row["revenue"], 2)
        row["spend"] = round(row["spend"], 2)
        row["cost_per_booked_job"] = round(row["spend"] / row["booked_jobs"], 2) if row["booked_jobs"] else None
        row["return"] = round(row["revenue"] / row["spend"], 2) if row["spend"] else None
        out.append(row)
    out.sort(key=lambda r: (-r["revenue"], -r["leads"], r["source"]))
    return {"start": start, "end": end, "sources": out,
            "totals": {k: round(sum(r[k] for r in out), 2) for k in ("leads", "booked_jobs", "revenue", "spend")}}


def sources_csv(report: dict) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ("source", "leads", "replied_in_time", "median_reply_minutes", "booked_jobs", "revenue", "spend",
            "cost_per_booked_job", "return")
    w.writerow(cols)
    for r in report["sources"]:
        w.writerow([r[c] if r[c] is not None else "" for c in cols])
    return buf.getvalue()
