"""
crm_seasonal.py - AI Prowler CRM, seasonal reminders.

"Every March, remind last year's pressure washing customers." A seasonal
reminder names a service, a day of the year and a message. When that day
comes, Marketing shows it as ready; one tap makes a group message
(a campaign) to the customers who had that service before. The CRM only
makes drafts: someone still reads and sends each one, and opt-outs are
left out as for any campaign. Reminders are never deleted, only turned off.
"""

import datetime
from typing import Optional

import crm_marketing as mk
from crm_db import CRMError, reading, transaction
from crm_schema import utcnow_iso

MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December")
LOOKBACK_MONTHS = 24     # customers whose last job was within this many months


def _clean_day(month, day) -> tuple:
    try:
        m = MONTHS.index(month.strip().title()) + 1 if isinstance(month, str) and not month.strip().isdigit() \
            else int(month)
        d = int(day or 1)
    except (ValueError, AttributeError, TypeError):
        raise CRMError(f"{month!r} is not a month.")
    if not 1 <= m <= 12:
        raise CRMError("Month must be 1 to 12.")
    try:
        datetime.date(2024, m, d)            # 2024 allows Feb 29
    except ValueError:
        raise CRMError(f"{MONTHS[m - 1]} has no day {d}.")
    return m, d


def _on(year: int, month: int, day: int) -> datetime.date:
    try:
        return datetime.date(year, month, day)
    except ValueError:                        # Feb 29 in other years
        return datetime.date(year, month, 28)


def save_seasonal(db_path: str, name: str = "", service_type: str = "", month=None, day=1, text: str = "",
                  channel: str = "any", season_id: int = 0, active: Optional[bool] = None,
                  actor: str = "assistant") -> dict:
    """Add a seasonal reminder (season_id 0) or change one. text may use
    {first_name}, {service_type}, {business_name}; empty text uses the
    ready-made seasonal message."""
    if channel and channel not in ("sms", "email", "any"):
        raise CRMError("Channel must be sms, email or any.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        if not season_id:
            if not (service_type or "").strip():
                raise CRMError("Which service is it for? For example: pressure washing.")
            if month in (None, ""):
                raise CRMError("Which month should the reminder go out?")
            m, d = _clean_day(month, day)
            name = (name or "").strip() or f"{MONTHS[m - 1]}: {service_type.strip()}"
            season_id = conn.execute(
                "INSERT INTO crm_seasonal (name, service_type, month, day, channel, body, is_active, created_by, "
                "created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?, 1, ?,?,?,?)",
                (name, service_type.strip(), m, d, channel or "any", (text or "").strip() or None,
                 actor, now, actor, now)).lastrowid
        else:
            row = conn.execute("SELECT * FROM crm_seasonal WHERE season_id = ?", (season_id,)).fetchone()
            if row is None:
                raise CRMError(f"No seasonal reminder #{season_id}.")
            m, d = _clean_day(month, day) if month not in (None, "") else (row["month"], row["day"])
            conn.execute(
                "UPDATE crm_seasonal SET name = ?, service_type = ?, month = ?, day = ?, channel = ?, body = ?, "
                "is_active = ?, last_edited_by = ?, last_edited_at = ? WHERE season_id = ?",
                ((name or row["name"]).strip(), (service_type or row["service_type"]).strip(), m, d,
                 channel or row["channel"], (text or "").strip() or row["body"],
                 row["is_active"] if active is None else int(bool(active)), actor, now, season_id))
    return get_seasonal(db_path, season_id)


def get_seasonal(db_path: str, season_id: int) -> dict:
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_seasonal WHERE season_id = ?", (season_id,)).fetchone()
    if row is None:
        raise CRMError(f"No seasonal reminder #{season_id}.")
    return _card(dict(row))


def _card(r: dict, today: Optional[datetime.date] = None) -> dict:
    today = today or datetime.date.today()
    this_year = _on(today.year, r["month"], r["day"])
    r["when"] = f"Every {MONTHS[r['month'] - 1]} {r['day']}"
    r["ready"] = bool(r["is_active"]) and today >= this_year and (r["last_year_made"] or 0) < today.year
    nxt = this_year if (r["last_year_made"] or 0) < today.year else _on(today.year + 1, r["month"], r["day"])
    r["next_date"] = nxt.isoformat()
    return r


def list_seasonal(db_path: str, include_inactive: bool = False, today: Optional[datetime.date] = None) -> list:
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM crm_seasonal" + ("" if include_inactive else " WHERE is_active = 1") +
            " ORDER BY month, day, season_id")]
    return [_card(r, today) for r in rows]


def seasonal_due(db_path: str, today: Optional[datetime.date] = None) -> list:
    """Reminders whose day has come this year and that haven't been made yet."""
    return [r for r in list_seasonal(db_path, today=today) if r["ready"]]


def who_gets_it(db_path: str, season_id: int) -> list:
    r = get_seasonal(db_path, season_id)
    return mk.preview_members(db_path, "customers", {"service_type": r["service_type"], "min_jobs": 1,
                                                       "max_months_since_job": LOOKBACK_MONTHS})


def make_seasonal(db_path: str, season_id: int, actor: str = "assistant", today: Optional[datetime.date] = None) -> dict:
    """Make this year's group message for a reminder: a customer list (who had
    the service) and a campaign dated today. Returns the campaign. Drafts are
    made the usual way (campaign_drafts) and nothing is sent."""
    today = today or datetime.date.today()
    r = get_seasonal(db_path, season_id)
    if (r["last_year_made"] or 0) >= today.year and r.get("last_campaign_id"):
        raise CRMError(f"This year's message for {r['name']} is already made (group message "
                       f"#{r['last_campaign_id']}).")
    filters = {"service_type": r["service_type"], "min_jobs": 1, "max_months_since_job": LOOKBACK_MONTHS}
    list_name = f"Seasonal: {r['service_type']} customers"
    with reading(db_path) as conn:
        old = conn.execute("SELECT list_id FROM crm_lists WHERE name = ? AND is_active = 1", (list_name,)).fetchone()
    lst = mk.save_list(db_path, list_name, "customers", filters, list_id=old["list_id"] if old else 0, actor=actor)
    if r["body"]:
        text, subject, channel = r["body"], "Time for your {service_type}?", r["channel"]
    else:
        t = mk._template(db_path, "seasonal_reminder")
        text, subject = t["body"], t["subject"]
        channel = r["channel"] if r["channel"] != "any" else t["channel"]
    service = r["service_type"].lower()    # the reminder's service, not each customer's latest job
    camp = mk.save_campaign(db_path, name=f"{r['name']} {today.year}", list_id=lst["list_id"],
                            text=text.replace("{service_type}", service),
                            subject=(subject or "").replace("{service_type}", service), channel=channel,
                            send_on=today.isoformat(), actor=actor)
    with transaction(db_path) as conn:
        conn.execute("UPDATE crm_seasonal SET last_year_made = ?, last_campaign_id = ?, last_edited_by = ?, "
                     "last_edited_at = ? WHERE season_id = ?",
                     (today.year, camp["campaign_id"], actor, utcnow_iso(), season_id))
    return camp
