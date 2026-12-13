"""
crm_db.py - AI Prowler CRM, Phase 1 read and write functions.

All writes go only to crm_ tables. The existing customers table is read,
never written. Nothing is hard-deleted (AI Prowler's no-DELETE rule):
contacts and interactions are retired with is_active = 0.
"""

import contextlib
import sqlite3
from typing import Iterable, Optional

from crm_schema import (
    CUSTOMER_STATUSES,
    INTERACTION_CHANNELS,
    INTERACTION_DIRECTIONS,
    get_connection,
    utcnow_iso,
)


class CRMError(ValueError):
    """A problem the caller can fix (bad input, unknown customer...)."""


class CRMConflict(CRMError):
    """Someone else saved the same record after this caller opened it."""


CONFLICT_MSG = ("Someone else changed this while you had it open, so nothing was saved. "
                "Open it again to see their change, then make yours.")


def check_version(conn, table: str, key_col: str, key, expected) -> None:
    """Edit-conflict check (2026-12-08). The app sends back the version number
    it showed the user; if the row has moved on since, raise CRMConflict
    instead of silently overwriting the other person's save. expected None or
    0 means the caller didn't send one (Claude's tools, older app pages): no check."""
    if not expected:
        return
    row = conn.execute(f"SELECT version FROM {table} WHERE {key_col} = ?", (key,)).fetchone()
    if row is not None and int(row[0] or 0) != int(expected):
        raise CRMConflict(CONFLICT_MSG)


@contextlib.contextmanager
def transaction(db_path: str):
    conn = get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@contextlib.contextmanager
def reading(db_path: str):
    conn = get_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


# -- helpers -----------------------------------------------------------------

def customer_display_name(row) -> str:
    row = dict(row)
    person = " ".join(p for p in (row.get("first_name"), row.get("last_name")) if p)
    company = row.get("company_name") or ""
    if company and person:
        return f"{person} ({company})"
    return company or person or row.get("customer_id", "")


def normalize_tags(tags) -> str:
    if tags is None:
        return ""
    if isinstance(tags, str):
        tags = tags.split(",")
    clean = []
    for t in tags:
        t = str(t).strip().lower()
        if t and t not in clean:
            clean.append(t)
    return ",".join(clean)


def _require_customer(conn: sqlite3.Connection, customer_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM customers WHERE customer_id = ?", (customer_id,)).fetchone()
    if row is None:
        raise CRMError(f"No customer with id {customer_id!r}.")
    return row


def _ensure_profile(conn: sqlite3.Connection, customer_id: str, actor: str) -> None:
    """Create the CRM profile row the first time a customer is touched."""
    cust = _require_customer(conn, customer_id)
    status = "Inactive" if (cust["status"] or "").lower() == "inactive" else "Active"
    now = utcnow_iso()
    conn.execute(
        "INSERT OR IGNORE INTO crm_customer_profile "
        "(customer_id, crm_status, created_by, created_at, last_edited_by, last_edited_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (customer_id, status, actor, now, actor, now),
    )


# -- customers and profiles -----------------------------------------------------

def get_profile(db_path: str, customer_id: str) -> dict:
    """Customer record merged with its CRM profile and active contacts."""
    with reading(db_path) as conn:
        cust = _require_customer(conn, customer_id)
        prof = conn.execute(
            "SELECT * FROM crm_customer_profile WHERE customer_id = ?", (customer_id,)
        ).fetchone()
        contacts = conn.execute(
            "SELECT * FROM crm_contacts WHERE customer_id = ? AND is_active = 1 "
            "ORDER BY is_primary DESC, name",
            (customer_id,),
        ).fetchall()
    result = dict(cust)
    result["display_name"] = customer_display_name(cust)
    if prof:
        p = dict(prof)
        result["crm"] = p
        result["crm"]["tags"] = [t for t in (p.get("tags") or "").split(",") if t]
    else:
        default_status = "Inactive" if (cust["status"] or "").lower() == "inactive" else "Active"
        result["crm"] = {"crm_status": default_status, "tags": [], "preferred_contact": None,
                         "best_time": None, "notes": None, "last_contact_at": None}
    result["contacts"] = [dict(c) for c in contacts]
    return result


_PROFILE_FIELDS = ("crm_status", "tags", "preferred_contact", "best_time", "notes")


def update_profile(db_path: str, customer_id: str, actor: str = "crm",
                   expected_version: Optional[int] = None, **fields) -> dict:
    """Update CRM-only fields. Unknown fields raise CRMError. expected_version:
    see check_version."""
    unknown = set(fields) - set(_PROFILE_FIELDS)
    if unknown:
        raise CRMError(f"Unknown profile field(s): {', '.join(sorted(unknown))}.")
    if "crm_status" in fields and fields["crm_status"] not in CUSTOMER_STATUSES:
        raise CRMError(f"Status must be one of: {', '.join(CUSTOMER_STATUSES)}.")
    if "preferred_contact" in fields and fields["preferred_contact"] not in (None, "", "sms", "email", "call"):
        raise CRMError("Preferred contact must be sms, email or call.")
    if "tags" in fields:
        fields["tags"] = normalize_tags(fields["tags"])
    with transaction(db_path) as conn:
        _ensure_profile(conn, customer_id, actor)
        check_version(conn, "crm_customer_profile", "customer_id", customer_id, expected_version)
        if fields:
            cols = ", ".join(f"{k} = ?" for k in fields)
            conn.execute(
                f"UPDATE crm_customer_profile SET {cols}, version = version + 1, "
                f"last_edited_by = ?, last_edited_at = ? WHERE customer_id = ?",
                (*fields.values(), actor, utcnow_iso(), customer_id),
            )
    return get_profile(db_path, customer_id)


def add_tags(db_path: str, customer_id: str, tags: Iterable[str], actor: str = "crm") -> list:
    current = get_profile(db_path, customer_id)["crm"]["tags"]
    merged = normalize_tags(list(current) + list(tags if not isinstance(tags, str) else [tags]))
    return update_profile(db_path, customer_id, actor=actor, tags=merged)["crm"]["tags"]


def list_customers(db_path: str, search: Optional[str] = None, crm_status: Optional[str] = None,
                   tag: Optional[str] = None, include_inactive: bool = False,
                   limit: int = 100, offset: int = 0) -> list:
    """Customers list for the CRM screen, newest contact first."""
    where, params = [], []
    if search:
        like = f"%{search.strip()}%"
        where.append("(c.first_name LIKE ? OR c.last_name LIKE ? OR c.company_name LIKE ? "
                     "OR c.phone LIKE ? OR c.email LIKE ? OR c.customer_id LIKE ? "
                     "OR (COALESCE(c.first_name,'') || ' ' || COALESCE(c.last_name,'')) LIKE ?)")
        params += [like] * 7
    status_expr = ("COALESCE(p.crm_status, CASE WHEN lower(COALESCE(c.status,'')) = 'inactive' "
                   "THEN 'Inactive' ELSE 'Active' END)")
    if crm_status:
        where.append(f"{status_expr} = ?")
        params.append(crm_status)
    elif not include_inactive:
        where.append(f"{status_expr} != 'Inactive'")
    if tag:
        where.append("(',' || COALESCE(p.tags,'') || ',') LIKE ?")
        params.append(f"%,{tag.strip().lower()},%")
    sql = (
        f"SELECT c.*, {status_expr} AS crm_status, COALESCE(p.tags,'') AS tags, "
        "p.last_contact_at AS last_contact_at, p.health_score AS health_score "
        "FROM customers c LEFT JOIN crm_customer_profile p ON p.customer_id = c.customer_id"
    )
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += (" ORDER BY p.last_contact_at IS NULL, p.last_contact_at DESC, "
            "c.last_name, c.first_name, c.company_name LIMIT ? OFFSET ?")
    params += [int(limit), int(offset)]
    with reading(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["display_name"] = customer_display_name(r)
        d["tags"] = [t for t in (d.get("tags") or "").split(",") if t]
        out.append(d)
    return out


def find_customer_by_contact(db_path: str, phone: Optional[str] = None,
                             email: Optional[str] = None) -> list:
    """Match an incoming phone number or email to customers (and contacts).
    Phone matching compares the last 10 digits so formatting doesn't matter."""
    def digits(s):
        return "".join(ch for ch in (s or "") if ch.isdigit())[-10:]

    matches = {}
    with reading(db_path) as conn:
        if phone and digits(phone):
            want = digits(phone)
            for r in conn.execute("SELECT customer_id, phone FROM customers"):
                if digits(r["phone"]) == want:
                    matches[r["customer_id"]] = "customer phone"
            for r in conn.execute("SELECT customer_id, phone FROM crm_contacts WHERE is_active = 1"):
                if digits(r["phone"]) == want:
                    matches.setdefault(r["customer_id"], "contact phone")
        if email and email.strip():
            e = email.strip().lower()
            for r in conn.execute("SELECT customer_id FROM customers WHERE lower(email) = ?", (e,)):
                matches[r["customer_id"]] = "customer email"
            for r in conn.execute(
                "SELECT customer_id FROM crm_contacts WHERE is_active = 1 AND lower(email) = ?", (e,)
            ):
                matches.setdefault(r["customer_id"], "contact email")
    return [{"customer_id": k, "matched_on": v} for k, v in matches.items()]


# -- contacts ----------------------------------------------------------------------

def add_contact(db_path: str, customer_id: str, name: str, role: Optional[str] = None,
                phone: Optional[str] = None, email: Optional[str] = None,
                is_primary: bool = False, actor: str = "crm") -> dict:
    if not name or not name.strip():
        raise CRMError("A contact needs a name.")
    now = utcnow_iso()
    with transaction(db_path) as conn:
        _ensure_profile(conn, customer_id, actor)
        if is_primary:
            conn.execute("UPDATE crm_contacts SET is_primary = 0 WHERE customer_id = ?", (customer_id,))
        cur = conn.execute(
            "INSERT INTO crm_contacts (customer_id, name, role, phone, email, is_primary, "
            "created_by, created_at, last_edited_by, last_edited_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (customer_id, name.strip(), role, phone, email, 1 if is_primary else 0,
             actor, now, actor, now),
        )
        row = conn.execute("SELECT * FROM crm_contacts WHERE contact_id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def retire_contact(db_path: str, contact_id: int, actor: str = "crm") -> None:
    with transaction(db_path) as conn:
        cur = conn.execute(
            "UPDATE crm_contacts SET is_active = 0, is_primary = 0, version = version + 1, "
            "last_edited_by = ?, last_edited_at = ? WHERE contact_id = ?",
            (actor, utcnow_iso(), contact_id),
        )
        if cur.rowcount == 0:
            raise CRMError(f"No contact with id {contact_id}.")


# -- interactions --------------------------------------------------------------------

def add_interaction(db_path: str, customer_id: str, channel: str, summary: str,
                    direction: str = "internal", body: Optional[str] = None,
                    occurred_at: Optional[str] = None, contact_id: Optional[int] = None,
                    source_ref: Optional[str] = None, actor: str = "crm") -> dict:
    """Log a touchpoint. If source_ref is given and already logged, the
    existing row is returned instead of a duplicate."""
    channel = (channel or "").lower().strip()
    direction = (direction or "internal").lower().strip()
    if channel not in INTERACTION_CHANNELS:
        raise CRMError(f"Channel must be one of: {', '.join(INTERACTION_CHANNELS)}.")
    if direction not in INTERACTION_DIRECTIONS:
        raise CRMError(f"Direction must be one of: {', '.join(INTERACTION_DIRECTIONS)}.")
    if not summary or not summary.strip():
        raise CRMError("An interaction needs a short summary.")
    now = utcnow_iso()
    occurred_at = occurred_at or now
    with transaction(db_path) as conn:
        _ensure_profile(conn, customer_id, actor)
        if source_ref:
            existing = conn.execute(
                "SELECT * FROM crm_interactions WHERE source_ref = ?", (source_ref,)
            ).fetchone()
            if existing:
                return dict(existing)
        if contact_id is not None:
            c = conn.execute(
                "SELECT customer_id FROM crm_contacts WHERE contact_id = ?", (contact_id,)
            ).fetchone()
            if c is None or c["customer_id"] != customer_id:
                raise CRMError("That contact does not belong to this customer.")
        cur = conn.execute(
            "INSERT INTO crm_interactions (customer_id, contact_id, channel, direction, summary, "
            "body, source_ref, user_id, occurred_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (customer_id, contact_id, channel, direction, summary.strip(), body, source_ref,
             actor, occurred_at, now),
        )
        if channel != "note":
            conn.execute(
                "UPDATE crm_customer_profile SET last_contact_at = ? WHERE customer_id = ? "
                "AND (last_contact_at IS NULL OR last_contact_at < ?)",
                (occurred_at, customer_id, occurred_at),
            )
        row = conn.execute(
            "SELECT * FROM crm_interactions WHERE interaction_id = ?", (cur.lastrowid,)
        ).fetchone()
    return dict(row)


def retire_interaction(db_path: str, interaction_id: int) -> None:
    with transaction(db_path) as conn:
        cur = conn.execute(
            "UPDATE crm_interactions SET is_active = 0 WHERE interaction_id = ?", (interaction_id,)
        )
        if cur.rowcount == 0:
            raise CRMError(f"No interaction with id {interaction_id}.")
