"""compliance/rules.py - license and permit rules, per jurisdiction and work type (2026-12-09).

CRM spec 9.11.12-9.11.13 and 9.12. Every rule belongs to ONE jurisdiction (a
state, county or city FIPS code) and one work type (an Estimator module id, or
'*' for any business). Rules are dated: a change closes the old row
(effective_to) and adds a new one, so a bid or estimate dated before the change
still uses the old rule. Nothing is deleted.

Status: ai_researched (found by an agent, not confirmed) / owner_confirmed /
not_found. The trust rules live in check.py.
"""

from __future__ import annotations

import json
from datetime import date

from compliance import schema

LICENSE_NEEDED = ("required", "none", "business_tax_receipt", "depends", "unknown")
PERMIT_NEEDED = ("required", "none", "depends", "unknown", "exemption")
APPLIES_BY = ("work_location", "business_location", "both", "doing_business_in_state")
APPLIES_TO = ("all", "residential", "commercial")
PROPERTY_TYPES = ("all", "single_family", "residential", "commercial")
STATUSES = ("ai_researched", "owner_confirmed", "not_found")

_TABLES = {"license": "compliance_license_rules", "permit": "compliance_permit_rules"}


class RuleError(ValueError):
    """Bad rule input; the message is safe to show."""


def _iso(d) -> str:
    if d is None:
        return date.today().isoformat()
    if isinstance(d, date):
        return d.isoformat()
    return date.fromisoformat(str(d)[:10]).isoformat()


def _j(value):
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value)


def _check_fips(fips) -> str:
    f = str(fips or "").strip()
    if not f.isdigit() or len(f) not in (2, 5, 7, 10):
        raise RuleError("jurisdiction_fips must be a state (2), county (5), place (7) or subdivision (10) digit FIPS code")
    return f


def add_license_rule(conn, *, jurisdiction_fips, work_type, license_needed, applies_by="work_location",
                     applies_to="all", license_name=None, license_category=None, accepted_categories=None,
                     agency=None, value_threshold=None, exemptions=None, rule_details=None, source_url=None,
                     source_quote=None, status="ai_researched", effective_from=None, actor="system") -> int:
    if license_needed not in LICENSE_NEEDED:
        raise RuleError(f"license_needed must be one of {', '.join(LICENSE_NEEDED)}")
    if applies_by not in APPLIES_BY:
        raise RuleError(f"applies_by must be one of {', '.join(APPLIES_BY)}")
    if applies_to not in APPLIES_TO:
        raise RuleError(f"applies_to must be one of {', '.join(APPLIES_TO)}")
    if status not in STATUSES:
        raise RuleError(f"status must be one of {', '.join(STATUSES)}")
    if not str(work_type or "").strip():
        raise RuleError("work_type is required ('*' for any business)")
    now = schema.utcnow_iso()
    cur = conn.execute(
        "INSERT INTO compliance_license_rules (jurisdiction_fips, work_type, applies_by, applies_to, license_needed,"
        " license_name, license_category, accepted_categories, agency, value_threshold, exemptions, rule_details,"
        " source_url, source_quote, status, effective_from, checked_at, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (_check_fips(jurisdiction_fips), work_type.strip(), applies_by, applies_to, license_needed, license_name,
         license_category, _j(accepted_categories), agency, value_threshold, _j(exemptions), _j(rule_details),
         source_url, source_quote, status, _iso(effective_from) if effective_from else "1900-01-01", now, actor, now))
    return cur.lastrowid


def add_permit_rule(conn, *, jurisdiction_fips, work_type, permit_needed, property_type="all", permit_name=None,
                    exemption=None, typical_fee=None, inspections=None, rule_details=None, source_url=None,
                    source_quote=None, status="ai_researched", effective_from=None, actor="system") -> int:
    if permit_needed not in PERMIT_NEEDED:
        raise RuleError(f"permit_needed must be one of {', '.join(PERMIT_NEEDED)}")
    if property_type not in PROPERTY_TYPES:
        raise RuleError(f"property_type must be one of {', '.join(PROPERTY_TYPES)}")
    if status not in STATUSES:
        raise RuleError(f"status must be one of {', '.join(STATUSES)}")
    if permit_needed == "exemption" and not isinstance(exemption, (dict, str)):
        raise RuleError("an exemption rule needs its exemption conditions")
    now = schema.utcnow_iso()
    cur = conn.execute(
        "INSERT INTO compliance_permit_rules (jurisdiction_fips, work_type, property_type, permit_needed, permit_name,"
        " exemption, typical_fee, inspections, rule_details, source_url, source_quote, status, effective_from,"
        " checked_at, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (_check_fips(jurisdiction_fips), str(work_type).strip(), property_type, permit_needed, permit_name,
         _j(exemption), typical_fee, _j(inspections), _j(rule_details), source_url, source_quote, status,
         _iso(effective_from) if effective_from else "1900-01-01", now, actor, now))
    return cur.lastrowid


def _row(conn, kind, rule_id):
    table = _TABLES[kind]
    row = conn.execute(f"SELECT * FROM {table} WHERE rule_id = ?", (int(rule_id),)).fetchone()
    if row is None:
        raise RuleError(f"{kind} rule {rule_id} not found")
    return row


def confirm_rule(conn, kind: str, rule_id: int, actor: str) -> None:
    """The owner checked the rule against its source."""
    _row(conn, kind, rule_id)
    conn.execute(f"UPDATE {_TABLES[kind]} SET status = 'owner_confirmed', last_edited_by = ?, last_edited_at = ?"
                 " WHERE rule_id = ?", (actor, schema.utcnow_iso(), int(rule_id)))


def supersede_rule(conn, kind: str, rule_id: int, changes: dict, effective_from, actor: str) -> int:
    """Close a rule the day before effective_from and add the changed copy from that day. Returns the new id."""
    old = dict(_row(conn, kind, rule_id))
    if old.get("effective_to"):
        raise RuleError(f"{kind} rule {rule_id} is already closed")
    start = _iso(effective_from)
    if start <= old["effective_from"]:
        raise RuleError("the change must start after the rule it replaces")
    day_before = date.fromordinal(date.fromisoformat(start).toordinal() - 1).isoformat()
    conn.execute(f"UPDATE {_TABLES[kind]} SET effective_to = ?, last_edited_by = ?, last_edited_at = ? WHERE rule_id = ?",
                 (day_before, actor, schema.utcnow_iso(), int(rule_id)))
    fields = {k: v for k, v in old.items() if k not in ("rule_id", "effective_to", "checked_at", "created_at",
                                                        "created_by", "last_edited_by", "last_edited_at",
                                                        "effective_from")}
    for k, v in (changes or {}).items():
        if k not in fields:
            raise RuleError(f"unknown field '{k}'")
        fields[k] = _j(v)
    fields.setdefault("status", "ai_researched")
    adder = add_license_rule if kind == "license" else add_permit_rule
    decoded = {k: (json.loads(v) if k in ("accepted_categories", "exemptions", "rule_details", "exemption",
                                           "inspections") and isinstance(v, str) else v) for k, v in fields.items()}
    return adder(conn, **decoded, effective_from=start, actor=actor)


def amend_rule(conn, kind: str, rule_id: int, changes: dict, actor: str) -> int:
    """Correct a rule in place - only for a rule that starts on or after the change's day (nothing earlier to keep)."""
    old = dict(_row(conn, kind, rule_id))
    sets, vals = [], []
    for k, v in (changes or {}).items():
        if k not in old or k in ("rule_id", "jurisdiction_fips", "work_type", "created_at", "created_by"):
            raise RuleError(f"unknown field '{k}'")
        sets.append(f"{k} = ?")
        vals.append(_j(v))
    if sets:
        conn.execute(f"UPDATE {_TABLES[kind]} SET {', '.join(sets)}, last_edited_by = ?, last_edited_at = ?"
                     " WHERE rule_id = ?", (*vals, actor, schema.utcnow_iso(), int(rule_id)))
    return int(rule_id)


def _decode(row) -> dict:
    d = dict(row)
    for k in ("accepted_categories", "exemptions", "rule_details", "exemption", "inspections"):
        if k in d and isinstance(d[k], str) and d[k]:
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    return d


def rules_for(conn, kind: str, fips_codes, work_type: str, on_date=None) -> list[dict]:
    """Rules in force on a date for these jurisdictions and this work type (or '*')."""
    codes = [f for f in fips_codes if f]
    if not codes:
        return []
    day = _iso(on_date)
    marks = ",".join("?" * len(codes))
    rows = conn.execute(
        f"SELECT * FROM {_TABLES[kind]} WHERE jurisdiction_fips IN ({marks}) AND work_type IN (?, '*')"
        " AND effective_from <= ? AND (effective_to IS NULL OR effective_to >= ?) ORDER BY rule_id",
        (*codes, work_type, day, day)).fetchall()
    return [_decode(r) for r in rows]


def has_any_rules(conn, state_fips: str) -> bool:
    """Has anything been researched for this state (any of its jurisdictions)?"""
    if not state_fips:
        return False
    for table in _TABLES.values():
        if conn.execute(f"SELECT 1 FROM {table} WHERE substr(jurisdiction_fips,1,2) = ? LIMIT 1",
                        (state_fips,)).fetchone():
            return True
    return False


def list_rules(conn, kind: str, jurisdiction_fips=None, work_type=None, include_closed=False) -> list[dict]:
    sql, args = f"SELECT * FROM {_TABLES[kind]} WHERE 1=1", []
    if jurisdiction_fips:
        sql += " AND jurisdiction_fips = ?"
        args.append(str(jurisdiction_fips))
    if work_type:
        sql += " AND work_type = ?"
        args.append(work_type)
    if not include_closed:
        sql += " AND effective_to IS NULL"
    return [_decode(r) for r in conn.execute(sql + " ORDER BY jurisdiction_fips, work_type, rule_id", args)]
