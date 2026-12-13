"""compliance/credentials.py - what the business holds (2026-12-09).

CRM spec 9.11.11 and 9.11.12. Licenses (with who holds them and whether that
person qualifies the company), insurance, bonds, registrations and
certifications. valid_area is a list of jurisdiction FIPS codes: ["12"] for a
Florida state license, ["12127"] for Volusia County, ["1248625"] for a city.
Retired, never deleted.
"""

from __future__ import annotations

import json

from compliance import schema

KINDS = ("license", "insurance", "bond", "registration", "certification", "other")
HOLDER_ROLES = ("owner_qualifier", "primary_qualifier", "secondary_qualifier", "financially_responsible_officer",
                "employee_not_qualifier", "company")
QUALIFYING_ROLES = ("owner_qualifier", "primary_qualifier", "secondary_qualifier", "company")
LEVELS = ("state_certified", "state_registered", "local", "business_tax_receipt")

_FIELDS = ("kind", "name", "number", "issuer", "holder_name", "holder_role", "holder_employee_id", "license_level",
           "license_category", "valid_area", "limit_each", "limit_total", "details", "starts_on", "expires_on",
           "qualifies_since", "print_on_bids", "document_ref")


class CredentialError(ValueError):
    """Bad credential input; safe to show."""


class CredentialConflict(CredentialError):
    """Someone else changed this credential first."""


def _clean(fields: dict) -> dict:
    out = {}
    for k, v in fields.items():
        if k not in _FIELDS:
            raise CredentialError(f"unknown field '{k}'")
        if k == "kind" and v not in KINDS:
            raise CredentialError(f"kind must be one of {', '.join(KINDS)}")
        if k == "holder_role" and v and v not in HOLDER_ROLES:
            raise CredentialError(f"holder_role must be one of {', '.join(HOLDER_ROLES)}")
        if k == "license_level" and v and v not in LEVELS:
            raise CredentialError(f"license_level must be one of {', '.join(LEVELS)}")
        if k == "valid_area":
            if isinstance(v, str):
                v = [x.strip() for x in v.split(",") if x.strip()]
            v = [str(x) for x in (v or [])]
            if any(not x.isdigit() or len(x) not in (2, 5, 7, 10) for x in v):
                raise CredentialError("valid_area must be FIPS codes (state 2, county 5, city 7 digits)")
            v = json.dumps(v)
        elif k == "details" and v is not None and not isinstance(v, str):
            v = json.dumps(v)
        elif k == "print_on_bids":
            v = 1 if v else 0
        out[k] = v
    return out


def add_credential(conn, *, company_id="default", actor="owner", **fields) -> int:
    if not fields.get("kind") or not fields.get("name"):
        raise CredentialError("kind and name are required")
    f = _clean(fields)
    now = schema.utcnow_iso()
    cols = ["company_id", *f.keys(), "created_by", "created_at"]
    vals = [company_id, *f.values(), actor, now]
    cur = conn.execute(f"INSERT INTO compliance_credentials ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                       vals)
    return cur.lastrowid


def update_credential(conn, credential_id: int, *, version=None, actor="owner", **fields) -> None:
    row = conn.execute("SELECT version FROM compliance_credentials WHERE credential_id = ?",
                       (int(credential_id),)).fetchone()
    if row is None:
        raise CredentialError(f"credential {credential_id} not found")
    if version and int(row[0]) != int(version):
        raise CredentialConflict("Someone else changed this credential while you had it open. Open it again.")
    f = _clean(fields)
    if not f:
        return
    sets = ", ".join(f"{k} = ?" for k in f)
    conn.execute(f"UPDATE compliance_credentials SET {sets}, version = version + 1, last_edited_by = ?,"
                 " last_edited_at = ? WHERE credential_id = ?",
                 (*f.values(), actor, schema.utcnow_iso(), int(credential_id)))


def retire_credential(conn, credential_id: int, actor="owner") -> None:
    conn.execute("UPDATE compliance_credentials SET is_active = 0, version = version + 1, last_edited_by = ?,"
                 " last_edited_at = ? WHERE credential_id = ?", (actor, schema.utcnow_iso(), int(credential_id)))


def _decode(row) -> dict:
    d = dict(row)
    try:
        d["valid_area"] = json.loads(d["valid_area"]) if d.get("valid_area") else []
    except ValueError:
        d["valid_area"] = []
    if d.get("details"):
        try:
            d["details"] = json.loads(d["details"])
        except ValueError:
            pass
    d["print_on_bids"] = bool(d.get("print_on_bids"))
    return d


def list_credentials(conn, company_id="default", kind=None, include_retired=False) -> list[dict]:
    sql, args = "SELECT * FROM compliance_credentials WHERE company_id = ?", [company_id]
    if kind:
        sql += " AND kind = ?"
        args.append(kind)
    if not include_retired:
        sql += " AND is_active = 1"
    return [_decode(r) for r in conn.execute(sql + " ORDER BY kind, name", args)]


def covers(credential: dict, rule_fips: str, worksite_chain: list[str]) -> bool:
    """Does the credential's area cover a rule's jurisdiction at this worksite?

    Exact match, or a state-wide credential (2-digit FIPS) for any jurisdiction in that state - except a
    business tax receipt, which only counts where it was issued.
    """
    area = credential.get("valid_area") or []
    if rule_fips in area:
        return True
    if (credential.get("license_level") or "") == "business_tax_receipt" or \
            (credential.get("license_category") or "") == "business_tax_receipt":
        return False
    return any(len(a) == 2 and rule_fips.startswith(a) for a in area)
