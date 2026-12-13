"""compliance/proposals.py - changes the agents found that wait for the owner, and the change log (2026-12-09).

Trust rule (spec 9.11.13 E / 9.12): a source showing a NEW or STRICTER requirement
is applied at once, marked "AI researched - confirm". Anything that loosens a
rule, ends one, conflicts with what is there, or whose quote AI-Prowler could
not find on the source page waits here until the owner applies or dismisses it.
"""

from __future__ import annotations

import json

from compliance import rules, schema

KINDS = ("license_rule", "permit_rule", "agency", "notice")
ACTIONS = ("add", "change", "close", "note")

# how strict a rule is - used to tell "stricter" (applied now) from "looser" (waits)
STRICTNESS = {"none": 0, "unknown": 1, "depends": 2, "exemption": 1, "business_tax_receipt": 3, "required": 4}


class ProposalError(ValueError):
    pass


def log_change(conn, actor: str, kind: str, action: str, summary: str, *, ref_id=None, source_url=None,
               details=None) -> int:
    cur = conn.execute("INSERT INTO compliance_change_log (at, actor, kind, action, ref_id, summary, source_url,"
                       " details) VALUES (?,?,?,?,?,?,?,?)",
                       (schema.utcnow_iso(), actor, kind, action, ref_id, summary[:1000], source_url,
                        json.dumps(details) if details is not None else None))
    return cur.lastrowid


def propose(conn, kind: str, action: str, payload: dict, *, target_id=None, reason="", source_url=None,
            source_quote=None, effective_from=None, actor="agent") -> int:
    if kind not in KINDS or action not in ACTIONS:
        raise ProposalError("bad proposal kind or action")
    dup = conn.execute("SELECT proposal_id FROM compliance_proposals WHERE status='open' AND kind=? AND action=?"
                       " AND COALESCE(target_id, -1)=COALESCE(?, -1) AND payload=?",
                       (kind, action, target_id, json.dumps(payload, sort_keys=True))).fetchone()
    if dup:
        return dup[0]
    cur = conn.execute(
        "INSERT INTO compliance_proposals (kind, action, target_id, payload, reason, source_url, source_quote,"
        " effective_from, status, created_by, created_at) VALUES (?,?,?,?,?,?,?,?, 'open', ?, ?)",
        (kind, action, target_id, json.dumps(payload, sort_keys=True), reason[:1000], source_url,
         (source_quote or "")[:2000] or None, effective_from, actor, schema.utcnow_iso()))
    return cur.lastrowid


def _decode(row) -> dict:
    d = dict(row)
    try:
        d["payload"] = json.loads(d["payload"])
    except (TypeError, ValueError):
        d["payload"] = {}
    return d


def list_proposals(conn, status="open", limit=100) -> list[dict]:
    sql, args = "SELECT * FROM compliance_proposals", []
    if status:
        sql += " WHERE status = ?"
        args.append(status)
    return [_decode(r) for r in conn.execute(sql + " ORDER BY proposal_id DESC LIMIT ?", (*args, int(limit)))]


def get(conn, proposal_id: int) -> dict:
    r = conn.execute("SELECT * FROM compliance_proposals WHERE proposal_id = ?", (int(proposal_id),)).fetchone()
    if r is None:
        raise ProposalError(f"proposal {proposal_id} not found")
    return _decode(r)


def _rule_kind(kind):
    return "license" if kind == "license_rule" else "permit"


def apply(conn, proposal_id: int, actor: str = "owner") -> dict:
    """Apply an open proposal. The owner applying it counts as checking it: rules become owner_confirmed."""
    p = get(conn, proposal_id)
    if p["status"] != "open":
        raise ProposalError(f"proposal {proposal_id} is already {p['status']}")
    pay, result_id = dict(p["payload"]), None
    if p["kind"] in ("license_rule", "permit_rule"):
        rk = _rule_kind(p["kind"])
        if p["action"] == "add":
            pay.update(status="owner_confirmed", actor=actor)
            if p.get("effective_from") and not pay.get("effective_from"):
                pay["effective_from"] = p["effective_from"]
            result_id = (rules.add_license_rule if rk == "license" else rules.add_permit_rule)(conn, **pay)
        elif p["action"] == "change":
            try:
                result_id = rules.supersede_rule(conn, rk, p["target_id"], pay,
                                                 p.get("effective_from") or schema.utcnow_iso()[:10], actor)
            except rules.RuleError as e:
                if "must start after" not in str(e):
                    raise
                result_id = rules.amend_rule(conn, rk, p["target_id"], pay, actor)   # rule only just started
            rules.confirm_rule(conn, rk, result_id, actor)
        elif p["action"] == "close":
            day = p.get("effective_from") or schema.utcnow_iso()[:10]
            table = rules._TABLES[rk]
            conn.execute(f"UPDATE {table} SET effective_to = date(?, '-1 day'), last_edited_by = ?, last_edited_at = ?"
                         " WHERE rule_id = ? AND effective_to IS NULL", (day, actor, schema.utcnow_iso(),
                                                                         int(p["target_id"])))
            result_id = p["target_id"]
    elif p["kind"] == "agency":
        if p["action"] == "add":
            cur = conn.execute("INSERT OR IGNORE INTO compliance_agencies (state_fips, role, name, url, covers, notes,"
                               " verified, created_by, created_at) VALUES (?,?,?,?,?,?,1,?,?)",
                               (pay.get("state_fips"), pay.get("role") or "contractor_licensing", pay.get("name"),
                                pay.get("url"), json.dumps(pay.get("covers") or "*"), pay.get("notes"), actor,
                                schema.utcnow_iso()))
            result_id = cur.lastrowid
        elif p["action"] == "change":
            conn.execute("UPDATE compliance_agencies SET url = COALESCE(?, url), notes = COALESCE(?, notes),"
                         " verified = 1, last_edited_at = ? WHERE agency_id = ?",
                         (pay.get("url"), pay.get("notes"), schema.utcnow_iso(), int(p["target_id"])))
            result_id = p["target_id"]
    conn.execute("UPDATE compliance_proposals SET status='applied', decided_by=?, decided_at=?, result_id=?"
                 " WHERE proposal_id=?", (actor, schema.utcnow_iso(), result_id, int(proposal_id)))
    log_change(conn, actor, p["kind"], f"applied_{p['action']}", f"Applied proposal #{proposal_id}: "
               f"{p.get('reason') or p['action']}", ref_id=result_id, source_url=p.get("source_url"))
    return {"proposal_id": int(proposal_id), "result_id": result_id}


def dismiss(conn, proposal_id: int, actor: str = "owner", why: str = "") -> None:
    p = get(conn, proposal_id)
    if p["status"] != "open":
        raise ProposalError(f"proposal {proposal_id} is already {p['status']}")
    conn.execute("UPDATE compliance_proposals SET status='dismissed', decided_by=?, decided_at=? WHERE proposal_id=?",
                 (actor, schema.utcnow_iso(), int(proposal_id)))
    log_change(conn, actor, p["kind"], "dismissed", f"Dismissed proposal #{proposal_id}" + (f": {why}" if why else ""))


def change_log(conn, limit=50) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM compliance_change_log ORDER BY log_id DESC LIMIT ?",
                                          (int(limit),))]
