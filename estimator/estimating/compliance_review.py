"""The License & permit review (2026-12-09, David; Estimator design spec "License & permit review").

For every trade on an estimate: may this company do this work at the job's
address, and what permits come with it? No AI: it uses the shared compliance
rules and credentials (AI-Prowler\\compliance, the same ones the CRM's bid screen
uses) and looks the job and the company up by address or ZIP, so it works in
every state. A state or county with no rules researched yet comes back
"unknown" - never "not needed" - and goes on the License Research list.

Three check points (design spec):
1. Intake - intake_check(): the Director's fast check when a job starts.
2. Pricing - permit_lines in each review; add_permit_lines() adds them when the
   user accepts (they are never added by themselves).
3. Before approval - validate_findings(), which est_validate includes: a missing
   license blocks approval unless the trade is subcontracted (subcontract()) or
   the owner / a manager overrides it with a note (override()).

run_review() saves each result (compliance_reviews) so est_validate reads it
without looking anything up. It changes nothing on the estimate.
"""
from __future__ import annotations

import json
import re
from contextlib import closing

from estimator.context import RequestContext
from estimator.errors import InvalidInput, NotFound, PermissionDenied
from estimator.estimating import service

PROPERTY_TYPES = ("single_family", "residential", "commercial", "unknown")
OVERRIDE_ROLES = ("owner", "manager")


def _trade_name(module_id: str) -> str:
    try:
        from estimator.modules import get_registry
        return get_registry().get(module_id).name
    except Exception:  # noqa: BLE001
        return module_id.replace("_", " ")


def _company_address(conn, company_id: str) -> str | None:
    try:
        row = conn.execute("SELECT address FROM company_profile WHERE company_id = ?", (company_id,)).fetchone()
    except Exception:  # noqa: BLE001
        return None
    return (row["address"] if row else None) or None


CAUTION = ("License and permit rules are looked up by AI, which can make mistakes. Check them with the licensing agency and the building department before you bid or start work.")


def _place(loc: dict) -> dict:
    return {k: loc.get(k) for k in ("verified", "zip", "state_code", "county_name", "county_fips", "place_name",
                                     "place_fips", "needs_choice", "counties", "notes")}


def _subcontracts(conn, ctx, estimate_id) -> dict:
    try:
        rows = conn.execute("SELECT module_id, sub_json FROM compliance_subcontracts WHERE company_id = ? AND"
                            " estimate_id = ?", (ctx.company_id, int(estimate_id))).fetchall()
    except Exception:  # noqa: BLE001 - before migration 40
        return {}
    return {r["module_id"]: json.loads(r["sub_json"]) for r in rows}


def _overrides(conn, ctx, estimate_id) -> dict:
    try:
        rows = conn.execute("SELECT module_id, note, created_by, created_at FROM compliance_overrides WHERE"
                            " company_id = ? AND estimate_id = ?", (ctx.company_id, int(estimate_id))).fetchall()
    except Exception:  # noqa: BLE001
        return {}
    return {r["module_id"]: dict(r) for r in rows}


def _fee_cents(text) -> int | None:
    """'$150' -> 15000; a range or words -> None (the user fills it in)."""
    nums = re.findall(r"\$\s?(\d[\d,]*(?:\.\d{1,2})?)", str(text or ""))
    if len(nums) != 1:
        return None
    return int(round(float(nums[0].replace(",", "")) * 100))


def _permit_lines(trade: dict, existing_kinds: set) -> list[dict]:
    p = trade["permit"]
    if p.get("status") != "needed":
        return []
    where = p.get("where") or "the building department"
    out = []
    if "permit_fee" not in existing_kinds:
        fee = _fee_cents(p.get("typical_fee"))
        out.append({"module_id": trade["module_id"], "permit_kind": "permit_fee", "kind": "other",
                    "description": f"{p.get('permit_name') or 'Permit'} fee ({where})", "quantity": "1", "unit": "ea",
                    "unit_cost_cents": fee or 0,
                    "note": (f"typical fee {p['typical_fee']}" if p.get("typical_fee") else "fee not known - enter it")
                    + (" - confirm with the building department" if p.get("confirm") else "")})
    return out


def _trades_key(est: dict, subs: dict) -> str:
    parts = []
    for s in est["sections"]:
        mid = s["module_id"]
        parts.append(f"{mid}:{'sub' if mid in subs else 'own'}")
    return "|".join(sorted(parts)) + f"@{(est.get('address') or '').strip().lower()}"


def run_review(conn, ctx: RequestContext, estimate_id: int, zip_code: str | None = None,
               module_id: str | None = None, property_type: str = "unknown", flood_zone=None,
               *, compliance_db: str | None = None, on_date=None, save: bool = True) -> dict:
    """{ok, estimate_id, job_location, business_location, trades: [...], summary, say}."""
    from compliance import check, geo
    from compliance import service as comp

    property_type = (property_type or "unknown").strip().lower()
    if property_type not in PROPERTY_TYPES:
        raise InvalidInput("property_type must be single_family, residential, commercial or unknown",
                           field="property_type")
    est = service.get_estimate(conn, ctx, estimate_id)
    sections = [s for s in est["sections"] if not module_id or s["module_id"] == module_id]
    if module_id and not sections:
        raise InvalidInput(f"trade '{module_id}' isn't on estimate {estimate_id}", field="module_id")
    if not sections:
        raise InvalidInput(f"estimate {estimate_id} has no trades yet", estimate_id=estimate_id)
    address = est.get("address") or ""
    if not address.strip() and not (zip_code or "").strip():
        raise InvalidInput("the estimate has no job address - give a ZIP code to run the review",
                           estimate_id=estimate_id)
    subs, overrides = _subcontracts(conn, ctx, estimate_id), _overrides(conn, ctx, estimate_id)
    queued = 0
    with closing(comp.open_db(compliance_db)) as cdb:
        job = geo.resolve_location(cdb, address=address or None, zip_code=zip_code or None)
        biz_addr = _company_address(conn, ctx.company_id)
        biz = geo.resolve_location(cdb, address=biz_addr) if biz_addr else None
        trades = []
        for s in sections:
            mid = s["module_id"]
            value = (s.get("subtotal_cents") or 0) / 100 if s.get("lines") else None
            res = check.check_trade(cdb, mid, job, biz, job_value=value, property_type=property_type,
                                    work_categories=comp.work_categories(mid), flood_zone=flood_zone,
                                    on_date=on_date, company_id="default", subcontracted=subs.get(mid))
            kinds = {ln.get("permit_kind") for ln in s.get("lines") or [] if ln.get("permit_kind")}
            t = {"module_id": mid, "trade": _trade_name(mid), "job_value": value, **res,
                 "subcontracted_to": subs.get(mid), "override": overrides.get(mid),
                 "permit_line_kinds": sorted(kinds)}
            t["permit_lines"] = _permit_lines(t, kinds)
            trades.append(t)
            if not job.get("needs_choice"):
                try:
                    queued += len(comp.queue_unknowns(cdb, res, by="est_compliance_review"))
                except Exception:  # noqa: BLE001 - the research list must never stop a review
                    pass
    worst = {"missing": 0, "gap": 0, "unknown": 0, "met": 0, "not_needed": 0}
    for t in trades:
        worst[t["license"]["status"]] = worst.get(t["license"]["status"], 0) + 1
    permits = sum(1 for t in trades if t["permit"]["status"] == "needed")
    blocking = [t["module_id"] for t in trades if t["license"]["status"] == "missing" and not t.get("override")]
    say = []
    for t in trades:
        if t["license"]["status"] == "missing":
            say.append(f"{t['trade']}: you don't hold the license this work needs here - subcontract it or remove it"
                       + (f" (owner override: {t['override']['note']})" if t.get("override") else "") + ".")
        elif t["license"]["status"] == "gap":
            say.append(f"{t['trade']}: license problem - "
                       f"{next((f['reason'] for f in t['license']['findings'] if f['status'] == 'gap'), '')}")
        if t["permit_lines"]:
            say.append(f"{t['trade']}: a permit is needed - add the permit line (est_compliance_action "
                       f"action=add_permit_lines) or price it yourself.")
        if t["permit"]["status"] == "exempt":
            cond = "; ".join(t["permit"].get("conditions") or [])
            say.append(f"{t['trade']}: exempt from the permit - {t['permit'].get('reason')}"
                       + (f" ({cond})" if cond else "")
                       + (" - the owner must ask for the exemption in writing" if t["permit"].get("request_required")
                          else ""))
    if not biz_addr:
        say.append("Add the company address (Estimator tab → Company) so business-location licenses are checked too.")
    if job.get("needs_choice"):
        say.append("The job's ZIP code covers more than one county - add the street address.")
    if any(t.get("needs_research") for t in trades):
        say.append("Some rules for this place haven't been researched yet - those show as unknown"
                   + (" and are on the License Research list." if queued or not job.get("needs_choice") else "."))
    say.append("Rules change - confirm with the licensing agency and the building department.")
    out = {"ok": True, "estimate_id": estimate_id, "job_location": _place(job),
           "business_location": _place(biz) if biz else None, "property_type": property_type,
           "trades": trades,
           "summary": {"licenses": worst, "permits_needed": permits, "blocking": bool(blocking),
                       "blocking_trades": blocking, "research_queued": queued},
           "say": say}
    if save and not module_id:
        _save(conn, ctx, est, subs, out)
    return out


def _save(conn, ctx, est, subs, out) -> None:
    try:
        with service.transaction(conn):
            conn.execute("INSERT INTO compliance_reviews (company_id, estimate_id, trades_key, job_location_json,"
                         " result_json, blocking, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
                         (ctx.company_id, est["id"], _trades_key(est, subs), json.dumps(out["job_location"]),
                          json.dumps(out, default=str), 1 if out["summary"]["blocking"] else 0, ctx.actor,
                          service._now()))
    except Exception:  # noqa: BLE001 - an older database without the table: the answer is still returned
        pass


def latest_review(conn, ctx, estimate_id: int) -> dict | None:
    try:
        r = conn.execute("SELECT * FROM compliance_reviews WHERE company_id = ? AND estimate_id = ? ORDER BY id DESC"
                         " LIMIT 1", (ctx.company_id, int(estimate_id))).fetchone()
    except Exception:  # noqa: BLE001
        return None
    if r is None:
        return None
    return {"id": r["id"], "trades_key": r["trades_key"], "created_at": r["created_at"],
            "result": json.loads(r["result_json"])}


# ------------------------------------------------------------------ actions on the estimate

def _rev(conn, ctx, estimate_id, rev):
    return int(rev) if rev is not None else int(service.get_estimate(conn, ctx, estimate_id)["rev"])


def _section_lines(conn, estimate_id, module_id):
    return conn.execute("SELECT li.id FROM line_items li JOIN trade_sections ts ON ts.id = li.trade_section_id"
                        " WHERE ts.estimate_id = ? AND ts.module_id = ?", (int(estimate_id), module_id)).fetchall()


def subcontract(conn, ctx: RequestContext, estimate_id: int, module_id: str, *, name: str = "",
                license_number: str = "", license_category: str = "", clear: bool = False, rev=None) -> dict:
    """Mark a trade subcontracted to a licensed contractor (or clear it). The review checks the sub's license
    category against the rule."""
    est = service.get_estimate(conn, ctx, estimate_id)
    if module_id not in {s["module_id"] for s in est["sections"]}:
        raise InvalidInput(f"trade '{module_id}' isn't on estimate {estimate_id}", field="module_id")
    if not clear and not (name.strip() and license_number.strip()):
        raise InvalidInput("give the subcontractor's name and license number", field="license_number")
    sub = None if clear else {"name": name.strip(), "license_number": license_number.strip(),
                              "license_category": license_category.strip().lower() or None}
    with service.transaction(conn):
        service._check_writable(conn, ctx, estimate_id, _rev(conn, ctx, estimate_id, rev))
        if clear:
            conn.execute("DELETE FROM compliance_subcontracts WHERE company_id = ? AND estimate_id = ? AND"
                         " module_id = ?", (ctx.company_id, int(estimate_id), module_id))
        else:
            conn.execute("INSERT INTO compliance_subcontracts (company_id, estimate_id, module_id, sub_json, created_by,"
                         " created_at) VALUES (?,?,?,?,?,?) ON CONFLICT (company_id, estimate_id, module_id) DO UPDATE"
                         " SET sub_json = excluded.sub_json, created_by = excluded.created_by, created_at ="
                         " excluded.created_at", (ctx.company_id, int(estimate_id), module_id, json.dumps(sub),
                                                  ctx.actor, service._now()))
        ids = [r["id"] for r in _section_lines(conn, estimate_id, module_id)]
        if ids:
            conn.execute(f"UPDATE line_items SET subcontracted_to = ? WHERE id IN ({','.join('?' * len(ids))})",
                         (json.dumps(sub) if sub else None, *ids))
        service._log(conn, ctx, int(estimate_id), "trade_subcontracted" if sub else "trade_subcontract_cleared",
                     {"module_id": module_id, "subcontracted_to": sub})
        service._bump(conn, ctx, int(estimate_id))
    return {"ok": True, "estimate_id": int(estimate_id), "module_id": module_id, "subcontracted_to": sub,
            "say": (f"{_trade_name(module_id)} is subcontracted to {sub['name']} ({sub['license_number']}). Run the "
                    "license & permit review again to check the license." if sub else
                    f"{_trade_name(module_id)} is no longer marked subcontracted.")}


def override(conn, ctx: RequestContext, estimate_id: int, module_id: str, note: str = "", clear: bool = False) -> dict:
    """The owner or a manager lets a missing license through (with a reason), or takes that back."""
    if ctx.role not in OVERRIDE_ROLES:
        raise PermissionDenied("only the owner or a manager can override a license block", role=ctx.role)
    service.get_estimate(conn, ctx, estimate_id)
    if not clear and len(note.strip()) < 5:
        raise InvalidInput("say why (a short note) - it is kept with the estimate", field="note")
    with service.transaction(conn):
        if clear:
            conn.execute("DELETE FROM compliance_overrides WHERE company_id = ? AND estimate_id = ? AND module_id = ?",
                         (ctx.company_id, int(estimate_id), module_id))
        else:
            conn.execute("INSERT INTO compliance_overrides (company_id, estimate_id, module_id, note, created_by,"
                         " created_at) VALUES (?,?,?,?,?,?) ON CONFLICT (company_id, estimate_id, module_id) DO UPDATE"
                         " SET note = excluded.note, created_by = excluded.created_by, created_at = excluded.created_at",
                         (ctx.company_id, int(estimate_id), module_id, note.strip(), ctx.actor, service._now()))
        service._log(conn, ctx, int(estimate_id), "license_override_cleared" if clear else "license_override",
                     {"module_id": module_id, "note": None if clear else note.strip()})
    return {"ok": True, "estimate_id": int(estimate_id), "module_id": module_id, "override": None if clear else note,
            "say": "Override removed." if clear else "Override saved - the missing license no longer blocks approval."}


def add_permit_lines(conn, ctx: RequestContext, estimate_id: int, module_id: str | None = None, rev=None) -> dict:
    """Add the permit lines the latest review suggested (the user accepting them). Never adds a line twice."""
    rv = latest_review(conn, ctx, estimate_id)
    if rv is None:
        raise NotFound("run the license & permit review first (est_compliance_review)", estimate_id=estimate_id)
    added, warnings = [], []
    for t in rv["result"]["trades"]:
        if module_id and t["module_id"] != module_id:
            continue
        have = {r["permit_kind"] for r in conn.execute(
            "SELECT li.permit_kind FROM line_items li JOIN trade_sections ts ON ts.id = li.trade_section_id WHERE"
            " ts.estimate_id = ? AND ts.module_id = ? AND li.permit_kind IS NOT NULL",
            (int(estimate_id), t["module_id"]))}
        for pl in t.get("permit_lines") or []:
            if pl["permit_kind"] in have:
                continue
            r = _rev(conn, ctx, estimate_id, None if added else rev)
            service.add_line_item(conn, ctx, estimate_id, r, kind=pl["kind"], description=pl["description"],
                                  quantity=pl["quantity"], unit=pl["unit"], unit_cost_cents=int(pl["unit_cost_cents"]),
                                  module_id=t["module_id"])
            lid = conn.execute("SELECT MAX(li.id) FROM line_items li JOIN trade_sections ts ON ts.id ="
                               " li.trade_section_id WHERE ts.estimate_id = ? AND ts.module_id = ?",
                               (int(estimate_id), t["module_id"])).fetchone()[0]
            conn.execute("UPDATE line_items SET permit_kind = ? WHERE id = ?", (pl["permit_kind"], lid))
            added.append({"line_id": lid, **pl})
            if not pl["unit_cost_cents"]:
                warnings.append(f"'{pl['description']}' is $0 - enter the fee")
    return {"ok": True, "estimate_id": int(estimate_id), "added": added, "warnings": warnings,
            "say": f"Added {len(added)} permit line(s)." if added else "No permit lines to add."}


# ------------------------------------------------------------------ check points

def validate_findings(conn, ctx: RequestContext, est: dict) -> list[dict]:
    """est_validate's license & permit findings, from the latest saved review (no lookups here)."""
    if not est.get("sections") or not any(s.get("lines") for s in est["sections"]):
        return []
    rv = latest_review(conn, ctx, est["id"])
    out = []

    def add(level, code, message, **extra):
        out.append({"level": level, "code": code, "message": message, **extra})

    if rv is None:
        return out          # never run (or the address couldn't be looked up): nothing to say yet
    subs = _subcontracts(conn, ctx, est["id"])
    overrides = _overrides(conn, ctx, est["id"])
    if rv["trades_key"] != _trades_key(est, subs):
        add("warning", "license_review_stale", "The trades, address or subcontracts changed since the last license & "
            "permit review - run it again (est_compliance_review).")
    lines_by_mod = {s["module_id"]: s.get("lines") or [] for s in est["sections"]}
    for t in rv["result"]["trades"]:
        mid, name = t["module_id"], t.get("trade") or t["module_id"]
        if mid not in lines_by_mod:
            continue
        lic = t["license"]
        if lic["status"] == "missing":
            if mid in overrides:
                add("info", "license_overridden", f"{name}: missing license overridden by "
                    f"{overrides[mid].get('created_by') or 'the owner'} - {overrides[mid]['note']}", module_id=mid)
            else:
                add("error", "license_missing", f"{name}: the company doesn't hold the license this work needs at the "
                    "job address. Subcontract it (est_compliance_action action=subcontract), remove it, or have the "
                    "owner override it with a note.", module_id=mid,
                    findings=[f for f in lic.get("findings") or [] if f.get("status") == "missing"])
        elif lic["status"] == "gap":
            add("warning", "license_gap", f"{name}: license problem - "
                f"{next((f['reason'] for f in lic['findings'] if f['status'] == 'gap'), 'check the license')}",
                module_id=mid)
        elif lic["status"] == "unknown":
            add("warning", "license_unknown", f"{name}: the license rules for this place aren't known yet - confirm "
                "with the licensing agency.", module_id=mid)
        if any(f.get("confirm") and f.get("status") in ("met", "not_needed") for f in lic.get("findings") or []):
            add("warning", "license_rule_unconfirmed", f"{name}: the license answer uses a rule the AI researched that "
                "nobody has confirmed yet.", module_id=mid)
        p = t["permit"]
        has_permit_line = any(ln.get("permit_kind") for ln in lines_by_mod[mid])
        if p.get("status") == "needed" and not has_permit_line:
            add("warning", "permit_no_line", f"{name}: a permit is needed ({p.get('permit_name') or 'building permit'})"
                " but there's no permit line - add it (est_compliance_action action=add_permit_lines).", module_id=mid)
        elif p.get("status") == "unknown":
            add("warning", "permit_unknown", f"{name}: whether a permit is needed here isn't known yet.", module_id=mid)
        elif p.get("status") == "exempt":
            add("info", "permit_exempt", f"{name}: exempt from the permit - {p.get('reason')}"
                + (" (" + "; ".join(p.get("conditions") or []) + ")" if p.get("conditions") else ""), module_id=mid)
        if p.get("inspections"):
            add("info", "inspections", f"{name}: inspections to schedule - " + ", ".join(map(str, p["inspections"])),
                module_id=mid)
        if lic.get("print_license"):
            add("info", "print_license", f"{name}: print license {', '.join(lic['print_license'])} on the bid.",
                module_id=mid)
    return out


def auto_review(conn, ctx: RequestContext, est: dict, *, compliance_db: str | None = None) -> dict | None:
    """The Reviewer's step runs the review by itself (rules only) when the trades or address changed since the last
    one. Saved only when the job address was found, so a lookup failure never produces a misleading answer."""
    if not (est.get("address") or "").strip() or not any(s.get("lines") for s in est.get("sections") or []):
        return None
    rv = latest_review(conn, ctx, est["id"])
    if rv is not None and rv["trades_key"] == _trades_key(est, _subcontracts(conn, ctx, est["id"])):
        return rv["result"]
    try:
        res = run_review(conn, ctx, est["id"], compliance_db=compliance_db, save=False)
    except Exception:  # noqa: BLE001
        return None
    if not (res.get("job_location") or {}).get("state_code"):
        return None
    _save(conn, ctx, service.get_estimate(conn, ctx, est["id"]), _subcontracts(conn, ctx, est["id"]), res)
    return res


def intake_check(conn, ctx: RequestContext, address: str | None, module_ids, *, compliance_db: str | None = None) -> dict:
    """The Director's fast check when a job starts: no AI, rules only. {notes: [...], trades: [...]}.
    Never raises - a problem here must not stop a job from starting."""
    notes, trades = [], []
    mods = [m for m in (module_ids or []) if m]
    if not (address or "").strip() or not mods:
        return {"notes": notes, "trades": trades}
    try:
        from compliance import check, geo
        from compliance import service as comp
        with closing(comp.open_db(compliance_db)) as cdb:
            job = geo.resolve_location(cdb, address=address)
            if not job.get("state_fips"):
                return {"notes": notes, "trades": trades}
            biz_addr = _company_address(conn, ctx.company_id)
            biz = geo.resolve_location(cdb, address=biz_addr) if biz_addr else None
            for mid in mods:
                res = check.check_trade(cdb, mid, job, biz, work_categories=comp.work_categories(mid))
                status = res["license"]["status"]
                trades.append({"module_id": mid, "license": status, "permit": res["permit"]["status"]})
                name = _trade_name(mid)
                if status == "missing":
                    notes.append(f"This job includes {name.lower()} work. You don't hold the license it needs at this "
                                 "address - plan to subcontract it or remove it.")
                elif status == "gap":
                    notes.append(f"{name}: check your license before quoting - "
                                 f"{next((f['reason'] for f in res['license']['findings'] if f['status'] == 'gap'), '')}")
                if res.get("needs_research") and not job.get("needs_choice"):
                    comp.queue_unknowns(cdb, res, by="est_director_start")
    except Exception:  # noqa: BLE001
        return {"notes": notes, "trades": trades}
    return {"notes": notes, "trades": trades}
