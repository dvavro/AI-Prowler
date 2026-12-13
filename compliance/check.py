"""compliance/check.py - may this business do this work here, and what permits come with it? (2026-12-09)

check_trade() is the one function the CRM bid screen and the Estimator's
License & permit review both call (CRM spec 9.13). It uses only stored rules
and credentials - no AI, no network - so it is cheap to run at intake.

Where rules come from (CRM spec 9.11.13 D2):
  work_location rules        -> the worksite's state, county and city
  business_location rules    -> the business's state, county and city (every job)
  both                       -> both places
  doing_business_in_state    -> the worksite's state, when it differs from the business's

Trust rules (9.11.13 E):
  - a rule saying a license IS needed is used even if only ai_researched (marked confirm)
  - a rule saying NO license is needed counts only once the owner confirmed it; until then: unknown
  - not_found / depends / unknown rules give unknown, never met
  - a state with no rules researched yet gives unknown and asks for research
"""

from __future__ import annotations

from datetime import date

from compliance import credentials as creds_mod
from compliance import geo, rules, schema

LICENSE_ORDER = ("missing", "gap", "unknown", "met", "not_needed")      # worst first
RESIDENTIAL = ("single_family", "residential", "multi_family")
CATEGORY_WORDS = ("electrical", "plumbing", "mechanical", "gas", "structural")


def _today(on_date) -> str:
    if on_date is None:
        return date.today().isoformat()
    return on_date.isoformat() if isinstance(on_date, date) else str(on_date)[:10]


def _worst(statuses) -> str:
    present = [s for s in statuses if s]
    if not present:
        return "unknown"
    return min(present, key=LICENSE_ORDER.index)


def _level_name(loc: dict, fips: str) -> str:
    if not loc:
        return fips
    if fips == loc.get("state_fips"):
        return loc.get("state_name") or loc.get("state_code") or fips
    if fips == loc.get("county_fips"):
        return loc.get("county_name") or fips
    if fips == loc.get("place_fips"):
        return loc.get("place_name") or fips
    return fips


def _applies_to_property(rule_applies_to: str, property_type: str) -> bool:
    if rule_applies_to == "all" or property_type in (None, "", "unknown"):
        return True
    if rule_applies_to == "residential":
        return property_type in RESIDENTIAL
    if rule_applies_to == "commercial":
        return property_type == "commercial"
    return True


def _categories_ok(rule: dict, cred: dict) -> bool:
    wanted = {str(c).lower() for c in ([rule.get("license_category")] + list(rule.get("accepted_categories") or []))
              if c}
    have = str(cred.get("license_category") or "").lower()
    return bool(have) and (not wanted or have in wanted)


def _match_license(conn, rule, loc, chain_, cred_list, satisfied_by, day, rule_fips):
    """(status, reason, credential) for one required rule."""
    best_gap = None
    for c in cred_list:
        if c["kind"] != "license" or not _categories_ok(rule, c):
            continue
        if not creds_mod.covers(c, rule_fips, chain_):
            if best_gap is None and c.get("valid_area"):
                best_gap = (c, f"{c['name']} isn't valid in {_level_name(loc, rule_fips)}")
            continue
        if c.get("expires_on") and str(c["expires_on"])[:10] < day:
            best_gap = (c, f"{c['name']} expired on {str(c['expires_on'])[:10]}")
            continue
        role = c.get("holder_role")
        if satisfied_by == "qualifier_only" and role and role not in creds_mod.QUALIFYING_ROLES:
            who = c.get("holder_name") or "An employee"
            best_gap = (c, f"{who} holds {c['name']} but hasn't qualified the company - register them as the "
                           "company's qualifier first")
            continue
        return "met", f"{c['name']}" + (f" ({c['number']})" if c.get("number") else ""), c
    if best_gap:
        return "gap", best_gap[1], best_gap[0]
    return "missing", f"No {rule.get('license_name') or rule.get('license_category') or 'license'} on file", None


def _btr_targets(rule, loc_for_rule):
    """Which jurisdictions need their own business tax receipt for this rule."""
    if len(rule["jurisdiction_fips"]) > 2:
        return [rule["jurisdiction_fips"]]
    return [f for f in (loc_for_rule.get("county_fips"), loc_for_rule.get("place_fips")) if f]


def _license_findings(conn, work_type, worksite, business, job_value, property_type, day, company_id,
                      subcontracted, satisfied_by):
    findings = []
    cred_list = creds_mod.list_credentials(conn, company_id)
    ws_chain = geo.chain(worksite)
    bz_chain = geo.chain(business or {})
    candidates = []   # (rule, location it applies at, chain)
    for r in rules.rules_for(conn, "license", ws_chain, work_type, day):
        if r["applies_by"] in ("work_location", "both"):
            candidates.append((r, worksite, ws_chain))
        if r["applies_by"] == "doing_business_in_state" and business and \
                business.get("state_fips") and business["state_fips"] != worksite.get("state_fips") \
                and r["jurisdiction_fips"] == worksite.get("state_fips"):
            candidates.append((r, worksite, ws_chain))
    if business:
        for r in rules.rules_for(conn, "license", bz_chain, work_type, day):
            if r["applies_by"] in ("business_location", "both"):
                candidates.append((r, business, bz_chain))
    seen = set()
    for r, loc, chain_ in candidates:
        key = (r["rule_id"], loc.get("state_fips"), loc.get("county_fips"), loc.get("place_fips"))
        if key in seen:
            continue
        seen.add(key)
        base = {"rule_id": r["rule_id"], "jurisdiction_fips": r["jurisdiction_fips"],
                "where": _level_name(loc, r["jurisdiction_fips"]), "applies_by": r["applies_by"],
                "license_name": r.get("license_name"), "license_category": r.get("license_category"),
                "agency": r.get("agency"), "rule_status": r["status"], "source_url": r.get("source_url"),
                "confirm": r["status"] != "owner_confirmed", "credential_id": None}
        if not _applies_to_property(r.get("applies_to") or "all", property_type):
            continue
        need = r["license_needed"]
        if r["status"] == "not_found" or need in ("unknown",):
            findings.append({**base, "status": "unknown", "reason": "No clear rule found - check with the agency"})
            continue
        if need == "depends":
            note = (r.get("rule_details") or {}).get("note") if isinstance(r.get("rule_details"), dict) else None
            findings.append({**base, "status": "unknown",
                             "reason": note or "Depends on the exact scope - check whether this job needs a license"})
            continue
        if need == "none":
            if r["status"] == "owner_confirmed":
                findings.append({**base, "status": "not_needed", "reason": "No license needed for this work"})
            else:
                findings.append({**base, "status": "unknown",
                                 "reason": f"AI found no license needed for this work in {base['where']} - confirm"})
            continue
        thr = r.get("value_threshold")
        if thr is not None and job_value is not None and float(job_value) < float(thr):
            findings.append({**base, "status": "not_needed",
                             "reason": f"Job value is under the ${float(thr):,.0f} licensing threshold"})
            continue
        if need == "business_tax_receipt":
            for target in _btr_targets(r, loc):
                held = next((c for c in cred_list if (c.get("license_category") == "business_tax_receipt"
                                                       or c.get("license_level") == "business_tax_receipt")
                             and target in (c.get("valid_area") or [])
                             and not (c.get("expires_on") and str(c["expires_on"])[:10] < day)), None)
                name = _level_name(loc, target)
                findings.append({**base, "jurisdiction_fips": target, "where": name,
                                 "license_name": f"{name} business tax receipt",
                                 "status": "met" if held else "missing",
                                 "reason": (held["name"] if held else f"No {name} business tax receipt on file"),
                                 "credential_id": held["credential_id"] if held else None})
            continue
        status, reason, cred = _match_license(conn, r, loc, chain_, cred_list, satisfied_by, day,
                                              r["jurisdiction_fips"])
        if status != "met" and subcontracted:
            sub_cat = str(subcontracted.get("license_category") or "").lower()
            wanted = {str(c).lower() for c in [r.get("license_category")] + list(r.get("accepted_categories") or [])
                      if c}
            if subcontracted.get("license_number") and (not wanted or sub_cat in wanted):
                status = "met"
                reason = f"Subcontracted to {subcontracted.get('name') or 'a licensed contractor'} " \
                         f"({subcontracted['license_number']})"
        if thr is not None and job_value is None:
            reason += f" (needed at or above ${float(thr):,.0f}; job value not given)"
        findings.append({**base, "status": status, "reason": reason,
                         "credential_id": cred["credential_id"] if cred else None,
                         "print_number": (cred.get("number") if cred and cred.get("print_on_bids") and status == "met"
                                          else None)})
    return findings


def _permit(conn, work_type, worksite, job_value, property_type, work_categories, flood_zone, day):
    chain_ = geo.chain(worksite)
    rows = [r for r in rules.rules_for(conn, "permit", chain_, work_type, day)
            if r["property_type"] == "all" or property_type in (None, "", "unknown")
            or r["property_type"] == property_type
            or (r["property_type"] == "residential" and property_type in RESIDENTIAL)]
    base_rules = [r for r in rows if r["permit_needed"] != "exemption"]
    exemptions = [r for r in rows if r["permit_needed"] == "exemption"]
    out = {"status": "unknown", "reason": "No permit rule researched for this work here yet", "rule_ids": [],
           "permit_name": None, "typical_fee": None, "inspections": [], "conditions": [], "confirm": True,
           "request_required": False}
    if not base_rules:
        return out
    # most specific place wins (city > county > state); then the exact work type over '*'
    base = max(base_rules, key=lambda r: (len(r["jurisdiction_fips"]), r["work_type"] != "*", r["rule_id"]))
    out.update(rule_ids=[base["rule_id"]], permit_name=base.get("permit_name"), typical_fee=base.get("typical_fee"),
               inspections=base.get("inspections") or [], confirm=base["status"] != "owner_confirmed",
               source_url=base.get("source_url"), where=_level_name(worksite, base["jurisdiction_fips"]))
    need = base["permit_needed"]
    if need == "none":
        out.update(status="not_needed" if base["status"] == "owner_confirmed" else "unknown",
                   reason="No permit needed for this work" if base["status"] == "owner_confirmed"
                   else f"AI found no permit needed in {out['where']} - confirm")
        return out
    if need in ("depends", "unknown") or base["status"] == "not_found":
        note = (base.get("rule_details") or {}).get("note") if isinstance(base.get("rule_details"), dict) else None
        out.update(status="unknown", reason=note or "Depends on the exact scope - check with the building department")
        return out
    out.update(status="needed", reason=f"Permit needed ({out['where']})")
    cats = {str(c).lower() for c in (work_categories or [])}
    for ex in exemptions:
        cond = ex.get("exemption") or {}
        notes = []
        max_value = cond.get("max_value")
        if max_value is not None:
            if job_value is None:
                continue
            if float(job_value) >= float(max_value):
                continue
        types = cond.get("property_types")
        if types:
            if property_type in (None, "", "unknown"):
                notes.append("only if the property is a " + " or ".join(t.replace("_", "-") for t in types) + " home")
            elif property_type not in types:
                continue
        if cats & {str(c).lower() for c in cond.get("excluded_categories") or []}:
            continue
        if cond.get("not_in_flood_zone"):
            if flood_zone is True:
                continue
            if flood_zone is None:
                notes.append("only if the property is not in a flood hazard area")
        out.update(status="exempt", rule_ids=out["rule_ids"] + [ex["rule_id"]], conditions=notes,
                   request_required=bool(cond.get("request_required")),
                   confirm=out["confirm"] or ex["status"] != "owner_confirmed",
                   reason=cond.get("note") or "Exempt from the permit", exemption_source=ex.get("source_url"))
        break
    return out


def check_trade(conn, work_type: str, worksite: dict, business: dict | None = None, *, job_value=None,
                property_type: str = "unknown", work_categories=(), flood_zone=None, on_date=None,
                company_id: str = "default", subcontracted: dict | None = None) -> dict:
    """License and permit findings for one trade at one worksite.

    worksite / business: locations from geo.resolve_location. job_value: dollars (or None).
    property_type: single_family / residential / commercial / unknown.
    work_categories: e.g. ["electrical"] - used by permit exemptions that exclude kinds of work.
    subcontracted: {"name", "license_number", "license_category"} when the trade is subcontracted.
    """
    day = _today(on_date)
    worksite = worksite or {}
    notes = []
    needs_research = []
    if worksite.get("needs_choice"):
        notes.append("The ZIP code covers more than one county - choose the county or give the address.")
    st = worksite.get("state_fips")
    if not st:
        return {"work_type": work_type, "license": {"status": "unknown", "findings": [],
                "reason": "The job's location isn't known yet"},
                "permit": {"status": "unknown", "reason": "The job's location isn't known yet"},
                "needs_research": [], "notes": notes + ["Give the job's address or ZIP code."]}
    if not rules.has_any_rules(conn, st):
        needs_research = geo.chain(worksite)
        return {"work_type": work_type,
                "license": {"status": "unknown", "findings": [],
                            "reason": f"No license rules researched for {worksite.get('state_name') or worksite.get('state_code') or st} yet"},
                "permit": {"status": "unknown",
                           "reason": f"No permit rules researched for {worksite.get('state_name') or worksite.get('state_code') or st} yet"},
                "needs_research": needs_research, "notes": notes}
    satisfied_by = schema.get_setting(conn, "license:satisfied_by")
    findings = _license_findings(conn, work_type, worksite, business, job_value, property_type, day, company_id,
                                 subcontracted, satisfied_by)
    lic_status = _worst(f["status"] for f in findings)
    lic = {"status": lic_status, "findings": findings,
           "reason": None if findings else "No license rule for this work here yet",
           "print_license": sorted({f["print_number"] for f in findings if f.get("print_number")})}
    if not findings:
        needs_research = geo.chain(worksite)
    permit = _permit(conn, work_type, worksite, job_value, property_type, work_categories, flood_zone, day)
    if permit["status"] == "unknown" and not permit["rule_ids"]:
        needs_research = needs_research or geo.chain(worksite)
    return {"work_type": work_type, "license": lic, "permit": permit, "needs_research": needs_research,
            "notes": notes}
