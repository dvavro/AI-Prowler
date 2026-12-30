"""
crm_compliance_tools.py - CRM tools for Claude, Muse or Grok: the business's
licenses, insurance and bonds (credentials), the license and permit rules
for each place, and a license / permit check for a job's address or ZIP
code (2026-12-09).

The data lives in the shared compliance tables (see compliance/), the same
ones the Estimator's est_compliance_review reads, so a credential added here
counts there too. Works in all 50 states and DC: rules are kept per place
(state / county / city FIPS code), and a place with no researched rules says
"unknown" - it never borrows another state's rules.

crm_mcp_tools adds these to its TOOLS. Nothing is sent and nothing is
deleted (a credential is retired, not removed). On the AI Prowler server,
crm_credentials and crm_license_rules are for owners and managers only.
"""

import os
import sys
from typing import Optional

from crm_sales_tools import _db

_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP not in sys.path:            # compliance/ lives in AI-Prowler itself, next to crm/
    sys.path.append(_APP)

from compliance import ai, check, credentials, geo, rules, schema, service  # noqa: E402

LICENSE_WORDS = {"missing": "MISSING", "gap": "GAP", "unknown": "check", "met": "ok", "not_needed": "not needed"}
PERMIT_WORDS = {"needed": "Permit needed", "exempt": "Exempt from the permit", "not_needed": "No permit needed",
                "unknown": "Permit: not known yet"}


def _safe(fn):
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except credentials.CredentialConflict as e:
            return f"Could not do that: {e}"
        except (credentials.CredentialError, rules.RuleError, ValueError) as e:
            return f"Could not do that: {e}"
        except (ai.AgentNotReady, ai.AgentAnswerError) as e:
            return f"The agent couldn't do that: {e}"
        except RuntimeError as e:
            return f"CRM is not ready: {e}"
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    return wrapper


def _open():
    return service.open_db(_db())


def recheck_bids(db: str | None = None) -> str:
    """After a license, insurance or bond is added, changed or retired (2026-12-16, David: "make sure the CRM app uses
    this info when it's ranking fitness"): every open or worked bid's requirements are checked again and open bids are
    scored again, so the CRM app's ✅ / ❌ and fit scores match what's on file now. Never stops the change itself."""
    try:
        import crm_bids
        n = crm_bids.rescreen_bids(db or _db())
    except Exception as e:  # noqa: BLE001 - the credential is saved; the bids catch up on the next Bid Scout run
        return f" (bids not re-checked yet: {e})"
    return f" Re-checked {n} bid(s) against it." if n else ""


def _cred_line(c: dict) -> str:
    bits = [f"#{c['credential_id']} [{c['kind']}] {c['name']}"]
    if c.get("number"):
        bits.append(f"no. {c['number']}")
    if c.get("holder_name"):
        bits.append(f"held by {c['holder_name']}" + (f" ({c['holder_role']})" if c.get("holder_role") else ""))
    if c.get("license_category"):
        bits.append(f"category {c['license_category']}")
    if c.get("valid_area"):
        bits.append("area " + ", ".join(c["valid_area"]))
    if c.get("limit_each") or c.get("limit_total"):
        bits.append(f"limits {c.get('limit_each') or '-'} / {c.get('limit_total') or '-'}")
    if c.get("expires_on"):
        bits.append(f"expires {c['expires_on']}")
    if not c.get("is_active", 1):
        bits.append("RETIRED")
    return " - ".join(bits) + f" (v{c.get('version', 1)})"


def crm_credentials(action: str = "list", credential_id: int = 0, kind: str = "", name: str = "",
                    number: str = "", issuer: str = "", holder_name: str = "", holder_role: str = "",
                    license_level: str = "", license_category: str = "", valid_area: str = "",
                    limit_each: str = "", limit_total: str = "", starts_on: str = "", expires_on: str = "",
                    print_on_bids: Optional[bool] = None, version: int = 0, include_retired: bool = False,
                    business_address: str = "", setting: str = "", value: str = "") -> str:
    """CRM Credentials - the business's licenses, insurance, bonds and
    registrations, used by the license check here and by the Estimator.
    - action="list" (default): what's on file (kind filters; include_retired).
    - action="add": kind (license / insurance / bond / registration /
      certification / other) and name are needed. Also number, issuer,
      holder_name, holder_role (owner_qualifier, primary_qualifier,
      secondary_qualifier, financially_responsible_officer,
      employee_not_qualifier, company), license_level (state_certified,
      state_registered, local, business_tax_receipt), license_category
      (e.g. roofing), valid_area (FIPS codes: state 2 digits, county 5, city
      7 - e.g. "12" for all of Florida, "12127" for Volusia County),
      limit_each / limit_total (insurance, bonds), starts_on, expires_on
      (YYYY-MM-DD), print_on_bids.
    - action="update" + credential_id: change the fields given (pass version
      from the list so two people can't overwrite each other).
    - action="retire" + credential_id: stop using it (kept for history).
    - action="business_address" + business_address: where the business is,
      for rules tied to the business location (local business tax receipts).
    - action="setting" + setting + value: license:satisfied_by
      (qualifier_only / any_licensed_employee), license:missing,
      license:replacement_days.
    A license only counts when its holder qualifies the company (the
    qualifier), unless license:satisfied_by says any licensed employee.

    Voice examples: "Add our Florida certified roofing license CCC1234567,
    David is the qualifier", "Our general liability policy is $1M / $2M,
    expires next March", "What licenses do we have on file?"."""
    conn = _open()
    try:
        act = (action or "list").strip().lower()
        if act == "list":
            rows = credentials.list_credentials(conn, kind=kind or None, include_retired=include_retired)
            biz = schema.get_setting(conn, "business:address")
            head = f"Business address: {biz or 'not set'}"
            if not rows:
                return head + "\nNo licenses, insurance or bonds on file yet."
            return "\n".join([head, f"{len(rows)} credential(s):"] + [_cred_line(c) for c in rows])
        if act == "business_address":
            if not business_address.strip():
                return "Give business_address (street, city, state, ZIP)."
            schema.set_setting(conn, "business:address", business_address.strip())
            loc = geo.resolve_location(conn, address=business_address.strip())
            where = ", ".join(x for x in (loc.get("place_name"), loc.get("county_name"), loc.get("state_code")) if x)
            return f"Business address saved: {business_address.strip()}" + (f" ({where})" if where else
                                                                             " (could not look it up right now)")
        if act == "setting":
            allowed = ("license:satisfied_by", "license:missing", "license:replacement_days", "agents:research",
                       "agents:research_per_day", "agents:watch", "agents:watch_per_day")
            if setting not in allowed:
                return "setting must be one of " + ", ".join(allowed)
            if setting == "license:satisfied_by" and value not in ("qualifier_only", "any_licensed_employee"):
                return "license:satisfied_by is qualifier_only or any_licensed_employee"
            if setting in ("agents:research", "agents:watch") and value not in ("on", "off"):
                return f"{setting} is on or off"
            if setting.endswith("_per_day") and not (value.isdigit() and 0 <= int(value) <= 200):
                return f"{setting} is a number from 0 to 200"
            schema.set_setting(conn, setting, value)
            return f"{setting} set to {value}"
        fields = {k: v for k, v in dict(kind=kind, name=name, number=number, issuer=issuer, holder_name=holder_name,
                                         holder_role=holder_role, license_level=license_level,
                                         license_category=license_category, valid_area=valid_area,
                                         limit_each=limit_each, limit_total=limit_total, starts_on=starts_on,
                                         expires_on=expires_on).items() if v not in ("", None)}
        if print_on_bids is not None:
            fields["print_on_bids"] = bool(print_on_bids)
        if act == "add":
            cid = credentials.add_credential(conn, actor="crm", **fields)
            return f"Added credential #{cid}: {name}." + recheck_bids()
        if act in ("update", "retire") and not credential_id:
            return "Give credential_id (see action=list)."
        if act == "update":
            if not fields:
                return "Nothing to change - give the fields to update."
            credentials.update_credential(conn, credential_id, version=version or None, actor="crm", **fields)
            return f"Updated credential #{credential_id}." + recheck_bids()
        if act == "retire":
            credentials.retire_credential(conn, credential_id, actor="crm")
            return f"Credential #{credential_id} retired (kept for history)." + recheck_bids()
        return "action must be list, add, update, retire, business_address or setting"
    finally:
        conn.close()


def _rule_line(kind: str, r: dict) -> str:
    need = r.get("license_needed") if kind == "license" else r.get("permit_needed")
    name = r.get("license_name") if kind == "license" else r.get("permit_name")
    bits = [f"#{r['rule_id']} {r['jurisdiction_fips']} {r['work_type']}: {need}"]
    if name:
        bits.append(name)
    if kind == "license" and r.get("applies_by") and r["applies_by"] != "work_location":
        bits.append(f"by {r['applies_by']}")
    if kind == "permit" and r.get("property_type") and r["property_type"] != "all":
        bits.append(r["property_type"])
    dates = f"from {r.get('effective_from')}" + (f" to {r['effective_to']}" if r.get("effective_to") else "")
    bits.append(dates)
    bits.append("confirmed" if r.get("status") == "owner_confirmed" else r.get("status") or "")
    if r.get("source_url"):
        bits.append(r["source_url"])
    return " - ".join(b for b in bits if b)


def _fips_for(conn, place: str) -> str:
    """A FIPS code as given, or the place of an address / ZIP code (most specific level)."""
    p = (place or "").strip()
    if not p:
        return ""
    if p.isdigit() and len(p) in (2, 5, 7):
        return p
    loc = geo.resolve_location(conn, address=p) if not geo.parse_zip(p) or len(p) > 10 else \
        geo.resolve_location(conn, zip_code=p)
    ch = geo.chain(loc)
    if not ch:
        raise ValueError(f"could not find the place '{p}' - give a FIPS code, address or ZIP code")
    return ch[0]


def crm_license_rules(action: str = "list", kind: str = "license", place: str = "", work_type: str = "",
                      rule_id: int = 0, needed: str = "", name: str = "", applies_by: str = "work_location",
                      applies_to: str = "all", property_type: str = "all", license_category: str = "",
                      agency: str = "", value_threshold: float = 0, typical_fee: str = "", source_url: str = "",
                      source_quote: str = "", effective_from: str = "", note: str = "",
                      include_closed: bool = False) -> str:
    """CRM License & permit rules - what each state, county and city needs,
    kept per place so a Texas job never gets Florida's rules. kind is
    license or permit. place is a FIPS code (state 2 digits, county 5, city
    7) or an address / ZIP code (its most specific place is used).
    work_type is an Estimator trade (roofing, electrical, ...) or * for any.
    - action="list" (default): rules for place / work_type (include_closed
      shows replaced ones).
    - action="add": place, work_type, needed (license: required / none /
      business_tax_receipt / depends / unknown; permit: required / none /
      depends / unknown), name, source_url (the agency page it came from).
      License extras: applies_by (work_location / business_location / both /
      doing_business_in_state), applies_to (all / residential / commercial),
      license_category, agency, value_threshold (dollars). Permit extras:
      property_type, typical_fee. effective_from (YYYY-MM-DD) for a rule that
      starts later. A rule added here is "AI researched" until confirmed.
    - action="confirm" + rule_id: the owner checked it against its source.
      (A "no license needed" rule only counts once confirmed.)

    Voice examples: "What license rules do we have for Volusia County?",
    "Add: Harris County, Texas needs no county license for roofing, source
    ...", "Confirm license rule 42"."""
    conn = _open()
    try:
        kind = (kind or "license").strip().lower()
        if kind not in ("license", "permit"):
            return "kind is license or permit"
        act = (action or "list").strip().lower()
        if act == "list":
            fips = _fips_for(conn, place) if place else None
            rows = rules.list_rules(conn, kind, jurisdiction_fips=fips, work_type=work_type or None,
                                    include_closed=include_closed)
            if not rows:
                return f"No {kind} rules" + (f" for {place}" if place else "") + " yet."
            return "\n".join([f"{len(rows)} {kind} rule(s):"] + [_rule_line(kind, r) for r in rows[:200]])
        if act == "confirm":
            if not rule_id:
                return "Give rule_id (see action=list)."
            rules.confirm_rule(conn, kind, rule_id, actor="crm")
            return f"{kind.title()} rule #{rule_id} confirmed."
        if act == "add":
            if not (place and work_type and needed):
                return "Give place, work_type and needed."
            fips = _fips_for(conn, place)
            details = {"note": note} if note else None
            if kind == "license":
                rid = rules.add_license_rule(
                    conn, jurisdiction_fips=fips, work_type=work_type, license_needed=needed, applies_by=applies_by,
                    applies_to=applies_to, license_name=name or None, license_category=license_category or None,
                    agency=agency or None, value_threshold=value_threshold or None, rule_details=details,
                    source_url=source_url or None, source_quote=source_quote or None,
                    effective_from=effective_from or None, actor="crm")
            else:
                if needed == "exemption":
                    return "Permit exemptions are added by the License Research agent or the starter data."
                rid = rules.add_permit_rule(
                    conn, jurisdiction_fips=fips, work_type=work_type, permit_needed=needed,
                    property_type=property_type, permit_name=name or None, typical_fee=typical_fee or None,
                    rule_details=details, source_url=source_url or None, source_quote=source_quote or None,
                    effective_from=effective_from or None, actor="crm")
            return f"Added {kind} rule #{rid} for {fips} ({work_type}) - marked AI researched until you confirm it."
        return "action must be list, add or confirm"
    finally:
        conn.close()


def _check_text(res: dict) -> str:
    lic, pmt = res["license"], res["permit"]
    lines = [f"{res['work_type']}:"]
    if lic.get("findings"):
        for f in lic["findings"]:
            what = f.get("license_name") or "license"
            lines.append(f"  License [{LICENSE_WORDS.get(f['status'], f['status'])}] {what}"
                         + (f" ({f['where']})" if f.get("where") else "") + f" - {f.get('reason') or ''}")
    else:
        lines.append(f"  License [check] {lic.get('reason') or 'not known yet'}")
    p = f"  {PERMIT_WORDS.get(pmt.get('status'), pmt.get('status'))}"
    if pmt.get("permit_name"):
        p += f": {pmt['permit_name']}"
    if pmt.get("reason"):
        p += f" - {pmt['reason']}"
    if pmt.get("typical_fee"):
        p += f" (typical fee {pmt['typical_fee']})"
    lines.append(p)
    for c in pmt.get("conditions") or []:
        lines.append(f"    {c}")
    if pmt.get("request_required"):
        lines.append("    The owner must ask for the exemption in writing.")
    if pmt.get("confirm") and pmt.get("rule_ids"):
        lines.append("    (AI-researched rule - confirm with the building department)")
    if lic.get("print_license"):
        lines.append("  Put on the bid: license " + ", ".join(lic["print_license"]))
    return "\n".join(lines)


CAUTION = ("⚠️ License and permit rules are looked up by AI, which can make mistakes. Check them with the licensing agency and the building "
           "department before you bid or start work.")


def crm_compliance_check(work_type: str = "", address: str = "", zip_code: str = "", job_value: float = 0,
                         property_type: str = "unknown", flood_zone: str = "", county_fips: str = "") -> str:
    """CRM License & permit check - for one kind of work at a job's address
    or ZIP code, anywhere in the US: which licenses the work needs there and
    whether the business holds them (credentials on file), and whether a
    permit is needed or the job is exempt. Read only.
    - work_type: an Estimator trade (roofing, electrical, plumbing, hvac,
      painting, ...). Several can be given, separated by commas.
    - address (best) or zip_code. A ZIP code that covers more than one
      county asks for county_fips (5 digits) or the address.
    - job_value (dollars), property_type (single_family / residential /
      commercial / unknown) and flood_zone (yes / no) sharpen permit
      exemptions such as Florida's under-$7,500 rule (Florida jobs only).
    Places with no researched rules say "not known yet" - add rules with
    crm_license_rules.

    Voice examples: "Do we need a permit to paint a house at 100 Flagler
    Ave, New Smyrna Beach?", "Can we take a roofing job in 77002?",
    "License check for electrical work in Palm Coast"."""
    types = [t.strip() for t in (work_type or "").split(",") if t.strip()]
    if not types:
        return "Give work_type (e.g. roofing, electrical, painting)."
    if not (address.strip() or zip_code.strip()):
        return "Give the job's address or ZIP code."
    conn = _open()
    try:
        site = geo.resolve_location(conn, address=address.strip() or None, zip_code=zip_code.strip() or None)
        if county_fips:
            site = geo.choose_county(site, county_fips.strip())
        biz_addr = schema.get_setting(conn, "business:address")
        business = geo.resolve_location(conn, address=biz_addr) if biz_addr else None
        flood = {"yes": True, "y": True, "true": True, "no": False, "n": False, "false": False}.get(
            (flood_zone or "").strip().lower())
        where = ", ".join(x for x in (site.get("place_name"), site.get("county_name"), site.get("state_code")) if x)
        out = [f"Job location: {where or 'not found'}" + ("" if site.get("verified") else " (not verified)")]
        if site.get("needs_choice"):
            out.append("This ZIP code covers more than one county: "
                       + ", ".join(f"{c.get('name')} ({c.get('fips')})" for c in site.get("counties") or [])
                       + " - give county_fips or the address.")
        if not biz_addr:
            out.append("Business address not set (crm_credentials action=business_address) - "
                       "business tax receipt rules can't be checked.")
        needs, queued = set(), 0
        for t in types:
            res = check.check_trade(conn, t, site, business, job_value=job_value or None,
                                    property_type=property_type or "unknown",
                                    work_categories=service.work_categories(t), flood_zone=flood)
            out.append(_check_text(res))
            needs.update(res.get("needs_research") or [])
            out.extend(f"  Note: {n}" for n in res.get("notes") or [])
            if not site.get("needs_choice"):
                queued += len(service.queue_unknowns(conn, res, by="crm_compliance_check"))
        if needs:
            out.append("Not researched yet for: " + ", ".join(sorted(needs))
                       + (f" - added to the License Research list ({queued} new)" if queued else
                          " - already on the License Research list" if not site.get("needs_choice") else ""))
        out.append(CAUTION)
        return "\n".join(out)
    finally:
        conn.close()


def crm_compliance_agents(action: str = "status", proposal_id: int = 0, places: int = 3, pages: int = 20,
                          place: str = "", work_type: str = "", url: str = "", kind: str = "provider",
                          label: str = "", why: str = "") -> str:
    """CRM License Research & Change Watch agents - they keep the license and
    permit rules up to date in every state, county and city you work in, and
    watch pages for changes (state boards, ad provider pricing pages, laws).
    They use the agents' API key and the one monthly AI budget.
    - action="status" (default): research list, pages watched, proposals
      waiting for you, and the last things the agents did.
    - action="research": research places on the list now (places = how many;
      one AI call each). action="queue" + place (FIPS / address / ZIP) +
      work_type: add a place to the list.
    - action="watch": re-read the pages that are due now (pages = how many;
      unchanged pages cost nothing). action="watch_add" + url + kind
      (provider / law / bid_site / agency / tax) + label: watch a page.
      action="sources": the pages watched.
    - action="proposals": changes waiting for you (anything that loosens or
      ends a rule, or that AI-Prowler couldn't verify on the source page).
      action="apply" / "dismiss" + proposal_id (+ why).
    - action="log": what the agents changed, newest first.
    New or stricter requirements found on an official page are added at
    once, marked "AI researched - confirm" (confirm them with
    crm_license_rules action=confirm).

    Voice examples: "Research the license rules for Houston now", "Any rule
    changes waiting for me?", "Apply proposal 12", "Watch Thumbtack's pricing
    page"."""
    from compliance import ai, proposals as props, research, watch
    conn = _open()
    try:
        act = (action or "status").strip().lower()
        if act == "status":
            q = {r[0]: r[1] for r in conn.execute(
                "SELECT status, COUNT(*) FROM compliance_research_queue GROUP BY status")}
            n_src = conn.execute("SELECT COUNT(*), SUM(status='unreachable') FROM compliance_watch_sources").fetchone()
            n_prop = conn.execute("SELECT COUNT(*) FROM compliance_proposals WHERE status='open'").fetchone()[0]
            ok, why_not = ai.ready()
            lines = [f"Agents: {'ready' if ok else 'not running - ' + why_not}",
                     f"License Research: {schema.get_setting(conn, 'agents:research')} "
                     f"({schema.get_setting(conn, 'agents:research_per_day')} places a day) - list: "
                     f"{q.get('queued', 0)} waiting, {q.get('done', 0)} done, {q.get('not_found', 0)} nothing found, "
                     f"{q.get('error', 0)} errors",
                     f"Change Watch: {schema.get_setting(conn, 'agents:watch')} - {n_src[0]} pages watched"
                     + (f", {n_src[1]} unreachable" if n_src[1] else ""),
                     f"Waiting for you: {n_prop} proposal(s)" + (" (action=proposals)" if n_prop else "")]
            log = props.change_log(conn, 5)
            if log:
                lines.append("Latest:")
                lines += [f"- {e['at'][:10]} {e['summary']}" for e in log]
            return "\n".join(lines)
        if act == "queue":
            if not (place and work_type):
                return "Give place and work_type."
            fips = _fips_for(conn, place)
            ids = research.queue_research(conn, [fips], work_type.strip().lower(), reason="asked in chat", by="crm")
            return f"{fips} {work_type} added to the research list." if ids else f"{fips} {work_type} is already on the list (or was researched lately)."
        if act == "research":
            r = research.run(conn, max(1, min(int(places or 3), 20)))
            if not r["ran"] and r["stopped"]:
                return f"Research didn't run: {r['stopped']}"
            lines = [f"Researched {r['ran']} place(s)." + (f" Stopped: {r['stopped']}" if r["stopped"] else "")]
            for p in r["places"]:
                if p.get("error"):
                    lines.append(f"- {p['fips']}: error - {p['error']}")
                else:
                    lines.append(f"- {p['fips']}: {p['added']} added, {p['stricter']} stricter, {p['same']} unchanged, "
                                 f"{p['proposed']} for you to check" + (f"; nothing found for {', '.join(p['not_found'])}"
                                                                        if p["not_found"] else "")
                                 + f" (${p['cost']:.2f})")
            if not r["places"]:
                lines.append("Nothing waiting on the research list.")
            return "\n".join(lines)
        if act == "watch":
            r = watch.run(conn, max(1, min(int(pages or 20), 200)))
            return (f"Checked {r['checked']} page(s): {r['changed']} changed, {r['applied']} stricter rule(s) applied, "
                    f"{r['proposed']} for you to check, {r['unreachable']} unreachable."
                    + (f" Stopped: {r['stopped']}" if r["stopped"] else ""))
        if act == "watch_add":
            if not url.startswith(("http://", "https://")):
                return "Give url (https://...)."
            if kind not in watch.KINDS:
                return "kind must be one of " + ", ".join(watch.KINDS)
            wid = watch.add_source(conn, kind, url, label=label or url)
            return f"Watching #{wid}: {label or url} ({kind})."
        if act == "sources":
            rows = watch.list_sources(conn)
            if not rows:
                return "No pages watched yet."
            return "\n".join([f"{len(rows)} page(s):"] + [
                f"#{s['watch_id']} [{s['kind']}] {s.get('label') or ''} {s['url']} - every {s['interval_days']} days, "
                f"last read {str(s.get('last_checked_at') or 'never')[:10]}, {s['status']}" for s in rows[:200]])
        if act == "proposals":
            rows = props.list_proposals(conn)
            if not rows:
                return "No proposals waiting."
            out = [f"{len(rows)} proposal(s) waiting:"]
            for p in rows:
                out.append(f"#{p['proposal_id']} [{p['kind']} {p['action']}] {p.get('reason') or ''}"
                           + (f" - {p['source_url']}" if p.get("source_url") else ""))
                if p.get("source_quote"):
                    out.append(f'    "{p["source_quote"][:300]}"')
            return "\n".join(out)
        if act in ("apply", "dismiss"):
            if not proposal_id:
                return "Give proposal_id (see action=proposals)."
            if act == "apply":
                r = props.apply(conn, proposal_id, actor="crm")
                return f"Applied proposal #{proposal_id}" + (f" (now #{r['result_id']})" if r.get("result_id") else "") + "."
            props.dismiss(conn, proposal_id, actor="crm", why=why)
            return f"Dismissed proposal #{proposal_id}."
        if act == "log":
            rows = props.change_log(conn, 50)
            if not rows:
                return "Nothing logged yet."
            return "\n".join(f"{e['at'][:16]} [{e['actor']}] {e['summary']}" for e in rows)
        return "action must be status, research, queue, watch, watch_add, sources, proposals, apply, dismiss or log"
    finally:
        conn.close()


_RAW = (crm_credentials, crm_license_rules, crm_compliance_check, crm_compliance_agents)
TOOLS = tuple(_safe(fn) for fn in _RAW)
MANAGER_ONLY = frozenset({"crm_credentials", "crm_license_rules", "crm_compliance_agents"})
