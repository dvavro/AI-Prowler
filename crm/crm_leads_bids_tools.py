"""
crm_leads_bids_tools.py - CRM tools for Claude, Muse or Grok: where leads come
from (sources, ad spend, lead webhooks, the reply timer) and public bids (Bid
Scout's bid sites, the bids it finds, the work area, "Go after it")
(2026-12-09, spec 9.4-9.11). crm_mcp_tools adds these to its TOOLS.

Nothing is sent, nothing is submitted and nothing is deleted. On the AI
Prowler server the setup tools are for owners and managers only.
"""

from __future__ import annotations

import crm_bid_docs
import crm_bid_scout
import crm_bids as _bids
import crm_lead_intake
import crm_webhooks
from crm_sales_tools import _db, _safe


def _when(v) -> str:
    return (v or "")[:16].replace("T", " ") or "-"


def crm_lead_sources(action: str = "list", source_key: str = "", name: str = "", kind: str = "",
                     reply_minutes: int = 0, active: str = "", month: str = "", amount: float = -1, note: str = "",
                     provider: str = "thumbtack", public_url: str = "", status: str = "", lead_name: str = "",
                     phone: str = "", email: str = "", service: str = "", message: str = "", external_id: str = "",
                     cost: float = -1) -> str:
    """CRM Lead sources - where leads come from and how fast to answer them.
    - action="list" (default): the sources (Thumbtack, Angi, Yelp, Google
      Local Services, Nextdoor, website, referral, public bids...) with their
      reply time.
    - action="save" + source_key (+ name, kind, reply_minutes, active
      yes/no): add your own source or change one (e.g. Thumbtack 10 minutes).
    - action="spend" + source_key + month (YYYY-MM) + amount (+ note): what you
      paid a source that month, for the "where my jobs come from" report
      (crm_marketing_results kind=jobs_by_source).
    - action="webhook" + provider (thumbtack) (+ public_url): the address to
      paste into the site's webhook setting; action="new_webhook" makes a new
      secret address (the old one stops working).
    - action="add" + source_key + lead_name + phone / email (+ service,
      message, external_id, cost): bring a lead in by hand - repeats ignored,
      known customers go on their timeline instead.
    - action="events" (+ status ok / duplicate / error): what came in.
    Lead emails from these sites become leads by themselves when the Service
    Desk receives them; a lead email the CRM can't read goes to Unmatched.

    Voice examples: "Set Thumbtack's reply time to 10 minutes", "We spent $240
    on Angi in November", "What's my Thumbtack webhook address?"."""
    db = _db()
    act = (action or "list").strip().lower()
    if act == "list":
        rows = crm_lead_intake.list_sources(db, include_inactive=True)
        return "\n".join([f"{len(rows)} lead source(s):"] + [
            f"- {r['source_key']}: {r['name']} [{r['kind']}] reply within {r['reply_minutes']} min"
            + ("" if r["is_active"] else " (off)") for r in rows])
    if act == "save":
        r = crm_lead_intake.save_source(db, source_key, name=name, kind=kind,
                                        reply_minutes=reply_minutes or None,
                                        active=None if not active else active.lower() in ("yes", "on", "true", "1"))
        return f"Saved {r['source_key']}: {r['name']} [{r['kind']}], reply within {r['reply_minutes']} min."
    if act == "spend":
        if amount < 0:
            return "Give amount (dollars) and month (YYYY-MM)."
        r = crm_lead_intake.add_spend(db, source_key, month, amount, note=note)
        return f"{r['source_key']} {r['month']}: ${r['amount']:,.2f} saved."
    if act in ("webhook", "new_webhook"):
        path = (crm_webhooks.new_secret(db, provider) and crm_webhooks.path_for(db, provider)) if act == "new_webhook" \
            else crm_webhooks.path_for(db, provider)
        base = public_url.rstrip("/") or "<your AI-Prowler public address>"
        return (f"Webhook address for {provider}: {base}{path}\nPaste it into {provider}'s webhook setting (new leads, "
                "messages and reviews). Keep it private - anyone with it can post leads.")
    if act == "add":
        r = crm_lead_intake.ingest(db, source_key or "other", external_id,
                                   {"name": lead_name, "phone": phone, "email": email, "service": service,
                                    "message": message}, cost=None if cost < 0 else cost, actor="crm")
        return r["message"]
    if act == "events":
        rows = crm_lead_intake.events(db, status=status)
        if not rows:
            return "Nothing has come in yet."
        return "\n".join(f"#{e['event_id']} {_when(e['received_at'])} {e['source_key']} {e['event_type']} "
                         f"[{e['status']}]" + (f" lead #{e['lead_id']}" if e["lead_id"] else "")
                         + (f" {e['customer_id']}" if e["customer_id"] else "") + (f" - {e['error']}" if e["error"]
                                                                                    else "") for e in rows)
    return "action must be list, save, spend, webhook, new_webhook, add or events"


def crm_lead_replied(lead_id: int = 0, list_waiting: bool = False) -> str:
    """CRM Reply timer - new leads waiting for their first answer, and
    "Replied outside the app" for one (lead_id). A text or email to the lead
    from AI-Prowler stops the timer by itself.

    Voice examples: "Which new leads haven't I answered?", "I called lead 14
    back"."""
    db = _db()
    if lead_id and not list_waiting:
        return crm_lead_intake.mark_replied(db, lead_id, actor="crm")["message"]
    rows = crm_lead_intake.reply_items(db)
    if not rows:
        return "No new leads waiting for a reply."
    return "\n".join(f"#{r['lead_id']} {r['name']} from {r['source_name']} - "
                     + (f"{abs(r['minutes_left'])} min LATE" if r["late"] else f"{r['minutes_left']} min left")
                     + (f" ({r['phone']})" if r.get("phone") else "") for r in rows)


def crm_bid_settings(on: str = "", trades: str = "", keywords: str = "", home_zip: str = "", radius_miles: str = "",
                     states: str = "", extra_areas: str = "", excluded_areas: str = "", multi_site: str = "",
                     no_site: str = "", unknown_location: str = "", min_fit: str = "", min_days: str = "",
                     size_min: str = "", size_max: str = "", refresh_days: str = "", schedule: str = "",
                     run_day: str = "") -> str:
    """CRM Bid Scout settings (owner): on (on/off - the agent runs by itself),
    schedule (how often it searches: daily, weekdays, weekly or monthly) and
    run_day (weekly: a day of the week, e.g. Monday; monthly: 1-28),
    trades, keywords, work area - home_zip, radius_miles (default 50), states
    (e.g. "FL, GA"; default your home state), extra_areas / excluded_areas
    (ZIP codes or county FIPS), multi_site (all / any), no_site (skip / show),
    unknown_location (show / skip) - and min_fit (default 60), min_days
    (default 5), size_min / size_max (dollars), refresh_days (how often the
    site list is rebuilt). Give only what changes; no arguments shows them.
    Changing the work area re-checks saved bids not being pursued yet.

    Voice examples: "Only bid within 40 miles of 32168", "Bid in Florida and
    Georgia", "Turn Bid Scout on", "Search for bids every Monday", "Search
    for bids once a month on the 1st"."""
    import crm_bid_scout
    db = _db()
    changes = {k: v for k, v in dict(on=on, trades=trades, keywords=keywords, home_zip=home_zip,
                                     radius_miles=radius_miles, states=states, extra_areas=extra_areas,
                                     excluded_areas=excluded_areas, multi_site=multi_site, no_site=no_site,
                                     unknown_location=unknown_location, min_fit=min_fit, min_days=min_days,
                                     size_min=size_min, size_max=size_max, refresh_days=refresh_days,
                                     schedule=schedule, run_day=run_day).items()
               if str(v).strip() != ""}
    s = _bids.save_settings(db, **changes) if changes else _bids.get_settings(db)
    h = _bids.home(db, s)
    nxt = _bids.next_search(s, crm_bid_scout.last_search(db))
    lines = [f"Bid Scout is {s['on']}; it searches {_bids.schedule_words(s)}"
             + (f" (next search {nxt})." if nxt else " once it is turned on."),
             f"Work area: {s['radius_miles']} miles from {h.get('zip') or 'no home ZIP yet'}"
             f" ({h.get('place_name') or ''} {h.get('state_code') or ''}), states {s['states'] or h.get('state_code') or '-'}"
             + (f", extra {s['extra_areas']}" if s["extra_areas"] else "") + (f", excluded {s['excluded_areas']}"
                                                                              if s["excluded_areas"] else ""),
             f"Several sites: {s['multi_site']}; no worksite: {s['no_site']}; unknown location: {s['unknown_location']}.",
             f"Trades and services: {s['trades'] or 'none picked yet (CRM Settings tab > Trades & services)'}; "
             f"keywords: {s['keywords'] or '-'}.",
             f"Show bids with fit {s['min_fit']}+ and at least {s['min_days']} days left"
             + (f"; size {s['size_min'] or '0'}-{s['size_max'] or 'any'}" if s["size_min"] or s["size_max"] else "") + "."]
    return "\n".join(lines)


def crm_bid_sources(action: str = "list", source_id: int = 0, name: str = "", url: str = "", level: str = "county",
                    read_method: str = "", area: str = "", why: str = "", status: str = "") -> str:
    """CRM Bid sites - where Bid Scout looks for bids: public buyers
    (federal, state, county, city, school, college, district, utility) and
    private buyers that invite suppliers (level company = a large company's
    supplier portal, contractor = a general contractor's bid board, private =
    any other). Also on the CRM app's Public bids > Bid sites tab.
    - action="list" (+ status proposed / approved / paused / retired).
    - action="approve" / "pause" / "retire" + source_id (+ read_method api /
      page / email_alert / manual to change how it's read). Nothing is
      searched until you approve it.
    - action="add" + name + url (+ level, read_method, area, why): add a site
      yourself (approved at once).
    - action="checked" + source_id: you looked at a manual site today.
    - action="area" + source_id + area: where the agency is, e.g. "Cape
      Canaveral, FL 32920". A bid that lists no worksite uses its site's area
      (a ZIP code is best; a city alone has its ZIP looked up); its open bids
      with no worksite move to the new area now.
    The agent never signs in, registers or downloads restricted documents;
    sites that need an account are marked email_alert or manual.
    email_alert sites (2026-12-12): set up a bid email - an address used just
    for bid alerts - in AI-Prowler on the PC (Small Business tab > CRM settings >
    Scout bid email setup: read with Outlook on that PC, no password, or an app
    password; a sub-folder for bid alerts is recommended), sign up
    for each site's alerts with it, and the agent reads that mailbox only
    (never AI-Prowler's own email). Until it's set, these sites wait. It only
    opens mail from the site's own domain or its bid platform (OpenGov,
    VendorLink, MyFloridaMarketPlace, BidNet, Bonfire, DemandStar ...); alerts
    that mention none of your trades skip the AI; handled alerts are marked
    read (or the ones with a bid for you are flagged).

    Voice examples: "Show the bid sites Bid Scout found", "Approve bid site
    3", "Add Volusia County Purchasing"."""
    db = _db()
    act = (action or "list").strip().lower()
    if act == "list":
        rows = _bids.list_sources(db, status=status)
        if not rows:
            return "No bid sites yet - run crm_bid_scout_run(step=\"build_sources\") or add one."
        return "\n".join([f"{len(rows)} bid site(s):"] + [
            f"#{r['source_id']} [{r['status']}] {r['name']} ({r['level']}, {r['read_method']}) {r['url']}"
            + (f" - {r['why']}" if r.get("why") else "") + (f" - last error: {r['last_error']}" if r.get("last_error")
                                                             else "") for r in rows])
    if act in ("approve", "pause", "retire"):
        if not source_id:
            return "Give source_id (see action=list)."
        r = _bids.set_source_status(db, source_id, {"approve": "approved", "pause": "paused",
                                                       "retire": "retired"}[act], read_method=(read_method or "").strip())
        return f"#{r['source_id']} {r['name']} is {r['status']} ({r['read_method']})."
    if act == "add":
        r = _bids.add_source(db, name, url, level=level, read_method=(read_method or "").strip() or "page", area=area, why=why,
                                status="approved")
        return f"{'Already on the list' if r.get('already') else 'Added'}: #{r['source_id']} {r['name']} [{r['status']}]."
    if act == "area":
        if not source_id:
            return "Give source_id (see action=list) and area."
        r = _bids.set_source_area(db, source_id, area)
        return (f"#{r['source_id']} {r['name']}: area is now {r.get('area') or '-'}"
                + (f"; {r['bids_updated']} open bid(s) with no worksite moved to it." if r["bids_updated"] else "."))
    if act == "checked":
        r = crm_bid_scout.mark_checked(db, source_id)
        return f"Noted - {r['name']} checked today."
    return "action must be list, approve, pause, retire, add, area or checked"


def crm_bid_scout_run(step: str = "search", source_id: int = 0) -> str:
    """CRM Bid Scout - run the agent now (owner). step="build_sources" asks the
    AI to propose bid sites for your trades and work area (they wait for your
    approval); step="search" reads the approved sites for new bids (one
    site: source_id). step="runs" shows the last runs and their AI cost.
    Uses the agents' API key and monthly budget.

    Voice examples: "Find bid sites for my area", "Look for new bids now"."""
    db = _db()
    st = (step or "search").strip().lower()
    if st == "build_sources":
        r = crm_bid_scout.build_sources(db)
        if r.get("stopped"):
            return f"Bid Scout didn't run: {r['stopped']}"
        return f"Bid Scout proposed {r['added']} new bid site(s) (${r.get('cost', 0):.2f}). Review them: crm_bid_sources."
    if st == "search":
        r = crm_bid_scout.search(db, [source_id] if source_id else None)
        lines = [f"Checked {r['sources_checked']} site(s): {r['bids_found']} bid(s) read, {r['bids_new']} new "
                 f"(AI ${r['ai_cost']:.2f})."]
        if r["stopped"]:
            lines.append(f"Stopped: {r['stopped']}")
        lines += [f"- {e}" for e in r["errors"]]
        return "\n".join(lines)
    if st == "runs":
        rows = crm_bid_scout.runs(db)
        return "\n".join(f"#{r['run_id']} {_when(r['started_at'])} {r['kind']} [{r['status']}] sites {r['sources_checked']},"
                         f" bids {r['bids_found']} ({r['bids_new']} new), ${r['ai_cost']:.2f}"
                         + (f" - {r['note']}" if r.get("note") else "") for r in rows) or "No runs yet."
    return "step must be build_sources, search or runs"


def crm_bids(bid_id: int = 0, status: str = "", set_status: str = "", reason: str = "", remind_days: int = 0,
             area: str = "inside", min_fit: int = -1, search: str = "", screen: str = "", zip_code: str = "",
             address: str = "", city: str = "", state: str = "", version: int = 0) -> str:
    """CRM Public bids found by Bid Scout (or added by hand).
    - No bid_id: the list, soonest due first. area inside (default) /
      outside / unknown / no_site / all; status; min_fit; search; screen
      all_met (every requirement met) or no_missing (none known missing).
    - bid_id: the bid card - summary, worksite and distance, requirements
      checklist (met / not met / unknown against your licenses, insurance and
      bonds), fit score and why, the official link.
    - bid_id + set_status: reviewing, no_bid (+ reason - it tunes scoring),
      remind (+ remind_days), submitted, won, lost, expired.
    - bid_id + zip_code / address / city / state: correct the worksite (the
      area is checked again).
    The official solicitation always wins over this summary.

    Voice examples: "Any new bids?", "Show bid 7", "Not for us - bid 7, too far
    from the yard", "Only bids where I meet every requirement"."""
    db = _db()
    if bid_id and set_status:
        b = _bids.set_status(db, bid_id, set_status, reason=reason, remind_days=remind_days,
                                expected_version=version or None)
        return f"Bid #{bid_id} is {b['status']}" + (f" (remind {b['remind_at']})" if b.get("remind_at") else "") + "."
    if bid_id and (zip_code or address or city or state):
        b = _bids.correct_location(db, bid_id, zip_code=zip_code, address=address, city=city, state=state)
        return f"Worksite saved. {b['area_status']}: {b['area_reason']}" + (f"; fit {b['fit_score']}"
                                                                            if b.get("fit_score") is not None else "")
    if bid_id:
        b = _bids.get_bid(db, bid_id)
        lines = [f"Bid #{b['bid_id']} [{b['status']}] {b['title']}", f"Agency: {b.get('agency') or '-'}; solicitation "
                 f"{b['external_ref']}; due {_when(b.get('due_at'))}",
                 f"Official page: {b.get('url') or '-'} (the official solicitation wins over this summary)",
                 f"Worksite: {', '.join(x for x in (b.get('site_address'), b.get('site_city'), b.get('site_state'), b.get('site_zip')) if x) or 'not given'}"
                 f" - {b['area_status']}: {b.get('area_reason') or ''}"]
        if b.get("prebid_at"):
            lines.append(f"Pre-bid meeting: {b['prebid_at']}" + (" (MANDATORY)" if b.get("prebid_mandatory") else ""))
        if b.get("scope"):
            lines.append(f"Scope: {b['scope']}")
        if b["requirements"]:
            lines.append("Requirements:")
            lines += [f"- [{r['met']}] {r['item']}" + (f" ({r['why']})" if r.get("why") else "") for r in b["requirements"]]
        if b.get("fit_score") is not None:
            lines.append(f"Fit {b['fit_score']}: {b.get('fit_reason') or ''}")
        rv = crm_bid_docs.review_of(b)
        if rv:
            lines.append(f"Documents read ({', '.join(rv.get('docs') or [])}): {rv.get('summary') or ''}")
            lines += [f"- red flag: {x}" for x in rv.get("red_flags") or []]
            lines += [f"- ask the buyer: {x}" for x in rv.get("questions") or []]
        elif b.get("doc_status"):
            lines.append(f"Documents: {b.get('doc_note') or b['doc_status']}")
        if b.get("estimate_id"):
            lines.append(f"Estimator estimate {b['estimate_id']}; deal #{b.get('deal_id')}")
        lines.append(f"(version {b['version']})")
        return "\n".join(lines)
    rows = _bids.list_bids(db, status=status, area="" if area == "all" else area,
                              min_fit=None if min_fit < 0 else min_fit, search=search, screen=screen)
    if not rows:
        return "No bids match."
    return "\n".join(f"#{b['bid_id']} due {_when(b.get('due_at'))} {b.get('agency') or ''} - {b['title']}"
                     + (f" - fit {b['fit_score']}" if b.get("fit_score") is not None else "")
                     + f" [{b['status']}]" + ("" if b["area_status"] == "inside" else f" ({b['area_status']})")
                     for b in rows)


def crm_bid_pursue(bid_id: int, confirm: bool = False) -> str:
    """CRM "Go after it" on a public bid (owner): adds a lead (source
    public_bid) and a deal for the agency, and starts an Estimator job for it
    (estimate due 2 days before the bid). Without confirm=true nothing
    changes - it says what would happen. Nothing is sent or submitted: you
    download the solicitation from the official site, and submit the bid
    yourself.

    Voice examples: "Go after bid 7", "Yes, go after it"."""
    db = _db()
    r = _bids.pursue(db, bid_id, confirm=confirm)
    return r["say"]


def _guard(fn):
    inner = _safe(fn)

    def wrapper(*args, **kwargs):
        try:
            return inner(*args, **kwargs)
        except ValueError as e:
            return f"Could not do that: {e}"
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    wrapper.__wrapped__ = fn
    return wrapper


_RAW = (crm_lead_sources, crm_lead_replied, crm_bid_settings, crm_bid_sources, crm_bid_scout_run, crm_bids,
        crm_bid_pursue)
TOOLS = tuple(_guard(fn) for fn in _RAW)
MANAGER_ONLY = frozenset({"crm_lead_sources", "crm_bid_settings", "crm_bid_sources", "crm_bid_scout_run",
                          "crm_bid_pursue"})
