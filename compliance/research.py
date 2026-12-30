"""compliance/research.py - the License Research agent (2026-12-09).

When a license / permit check comes back "not known yet" for a place, that place
and trade go on the research list (queue_research). The agent then, one place at
a time:

1. Gives the AI the place (state / county / city), the state's starter agency
   list and the trades, and asks for the license and permit rules OF THAT PLACE
   ONLY, each with an official source address and the exact words from it.
   It's given the official pages already known for the place first (2026-12-27: known_pages); it searches the web itself,
   whichever AI's key is in use, only for the trades those pages don't settle.
2. Reads every source page itself (web.fetch_text) and keeps a rule only when the
   quoted words are on that page. A rule whose quote can't be found, or whose
   source is not an official site, becomes a proposal for the owner instead.
3. Saves verified rules marked "AI researched - confirm". A new rule that is
   stricter than one already there replaces it at once; anything looser or
   different waits as a proposal (spec 9.11.13 E).
4. Adds each source page to the Change Watch list, and logs what it did.

Nothing is ever deleted, and no rule from one place is copied to another.
"""

from __future__ import annotations

import datetime as dt
import json
import re

from compliance import agencies, ai, official_pages, proposals, rules, schema, watch, web

AGENT = "license_research"
LICENSE_FIELDS = ("license_needed", "license_name", "license_category", "accepted_categories", "applies_by",
                  "applies_to", "agency", "value_threshold")
PERMIT_FIELDS = ("permit_needed", "permit_name", "property_type", "typical_fee", "inspections")
MAX_ATTEMPTS = 3

SYSTEM = """You research US construction contractor licensing and building permit rules for one place at a time.
Answer with ONE JSON object and nothing else:
{"agencies": [{"role": "contractor_licensing|trade_licensing|building_code|business_registration", "name": "...",
               "url": "https://...official site..."}],
 "license_rules": [{"work_type": "<one of the trades asked, or *>", "license_needed": "required|none|business_tax_receipt|depends",
                    "license_name": "...", "license_category": "...", "applies_by": "work_location|business_location|both|doing_business_in_state",
                    "applies_to": "all|residential|commercial", "agency": "...", "value_threshold": null or dollars,
                    "note": "one short sentence", "source_url": "https://...", "source_quote": "exact words copied from that page"}],
 "permit_rules": [{"work_type": "...", "permit_needed": "required|none|depends", "permit_name": "...",
                   "property_type": "all|single_family|residential|commercial", "typical_fee": "...",
                   "note": "...", "source_url": "https://...", "source_quote": "exact words copied from that page"}],
 "not_found": ["<trade with no rule you could find>"]}
Rules you must follow:
- Only rules made by THE PLACE NAMED (a state, a county or a city). Never give another place's rules: a county's rules are
  not the state's, and one state's rules are never used for another state.
- Every rule needs an official government source (.gov, .us, the agency's own site, or the place's published code)
  and source_quote must be at least 8 words copied exactly from that page, which a person can find there.
- If you are not sure, leave the rule out and list the trade in not_found. Never guess. Never invent a web address.
- "none" means the official source says no license / permit is needed for that work.
- business_tax_receipt is for a local business tax / occupational license that every business pays (work_type "*")."""


def queue_research(conn, fips_codes, work_type: str, reason: str = "", by: str = "check") -> list[int]:
    """Put places + a trade on the research list (once: a place already queued or running is not queued again)."""
    added = []
    for fips in [f for f in (fips_codes or []) if f]:
        f = str(fips)
        if conn.execute("SELECT 1 FROM compliance_research_queue WHERE jurisdiction_fips=? AND work_type=?"
                        " AND status IN ('queued','running')", (f, work_type)).fetchone():
            continue
        # researched lately for this trade (done / not_found within 90 days): don't queue again
        if conn.execute("SELECT 1 FROM compliance_research_queue WHERE jurisdiction_fips=? AND work_type=?"
                        " AND status IN ('done','not_found') AND finished_at >= datetime('now','-90 days')",
                        (f, work_type)).fetchone():
            continue
        cur = conn.execute("INSERT INTO compliance_research_queue (jurisdiction_fips, work_type, reason, status,"
                           " requested_by, requested_at) VALUES (?,?,?, 'queued', ?, ?)",
                           (f, work_type, reason[:300], by, schema.utcnow_iso()))
        conn.execute("UPDATE compliance_jurisdictions SET research_status='queued' WHERE fips=? "
                     "AND research_status IN ('none','error')", (f,))
        added.append(cur.lastrowid)
    return added


def queued(conn, status="queued", limit=200) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT q.*, j.name AS place_name, j.level FROM compliance_research_queue q LEFT JOIN compliance_jurisdictions j"
        " ON j.fips = q.jurisdiction_fips WHERE (? = '' OR q.status = ?) ORDER BY q.item_id LIMIT ?",
        (status or "", status or "", int(limit)))]


def _place_text(conn, fips: str) -> str:
    names = []
    for code in (fips[:2], fips[:5] if len(fips) >= 5 else None, fips if len(fips) > 5 else None):
        if not code:
            continue
        r = conn.execute("SELECT name, level FROM compliance_jurisdictions WHERE fips=?", (code,)).fetchone()
        st = agencies.state_info(code) if len(code) == 2 else None
        names.append((r["name"] if r else (st or {}).get("state_name") or code, (r["level"] if r else
                                                                                  ("state" if len(code) == 2 else
                                                                                   "county" if len(code) == 5 else
                                                                                   "city/town"))))
    target = names[-1]
    chain = ", ".join(f"{n} ({lvl})" for n, lvl in reversed(names))
    return f"{target[0]} - a {target[1]} (FIPS {fips}). Full place: {chain}."


def _user_prompt(conn, fips: str, work_types: list[str]) -> str:
    st = agencies.state_info(fips[:2]) or {}
    lines = [f"Place: {_place_text(conn, fips)}",
             f"Research only rules made by this {('state' if len(fips) == 2 else 'county' if len(fips) == 5 else 'city/town')}.",
             "Trades: " + ", ".join(work_types) + (" (and '*' for a business tax / license every business needs)"
                                                   if len(fips) > 2 else ""),
             f"How licensing works in {st.get('state_name', 'this state')} (starter note, may be out of date): "
             f"{st.get('how', 'not known')}"]
    ag = agencies.agencies_for(conn, fips[:2])
    if ag:
        lines.append("State agencies to start from (names from a starter list - check them):")
        lines += [f"- {a['name']} ({a['role']})" + (f" {a['url']}" if a.get("url") else "") for a in ag]
    have = rules.list_rules(conn, "license", jurisdiction_fips=fips) + rules.list_rules(conn, "permit",
                                                                                      jurisdiction_fips=fips)
    if have:
        lines.append("Rules already on file for this place (only report changes or missing trades):")
        lines += [f"- {r['work_type']}: {r.get('license_needed') or r.get('permit_needed')} "
                  f"{r.get('license_name') or r.get('permit_name') or ''}" for r in have]
    return "\n".join(lines)


def _open_rule(conn, kind, fips, work_type, property_type=None):
    rows = [r for r in rules.list_rules(conn, kind, jurisdiction_fips=fips, work_type=work_type)
            if kind == "license" or (r.get("property_type") or "all") == (property_type or "all")]
    return rows[0] if rows else None


def _clean_rule(kind: str, raw: dict, fips: str) -> dict | None:
    need_key = "license_needed" if kind == "license" else "permit_needed"
    allowed = (("required", "none", "business_tax_receipt", "depends") if kind == "license"
               else ("required", "none", "depends"))
    need = str(raw.get(need_key) or "").strip().lower()
    wt = str(raw.get("work_type") or "").strip().lower()
    if need not in allowed or not wt:
        return None
    out = {"jurisdiction_fips": fips, "work_type": wt, need_key: need}
    for f in (LICENSE_FIELDS if kind == "license" else PERMIT_FIELDS):
        if f != need_key and raw.get(f) not in (None, ""):
            out[f] = raw[f]
    if kind == "license":
        if out.get("applies_by") not in rules.APPLIES_BY:
            out["applies_by"] = "business_location" if need == "business_tax_receipt" else "work_location"
        if out.get("applies_to") not in rules.APPLIES_TO:
            out["applies_to"] = "all"
        try:
            out["value_threshold"] = float(out["value_threshold"]) if out.get("value_threshold") else None
        except (TypeError, ValueError):
            out["value_threshold"] = None
        if not out["value_threshold"]:
            out.pop("value_threshold", None)
    else:
        if out.get("property_type") not in rules.PROPERTY_TYPES:
            out["property_type"] = "all"
        if out.get("typical_fee") is not None:
            out["typical_fee"] = str(out["typical_fee"])[:80]
        if out.get("inspections") is not None and not isinstance(out["inspections"], list):
            out["inspections"] = [str(out["inspections"])]
    if raw.get("note"):
        out["rule_details"] = {"note": str(raw["note"])[:300]}
    out["source_url"] = str(raw.get("source_url") or "").strip() or None
    out["source_quote"] = str(raw.get("source_quote") or "").strip()[:1500] or None
    return out


def _save_rule(conn, kind: str, rule: dict, pages: dict, summary: dict) -> None:
    """Verify the quote, then add / supersede / propose."""
    need_key = "license_needed" if kind == "license" else "permit_needed"
    url, quote = rule.get("source_url"), rule.get("source_quote") or ""
    pkind = f"{kind}_rule"
    if url not in pages:
        pages[url] = web.fetch_text(url) if url else (None, "no source given")
    text, why = pages[url]
    verified = bool(url) and web.is_official(url) and web.quote_on_page(quote, text)
    label = f"{rule['jurisdiction_fips']} {rule['work_type']} {kind}: {rule[need_key]}"
    # 2026-12-27: PDFs are read now, meeting papers among them. A draft isn't a rule yet, wherever it's published: the owner decides.
    draft = verified and bool(re.search(r"\b(draft|agenda (packet|item)|meeting agenda|proposed (ordinance|amendments?|rules?|changes))\b", (text or "")[:3000] + " " + str((rule.get("rule_details") or {}).get("note")), re.I))
    if draft:
        verified = False
    if not verified:
        reason = ("the page is a draft or meeting paper, not the rule as adopted" if draft
                  else "source is not an official government site" if url and not web.is_official(url)
                  else f"the quoted words were not found on the source page ({why or 'text differs'})" if url
                  else "no source page given")
        pay = {k: v for k, v in rule.items()}
        proposals.propose(conn, pkind, "add", pay, reason=f"{label} - {reason} - check it", source_url=url,
                          source_quote=quote, actor=AGENT)
        summary["proposed"] += 1
        return
    existing = _open_rule(conn, kind, rule["jurisdiction_fips"], rule["work_type"], rule.get("property_type"))
    if existing is None:
        adder = rules.add_license_rule if kind == "license" else rules.add_permit_rule
        rid = adder(conn, **rule, status="ai_researched", actor=AGENT)
        proposals.log_change(conn, AGENT, pkind, "add", f"Added {label} (AI researched - confirm)", ref_id=rid,
                             source_url=url)
        watch.add_source(conn, kind, url, label=label, ref_ids=[rid])
        summary["added"] += 1
        return
    old_need = existing.get(need_key)
    if old_need == rule[need_key]:
        conn.execute(f"UPDATE {rules._TABLES[kind]} SET checked_at=? WHERE rule_id=?",
                     (schema.utcnow_iso(), existing["rule_id"]))
        watch.add_source(conn, kind, url, label=label, ref_ids=[existing["rule_id"]])
        summary["same"] += 1
        return
    changes = {k: v for k, v in rule.items() if k not in ("jurisdiction_fips", "work_type")}
    stricter = proposals.STRICTNESS.get(rule[need_key], 0) > proposals.STRICTNESS.get(old_need, 0)
    if stricter:
        try:
            rid = rules.supersede_rule(conn, kind, existing["rule_id"], {**changes, "status": "ai_researched"},
                                       schema.utcnow_iso()[:10], AGENT)
            proposals.log_change(conn, AGENT, pkind, "stricter",
                                 f"{label} (was {old_need}) - applied now, AI researched - confirm", ref_id=rid,
                                 source_url=url)
            watch.add_source(conn, kind, url, label=label, ref_ids=[rid])
            summary["stricter"] += 1
            return
        except rules.RuleError:
            pass            # e.g. the old rule only started today: the owner decides
    proposals.propose(conn, pkind, "change", changes, target_id=existing["rule_id"],
                      reason=f"{label} (rule #{existing['rule_id']} says {old_need})", source_url=url,
                      source_quote=quote, effective_from=schema.utcnow_iso()[:10], actor=AGENT)
    summary["proposed"] += 1


def _save_agencies(conn, fips: str, found: list, pages: dict, summary: dict) -> None:
    for a in found or []:
        name, url = str(a.get("name") or "").strip(), str(a.get("url") or "").strip()
        role = a.get("role") if a.get("role") in ("contractor_licensing", "trade_licensing", "building_code",
                                                  "business_registration") else "contractor_licensing"
        if not name or not url or len(fips) != 2:
            continue                                  # agency list is per state
        if url not in pages:
            pages[url] = web.fetch_text(url)
        ok = pages[url][0] is not None and web.is_official(url)
        row = conn.execute("SELECT agency_id, url FROM compliance_agencies WHERE state_fips=? AND lower(name)=lower(?)",
                           (fips, name)).fetchone()
        if row and ok and not row["url"]:
            conn.execute("UPDATE compliance_agencies SET url=?, verified=1, last_edited_at=? WHERE agency_id=?",
                         (url, schema.utcnow_iso(), row["agency_id"]))
            watch.add_source(conn, "agency", url, label=name, interval_days=180)
            summary["agencies"] += 1
        elif not row:
            proposals.propose(conn, "agency", "add", {"state_fips": fips, "role": role, "name": name, "url": url},
                              reason=f"New agency for {fips}: {name}" + ("" if ok else " (page could not be read)"),
                              source_url=url, actor=AGENT)


MAX_PAGES = 8


def known_pages(conn, fips: str) -> list[dict]:
    """Official pages for this place: the ones an earlier search found, that its saved rules and proposals rest on, and a state's checked agencies."""
    today, seen, entries = dt.date.today(), set(), []
    rows = [(r.get("source_url"), "") for k in ("license", "permit") for r in rules.list_rules(conn, k, jurisdiction_fips=fips)]
    for r in conn.execute("SELECT payload, source_url FROM compliance_proposals WHERE kind IN ('license_rule','permit_rule') AND status <> 'dismissed' AND source_url IS NOT NULL"):
        try:
            if str(json.loads(r["payload"]).get("jurisdiction_fips")) == str(fips):
                rows.append((r["source_url"], ""))
        except (ValueError, AttributeError):
            continue
    if len(str(fips)) == 2:                          # the state's agencies whose address was checked
        rows += [(a["url"], a["name"]) for a in agencies.agencies_for(conn, str(fips)) if a.get("url") and a.get("verified")]
    count: dict = {}
    for u, _t in rows:
        count[u] = count.get(u, 0) + 1
    for url in sorted(count, key=lambda u: -count[u]):
        if url and url not in seen and web.is_official(url):
            seen.add(url)
            entries.append((url, url))
    return official_pages._pages(entries[:MAX_PAGES], today)


PAGES_NOTE = """
AI-Prowler has fetched the official pages below; you have no web search this time. Use only them, never memory. source_url is the address of the page the words are on.
Put a trade in not_found unless the pages really answer it: it is then looked up with a web search. Leave "agencies" empty."""


def _ask_pages(conn, fips: str, work_types: list[str]) -> tuple[dict, list[str], float]:
    """(rules proven by words on a known page, the trades still to search for, cost)."""
    pages = known_pages(conn, fips)
    if not pages:
        return {}, work_types, 0.0
    listed = "\n".join(f"Page {n}: {p['url']}" for n, p in enumerate(pages, 1))
    words = [w.replace("_", " ") for w in work_types] + official_pages.words_of(*(w.replace("_", " ") for w in work_types)) + [
        "license", "registration", "registered", "certified", "permit", "contractor", "exempt", "a person may not", "required", "engineer" if "civil" in work_types else "scope"]
    try:
        data, info = official_pages.ask(AGENT, f"{_user_prompt(conn, fips, work_types)}\n{PAGES_NOTE}\n{listed}", pages, words, f"research {fips} {','.join(work_types)}", SYSTEM)
    except ai.AgentAnswerError:
        return {}, work_types, 0.0
    by_url = {p["url"]: p["text"] for p in pages}
    good = {k: [r for r in data.get(k) or [] if isinstance(r, dict) and web.quote_on_page(str(r.get("source_quote") or ""), by_url.get(str(r.get("source_url") or "").strip()))]
            for k in ("license_rules", "permit_rules")}
    missing = {str(t) for t in data.get("not_found") or []}
    has = {k: {str(r.get("work_type") or "").lower() for r in rs} for k, rs in good.items()}
    # a state licenses; a county or city also asks for permits: without both, a search might find more
    left = [w for w in work_types if w in missing or w not in has["license_rules"] or (len(str(fips)) > 2 and w not in has["permit_rules"])]
    return good, left, info["cost"]


def _merge(a: dict, b: dict) -> dict:
    """The search's answer added to the pages' one; for the same trade and kind, the pages' proven rule stays."""
    out = {**b}
    for k in ("license_rules", "permit_rules"):
        mine = a.get(k) or []
        have = {(str(r.get("work_type") or "").lower(), str(r.get("applies_to") or r.get("property_type") or "all")) for r in mine}
        out[k] = mine + [r for r in b.get(k) or [] if not (isinstance(r, dict) and (str(r.get("work_type") or "").lower(), str(r.get("applies_to") or r.get("property_type") or "all")) in have)]
    done = {str(r.get("work_type") or "").lower() for k in ("license_rules", "permit_rules") for r in a.get(k) or []}
    out["not_found"] = [t for t in b.get("not_found") or [] if str(t).lower() not in done]
    return out


def research_place(conn, fips: str, work_types: list[str]) -> dict:
    """The known official pages first, then one AI call with web search for the trades they don't settle. Returns a summary."""
    summary = {"fips": fips, "added": 0, "stricter": 0, "same": 0, "proposed": 0, "agencies": 0, "not_found": [],
               "cost": 0.0}
    data, left, cost = _ask_pages(conn, fips, work_types)
    if left:
        found, info = ai.ask_json(AGENT, SYSTEM, _user_prompt(conn, fips, left), web=True, summary=f"research {fips} {','.join(left)}")
        cost += info["cost"]
        data = _merge(data, found)
    summary["cost"] = round(cost, 5)
    pages: dict = {}
    allowed = set(work_types) | {"*"}
    for kind, key in (("license", "license_rules"), ("permit", "permit_rules")):
        for raw in data.get(key) or []:
            if not isinstance(raw, dict):
                continue
            rule = _clean_rule(kind, raw, fips)
            if rule is None or rule["work_type"] not in allowed:
                continue
            _save_rule(conn, kind, rule, pages, summary)
    _save_agencies(conn, fips, data.get("agencies"), pages, summary)
    summary["not_found"] = [str(t) for t in data.get("not_found") or [] if str(t) in allowed]
    return summary


def run(conn, limit_places: int = 3) -> dict:
    """Work the research list: up to limit_places places (each one AI call). Stops when the AI isn't ready."""
    ok, why = ai.ready()
    if not ok:
        return {"ran": 0, "stopped": why, "places": []}
    rows = conn.execute("SELECT jurisdiction_fips, group_concat(work_type) wts, group_concat(item_id) ids"
                        " FROM compliance_research_queue WHERE status='queued' GROUP BY jurisdiction_fips"
                        " ORDER BY MIN(item_id) LIMIT ?", (int(limit_places),)).fetchall()
    out = {"ran": 0, "stopped": "", "places": []}
    for r in rows:
        fips, ids = r["jurisdiction_fips"], [int(i) for i in r["ids"].split(",")]
        wts = sorted(set(r["wts"].split(",")))
        marks = ",".join("?" * len(ids))
        conn.execute(f"UPDATE compliance_research_queue SET status='running', attempts=attempts+1 WHERE item_id IN ({marks})",
                     ids)
        try:
            s = research_place(conn, fips, wts)
        except ai.AgentNotReady as e:
            conn.execute(f"UPDATE compliance_research_queue SET status='queued' WHERE item_id IN ({marks})", ids)
            out["stopped"] = str(e)
            break
        except Exception as e:  # noqa: BLE001 - one place failing must not stop the rest
            conn.execute(f"UPDATE compliance_research_queue SET status=CASE WHEN attempts>=? THEN 'error' ELSE 'queued'"
                         f" END, error=? WHERE item_id IN ({marks})", (MAX_ATTEMPTS, str(e)[:500], *ids))
            conn.execute("UPDATE compliance_jurisdictions SET research_status='error' WHERE fips=?", (fips,))
            out["places"].append({"fips": fips, "error": str(e)})
            continue
        now = schema.utcnow_iso()
        for item_id, wt in conn.execute(f"SELECT item_id, work_type FROM compliance_research_queue WHERE item_id IN ({marks})",
                                        ids).fetchall():
            st = "not_found" if wt in s["not_found"] else "done"
            conn.execute("UPDATE compliance_research_queue SET status=?, result=?, finished_at=?, error=NULL"
                         " WHERE item_id=?", (st, json.dumps(s), now, item_id))
        conn.execute("UPDATE compliance_jurisdictions SET research_status='done', researched_at=? WHERE fips=?",
                     (now, fips))
        proposals.log_change(conn, AGENT, "research", "run",
                             f"Researched {fips} ({', '.join(wts)}): {s['added']} added, {s['stricter']} stricter, "
                             f"{s['same']} unchanged, {s['proposed']} for you to check", details=s)
        out["places"].append(s)
        out["ran"] += 1
    return out
