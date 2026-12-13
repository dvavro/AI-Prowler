"""compliance/watch.py - the Change Watch agent (2026-12-09, spec 9.12).

Keeps a list of pages to re-read: every rule's source page (added by the License
Research agent and the starter data), agency pages, and any page the owner adds
(ad provider pricing pages, a legislature's bill list, a bid site...).

run() re-reads the pages that are due. A page whose text hasn't changed costs
nothing (its fingerprint is compared; no AI call). When a rule's page changed,
the AI compares the old and new text against the rules it backs:
- a stricter requirement whose quote AI-Prowler finds on the new page is applied
  at once (AI researched - confirm);
- anything looser, ended, or unverified waits as a proposal for the owner;
- for other pages (providers, laws, bid sites) the AI writes a short notice.
A page that can't be read for 30 days is marked unreachable.
"""

from __future__ import annotations

import datetime as dt
import json

from compliance import ai, proposals, rules, schema, web

AGENT = "change_watch"
KINDS = ("license", "permit", "agency", "tax", "law", "provider", "bid_site", "integration")
SNAPSHOT_MAX = 20000
COMPARE_MAX = 12000
UNREACHABLE_DAYS = 30
OWN_PLACE_DAYS = 30            # the business's own state / county / city: monthly

SYSTEM_RULES = """You compare an official web page before and after it changed, against the licensing / permit rules
that cite it. Answer with ONE JSON object and nothing else:
{"changes": [{"rule_id": 0, "verdict": "same|stricter|looser|ended|different",
              "changes": {"<field>": "<new value>"}, "effective_from": "YYYY-MM-DD or null",
              "source_quote": "at least 8 words copied exactly from the NEW page that show the change",
              "summary": "one sentence"}]}
Only report what the page text supports. A rule the change doesn't touch is "same". Fields you may change:
license_needed, license_name, license_category, value_threshold, applies_to, permit_needed, permit_name,
property_type, typical_fee."""

SYSTEM_NOTICE = """A web page an owner of a small contracting business watches has changed. Compare the old and new text
and answer with ONE JSON object: {"important": true|false, "summary": "two sentences at most: what changed and why
it matters to the business (prices, how leads are charged, rules, deadlines)"}. Unimportant changes (dates, menus,
layout) are "important": false."""


def _today(now=None) -> dt.datetime:
    return now or dt.datetime.now(dt.timezone.utc)


def add_source(conn, kind: str, url: str, *, label: str = "", ref_ids=None, interval_days: int | None = None,
               ref_table: str | None = None) -> int | None:
    """Watch a page (once per kind + address). Rule ids are merged into an existing entry."""
    if not url or kind not in KINDS:
        return None
    row = conn.execute("SELECT watch_id, ref_ids FROM compliance_watch_sources WHERE kind=? AND url=?",
                       (kind, url)).fetchone()
    if row:
        if ref_ids:
            have = set(json.loads(row["ref_ids"] or "[]")) | {int(i) for i in ref_ids}
            conn.execute("UPDATE compliance_watch_sources SET ref_ids=? WHERE watch_id=?",
                         (json.dumps(sorted(have)), row["watch_id"]))
        return row["watch_id"]
    days = interval_days or (30 if kind in ("provider", "integration", "bid_site") else 90 if kind == "law" else 365)
    cur = conn.execute(
        "INSERT INTO compliance_watch_sources (kind, url, label, ref_table, ref_ids, interval_days, status, created_at)"
        " VALUES (?,?,?,?,?,?, 'ok', ?)",
        (kind, url, label[:200], ref_table or (rules._TABLES.get(kind)), json.dumps(sorted({int(i) for i in ref_ids or []})),
         int(days), schema.utcnow_iso()))
    return cur.lastrowid


def sync_rule_sources(conn) -> int:
    """Every open rule with a source page is watched; the business's own places monthly. Returns pages added."""
    own = set()
    biz = schema.get_setting(conn, "business:address")
    if biz:
        try:
            from compliance import geo
            own = set(geo.chain(geo.resolve_location(conn, address=biz)))
        except Exception:  # noqa: BLE001
            own = set()
    added = 0
    for kind in ("license", "permit"):
        for r in rules.list_rules(conn, kind):
            if not r.get("source_url"):
                continue
            before = conn.execute("SELECT 1 FROM compliance_watch_sources WHERE kind=? AND url=?",
                                  (kind, r["source_url"])).fetchone()
            wid = add_source(conn, kind, r["source_url"], label=f"{r['jurisdiction_fips']} {r['work_type']} {kind}",
                             ref_ids=[r["rule_id"]])
            if r["jurisdiction_fips"] in own:
                conn.execute("UPDATE compliance_watch_sources SET interval_days=MIN(interval_days, ?) WHERE watch_id=?",
                             (OWN_PLACE_DAYS, wid))
            added += 0 if before else 1
    return added


def list_sources(conn, kind: str | None = None) -> list[dict]:
    sql, args = "SELECT watch_id, kind, url, label, interval_days, last_checked_at, last_changed_at, status, fail_count" \
                " FROM compliance_watch_sources", []
    if kind:
        sql += " WHERE kind=?"
        args.append(kind)
    return [dict(r) for r in conn.execute(sql + " ORDER BY kind, watch_id", args)]


def due(conn, now=None, limit: int = 20) -> list[dict]:
    t = _today(now)
    out = []
    for r in conn.execute("SELECT * FROM compliance_watch_sources WHERE status != 'paused' ORDER BY "
                          "COALESCE(last_checked_at, '') LIMIT 1000"):
        r = dict(r)
        last = r.get("last_checked_at")
        if not last:
            out.append(r)
        else:
            when = dt.datetime.fromisoformat(last.replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=dt.timezone.utc)
            if t - when >= dt.timedelta(days=int(r["interval_days"] or 365)):
                out.append(r)
        if len(out) >= limit:
            break
    return out


def _rules_for_source(conn, src: dict) -> list[dict]:
    kind = src["kind"]
    if kind not in ("license", "permit"):
        return []
    ids = json.loads(src.get("ref_ids") or "[]")
    out = []
    for i in ids:
        r = conn.execute(f"SELECT * FROM {rules._TABLES[kind]} WHERE rule_id=? AND effective_to IS NULL",
                         (int(i),)).fetchone()
        if r:
            out.append(rules._decode(r))
    return out


def _apply_rule_changes(conn, src: dict, rule_rows: list[dict], answer: dict, new_text: str, summary: dict) -> None:
    kind = src["kind"]
    by_id = {r["rule_id"]: r for r in rule_rows}
    need_key = "license_needed" if kind == "license" else "permit_needed"
    allowed = {"license": ("license_needed", "license_name", "license_category", "value_threshold", "applies_to"),
               "permit": ("permit_needed", "permit_name", "property_type", "typical_fee")}[kind]
    for ch in answer.get("changes") or []:
        try:
            rid = int(ch.get("rule_id"))
        except (TypeError, ValueError):
            continue
        rule = by_id.get(rid)
        verdict = str(ch.get("verdict") or "same").lower()
        if rule is None or verdict == "same":
            if rule is not None:
                conn.execute(f"UPDATE {rules._TABLES[kind]} SET checked_at=? WHERE rule_id=?", (schema.utcnow_iso(), rid))
            continue
        changes = {k: v for k, v in (ch.get("changes") or {}).items() if k in allowed}
        quote = str(ch.get("source_quote") or "")
        verified = web.quote_on_page(quote, new_text)
        eff = str(ch.get("effective_from") or "")[:10] or schema.utcnow_iso()[:10]
        what = f"{rule['jurisdiction_fips']} {rule['work_type']} {kind} rule #{rid}: {ch.get('summary') or verdict}"
        pkind = f"{kind}_rule"
        if verdict == "stricter" and verified and changes:
            new_need = changes.get(need_key, rule.get(need_key))
            if proposals.STRICTNESS.get(new_need, 0) >= proposals.STRICTNESS.get(rule.get(need_key), 0):
                try:
                    if eff <= rule["effective_from"]:
                        eff = schema.utcnow_iso()[:10]
                    new_id = rules.supersede_rule(conn, kind, rid, {**changes, "status": "ai_researched",
                                                                    "source_quote": quote[:1500]}, eff, AGENT)
                    add_source(conn, kind, src["url"], ref_ids=[new_id])
                    proposals.log_change(conn, AGENT, pkind, "stricter", f"{what} - applied, AI researched - confirm",
                                         ref_id=new_id, source_url=src["url"])
                    summary["applied"] += 1
                    continue
                except rules.RuleError:
                    pass
        action = "close" if verdict == "ended" else "change"
        proposals.propose(conn, pkind, action, changes if action == "change" else {}, target_id=rid,
                          reason=what + ("" if verified else " (quote not found on the page - check)"),
                          source_url=src["url"], source_quote=quote, effective_from=eff, actor=AGENT)
        summary["proposed"] += 1


def check_source(conn, src: dict, now=None) -> dict:
    """Re-read one page. Returns {status, changed, applied, proposed, notice}."""
    t = _today(now).isoformat(timespec="seconds")
    summary = {"watch_id": src["watch_id"], "url": src["url"], "changed": False, "applied": 0, "proposed": 0,
               "status": "ok", "notice": ""}
    text, why = web.fetch_text(src["url"])
    if text is None:
        last_ok = src.get("last_ok_at") or src.get("created_at")
        status = "ok"
        if last_ok:
            when = dt.datetime.fromisoformat(last_ok.replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=dt.timezone.utc)
            if _today(now) - when >= dt.timedelta(days=UNREACHABLE_DAYS):
                status = "unreachable"
        conn.execute("UPDATE compliance_watch_sources SET last_checked_at=?, fail_count=fail_count+1, status=?"
                     " WHERE watch_id=?", (t, status, src["watch_id"]))
        if status == "unreachable" and src.get("status") != "unreachable":
            proposals.log_change(conn, AGENT, src["kind"], "unreachable",
                                 f"Source unreachable for {UNREACHABLE_DAYS}+ days - check: {src.get('label') or src['url']}"
                                 f" ({why})", source_url=src["url"])
        summary["status"] = status if status == "unreachable" else f"not read ({why})"
        return summary
    fp = web.fingerprint(text)
    first = not src.get("fingerprint")
    changed = not first and fp != src["fingerprint"]
    if changed:
        summary["changed"] = True
        old = (src.get("snapshot") or "")[:COMPARE_MAX]
        new = text[:COMPARE_MAX]
        rule_rows = _rules_for_source(conn, src)
        try:
            if rule_rows:
                user = ("Rules that cite this page:\n" + json.dumps(
                    [{k: r.get(k) for k in ("rule_id", "jurisdiction_fips", "work_type", "license_needed", "license_name",
                                            "value_threshold", "permit_needed", "permit_name", "property_type",
                                            "typical_fee", "source_quote") if r.get(k) is not None} for r in rule_rows],
                    indent=1) + f"\n\nOLD PAGE TEXT:\n{old}\n\nNEW PAGE TEXT:\n{new}")
                answer, _ = ai.ask_json(AGENT, SYSTEM_RULES, user, summary=f"page changed: {src['url']}")
                _apply_rule_changes(conn, src, rule_rows, answer, text, summary)
            else:
                answer, _ = ai.ask_json(AGENT, SYSTEM_NOTICE,
                                        f"Page: {src.get('label') or ''} {src['url']} ({src['kind']})\n\nOLD:\n{old}"
                                        f"\n\nNEW:\n{new}", summary=f"page changed: {src['url']}")
                if answer.get("important"):
                    summary["notice"] = str(answer.get("summary") or "")[:600]
                    proposals.propose(conn, "notice", "note", {"kind": src["kind"], "url": src["url"],
                                                              "label": src.get("label")},
                                      reason=f"{src.get('label') or src['url']}: {summary['notice']}",
                                      source_url=src["url"], actor=AGENT)
                    summary["proposed"] += 1
        except ai.AgentNotReady:
            raise                       # keep the old fingerprint so the change is looked at next time
        except ai.AgentAnswerError as e:
            summary["status"] = f"AI answer unusable ({e}) - will try again"
            conn.execute("UPDATE compliance_watch_sources SET last_checked_at=? WHERE watch_id=?",
                         (t, src["watch_id"]))
            return summary
        proposals.log_change(conn, AGENT, src["kind"], "page_changed",
                             f"Page changed: {src.get('label') or src['url']} - {summary['applied']} applied, "
                             f"{summary['proposed']} for you to check", source_url=src["url"])
    conn.execute("UPDATE compliance_watch_sources SET fingerprint=?, snapshot=?, last_checked_at=?, last_ok_at=?,"
                 " last_changed_at=CASE WHEN ? THEN ? ELSE last_changed_at END, fail_count=0, status='ok'"
                 " WHERE watch_id=?", (fp, text[:SNAPSHOT_MAX], t, t, 1 if changed else 0, t, src["watch_id"]))
    return summary


def run(conn, limit: int = 20, now=None) -> dict:
    """Check the pages that are due. Unchanged pages cost nothing; changed pages need the AI (stops if not ready)."""
    sync_rule_sources(conn)
    out = {"checked": 0, "changed": 0, "applied": 0, "proposed": 0, "unreachable": 0, "stopped": "", "pages": []}
    for src in due(conn, now, limit):
        try:
            s = check_source(conn, src, now)
        except ai.AgentNotReady as e:
            out["stopped"] = f"a page changed but the AI can't run: {e}"
            break
        out["checked"] += 1
        out["changed"] += int(s["changed"])
        out["applied"] += s["applied"]
        out["proposed"] += s["proposed"]
        out["unreachable"] += int(s["status"] == "unreachable")
        out["pages"].append(s)
    return out
