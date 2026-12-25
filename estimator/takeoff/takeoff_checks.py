"""What to check before relying on a takeoff, and a person's OK on what isn't a problem (2026-12-24, David: "we need check section to the report and a
way to waive them ok if its not an issue").

Collected from what the project already knows, for every trade: plan sheets of a set that aren't here, the warnings the readers left on each measurement
("⚠ Line D adds up to 708 ft but its stations say 743.42"), what the last run said it can't count, and measurements waiting, marked to re-measure or with
no price line. Nothing is worked out by AI and nothing is stored but the OKs.

An OK is kept by what the warning SAYS (takeoff_waivers.check_key), not by the measurement's number: it stays when the plans are read again and the same
thing is found, and the check comes back when it says something else (708 ft became 690).
"""
from __future__ import annotations

import hashlib
import json
import re

from estimator.context import RequestContext
from estimator.errors import InvalidInput
from estimator.estimating import service

GROUPS = (("sheets", "Plan sheets that aren't here"), ("drawing", "Look at these on the drawing"), ("missing", "Not in the takeoff"), ("state", "Not finished"),
          ("inside", "Only for you: never printed on the report"))
# what a civil run says for the whole job and each measurement says for itself
_SAID_BY_EACH = ("⚠ The count doesn't match", "⚠ Doesn't add up", "⚠ Pipe, but")
_WORTH = re.compile(r"^⚠|not in the count|aren't counted|can be missed|weren't read for sure", re.I)


def _key(*parts) -> str:
    return hashlib.sha1("|".join(str(p or "") for p in parts).encode("utf-8")).hexdigest()[:16]


def _tidy(t: str) -> str:
    t = re.sub(r"\s+", " ", t).strip(" .⚠")
    return t[:1].upper() + t[1:]


def _runs(ns: list[int]) -> str:
    """[93, 94, 95, 118] as 93-95, 118."""
    out: list = []
    for n in ns:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def _sheets(conn, ctx, estimate_id: int) -> list[dict]:
    rows = [dict(r) for r in conn.execute(
        "SELECT s.id, s.sheet_no, s.title FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id WHERE s.company_id = ? AND p.estimate_id = ? AND p.id NOT IN"
        " (SELECT supersedes_plan_set_id FROM plan_sets WHERE supersedes_plan_set_id IS NOT NULL AND company_id = ?)", (ctx.company_id, estimate_id, ctx.company_id))]
    out, sets = [], {}
    for r in rows:                                           # WATER PLAN 3 OF 6
        m = re.search(r"^(.*?)\W*\(?\b(\d{1,2})\s+OF\s+(\d{1,2})\b", (r["title"] or "").upper())
        if m and 0 < int(m.group(2)) <= int(m.group(3)):
            sets.setdefault((m.group(1).strip(" -") or "SHEET", int(m.group(3))), set()).add(int(m.group(2)))
    for (name, of), have in sorted(sets.items()):
        gone = [n for n in range(1, of + 1) if n not in have]
        if gone:
            out.append({"key": _key("set", name, of, gone), "group": "sheets",
                        "text": f"{name.capitalize()}: {_runs(gone)} of {of} {'is' if len(gone) == 1 else 'are'} missing, so its quantities are most likely too low"})
    nos = sorted({int(r["sheet_no"]) for r in rows if re.fullmatch(r"\d{1,3}", (r["sheet_no"] or "").strip())})
    if len(nos) > 2 and len(nos) >= 0.8 * len(rows):
        gone = [n for n in range(nos[0], nos[-1]) if n not in nos]
        if gone:
            out.append({"key": _key("numbers", gone), "group": "sheets", "text": f"The sheets here are {_runs(nos)}. Not here: {_runs(gone)}. Check that nothing on {'it' if len(gone) == 1 else 'them'} is part of this work"})
    return out


def _warnings(rows: list[dict]) -> list[dict]:
    out: dict = {}
    for r in rows:
        parts = (json.loads(r["calc_json"] or "{}").get("how") or "").split("⚠")[1:]
        for p in parts:
            text = _tidy(p)
            if not text:
                continue
            whole = re.match(r"(The numbering of )?Line \S+ ", text)      # about a whole line: said once, not for each of its measurements
            k = _key("m", r["module_id"], *(() if whole else (r["sheet_no"], r["label"])), text)
            c = out.setdefault(k, {"key": k, "group": "drawing", "text": text, "sheets": [], "measurement_id": r["id"], "of": None if whole else r["label"], "module_id": r["module_id"]})
            if r["sheet_no"] and r["sheet_no"] not in c["sheets"]:
                c["sheets"].append(r["sheet_no"])
    for c in out.values():
        c["text"] = (f"{c.pop('of')}: " if c.get("of") else (c.pop("of", None) or "")) + c["text"]
    return list(out.values())


def _last_runs(conn, ctx, estimate_id: int) -> list[dict]:
    out, seen = [], set()
    for r in conn.execute("SELECT module_id, candidates_json FROM auto_runs WHERE company_id = ? AND estimate_id = ? AND status = 'done' ORDER BY id DESC", (ctx.company_id, estimate_id)):
        if r["module_id"] in seen:
            continue
        seen.add(r["module_id"])
        for cand in json.loads(r["candidates_json"] or "[]"):
            for t in (cand.get("remarks") or []) if isinstance(cand, dict) else []:
                if isinstance(t, str) and _WORTH.search(t) and not t.startswith(_SAID_BY_EACH):
                    out.append({"key": _key("run", r["module_id"], _tidy(t)), "group": "missing" if "count" in t else "drawing", "text": _tidy(t), "module_id": r["module_id"]})
    return out


def _state(rows: list[dict]) -> list[dict]:
    out = []

    def some(test, key, text):
        ids = [r["id"] for r in rows if test(r)]
        if ids:
            out.append({"key": _key(key, len(ids), ids[-1]), "group": "state", "text": text.format(n=len(ids)), "measurement_id": ids[0]})
    some(lambda r: r["status"] == "proposed", "waiting", "{n} measurement(s) aren't approved yet, so they aren't in the price")
    some(lambda r: r["needs_remeasure"], "remeasure", "{n} measurement(s) need measuring again: the plans or a scale changed under them")
    for r in rows:
        if r["status"] == "approved" and not r["feeds"]:
            out.append({"key": _key("unpriced", r["module_id"], r["sheet_no"], r["label"], r["qty"]), "group": "state", "measurement_id": r["id"], "sheets": [r["sheet_no"]] if r["sheet_no"] else [],
                        "text": f"{r['label'] or 'A measurement'} ({r['qty']} {r['unit']}) has no price line, so it isn't in the price"})
    return out


def _inside(conn, ctx, est: dict) -> list[dict]:
    out = []
    names = sorted({ln["description"] for s in est["sections"] for ln in s["lines"] if (ln.get("calc") or {}).get("sample_price")})
    if names:
        out.append({"key": _key("samples", *names), "group": "inside", "text": f"{len(names)} price(s) are still samples, not yours: " + ", ".join(names[:6]) + (" and more" if len(names) > 6 else "")})
    from estimator.api import links
    for t in links.estimate_links(conn, ctx, est["id"], est).get("trades") or []:
        if t.get("can_use_measurements") and any(s["module_id"] == t["module_id"] for s in est["sections"]):
            now = sorted((str(q.get("id") or q.get("question")), str(q.get("measured"))) for q in t["questions"] if q["state"] in ("differs", "waiting"))
            out.append({"key": _key("behind", t["module_id"], now), "group": "inside", "text": f"The {t['name']} estimate doesn't use the latest approved quantities: press Update from the plans on the estimate"})
    return out


def checks(conn, ctx: RequestContext, estimate_id: int) -> dict:
    """{"open": [...], "passed": [...], "groups": [(id, title)]}. Each: {key, group, text, sheets, measurement_id, ...}; an OK'd one also has waived_by, waived_at, reason."""
    est = service.get_estimate(conn, ctx, int(estimate_id))
    rows = [dict(r) for r in conn.execute(
        "SELECT m.id, m.module_id, m.label, m.feeds, m.qty, m.unit, m.status, m.needs_remeasure, m.calc_json, s.sheet_no FROM measurements m LEFT JOIN sheets s ON s.id = m.sheet_id"
        " WHERE m.company_id = ? AND m.estimate_id = ? AND m.status != 'rejected' ORDER BY m.id", (ctx.company_id, est["id"]))]
    found: dict = {}
    if rows:
        for c in _sheets(conn, ctx, est["id"]) + _warnings(rows) + _last_runs(conn, ctx, est["id"]) + _state(rows) + _inside(conn, ctx, est):
            found.setdefault(c["key"], {"sheets": [], "measurement_id": None, **c})
    waived = {r["check_key"]: dict(r) for r in conn.execute("SELECT * FROM takeoff_waivers WHERE company_id = ? AND estimate_id = ?", (ctx.company_id, est["id"]))}
    order = [g for g, _t in GROUPS]
    every = sorted(found.values(), key=lambda c: order.index(c["group"]))
    return {"open": [c for c in every if c["key"] not in waived],
            "passed": [{**c, "reason": waived[c["key"]]["reason"], "waived_by": waived[c["key"]]["waived_by"], "waived_at": waived[c["key"]]["waived_at"]} for c in every if c["key"] in waived],
            "groups": [{"id": g, "title": t} for g, t in GROUPS]}


def waive(conn, ctx: RequestContext, estimate_id: int, keys, reason: str = "") -> dict:
    """A person says these aren't a problem. Only checks that are there now; the estimate itself isn't changed, so it works on a sent one too."""
    service._require_edit_role(ctx)
    if ctx.agent:
        raise InvalidInput("a person marks a check OK, not an agent")
    now = {c["key"]: c for c in checks(conn, ctx, estimate_id)["open"]}
    keys = [k for k in dict.fromkeys(keys or []) if k in now]
    if not keys:
        raise InvalidInput("that check isn't on the list any more: open the report again")
    reason = re.sub(r"\s+", " ", reason or "").strip()[:300]
    with service.transaction(conn):
        for k in keys:
            conn.execute("INSERT OR REPLACE INTO takeoff_waivers (company_id, estimate_id, check_key, text, reason, waived_by, waived_at) VALUES (?,?,?,?,?,?,?)",
                         (ctx.company_id, int(estimate_id), k, now[k]["text"][:600], reason, ctx.actor, service._now()))
        service._log(conn, ctx, int(estimate_id), "takeoff_check_ok", {"checks": [now[k]["text"][:200] for k in keys], "reason": reason})
    return checks(conn, ctx, estimate_id)


def unwaive(conn, ctx: RequestContext, estimate_id: int, key: str) -> dict:
    service._require_edit_role(ctx)
    with service.transaction(conn):
        gone = conn.execute("DELETE FROM takeoff_waivers WHERE company_id = ? AND estimate_id = ? AND check_key = ?", (ctx.company_id, int(estimate_id), str(key))).rowcount
        if gone:
            service._log(conn, ctx, int(estimate_id), "takeoff_check_reopened", {"check": key})
    return checks(conn, ctx, estimate_id)


def printed(got: dict) -> dict:
    """What goes on the report handed on: without the ones about the company's own prices."""
    return {"open": [c for c in got["open"] if c["group"] != "inside"], "passed": [c for c in got["passed"] if c["group"] != "inside"]}


def line(c: dict) -> str:
    where = ("Sheet " + ", ".join(c["sheets"]) + ": ") if c.get("sheets") else ""
    return where + c["text"]
