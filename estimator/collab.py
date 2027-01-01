"""Working together on one estimate (2026-12-04, takeoff parity F9).

  * Presence - who's on which sheet right now ("Maria and Ed are on A-101"). The sheet page sends a heartbeat every
    20 seconds; anyone seen in the last PRESENCE_SECONDS is "here". Presence isn't an estimate change, so it never
    goes into estimate_events (the live feed would fill with heartbeats).
  * The change feed - estimate_events in plain language ("ed approved 14 outlets", "the AI proposed 6 measurements").
    It never shows money: the lines are built from quantities, names and sheets, never from prices, costs or totals.
  * "What changed since I left?" - the feed after the last one this person read (estimate_visits), other people's
    changes only, summarised. With the Reviewer agent on (🤖 AI agents) the AI writes the summary from the feed's
    lines; otherwise, or when the AI can't answer, the app writes a plain one. Either way the visit is then marked.
    * Sheet comments - a note pinned to a spot on a sheet. Anyone who can see the plans can add one, including field
     crew; resolving one is for the people who work the estimate (owner, manager, staff).
"""
from __future__ import annotations

import json
import time
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone

from estimator.context import RequestContext
from estimator.errors import InvalidInput, NotFound, PermissionDenied
from estimator.estimating import service

PRESENCE_SECONDS = 60
FEED_LIMIT = 200
SUMMARY_LIMIT = 400
COMMENT_MAX = 1000
VIEW_ROLES = ("owner", "manager", "staff", "field")
RESOLVE_ROLES = ("owner", "manager", "staff")
AI_ROLE = "reviewer"                 # the agent role whose provider and budget write the AI summary



def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp() -> str:
    return _now().isoformat(timespec="seconds")


def _can_view(ctx: RequestContext) -> None:
    if ctx.role not in VIEW_ROLES:
        raise PermissionDenied(f"role '{ctx.role}' can't see this estimate's plans", role=ctx.role)


def _estimate_row(conn, ctx: RequestContext, estimate_id: int):
    row = conn.execute("SELECT id, title FROM estimates WHERE id = ? AND company_id = ?",
                       (int(estimate_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"no estimate {estimate_id}", estimate_id=estimate_id)
    return row


def _sheet_row(conn, ctx: RequestContext, sheet_id: int):
    row = conn.execute("SELECT s.id, s.sheet_no, s.title, s.plan_set_id, p.estimate_id FROM sheets s"
                       " JOIN plan_sets p ON p.id = s.plan_set_id WHERE s.id = ? AND s.company_id = ?",
                       (int(sheet_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"no sheet {sheet_id}", sheet_id=sheet_id)
    return row


def _sheet_name(row) -> str:
    return row["sheet_no"] or row["title"] or f"sheet {row['id']}"


# 2026-12-05 (human walk, collaboration): "who's here" and comments showed the login id ("maria"), not the name the
# person signed in with ("Maria Lopez"). The name lives in the sign-in session, so the API tells us each caller's name
# and we remember it while the server runs; anyone not seen since a restart shows by their id, as before.
_NAMES: dict = {}


def remember_name(company_id: str, user_id: str, name: str) -> None:
    if user_id and name and name.strip() and name.strip() != user_id:
        _NAMES[(company_id, user_id)] = name.strip()


def display_name(company_id: str, user_id: str | None) -> str:
    return _NAMES.get((company_id, user_id or ""), user_id or "someone")


def _names(people: list[str]) -> str:
    if len(people) == 1:
        return people[0]
    return ", ".join(people[:-1]) + " and " + people[-1]


# ------------------------------------------------------------------ presence

def touch(conn, ctx: RequestContext, estimate_id: int, sheet_id: int | None = None) -> dict:
    """The heartbeat: this person is on this estimate (and this sheet). Returns who else is here."""
    _can_view(ctx)
    _estimate_row(conn, ctx, estimate_id)
    if sheet_id is not None:
        if int(_sheet_row(conn, ctx, sheet_id)["estimate_id"]) != int(estimate_id):
            raise InvalidInput(f"sheet {sheet_id} isn't in estimate {estimate_id}", field="sheet_id")
    with service.transaction(conn):
        conn.execute("INSERT INTO sheet_presence (company_id, user_id, estimate_id, sheet_id, seen_at)"
                     " VALUES (?, ?, ?, ?, ?) ON CONFLICT (company_id, user_id) DO UPDATE SET"
                     " estimate_id = excluded.estimate_id, sheet_id = excluded.sheet_id, seen_at = excluded.seen_at",
                     (ctx.company_id, ctx.user_id, int(estimate_id), None if sheet_id is None else int(sheet_id),
                      _stamp()))
    return who_is_here(conn, ctx, estimate_id)


def who_is_here(conn, ctx: RequestContext, estimate_id: int) -> dict:
    """Everyone else seen on this estimate in the last PRESENCE_SECONDS, grouped by sheet, with a line to show."""
    _can_view(ctx)
    since = (_now() - timedelta(seconds=PRESENCE_SECONDS)).isoformat(timespec="seconds")
    rows = conn.execute("SELECT p.user_id, p.sheet_id, p.seen_at, s.sheet_no, s.title FROM sheet_presence p"
                        " LEFT JOIN sheets s ON s.id = p.sheet_id WHERE p.company_id = ? AND p.estimate_id = ?"
                        " AND p.seen_at >= ? AND p.user_id != ? ORDER BY p.user_id",
                        (ctx.company_id, int(estimate_id), since, ctx.user_id)).fetchall()
    people = [{"user": r["user_id"], "name": display_name(ctx.company_id, r["user_id"]), "sheet_id": r["sheet_id"],
               "sheet": (r["sheet_no"] or r["title"]) if r["sheet_id"] else None, "seen_at": r["seen_at"]}
              for r in rows]
    by_sheet: "OrderedDict[str, list[str]]" = OrderedDict()
    for p in people:
        by_sheet.setdefault(p["sheet"] or "", []).append(p["name"])
    parts = []
    for sheet, users in by_sheet.items():
        verb = "is" if len(users) == 1 else "are"
        parts.append(f"{_names(users)} {verb} on {sheet}" if sheet else f"{_names(users)} {verb} on this project")
    return {"ok": True, "estimate_id": int(estimate_id), "people": people,
            "by_sheet": {k: v for k, v in by_sheet.items() if k},
            "text": "; ".join(parts) + "." if parts else ""}


# ------------------------------------------------------------------ the change feed

_SAFE_KEYS = ("qty", "unit", "feeds", "label", "module_id", "kind", "count", "status", "to", "sheet", "sheet_no",
              "name", "title", "slope", "trade", "module")


def _who(row) -> str:
    actor = row["actor"] or "someone"
    if actor.startswith("agent:"):
        who = "the AI" if "llm" in actor or "takeoff" in actor else "the " + actor[6:].replace("_", " ").replace("-", " ")
        return who + (f" (for {row['on_behalf_of']})" if row["on_behalf_of"] else "")
    return actor


def _after(row) -> dict:
    try:
        data = json.loads(row["after_json"] or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _what(data: dict) -> str:
    """The thing an event is about, from safe keys only - never money."""
    qty, unit = data.get("qty"), data.get("unit") or ""
    feeds = str(data.get("feeds") or data.get("label") or "").replace("_", " ")
    if qty not in (None, ""):
        return f"{qty} {unit}".strip() + (f" of {feeds}" if feeds else "")
    return feeds


PHRASES = {
    "measurement_proposed": "proposed a measurement",
    "measurement_added": "added a measurement",
    "measurement_approved": "approved a measurement",
    "measurement_rejected": "rejected a measurement",
    "measurement_edited": "changed a measurement",
    "measurement_updated": "changed a measurement",
    "measurement_deleted": "deleted a measurement",
    "measurement_slope_set": "set the slope on a measurement",
    "measurement_flagged": "flagged a measurement to check",
    "measurement_change_suggested": "suggested a change to a measurement",
    "takeoff_approved": "approved the takeoff",
    "takeoff_imported": "imported a takeoff",
    "takeoff_submitted": "sent the takeoff for review",
    "takeoff_sent_back": "sent the takeoff back",
    "plan_uploaded": "uploaded plans",
    "plan_processed": "read the plans",
    "plan_scale_set": "set a sheet's scale",
    "scale_auto_calibrated": "calibrated a sheet's scale",
    "sheets_renamed": "renamed sheets",
    "sheet_removed": "removed a sheet",
    "comment_added": "commented on a sheet",
    "comment_resolved": "resolved a sheet comment",
    "line_added": "added a line",
    "line_removed": "removed a line",
    "line_overridden": "changed a line",
    "trade_added": "added a trade",
    "trade_removed": "removed a trade",
    "status_changed": "changed the status",
    "revision_created": "made a new revision",
    "bid_generated": "made the quote",
    "bid_sent": "sent the quote",
    "symbols_reviewed": "reviewed symbols",
    "symbol_added": "added a symbol",
    "review_approved": "approved the review",
    "estimate_edited": "edited the estimate",
    "calculated": "re-priced the estimate",
}


def describe(row) -> str:
    """One event in plain language: '<who> <did what> [<what>]'. Built from safe keys only."""
    action = row["action"] or "change"
    phrase = PHRASES.get(action) or action.replace("_", " ")
    data = _after(row)
    what = _what(data)
    extra = ""
    if action == "comment_added" and data.get("sheet"):
        extra = f" {data['sheet']}"
    elif action == "status_changed" and data.get("to"):
        extra = f" to {data['to']}"
    elif action == "measurement_slope_set" and data.get("slope"):
        extra = f" ({data['slope']})"
    elif what:
        extra = f": {what}"
    return f"{_who(row)} {phrase}{extra}"


def feed(conn, ctx: RequestContext, estimate_id: int, since_id: int = 0, limit: int = 50,
         others_only: bool = False) -> dict:
    """The estimate's changes after since_id, newest last, each as a plain-language line."""
    _can_view(ctx)
    _estimate_row(conn, ctx, estimate_id)
    limit = max(1, min(int(limit), FEED_LIMIT))
    rows = conn.execute("SELECT * FROM estimate_events WHERE company_id = ? AND estimate_id = ? AND id > ?"
                        " ORDER BY id DESC LIMIT ?", (ctx.company_id, int(estimate_id), int(since_id), limit * 4)
                        ).fetchall()
    items = []
    for r in rows:
        if others_only and r["actor"] == ctx.actor:
            continue
        items.append({"id": r["id"], "at": r["at"], "who": _who(r), "action": r["action"], "text": describe(r)})
        if len(items) >= limit:
            break
    items.reverse()
    return {"ok": True, "estimate_id": int(estimate_id), "items": items, "count": len(items),
            "last_id": items[-1]["id"] if items else int(since_id)}


# ------------------------------------------------------------------ "what changed since I left?"

def last_visit(conn, ctx: RequestContext, estimate_id: int) -> dict | None:
    row = conn.execute("SELECT last_event_id, visited_at FROM estimate_visits WHERE company_id = ? AND user_id = ?"
                       " AND estimate_id = ?", (ctx.company_id, ctx.user_id, int(estimate_id))).fetchone()
    return dict(row) if row else None


def mark_seen(conn, ctx: RequestContext, estimate_id: int) -> dict:
    """This person has read the estimate's changes up to now."""
    _can_view(ctx)
    _estimate_row(conn, ctx, estimate_id)
    last = conn.execute("SELECT MAX(id) FROM estimate_events WHERE company_id = ? AND estimate_id = ?",
                        (ctx.company_id, int(estimate_id))).fetchone()[0] or 0
    with service.transaction(conn):
        conn.execute("INSERT INTO estimate_visits (company_id, user_id, estimate_id, last_event_id, visited_at)"
                     " VALUES (?, ?, ?, ?, ?) ON CONFLICT (company_id, user_id, estimate_id) DO UPDATE SET"
                     " last_event_id = excluded.last_event_id, visited_at = excluded.visited_at",
                     (ctx.company_id, ctx.user_id, int(estimate_id), int(last), _stamp()))
    return {"ok": True, "estimate_id": int(estimate_id), "last_event_id": int(last)}


def plain_summary(items: list[dict], since: str | None) -> str:
    """The app's own summary: who did how much of what, most first."""
    if not items:
        return "Nothing has changed since you last looked." if since else "No changes by anyone else yet."
    by_who: "OrderedDict[str, Counter]" = OrderedDict()
    for it in items:
        phrase = PHRASES.get(it["action"]) or (it["action"] or "change").replace("_", " ")
        by_who.setdefault(it["who"], Counter())[phrase] += 1
    parts = []
    for who, counts in by_who.items():
        bits = [(f"{phrase} ({n} times)" if n > 1 else phrase) for phrase, n in counts.most_common()]
        parts.append(f"{who} {_names(bits)}")
    head = f"Since you last looked ({since[:16].replace('T', ' ')} UTC): " if since else "So far: "
    return head + "; ".join(parts) + "."


def _ai_summary(conn, ctx: RequestContext, estimate_id: int, items: list[dict]) -> tuple[str | None, str]:
    """(summary, why not) from the Reviewer agent's provider. Only the feed's money-free lines are sent."""
    from estimator.agents import ai_log, providers, roles
    try:
        cfg = roles.get_role(conn, ctx.company_id, AI_ROLE)
    except NotFound:
        return None, "no reviewer agent"
    if cfg["provider"] not in providers.API_PROVIDERS:
        return None, "the Reviewer agent is off"
    ok, why = roles.budget_left(conn, ctx.company_id, provider=cfg["provider"])
    if not ok:
        return None, why
    system = ("You summarise changes other people made to a construction estimate for someone coming back to it. "
              "Write 2 to 4 short plain sentences: who did what, the biggest changes first, anything waiting for the "
              "reader. Use only the lines given. Never mention prices or money.")
    user = "Changes, oldest first:\n" + "\n".join(f"- {it['at'][:16]} {it['text']}" for it in items[-SUMMARY_LIMIT:])
    for which in [p for p in (cfg["provider"], cfg.get("fallback_provider")) if p]:
        ready, _why = providers.ready(which)
        if not ready:
            continue
        model = providers.model_for_step(which, AI_ROLE, None, cfg.get("model_pinned") if which == cfg["provider"] else None)
        started = time.monotonic()
        try:
            text, usage = providers.ask(which, system, user, model)
        except providers.ProviderError as exc:
            spent = getattr(exc, "usage", None)
            roles.record_usage(conn, ctx, task_id=None, role=AI_ROLE, provider=which, model=model, usage=spent,
                               ok=False, error=str(exc))
            ai_log.record(conn, ctx, provider=which, model=model, role=AI_ROLE, purpose="What changed since I left",
                          system_prompt=system, user_prompt=user, estimate_id=int(estimate_id), usage=spent,
                          duration_ms=int((time.monotonic() - started) * 1000), ok=False, error=str(exc))
            continue
        roles.record_usage(conn, ctx, task_id=None, role=AI_ROLE, provider=which, model=model, usage=usage, ok=True)
        ai_log.record(conn, ctx, provider=which, model=model, role=AI_ROLE, purpose="What changed since I left",
                      system_prompt=system, user_prompt=user, estimate_id=int(estimate_id), response_text=text,
                      usage=usage, duration_ms=int((time.monotonic() - started) * 1000))
        text = (text or "").strip()
        if text:
            return text[:2000], ""
    return None, "the AI couldn't answer"


def since_i_left(conn, ctx: RequestContext, estimate_id: int, use_ai: bool = True, mark: bool = True) -> dict:
    """Other people's changes since this person's last visit, summarised (by the AI when it's on), then the visit
    is marked so the next call starts from here."""
    visit = last_visit(conn, ctx, estimate_id)
    since_id = visit["last_event_id"] if visit else 0
    items = feed(conn, ctx, estimate_id, since_id=since_id, limit=FEED_LIMIT, others_only=True)["items"]
    summary, by, why_not = None, "plain", ""
    if use_ai and items:
        summary, why_not = _ai_summary(conn, ctx, estimate_id, items)
        by = "ai" if summary else "plain"
    if summary is None:
        summary = plain_summary(items, visit["visited_at"] if visit else None)
    if mark:
        mark_seen(conn, ctx, estimate_id)
    return {"ok": True, "estimate_id": int(estimate_id), "since": visit["visited_at"] if visit else None,
            "summary": summary, "by": by, "ai_why_not": why_not, "items": items, "count": len(items)}


# ------------------------------------------------------------------ sheet comments

def _comment_out(r) -> dict:
    return {"id": r["id"], "sheet_id": r["sheet_id"], "x": r["x"], "y": r["y"], "text": r["text"],
            "author": r["author"], "author_name": display_name(r["company_id"], r["author"]),
            "created_at": r["created_at"], "resolved": bool(r["resolved_at"]),
            "resolved_by": r["resolved_by"], "resolved_at": r["resolved_at"]}


def list_comments(conn, ctx: RequestContext, sheet_id: int, include_resolved: bool = False) -> dict:
    _can_view(ctx)
    sheet = _sheet_row(conn, ctx, sheet_id)
    sql = "SELECT * FROM sheet_comments WHERE company_id = ? AND sheet_id = ?"
    if not include_resolved:
        sql += " AND resolved_at IS NULL"
    rows = conn.execute(sql + " ORDER BY id", (ctx.company_id, int(sheet_id))).fetchall()
    return {"ok": True, "sheet_id": int(sheet_id), "sheet": _sheet_name(sheet), "estimate_id": sheet["estimate_id"],
            "comments": [_comment_out(r) for r in rows], "can_comment": ctx.role in VIEW_ROLES and not ctx.agent,
            "can_resolve": ctx.role in RESOLVE_ROLES and not ctx.agent}


def add_comment(conn, ctx: RequestContext, sheet_id: int, text: str, x: float | None = None,
                y: float | None = None) -> dict:
    """Pin a note to a spot on a sheet (x, y as fractions of the sheet's width and height, 0-1), or to the sheet."""
    _can_view(ctx)
    if ctx.agent:
        raise PermissionDenied("comments are for people; an agent can't add one", role=ctx.role)
    body = (text or "").strip()
    if not body:
        raise InvalidInput("write the comment", field="text")
    if len(body) > COMMENT_MAX:
        raise InvalidInput(f"a comment is at most {COMMENT_MAX} characters", field="text")
    for name, v in (("x", x), ("y", y)):
        if v is not None and not (0 <= float(v) <= 1):
            raise InvalidInput(f"{name} is a fraction of the sheet, 0 to 1", field=name)
    sheet = _sheet_row(conn, ctx, sheet_id)
    with service.transaction(conn):
        cid = conn.execute("INSERT INTO sheet_comments (company_id, estimate_id, sheet_id, x, y, text, author,"
                           " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (ctx.company_id, sheet["estimate_id"], int(sheet_id), None if x is None else float(x),
                            None if y is None else float(y), body, ctx.actor, _stamp())).lastrowid
        service._log(conn, ctx, sheet["estimate_id"], "comment_added",
                     {"comment_id": cid, "sheet_id": int(sheet_id), "sheet": _sheet_name(sheet)})
    row = conn.execute("SELECT * FROM sheet_comments WHERE id = ?", (cid,)).fetchone()
    return {"ok": True, "comment": _comment_out(row), "message": f"Comment added on {_sheet_name(sheet)}."}


def resolve_comment(conn, ctx: RequestContext, comment_id: int) -> dict:
    if ctx.role not in RESOLVE_ROLES or ctx.agent:
        raise PermissionDenied(f"role '{ctx.role}' can't resolve comments", role=ctx.role)
    row = conn.execute("SELECT * FROM sheet_comments WHERE id = ? AND company_id = ?",
                       (int(comment_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"no comment {comment_id}", comment_id=comment_id)
    if row["resolved_at"]:
        return {"ok": True, "comment": _comment_out(row), "message": "Already resolved."}
    with service.transaction(conn):
        conn.execute("UPDATE sheet_comments SET resolved_by = ?, resolved_at = ? WHERE id = ?",
                     (ctx.actor, _stamp(), int(comment_id)))
        service._log(conn, ctx, row["estimate_id"], "comment_resolved",
                     {"comment_id": int(comment_id), "sheet_id": row["sheet_id"]})
    row = conn.execute("SELECT * FROM sheet_comments WHERE id = ?", (int(comment_id),)).fetchone()
    return {"ok": True, "comment": _comment_out(row), "message": "Comment resolved."}


# ------------------------------------------------------------------ every project with plans

def plans_overview(conn, ctx: RequestContext, limit: int = 200) -> dict:
    """Every project with plans: its title and plan sets - names and sheet counts only, no money."""
    _can_view(ctx)
    rows = conn.execute("SELECT e.id AS estimate_id, e.title, p.id AS plan_set_id, p.original_name, p.status,"
                        " (SELECT COUNT(*) FROM sheets s WHERE s.plan_set_id = p.id) AS sheets,"
                        " (SELECT COUNT(*) FROM sheet_comments c WHERE c.company_id = p.company_id"
                        "  AND c.estimate_id = e.id AND c.resolved_at IS NULL) AS open_comments"
                        " FROM plan_sets p JOIN estimates e ON e.id = p.estimate_id"
                        " WHERE p.company_id = ? AND e.company_id = ? ORDER BY e.id DESC, p.id DESC LIMIT ?",
                        (ctx.company_id, ctx.company_id, max(1, min(int(limit), 500)))).fetchall()
    return {"ok": True, "plans": [dict(r) for r in rows], "count": len(rows)}
