"""Working together on the web (takeoff parity F9, 2026-12-04) - estimator/collab.py.

  GET  /collab/plans                              every project with plans (no money) - the Plans overview
  GET  /estimates/<id>/presence                   who else is here, by sheet ("Maria and Ed are on A-101")
  POST /estimates/<id>/presence {sheet_id?}       the sheet page's heartbeat (every 20 s); answers who else is here
  GET  /estimates/<id>/changes?since=&limit=      the change feed in plain language (never money)
  POST /estimates/<id>/changes/since-i-left {use_ai?}   "What changed since I left?" - summary, then marks the visit
  GET  /sheets/<id>/comments?resolved=1           the sheet's comments
  POST /sheets/<id>/comments {text, x?, y?}       pin a comment (x, y: fractions of the sheet, 0-1)
  POST /comments/<id>/resolve                     resolve one (owner, manager, staff)

Field crew reach the plans routes above, never anything that shows money.
"""
from __future__ import annotations

import re

_PRESENCE = re.compile(r"^/estimates/(\d+)/presence$")
_CHANGES = re.compile(r"^/estimates/(\d+)/changes$")
_SINCE = re.compile(r"^/estimates/(\d+)/changes/since-i-left$")
_COMMENTS = re.compile(r"^/sheets/(\d+)/comments$")
_RESOLVE = re.compile(r"^/comments/(\d+)/resolve$")


def handles(sub: str) -> bool:
    return sub == "/collab/plans" or any(p.match(sub) for p in (_PRESENCE, _CHANGES, _SINCE, _COMMENTS, _RESOLVE))


def _int(value, name: str, default=None):
    from estimator.api.router import _Refuse
    if value in (None, ""):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        raise _Refuse(400, "invalid_input", f"{name} must be a whole number") from None


def _num(value, name: str):
    from estimator.api.router import _Refuse
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _Refuse(400, "invalid_input", f"{name} must be a number")
    return float(value)


def route(m: str, sub: str, req, ctx, conn):
    from estimator import collab
    from estimator.api.router import _body, _ok, _Refuse

    def strip(out):
        return _ok(**{k: v for k, v in out.items() if k != "ok"})

    if sub == "/collab/plans" and m == "GET":
        return strip(collab.plans_overview(conn, ctx))

    mm = _PRESENCE.match(sub)
    if mm:
        eid = int(mm.group(1))
        if m == "GET":
            return strip(collab.who_is_here(conn, ctx, eid))
        if m == "POST":
            b = _body(req)
            return strip(collab.touch(conn, ctx, eid, _int(b.get("sheet_id"), "sheet_id")))

    mm = _CHANGES.match(sub)
    if mm and m == "GET":
        return strip(collab.feed(conn, ctx, int(mm.group(1)), since_id=_int(req.query.get("since"), "since", 0),
                                 limit=_int(req.query.get("limit"), "limit", 50)))

    mm = _SINCE.match(sub)
    if mm and m == "POST":
        b = _body(req)
        return strip(collab.since_i_left(conn, ctx, int(mm.group(1)), use_ai=b.get("use_ai", True) is not False))

    mm = _COMMENTS.match(sub)
    if mm:
        sid = int(mm.group(1))
        if m == "GET":
            return strip(collab.list_comments(conn, ctx, sid, include_resolved=req.query.get("resolved") == "1"))
        if m == "POST":
            b = _body(req)
            if not isinstance(b.get("text"), str):
                raise _Refuse(400, "invalid_input", "text must be the comment's words")
            return strip(collab.add_comment(conn, ctx, sid, b["text"], _num(b.get("x"), "x"), _num(b.get("y"), "y")))

    mm = _RESOLVE.match(sub)
    if mm and m == "POST":
        return strip(collab.resolve_comment(conn, ctx, int(mm.group(1))))

    raise _Refuse(405, "method_not_allowed", f"{m} isn't allowed on {sub}")
