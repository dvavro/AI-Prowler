"""🏷 Name the sheets (2026-12-23) - see estimator/drawing_model/sheet_names.py.

  POST /sheets/<id>/read-name {ai?}                    the number and title in the title block; changes nothing. ai: true shows the AI
                                                       two small pieces of the sheet (uses credits), only when the person asks.
  POST /sheets/<id>/read-scales {ai?}                  the scales printed on the sheet, a profile's two included; changes nothing. ai: true shows
                                                       the AI the drawings this PC isn't sure of (uses credits)
  POST /sheets/<id>/use-scales {views, confirm, replace_whole?}        give the sheet those scales (asks first)
  POST /estimates/<id>/rename-sheets {changes, confirm} number, title, discipline of any of the project's sheets (asks first)
"""
from __future__ import annotations

import re

_READ = re.compile(r"^/sheets/(\d+)/(read-name|read-scales|use-scales)$")
_RENAME = re.compile(r"^/estimates/(\d+)/rename-sheets$")


def handles(sub: str) -> bool:
    return bool(_READ.match(sub) or _RENAME.match(sub))


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api.router import _ask_first, _body, _ok, _Refuse
    from estimator.drawing_model import sheet_names, store
    if m != "POST":
        raise _Refuse(405, "method_not_allowed", f"use POST for {sub}")
    if ctx.role not in store.EDIT_ROLES:
        raise _Refuse(403, "permission_denied", "your role can't rename sheets")
    b = _body(req)
    mm = _READ.match(sub)
    if mm and mm.group(2) == "read-scales":
        try:
            return _ok(**sheet_names.read_scales(conn, ctx, int(mm.group(1)), ai=b.get("ai") is True))
        except sheet_names.AiFailed as exc:
            raise _Refuse(502, "ai_failed", f"the AI couldn't look at the sheet: {exc.message}")
    if mm and mm.group(2) == "use-scales":
        return _ask_first(lambda: sheet_names.use_scales(conn, ctx, int(mm.group(1)), b.get("views"), confirm=b.get("confirm") is True,
                                                         replace_whole=b.get("replace_whole") is True))
    if mm:
        try:
            return _ok(**sheet_names.read(conn, ctx, int(mm.group(1)), ai=b.get("ai") is True))
        except sheet_names.AiFailed as exc:
            raise _Refuse(502, "ai_failed", f"the AI couldn't look at the sheet: {exc.message}")
    from estimator.estimating import service
    eid = service.get_estimate(conn, ctx, int(_RENAME.match(sub).group(1)))["id"]         # not found / another company's
    changes = b.get("changes")
    if not isinstance(changes, list) or not changes:
        raise _Refuse(400, "invalid_input", "changes must be a list of {sheet_id, sheet_no, title, discipline}")
    for ch in changes:
        if not isinstance(ch, dict):
            raise _Refuse(400, "invalid_input", "each change must be an object")
        s = store._load_sheet(conn, ctx, int(ch.get("sheet_id") or 0))
        if store.load_plan_set(conn, ctx, s["plan_set_id"])["estimate_id"] != eid:
            raise _Refuse(400, "invalid_input", f"sheet {s['id']} isn't in this project")
    return _ask_first(lambda: store.rename_sheets(conn, ctx, changes, confirm=b.get("confirm") is True))
