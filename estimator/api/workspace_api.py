"""The project workspace (2026-12-23, David: "I want the app to go to the project and stay on that same project").

  GET /workspace/<kind>/<id>            which project a page belongs to, and the numbers beside its steps. kind: estimate,
                                        plan_set, sheet, bid, job or revision. project is null when there is none (or it
                                        isn't this company's, or the role can't see that page) - never an error, because
                                        the page itself says what is wrong.
  GET /workspace/estimate/<id>/drawings every sheet of the project and every drawing the app made, for the pictures:
                                        which plan set and page, its trade, and which version its picture is of.
"""
from __future__ import annotations

import re

from estimator.api import nav

_ONE = re.compile(r"^/workspace/(estimate|plan_set|sheet|bid|job|revision)/(\d+)$")
_DRAWINGS = re.compile(r"^/workspace/estimate/(\d+)/drawings$")
_OWNER = {
    "plan_set": "SELECT estimate_id FROM plan_sets WHERE id = ? AND company_id = ?",
    "sheet": "SELECT p.estimate_id FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id WHERE s.id = ? AND p.company_id = ?",
    "bid": "SELECT estimate_id FROM bids WHERE id = ? AND company_id = ?",
    "job": "SELECT estimate_id FROM director_jobs WHERE id = ? AND company_id = ?",
    "revision": "SELECT estimate_id FROM revision_reports WHERE id = ? AND company_id = ?",
}
_SCREEN = {"plan_set": "plans", "sheet": "plans", "bid": "bids", "job": "jobs", "revision": "reports"}


def handles(sub: str) -> bool:
    return sub.startswith("/workspace/")


def _count(conn, sql: str, *args) -> int:
    return int(conn.execute(sql, args).fetchone()[0])


def project_of(conn, ctx, kind: str, ident: int) -> int | None:
    """The estimate id a page belongs to, or None."""
    if kind == "estimate":
        return int(ident)
    if not nav.can_open(ctx.role, _SCREEN[kind]):
        return None
    row = conn.execute(_OWNER[kind], (int(ident), ctx.company_id)).fetchone()
    return int(row[0]) if row and row[0] else None


def workspace(conn, ctx, estimate_id: int | None) -> dict:
    from estimator.drawing_model import store
    from estimator.errors import EstimatorError
    from estimator.estimating import service

    if not estimate_id:
        return {"project": None}
    try:
        est = service.get_estimate(conn, ctx, int(estimate_id))
    except EstimatorError:
        return {"project": None}
    eid, co = est["id"], ctx.company_id
    sets = [r[0] for r in conn.execute("SELECT id FROM plan_sets WHERE company_id = ? AND estimate_id = ? ORDER BY id", (co, eid))]
    counts = {
        "plan_sets": len(sets),
        "sheets": _count(conn, "SELECT COUNT(*) FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id WHERE p.company_id = ? AND p.estimate_id = ?", co, eid)}
    out = {"project": {k: est.get(k) for k in ("id", "title", "status", "practice")}, "counts": counts, "plan_set_ids": sets,
           "can_upload": ctx.role in store.UPLOAD_ROLES, "bids": [], "job_id": None}
    from estimator.director import engine as director_engine
    out["service_job"] = bool(director_engine.service_trades(conn, ctx, eid))        # the menu leaves out plans and measuring (2026-12-28)
    if nav.can_open(ctx.role, "takeoffs"):
        counts["to_approve"] = _count(conn, "SELECT COUNT(*) FROM measurements WHERE company_id = ? AND estimate_id = ? AND status = 'proposed'", co, eid)
    if nav.can_open(ctx.role, "reviews"):
        counts["symbols_to_check"] = _count(conn, "SELECT COUNT(*) FROM symbol_detections d JOIN plan_sets p ON p.id = d.plan_set_id"
                                                  " WHERE p.company_id = ? AND p.estimate_id = ? AND d.status = 'proposed'", co, eid)
    if nav.can_open(ctx.role, "bids"):
        from estimator.bids import service as bids
        got = bids.list_bids(conn, ctx, estimate_id=eid)["bids"]
        made = dict(conn.execute("SELECT id, created_at FROM bids WHERE company_id = ? AND estimate_id = ?", (co, eid)).fetchall())
        out["bids"] = [{**{k: b.get(k) for k in ("id", "number", "version", "status", "total_cents")}, "created_at": made.get(b["id"])}
                       for b in got]
        counts["bids"] = len(got)
    job = conn.execute("SELECT id FROM director_jobs WHERE company_id = ? AND estimate_id = ? ORDER BY id DESC LIMIT 1", (co, eid)).fetchone()
    out["job_id"] = job[0] if job else None
    return out


def drawings(conn, ctx, estimate_id: int) -> dict:
    from estimator.api import drawings_api
    from estimator.drawing_model import store
    from estimator.plan_engine import tiles

    sheets = []
    sets = store.list_plan_sets(conn, ctx, int(estimate_id))["plan_sets"]          # NotFound unless it's this company's
    newer = {p["supersedes_plan_set_id"] for p in sets if p["supersedes_plan_set_id"]}
    views: dict = {}                                          # each sheet's saved scales, for the list of scales (2026-12-23, David)
    for v in conn.execute("SELECT v.* FROM viewports v JOIN sheets s ON s.id = v.sheet_id JOIN plan_sets p ON p.id = s.plan_set_id"
                          " WHERE p.company_id = ? AND p.estimate_id = ? ORDER BY v.id", (ctx.company_id, int(estimate_id))):
        o = store._vp_out(dict(v))
        views.setdefault(o["sheet_id"], []).append({k: o[k] for k in ("id", "label", "scale_note", "scale_ratio", "scale_ratio_v", "scale_method", "is_nts", "measurable", "drawn_by")})
    for ps in sets:
        raw = store.load_plan_set(conn, ctx, ps["id"])
        rows = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM sheets WHERE plan_set_id = ?", (ps["id"],))}
        got = store.sheets(conn, ctx, ps["id"])["sheets"]
        for s in got:
            sheets.append({**{k: s[k] for k in ("id", "page_no", "sheet_no", "title", "discipline", "has_image", "needs_scale")},
                           "plan_set_id": ps["id"], "file": ps["file"], "revision": ps["revision"], "pages": len(got), "replaced": ps["id"] in newer,
                           "units": s["units"], "scales": views.get(s["id"], []),
                           "version": tiles.version(rows[s["id"]], raw)})
    made = drawings_api.listing(conn, ctx, int(estimate_id)) if nav.can_open(ctx.role, "takeoffs") else []
    return {"sheets": sheets, "drawings": made}


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api.router import _fail, _ok, _Refuse

    if m != "GET":
        raise _Refuse(405, "invalid_input", "the workspace is read-only")
    mm = _DRAWINGS.match(sub)
    if mm:
        if not nav.can_open(ctx.role, "plans"):
            raise _Refuse(403, "permission_denied", "your role can't open plans")
        return _ok(**drawings(conn, ctx, int(mm.group(1))))
    mm = _ONE.match(sub)
    if mm:
        return _ok(**workspace(conn, ctx, project_of(conn, ctx, mm.group(1), int(mm.group(2)))))
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
