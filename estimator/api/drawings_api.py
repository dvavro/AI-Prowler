"""The drawings the app made for a project, listed on the project page (2026-12-02, David: "when I go to the electrical
shed and I want to see the schematic diagram, I have to go all the way back to measure and click on the electrical
drawing then click on wiring to see it ... all the drawing should be there easy to find. Can you make that for all
trades").

  GET /drawings/<estimate id>   every generated drawing that isn't already one of the project's plan sets:
                                the wiring drawing and wiring schematic from the last wiring run, and any AI design
                                (each trade, and plans from a description) still waiting for approval; plus the
                                project folder their copies are kept in (estimator/project_drawings.py).

Approved AI designs and uploaded plans are plan sets and are already in Plans and documents. Each entry carries the
API paths for the picture (svg) and the DXF download, the same ones the Measure screen uses.
"""
from __future__ import annotations

import re

from estimator.api import nav

_ONE = re.compile(r"^/drawings/(\d+)$")
_PDF = re.compile(r"^/drawings/(\d+)/([a-z0-9_-]{1,80})/pdf$")     # 2026-12-02: the drawing as a PDF


def handles(sub: str) -> bool:
    return sub.startswith("/drawings/")


def listing(conn, ctx, estimate_id: int) -> list[dict]:
    from estimator import project_drawings
    from estimator.estimating import service

    est = service.get_estimate(conn, ctx, int(estimate_id))        # NotFound unless it's this company's
    project_drawings.save_copies(est["id"])                        # drawings made before copies were kept
    return [{k: v for k, v in e.items() if k != "path"} for e in project_drawings.entries(est["id"])]


def route(m: str, sub: str, req, ctx, conn):
    from estimator import project_drawings
    from estimator.api.router import _Refuse, _fail, _ok

    mm = _ONE.match(sub)
    if mm and m == "GET":
        if not nav.can_open(ctx.role, "takeoffs"):
            return _ok(drawings=[], note="your role can't open the Measure screen's drawings")
        rows = listing(conn, ctx, int(mm.group(1)))
        folder = project_drawings.folder(int(mm.group(1)))
        return _ok(drawings=rows, folder=str(folder) if ctx.mode == "personal" and folder.is_dir() else None)
    if mm:
        raise _Refuse(405, "invalid_input", "drawings are read-only here")
    mm = _PDF.match(sub)
    if mm and m == "GET":
        from estimator.api.router import SECURITY_HEADERS, Response
        from estimator.estimating import service
        if not nav.can_open(ctx.role, "takeoffs"):
            raise _Refuse(403, "permission_denied", "your role can't open the Measure screen's drawings")
        est = service.get_estimate(conn, ctx, int(mm.group(1)))           # NotFound unless it's this company's
        path = project_drawings.pdf(est["id"], mm.group(2), est.get("title") or "")
        name = path.name.replace('"', "")
        return Response(200, "application/pdf", path.read_bytes(),
                        {"Cache-Control": "no-store", **SECURITY_HEADERS,
                         "Content-Disposition": f'attachment; filename="{name}"'})
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
