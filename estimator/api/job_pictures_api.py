"""The pictures of a job and the satellite map (2026-12-28; estimating/job_pictures.py and aerial.py).

  GET  /aerial/find?q=<address>                          where it is
  GET  /aerial/picture?x0&y0&x1&y1&w&h[&rough=1|&other=1]  the aerial picture between two corners (metres); rough: the quick,
                                                         blurry one, other: USGS's photo. X-Photo-Date: when it was taken
  GET  /job-pictures/<estimate>                          the list
  POST /job-pictures/<estimate>                          {image, name, source, info}: add one
  GET  /job-pictures/<estimate>/<id>/(picture|marked)    the picture itself, and with what was highlighted
  POST /job-pictures/<estimate>/<id>                     {marked, marks, info, image}: what was highlighted
  POST /job-pictures/<estimate>/<id>/remove
  GET  /job-pictures/job/<JOB-####>?quote=Q-####-#       the pictures of the project a job came from (the Jobs app), and a trade's plan sheets
  GET  /job-pictures/<estimate>/sheets                   the plan sheets with what was measured (takeoff/marked_sheets.py)
  GET  /job-pictures/<estimate>/sheet/<sheet>            one of them, drawn
  GET  /job-pictures/<estimate>/quote                    which of them go in the quote; POST {ids}: these (a draft quote is made again)
"""
from __future__ import annotations

import re

_LIST = re.compile(r"^/job-pictures/(\d{1,12})$")
_ONE = re.compile(r"^/job-pictures/(\d{1,12})/(\d{1,12})$")
_DATA = re.compile(r"^/job-pictures/(\d{1,12})/(\d{1,12})/(picture|marked)$")
_QUOTE = re.compile(r"^/job-pictures/(\d{1,12})/quote$")
_JOB = re.compile(r"^/job-pictures/job/([A-Za-z0-9][A-Za-z0-9_-]{0,63})$")
_SHEETS = re.compile(r"^/job-pictures/(\d{1,12})/sheets$")
_SHEET = re.compile(r"^/job-pictures/(\d{1,12})/sheet/(\d{1,12})$")
_REMOVE = re.compile(r"^/job-pictures/(\d{1,12})/(\d{1,12})/remove$")


def handles(sub: str) -> bool:
    return sub.startswith(("/job-pictures/", "/aerial/"))


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api.router import SECURITY_HEADERS, Response, _body, _fail, _ok, _Refuse
    from estimator.estimating import aerial, job_pictures, service
    from estimator.takeoff import marked_sheets

    def pic(data: bytes, keep: str):
        return Response(200, "image/jpeg", data, {"Cache-Control": keep, **SECURITY_HEADERS})

    if sub.startswith("/aerial/") and m == "GET":
        if ctx.role not in service.QUICK_ROLES:
            raise _Refuse(403, "permission_denied", "your role can't make estimates")
        q = req.query
        if sub == "/aerial/find":
            return _ok(place=aerial.find(q.get("q") or ""), credit=aerial.CREDIT)
        if sub == "/aerial/picture":
            info: dict = {}
            r = pic(aerial.picture(*(q.get(k) for k in ("x0", "y0", "x1", "y1", "w", "h")), rough=q.get("rough") == "1", other=q.get("other") == "1", info=info),
                    "private, max-age=3600")
            if info.get("date"):
                r.headers["X-Photo-Date"] = info["date"]
            return r
    mm = _JOB.match(sub)
    if mm and m == "GET":
        eids = job_pictures.estimates_of_job(conn, ctx, mm[1], req.query.get("quote") or "")
        return _ok(pictures=[{k: p[k] for k in ("id", "estimate_id", "name", "has_marked")} for e in eids for p in job_pictures.listing(conn, ctx, e)],
                   sheets=[s for e in eids for s in marked_sheets.listing(conn, ctx, e)])
    mm = _SHEETS.match(sub)
    if mm and m == "GET":
        return _ok(sheets=marked_sheets.listing(conn, ctx, int(mm[1])))
    mm = _SHEET.match(sub)
    if mm and m == "GET":
        return pic(marked_sheets.picture(conn, ctx, int(mm[1]), int(mm[2])), "private, no-cache")
    mm = _QUOTE.match(sub)
    if mm and m in ("GET", "POST"):
        from estimator.bids import service as bids
        if m == "GET":
            return _ok(**bids.quote_pictures(conn, ctx, int(mm[1])))
        ids = _body(req).get("ids")
        if not isinstance(ids, list):
            raise _Refuse(400, "invalid_input", "ids must be a list of pictures")
        return _ok(**bids.set_quote_pictures(conn, ctx, int(mm[1]), ids))
    mm = _LIST.match(sub)
    if mm and m == "GET":
        return _ok(pictures=job_pictures.listing(conn, ctx, int(mm[1])), can_edit=ctx.role in service.QUICK_ROLES, most=job_pictures.MAX_PICTURES)
    if mm and m == "POST":
        b = _body(req)
        return _ok(picture=job_pictures.add(conn, ctx, int(mm[1]), b.get("image"), name=b.get("name") or "", source=b.get("source") or "photo",
                                            info=b.get("info")))
    mm = _DATA.match(sub)
    if mm and m == "GET":
        return pic(job_pictures.data(conn, ctx, int(mm[1]), int(mm[2]), mm[3] == "marked"), "private, no-cache")
    mm = _ONE.match(sub)
    if mm and m == "POST":
        b = _body(req)
        return _ok(picture=job_pictures.mark(conn, ctx, int(mm[1]), int(mm[2]), image=b.get("image"), marked=b.get("marked", job_pictures.SAME), marks=b.get("marks"),
                                             info=b.get("info")))
    mm = _REMOVE.match(sub)
    if mm and m == "POST":
        return _ok(removed=job_pictures.remove(conn, ctx, int(mm[1]), int(mm[2])))
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
