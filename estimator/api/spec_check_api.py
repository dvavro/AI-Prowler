"""Spec check on the web (2026-12-23, David) - the same calls as the est_spec_check MCP tool.

  GET  /estimates/<id>/spec-check                         documents, the latest check and what it does to the estimate
  POST /estimates/<id>/spec-check/upload?name=&as=        a spec or addendum (raw body, streamed, up to 150 MB)
                                                          as: base (the estimate was made from it), new or addendum
  POST /estimates/<id>/spec-check/use {document, as}      say which spec is which, or that it's an addendum
  POST /estimates/<id>/spec-check/up-to-date              the estimate now follows the new spec
  POST /estimates/<id>/spec-check/remove {document}       take a document off the list
  POST /estimates/<id>/spec-check/run {spec, older?, addenda?}      compare (runs in its own process; GET shows progress)
  POST /estimates/<id>/spec-check/<check>/impact {learnings?}  the Inspector agent matches it to the estimate, the app prices it
  POST /estimates/<id>/spec-check/<check>/apply {item, rev, price_key?, quantity?, unit_cost_cents?}
  POST /estimates/<id>/spec-check/<check>/learn {yes}     remember these changes, or not
  GET  /estimates/<id>/spec-check/<check>/report          the full report (HTML)
  GET  /estimates/<id>/spec-check/<check>/picture/<n>     a changed picture, old and new side by side
"""
from __future__ import annotations

import io
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

_BASE = re.compile(r"^/estimates/(\d+)/spec-check(?:/(upload|remove|run|use|up-to-date))?$")
_ONE = re.compile(r"^/estimates/(\d+)/spec-check/(\d+)/(impact|apply|learn|report)$")
_PIC = re.compile(r"^/estimates/(\d+)/spec-check/(\d+)/picture/(\d+)$")


def handles(sub: str) -> bool:
    return bool(_BASE.match(sub) or _ONE.match(sub) or _PIC.match(sub))


def is_upload(method: str, sub: str) -> bool:
    m = _BASE.match(unquote(urlsplit(sub).path))
    return method.upper() == "POST" and bool(m) and m[2] == "upload"


def _upload(req, ctx, conn, eid: int):
    from estimator.api import staging
    from estimator.api.router import _ok, _Refuse
    from estimator.estimating import spec_check as sc
    sc._gate(ctx)                                                 # refused before a byte is read
    name = (req.query.get("name") or "").strip()
    ext = Path(staging.safe_name(name)).suffix.lower() if name else ""
    if ext not in sc.UPLOAD_EXTENSIONS:
        raise _Refuse(400, "invalid_input", f"{ext or 'this file'} can't be used; a spec or addendum can be PDF, Word (.docx) or text")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", f"{name} is empty")
    if length > sc.UPLOAD_MAX_BYTES:
        raise _Refuse(413, "too_large", f"{name} is {length // (1024 * 1024)} MB; the limit is {sc.UPLOAD_MAX_BYTES // (1024 * 1024)} MB")
    stage_id, path = staging.new(ctx, None, name)
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please send it again")
        as_ = (req.query.get("as") or "").strip()
        if as_ and as_ not in ("base", "new", "addendum"):
            raise _Refuse(400, "invalid_input", "as must be base, new or addendum")
        out = sc.keep_upload(conn, ctx, eid, str(path), {"": (req.query.get("role") or "").strip(), "addendum": "addendum"}.get(as_, "spec"))
        if as_:
            sc.place(conn, ctx, eid, out["id"], as_)
    finally:
        staging.drop(stage_id)
    return _ok(document=out)


def route(m: str, sub: str, req, ctx, conn, see: bool):
    from estimator.api.router import SECURITY_HEADERS, Response, _body, _fail, _json, _ok, _Refuse, redact
    from estimator.estimating import service
    from estimator.estimating import spec_check as sc

    mm = _BASE.match(sub)
    if mm:
        eid, what = int(mm[1]), mm[2]
        if what is None and m == "GET":
            if not sc.available(ctx) or ctx.role not in service.EDIT_ROLES:
                return _ok(available=False)
            est = service.get_estimate(conn, ctx, eid)
            docs = [{k: v for k, v in d.items() if k != "file"} for d in sc.documents(conn, ctx, eid)]      # no PC paths
            return _ok(available=True, documents=docs, plan=sc.plan(conn, ctx, eid), check=redact(sc.view(conn, ctx, eid), see), inspector=sc.setting(conn, ctx),
                       editable=est["status"] in service.EDITABLE_STATUSES, status=est["status"], rev=est["rev"])
        if m != "POST":
            return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
        if what == "upload":
            return _upload(req, ctx, conn, eid)
        b = _body(req)
        if what == "remove":
            return _ok(**{k: v for k, v in sc.remove_document(conn, ctx, eid, str(b.get("document") or "")).items() if k != "ok"})
        if what == "use":
            return _ok(plan=sc.use(conn, ctx, eid, str(b.get("document") or ""), str(b.get("as") or "")))
        if what == "up-to-date":
            return _ok(plan=sc.up_to_date(conn, ctx, eid))
        if what == "run":
            adds = b.get("addenda") or []
            if not isinstance(adds, list) or len(adds) > 30:
                raise _Refuse(400, "invalid_input", "addenda must be a list")
            return _ok(check=redact(sc.start(conn, ctx, eid, str(b.get("spec") or ""), str(b.get("older") or ""), adds), see))
        return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")

    mm = _PIC.match(sub)
    if mm and m == "GET":
        path = sc.picture_file(conn, ctx, int(mm[1]), int(mm[2]), int(mm[3]))
        return Response(200, "image/jpeg", path.read_bytes(), {"Cache-Control": "private, max-age=300", **SECURITY_HEADERS})

    mm = _ONE.match(sub)
    if mm:
        eid, cid, what = int(mm[1]), int(mm[2]), mm[3]
        if what == "report" and m == "GET":
            head = {"Cache-Control": "no-store", **SECURITY_HEADERS}
            head["Content-Security-Policy"] = ("default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox")
            return Response(200, "text/html; charset=utf-8", sc.report_file(conn, ctx, eid, cid).read_bytes(), head)
        if m == "POST":
            b = _body(req)
            if what == "impact":
                return _ok(check=redact(sc.run_impact(conn, ctx, eid, cid, b["learnings"] if isinstance(b.get("learnings"), bool) else None), see))
            if what == "learn":
                return _ok(**{k: v for k, v in sc.learn(conn, ctx, eid, cid, b.get("yes") is True).items() if k != "ok"})
            if what == "apply":
                from estimator.api.estimate_api import _rev, _text
                cost, item = b.get("unit_cost_cents"), b.get("item")
                if cost is not None and (isinstance(cost, bool) or not isinstance(cost, int) or cost < 0):
                    raise _Refuse(400, "invalid_input", "unit_cost_cents must be a whole number of cents")
                if isinstance(item, bool) or not isinstance(item, int):
                    raise _Refuse(400, "invalid_input", "say which item")
                out = sc.apply_item(conn, ctx, eid, cid, item, _rev(b), price_key=_text(b, "price_key", 100) or None,
                                    quantity=_text(b, "quantity", 30) or None, unit_cost_cents=cost)
                return _json(200, redact(out, see))
    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
