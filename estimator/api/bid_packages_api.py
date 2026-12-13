"""Public bid packages on the web (2026-12-09, David) - the same calls as the bid_package_* MCP tools.

  GET  /bid-packages[?crm_bid_id=]                     the packages (bid_package_start list_all=true)
  POST /bid-packages {title, agency?, solicitation_no?, url?, due_at?, address?, estimate_id?, crm_bid_id?,
                      delivery_method?, prebid_at?, prebid_mandatory?}             bid_package_start
  GET  /bid-packages/<id>                              bid_package_status (documents, requirements, questions,
                                                       price lines, result, checklist)
  POST /bid-packages/<id>/decide {decision: bid|no_bid, note?}
  POST /bid-packages/<id>/documents/upload?name=&kind=&addendum_no=    raw file body (streamed, up to 150 MB),
                                                       kept in the package's folder and added (bid_package_documents add)
  POST /bid-packages/<id>/documents/read               the AI reads the documents (bid_package_documents read)
  POST /bid-packages/<id>/documents/<doc id>/acknowledge   an addendum acknowledged
  POST /bid-packages/<id>/requirements {requirement_id?, text?, kind?, status?, met?, note?, page_ref?}
  POST /bid-packages/<id>/requirements/rescreen        checked again against the credentials
  POST /bid-packages/<id>/questions {question_id?, text?, status?, answer?, addendum?, page_refs?}
  POST /bid-packages/<id>/price-lines {line_no, description?, unit?, quantity?, module_id?, unit_price?}
  POST /bid-packages/<id>/price-lines/from-estimate
  GET  /bid-packages/<id>/fill                         the fill sheet (a draft until the estimate is approved)
  POST /bid-packages/<id>/fill {save: true}            ... and saved as a file
  POST /bid-packages/<id>/result {submitted?, outcome?, opened_at?, our_price?, winning_price?, winner?, rank?,
                                  bidders?}

The owner, managers and staff (the roles that send bids). Nothing here signs, notarizes or submits.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

ROLES = ("owner", "manager", "staff")
_ONE = re.compile(r"^/bid-packages/(\d+)$")
_ACT = re.compile(r"^/bid-packages/(\d+)/(decide|documents/read|requirements|requirements/rescreen|questions|"
                  r"price-lines|price-lines/from-estimate|fill|result)$")
_UPLOAD = re.compile(r"^/bid-packages/(\d+)/documents/upload$")
_ACK = re.compile(r"^/bid-packages/(\d+)/documents/(\d+)/acknowledge$")


def handles(sub: str) -> bool:
    return sub == "/bid-packages" or sub.startswith("/bid-packages/")


def is_upload(method: str, sub: str) -> bool:
    """The document upload streams its body to disk (router.is_upload asks this)."""
    return method.upper() == "POST" and bool(_UPLOAD.match(unquote(urlsplit(sub).path)))


def _int(v, name):
    from estimator.api.router import _Refuse
    if v in (None, ""):
        return 0
    if isinstance(v, bool):
        raise _Refuse(400, "invalid_input", f"{name} must be a number")
    try:
        return int(v)
    except (TypeError, ValueError):
        raise _Refuse(400, "invalid_input", f"{name} must be a number") from None


def _str(b: dict, k: str, n: int = 500) -> str:
    from estimator.api.router import _Refuse
    v = b.get(k)
    if v is None:
        return ""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str):
        raise _Refuse(400, "invalid_input", f"{k} must be text")
    return v.strip()[:n]


def _upload(req, ctx, conn, pid: int):
    import io
    from pathlib import Path

    from estimator.api import staging
    from estimator.api.router import _ok, _Refuse
    from estimator.estimating import bid_package as bp

    bp._row(conn, ctx, pid)                                   # refused before a byte is read
    name = (req.query.get("name") or "").strip()
    if not name:
        raise _Refuse(400, "invalid_input", "the file name is missing")
    ext = Path(staging.safe_name(name)).suffix.lower()
    if ext not in bp.UPLOAD_EXTENSIONS:
        raise _Refuse(400, "invalid_input", f"{ext or 'files without an extension'} can't be used; bid documents can be "
                                            "PDF, Word, text, Excel, drawings (DWG / DXF), pictures or a zip")
    kind = (req.query.get("kind") or "").strip()
    if kind and kind not in bp.DOC_KINDS:
        raise _Refuse(400, "invalid_input", f"kind must be one of {', '.join(bp.DOC_KINDS)}")
    length = req.length if req.stream is not None else len(req.body)
    if length <= 0:
        raise _Refuse(400, "invalid_input", f"{name} is empty")
    if length > bp.UPLOAD_MAX_BYTES:
        raise _Refuse(413, "too_large", f"{name} is {length // (1024 * 1024)} MB; the limit is "
                                        f"{bp.UPLOAD_MAX_BYTES // (1024 * 1024)} MB")
    stage_id, path = staging.new(ctx, None, name)
    try:
        got = staging.receive(req.stream if req.stream is not None else io.BytesIO(req.body), length, path)
        if got != length:
            raise _Refuse(400, "upload_incomplete", "the upload was cut off; please send it again")
        out = bp.keep_upload(conn, ctx, pid, str(path), name, kind=kind,
                             addendum_no=(req.query.get("addendum_no") or "").strip()[:20])
    finally:
        staging.drop(stage_id)
    return _ok(**{k: v for k, v in out.items() if k != "ok"})


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api.router import _body, _fail, _ok, _Refuse
    from estimator.estimating import bid_package as bp

    if ctx.role not in ROLES:
        raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can work on public bids")

    def ok(out):
        return _ok(**{k: v for k, v in out.items() if k != "ok"})

    if sub == "/bid-packages":
        if m == "GET":
            return ok(bp.list_packages(conn, ctx, _int(req.query.get("crm_bid_id"), "crm_bid_id") or None))
        if m == "POST":
            b = _body(req)
            return ok(bp.start(conn, ctx, _str(b, "title", 200), agency=_str(b, "agency", 200),
                               solicitation_no=_str(b, "solicitation_no", 80), url=_str(b, "url", 1000),
                               due_at=_str(b, "due_at", 25), address=_str(b, "address", 500),
                               estimate_id=_int(b.get("estimate_id"), "estimate_id") or None,
                               crm_bid_id=_int(b.get("crm_bid_id"), "crm_bid_id") or None,
                               delivery_method=_str(b, "delivery_method", 120), prebid_at=_str(b, "prebid_at", 25),
                               prebid_mandatory=b.get("prebid_mandatory") is True))

    mm = _ONE.match(sub)
    if mm and m == "GET":
        out = bp.status(conn, ctx, int(mm.group(1)))
        out["documents"] = [{k: v for k, v in d.items() if k != "file"} for d in out["documents"]]   # no PC paths
        return ok(out)

    mm = _UPLOAD.match(sub)
    if mm and m == "POST":
        return _upload(req, ctx, conn, int(mm.group(1)))

    mm = _ACK.match(sub)
    if mm and m == "POST":
        bp.acknowledge(conn, ctx, int(mm.group(1)), int(mm.group(2)))
        return ok({"message": "Addendum acknowledged."})

    mm = _ACT.match(sub)
    if mm:
        pid, what = int(mm.group(1)), mm.group(2)
        if what == "fill" and m == "GET":
            return ok(bp.fill(conn, ctx, pid))
        if m != "POST":
            return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
        b = _body(req)
        if what == "decide":
            bp.decide(conn, ctx, pid, _str(b, "decision", 10), _str(b, "note", 500))
            return ok({"message": "Bid." if b.get("decision") == "bid" else "Marked no-bid."})
        if what == "documents/read":
            out = bp.read_documents(conn, ctx, pid)
            return ok({"message": out.get("say", "Read.")})
        if what == "requirements/rescreen":
            bp.screen(conn, ctx, pid)
            return ok({"message": "Checked again against your licenses, insurance and bonds."})
        if what == "requirements":
            bp.set_requirement(conn, ctx, pid, _int(b.get("requirement_id"), "requirement_id"), text=_str(b, "text"),
                               kind=_str(b, "kind", 20) or "other", status_=_str(b, "status", 40),
                               met=_str(b, "met", 10), note=_str(b, "note"), page_ref=_str(b, "page_ref", 60))
            return ok({"message": "Saved."})
        if what == "questions":
            bp.question(conn, ctx, pid, _int(b.get("question_id"), "question_id"), text=_str(b, "text", 1000),
                        status_=_str(b, "status", 20), answer=_str(b, "answer", 2000), addendum=_str(b, "addendum", 40),
                        page_refs=_str(b, "page_refs", 120))
            return ok({"message": "Saved."})
        if what == "price-lines/from-estimate":
            out = bp.price_from_estimate(conn, ctx, pid)
            msg = f"Priced {out['priced_now']} line(s) from the estimate."
            if out["skipped"]:
                msg += " Not priced: " + "; ".join(out["skipped"])
            return ok({"message": msg})
        if what == "price-lines":
            price = _str(b, "unit_price", 30)
            cents = bp._cents(price) if price else None
            if price and cents is None:
                raise _Refuse(400, "invalid_input", "unit_price should be an amount in dollars, like 350 or $1,250.00")
            bp.set_line(conn, ctx, pid, _str(b, "line_no", 20), description=_str(b, "description", 300),
                        unit=_str(b, "unit", 40), quantity=_str(b, "quantity", 40), module_id=_str(b, "module_id", 64),
                        unit_price_cents=cents)
            return ok({"message": "Saved."})
        if what == "fill":
            return ok(bp.fill(conn, ctx, pid, save=b.get("save") is True))
        if what == "result":
            bp.record_result(conn, ctx, pid, outcome=_str(b, "outcome", 20), opened_at=_str(b, "opened_at", 25),
                             our_price=_str(b, "our_price", 30) or None,
                             winning_price=_str(b, "winning_price", 30) or None, winner=_str(b, "winner", 200),
                             rank=_int(b.get("rank"), "rank") or None, bidders=_int(b.get("bidders"), "bidders") or None,
                             submitted=b.get("submitted") is True)
            return ok({"message": "Saved."})

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
