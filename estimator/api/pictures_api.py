"""Example pictures for price book material items and trade choices (2026-11-30, David) - estimator.pricing.pictures.

  GET  /pictures?ref=<ref>[&v=]           the picture itself: the company's own, else the trade's built-in drawing
  GET  /pictures/choices?module_id=<id>   a trade's choices that can show a picture (window style, shutter type...),
                                          each with its picture, for the Price Book's "Pictures" panel
  POST /pictures {ref, image}             add or replace the company's picture (image: a JPEG, PNG or WebP data URL)
  POST /pictures/remove {ref}             take it off (the built-in drawing shows again)

ref is "price:<price_key>" (a material item) or "choice:<trade>/<question>/<column>/<value>".
Who: seeing - anyone signed in (the windows list and the quote show them); adding and removing - the Price Book's roles.
"""
from __future__ import annotations


def handles(sub: str) -> bool:
    return sub == "/pictures" or sub.startswith("/pictures/")


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api import nav
    from estimator.api.router import SECURITY_HEADERS, Response, _Refuse, _body, _fail, _json, _ok
    from estimator.pricing import pictures

    if sub == "/pictures" and m == "GET":
        mime, data, _ = pictures.get(conn, ctx.company_id, str(req.query.get("ref") or ""))
        # the page asks with ?v=<when it changed>, so a cached copy is never stale
        return Response(200, mime, data, {"Cache-Control": "private, max-age=86400", **SECURITY_HEADERS})

    if sub == "/pictures/choices" and m == "GET":
        from estimator.modules import get_registry
        mid = str(req.query.get("module_id") or "").strip()
        mod = get_registry().get(mid)
        uploads = pictures.uploaded_refs(conn, ctx.company_id)
        groups = pictures.choice_lists(mod)
        for g in groups:
            holder = pictures._choice_holder(mod, g["question"], g["column"])
            by_value = {c["value"]: c for c in holder.choices}
            for c in g["choices"]:
                c["picture"] = pictures.picture_info(c["ref"], pictures._builtin(mod, by_value[c["value"]].get("picture")),
                                                     uploads)
        return _ok(module_id=mod.id, name=mod.name, groups=groups)

    if m == "POST" and sub in ("/pictures", "/pictures/remove"):
        if not nav.can_open(ctx.role, "price_book"):
            raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can add or remove pictures")
        b = _body(req)
        ref = str(b.get("ref") or "")
        if sub == "/pictures":
            return _json(200, pictures.save(conn, ctx, ref, str(b.get("image") or "")))
        return _json(200, pictures.remove(conn, ctx, ref))

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
