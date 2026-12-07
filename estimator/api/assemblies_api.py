"""Company assemblies on the web (takeoff parity F5, 2026-12-03) - the same calls as the assembly_* MCP tools.

  GET  /assemblies?module_id=&archived=1        assembly_list: the company's, the starter kits, the trades' built-in
  GET  /assemblies/<key>                        assembly_list(key=): one, with its versions and a default pricing
                                                ("starter:<key>" for a starter kit)
  POST /assemblies/save {assembly?, key?, from_starter?, archive?, confirm}   assembly_save (asks first)
  POST /estimates/<id>/company-assembly {rev, key, answers?, option?, confirm}  assembly_apply (asks first)

The owner, managers and staff open the Assemblies page (from the Price Book) and save; whoever can change an estimate applies.
"""
from __future__ import annotations

import re
from urllib.parse import unquote

_ONE = re.compile(r"^/assemblies/((?:starter:)?[a-z][a-z0-9_]{1,59})$")
_APPLY = re.compile(r"^/estimates/(\d+)/company-assembly$")
VIEW_ROLES = ("owner", "manager", "staff")


def handles(sub: str) -> bool:
    return sub == "/assemblies" or sub.startswith("/assemblies/") or bool(_APPLY.match(sub))


def route(m: str, sub: str, req, ctx, conn):
    from estimator.api.router import _ask_first, _body, _fail, _ok, _Refuse
    from estimator.estimating import company_assemblies as ca

    if sub == "/assemblies" and m == "GET":
        if ctx.role not in VIEW_ROLES:
            raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can open the assemblies")
        out = ca.list_assemblies(conn, ctx, (req.query.get("module_id") or "").strip() or None,
                                 req.query.get("archived") == "1")
        return _ok(**{k: v for k, v in out.items() if k != "ok"})

    if sub == "/assemblies/save" and m == "POST":
        b = _body(req)
        spec = b.get("assembly")
        if spec is not None and not isinstance(spec, dict):
            raise _Refuse(400, "invalid_input", "assembly must be an object")
        for k in ("key", "from_starter"):
            if b.get(k) is not None and not isinstance(b.get(k), str):
                raise _Refuse(400, "invalid_input", f"{k} must be text")
        return _ask_first(lambda: ca.save(conn, ctx, spec, key=b.get("key") or None,
                                          from_starter=b.get("from_starter") or None,
                                          archive=b.get("archive") is True, confirm=b.get("confirm") is True))

    mm = _ONE.match(unquote(sub))
    if mm and m == "GET":
        if ctx.role not in VIEW_ROLES:
            raise _Refuse(403, "permission_denied", "only the owner, a manager or a staff member can open the assemblies")
        out = ca.get_assembly(conn, ctx, mm.group(1))
        return _ok(**{k: v for k, v in out.items() if k != "ok"})

    mm = _APPLY.match(sub)
    if mm and m == "POST":
        b = _body(req)
        if not isinstance(b.get("key"), str) or not b["key"].strip():
            raise _Refuse(400, "invalid_input", "say which assembly (key)")
        if b.get("answers") is not None and not isinstance(b.get("answers"), dict):
            raise _Refuse(400, "invalid_input", "answers must be an object")
        rev = b.get("rev")
        if not isinstance(rev, int) or isinstance(rev, bool):
            raise _Refuse(400, "invalid_input", "rev must be the estimate's current rev (a number)")
        return _ask_first(lambda: ca.apply(conn, ctx, int(mm.group(1)), rev, b["key"].strip(),
                                           answers=b.get("answers") or None, option=b.get("option") or None,
                                           confirm=b.get("confirm") is True))

    return _fail(404, "not_found", f"no such Estimator API call: {m} {sub}")
