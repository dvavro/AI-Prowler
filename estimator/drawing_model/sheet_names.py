"""🏷 Name the sheets (2026-12-23, David: "the file naming after upload is always page1 ... look for the sheet number and rename the
drawing to the title_sheetnum").

New plans are named while they are read (plan_engine). This names sheets already in a project, one at a time: read() looks at the
title block and proposes; nothing changes until the person says so (store.rename_sheets). It reads on this PC (plan_engine/corner.py,
no AI). Only when the person asks for it, for the ones the PC isn't sure of, ai=True shows the AI two small pieces of the sheet - the
right edge and the bottom right corner, never the whole sheet.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import EstimatorError, InvalidInput, NotAvailable

SYSTEM = ("You read the title block of a construction drawing. The writing may run up or down the side of the sheet. "
          "Reply with ONLY one JSON object, nothing else.")
ASK = ("These two pictures are the right edge and the bottom right corner of ONE sheet. Give its sheet number (the one by "
       "\"SHEET NO.\", such as A-101, C3.01 or 114 - not the total number of sheets, the project number or the date) and the "
       "sheet's own title (such as FIRST FLOOR PLAN or STORM SEWER PROFILE - LINE A; not the project's, owner's or firm's name). "
       "Copy them exactly as written; use null for one you can't read, never guess. Reply with ONLY: "
       "{\"sheet_no\": \"A-101\", \"title\": \"FIRST FLOOR PLAN\"}")


def _out(s, no, title, sure, why, how) -> dict:
    from estimator.plan_engine import titleblock
    return {"ok": True, "sheet_id": s["id"], "sheet_no": no, "title": title, "sure": bool(sure), "why": why, "how": how,
            "discipline": titleblock.discipline_for(no, title) if (no or title) else s["discipline"],
            "now": {"sheet_no": s["sheet_no"], "title": s["title"], "discipline": s["discipline"]}}


def read(conn, ctx: RequestContext, sheet_id: int, ai: bool = False) -> dict:
    """The name in one sheet's title block. Changes nothing."""
    from estimator.drawing_model import store
    store._role(ctx, store.EDIT_ROLES, "name sheets")
    s = store._load_sheet(conn, ctx, int(sheet_id))
    ps = store.load_plan_set(conn, ctx, s["plan_set_id"])
    if ai:
        return _ask_ai(conn, ctx, s, ps)
    if ps["file_type"] != "pdf":
        return _out(s, s["sheet_no"], s["title"], False, "only PDF sheets are read this way; type the name", "file")
    path = Path(ps["file_path"])
    if not path.is_file():
        raise NotAvailable("the project's copy of this plan file is missing", sheet_id=s["id"])
    from estimator.plan_engine import corner, pdf_pages, titleblock
    try:
        page = pdf_pages.read_one(path, s["page_no"])
        tb = titleblock.read(page) if page.words else None
    except Exception:  # noqa: BLE001 - the picture is read instead
        tb = None
    if tb and tb.sheet_no and tb.title:                       # the PDF has real text: nothing to guess
        return _out(s, tb.sheet_no, tb.title, True, "", "text")
    try:
        n = corner.read_pdf(path, s["page_no"])
    except RuntimeError as exc:
        raise NotAvailable(str(exc)) from None
    return _out(s, n.sheet_no, n.title, n.sure, "; ".join(n.why), "picture")


def _ask_ai(conn, ctx, s, ps) -> dict:
    from estimator.agents import ai_log, providers, roles
    from estimator.drawing_model import crops
    from estimator.takeoff import llm_takeoff as lt
    cfg = roles.get_role(conn, ctx.company_id, lt.ROLE)
    if cfg["provider"] not in providers.API_PROVIDERS:
        raise InvalidInput("AI measuring is off, so the AI can't look at the sheet. Turn it on in AI-Prowler's "
                           "🏗 Estimator tab → 🤖 AI agents and budget: AI measuring → Suggest.")
    if ctx.agent:
        raise InvalidInput("a person asks the AI to name sheets; an agent working on its own can't")
    person, w, h = replace(ctx, agent=None), float(s["width"] or 0), float(s["height"] or 0)
    if not (w and h):
        raise NotAvailable("this sheet's size isn't known", sheet_id=s["id"])
    purpose = f"Name the sheet: the number and title in the title block of page {s['page_no']}"
    preps = [crops.prepare(conn, person, s["id"], bbox=box, purpose=purpose, provider=cfg["provider"], user_asked=True)
             for box in ([w * 0.86, h * 0.40, w, h], [w * 0.50, h * 0.86, w, h])]
    try:
        text, _p, _m, log_id = lt._call(conn, person, cfg, {"id": None, "estimate_id": ps["estimate_id"]}, SYSTEM, ASK,
                                        [lt._image_payload(Path(p["file_path"])) for p in preps], purpose=purpose,
                                        images_refs=[lt._image_ref(p) for p in preps], step="find", flow="auto_calibrate")
        obj = lt._parse_json_object(text)
    except lt.LlmTakeoffError as exc:
        raise AiFailed(str(exc)) from None
    ai_log.set_parsed(conn, ctx.company_id, log_id, obj)

    def clean(v, n):
        v = " ".join(str(v).split()) if v not in (None, "") else None
        return v[:n] if v and v.lower() not in ("null", "none", "n/a") else None
    no, title = clean(obj.get("sheet_no"), 20), clean(obj.get("title"), 200)
    return _out(s, no, title, bool(no and title), "" if no and title else "the AI couldn't read it all either", "ai")


# ---------------------------------------------------------------- 📏 Read the scales (same day: every sheet "needs a scale")

def _ratios(note: str) -> dict:
    """A scale's numbers, so the drawing viewer can show it (boxes, ruler) before it's approved."""
    from estimator.drawing_model import geometry
    a, up, nts = geometry.parse_scales(note)
    return {"scale_ratio": None if nts or a is None else str(a), "scale_ratio_v": None if nts or up is None else str(up), "is_nts": bool(nts)}


_LAST: dict = {}                                             # what this PC read on a sheet, for the AI's look right after it


def read_scales(conn, ctx: RequestContext, sheet_id: int, ai: bool = False) -> dict:
    """The scales printed on one sheet and the drawing each belongs to. Changes nothing. No AI, unless ai=True: then the AI looks at the
    drawings this PC isn't sure of (2026-12-23, David: "an AI calibrate default for drawings that have Errors")."""
    from estimator.drawing_model import store
    from estimator.plan_engine import scale_text
    store._role(ctx, store.EDIT_ROLES, "read scales")
    s = store._load_sheet(conn, ctx, int(sheet_id))
    ps = store.load_plan_set(conn, ctx, s["plan_set_id"])
    if ps["file_type"] != "pdf":
        raise InvalidInput("only PDF sheets are read this way; set the scale on the sheet's page", sheet_id=s["id"])
    path = Path(ps["file_path"])
    if not path.is_file():
        raise NotAvailable("the project's copy of this plan file is missing", sheet_id=s["id"])
    key = (ctx.company_id, s["id"], str(path), path.stat().st_mtime_ns)
    got = _LAST.pop(key, None) if ai else None
    if got is None:
        try:
            got = scale_text.read_pdf(path, s["page_no"])
        except RuntimeError as exc:
            raise NotAvailable(str(exc)) from None
        scale_text.fix_names(got["views"], s["title"])
    if ai:
        got = _ai_scales(conn, ctx, s, ps, got)
    elif not got["views"] or not all(v["sure"] for v in got["views"]):
        while len(_LAST) >= 60:
            _LAST.pop(next(iter(_LAST)))
        _LAST[key] = {**got, "views": [dict(v) for v in got["views"]]}
    got["views"] = [{**{k: x for k, x in v.items() if k != "marks"}, **_ratios(v["scale"])} for v in got["views"]]
    return {"ok": True, "sheet_id": s["id"], "how": got["how"], "views": got["views"],
            "sure": bool(got["views"]) and all(v["sure"] for v in got["views"]), **{k: got[k] for k in ("ai_views", "drawings") if k in got}}


SCALE_SYSTEM = ("You read small writing on construction drawings, such as storm sewer profiles. Copy what is written exactly; use null for what "
                "you can't read, never guess. Reply with ONLY one JSON object, nothing else.")
SCALE_ASK = ("These pictures are the bottom strip and the left strip of ONE drawing on a plan sheet{name}. Give: \"scale\": the scale printed under or "
             "over the drawing's title, exactly as written (such as HORIZONTAL/VERTICAL = 20'/2' or 1\" = 30' or NTS); \"stations\": the station "
             "numbers in the row along the bottom of the grid, left to right (such as -0+50, 0+00, 1+00), only that row, not stations in notes. "
             "Reply with ONLY: {{\"scale\": \"...\", \"stations\": [\"...\"]}}")
MAX_AI_LOOKS = 6                                             # drawings on one sheet


def _ai_scales(conn, ctx, s, ps, got: dict) -> dict:
    """The AI reads the small writing again on each drawing with a warning, and this PC measures with it: the AI never says how long
    something is. A sheet where no scale was found is shown whole, once. Raises InvalidInput (AI off), AiFailed (couldn't answer)."""
    from estimator.agents import ai_log, providers, roles
    from estimator.drawing_model import crops
    from estimator.plan_engine import scale_text
    from estimator.takeoff import find_views
    from estimator.takeoff import llm_takeoff as lt
    if not got["views"]:
        try:
            found = find_views.find_views(conn, ctx, s["id"])
        except find_views.FindViewsError as exc:
            raise AiFailed(exc.message) from None
        views = []
        for v in found["views"]:                             # what isn't a scale that drawings use isn't kept as one
            n = scale_text.note_in(str(v.get("scale") or "")) if v["is_drawing"] else None
            v["scale"] = n[0] if n else None
            if n:
                views.append({"title": v["title"], "bbox": v["bbox"], "scale": n[0], "sure": False, "ai": True,
                              "why": "read by the AI on a sheet where this PC found no scale: compare it with the plan"})
        # All it found, for find_views.apply_views: a drawing with no scale gets its box, a page of notes is marked not to scale
        # (2026-12-23, David: finding the views is "part of the calibration run").
        return {**got, "how": "ai", "views": views, "ai_views": found["views"], "drawings": sum(1 for v in found["views"] if v["is_drawing"])}
    unsure = [v for v in got["views"] if not v["sure"]][:MAX_AI_LOOKS]
    if not unsure:
        return got
    cfg = roles.get_role(conn, ctx.company_id, lt.ROLE)
    if cfg["provider"] not in providers.API_PROVIDERS:
        raise InvalidInput("AI measuring is off, so the AI can't look at the sheet. Turn it on in AI-Prowler's "
                           "🏗 Estimator tab → 🤖 AI agents and budget: AI measuring → Suggest.")
    if ctx.agent:
        raise InvalidInput("a person asks the AI to look at the scales; an agent working on its own can't")
    person, w, h = replace(ctx, agent=None), float(s["width"] or 0), float(s["height"] or 0)
    for v in unsure:
        x0, y0, x1, y1 = v["bbox"]
        top = (v.get("marks") or {}).get("top") or y1 - 0.35 * (y1 - y0)
        boxes = [[x0, max(y0, top - 0.4), x1, min(h or y1, y1 + 1.0)], [x0, y0, min(x1, x0 + 2.5), y1]]
        purpose = f"Check the scale of {v['title'] or 'a drawing'} on sheet {s['sheet_no'] or s['page_no']}"
        preps = [crops.prepare(conn, person, s["id"], bbox=[round(c, 3) for c in box], purpose=purpose, provider=cfg["provider"], user_asked=True) for box in boxes]
        try:
            text, _p, _m, log_id = lt._call(conn, person, cfg, {"id": None, "estimate_id": ps["estimate_id"]}, SCALE_SYSTEM,
                                            SCALE_ASK.format(name=f" ({v['title']})" if v["title"] else ""), [lt._image_payload(Path(p["file_path"])) for p in preps],
                                            purpose=purpose, images_refs=[lt._image_ref(p) for p in preps], step="find", flow="auto_calibrate")
            obj = lt._parse_json_object(text)
        except lt.LlmTakeoffError as exc:
            raise AiFailed(str(exc)) from None
        ai_log.set_parsed(conn, ctx.company_id, log_id, obj)
        v.update(scale_text.second_look(v, obj.get("scale"), obj.get("stations")))
    return {**got, "how": "ai"}


def use_scales(conn, ctx: RequestContext, sheet_id: int, views: list, confirm: bool = False, replace_whole: bool = False) -> dict:
    """Give the sheet the scales a person ticked: one for the whole sheet, or a view of its own for each drawing. Asks first.
    replace_whole: a scale set for the whole sheet before is taken off (2026-12-23, David's sheet 86); boxes with their own scale never are."""
    from estimator.drawing_model import geometry, store
    from estimator.takeoff import find_views
    s = store._load_sheet(conn, ctx, int(sheet_id))
    if not isinstance(views, list) or not views or not all(isinstance(v, dict) and v.get("scale") for v in views):
        raise InvalidInput("views must be the list read_scales gave, each with its scale")
    for v in views:
        geometry.parse_scales(v["scale"])                    # said now, before anything changes
    have = [dict(r) for r in conn.execute("SELECT * FROM viewports WHERE sheet_id = ? ORDER BY id", (s["id"],))]
    whole = replace_whole and not any(v["drawn_by"] for v in have)
    if not whole and any(v["scale_ratio"] or v["is_nts"] or v["drawn_by"] for v in have):
        raise InvalidInput("this sheet has a scale already; change it on the sheet's own page", sheet_id=s["id"])
    if len(views) == 1 and len(have) == 1:
        out = store.set_scale(conn, ctx, have[0]["id"], scale_note=views[0]["scale"], confirm=confirm)
        return {"ok": True, "sheet_id": s["id"], "set": 1, "measured": out["measured"]}
    if whole and confirm:                                    # so the rest of the sheet, outside the new boxes, is marked not to scale
        conn.execute("UPDATE viewports SET scale_ratio = NULL, scale_ratio_v = NULL, scale_note = NULL, is_nts = 0, scale_method = 'none', scale_set_by = NULL,"
                     " scale_set_at = NULL WHERE sheet_id = ? AND company_id = ? AND drawn_by IS NULL", (s["id"], ctx.company_id))
        conn.commit()
    out = find_views.apply_views(conn, ctx, s["id"], [{"title": v.get("title") or f"View {i}", "kind": "plan", "bbox": v.get("bbox"), "scale": v["scale"]}
                                                      for i, v in enumerate(views, 1)], confirm=confirm)
    return {"ok": True, "sheet_id": s["id"], "set": len([r for r in out["added"] if r.get("scale")]), "say": out["say"]}


class AiFailed(EstimatorError):
    """The AI couldn't run or answer. The message is safe to show."""
    code = "ai_failed"
