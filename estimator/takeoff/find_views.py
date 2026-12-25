"""🤖 Find the views (2026-12-10, David).

A sheet often holds several drawings at different scales - a floor plan at 1/4", wall sections and details at 3/4" -
and on a scan the plan engine can't read the titles and scale notes, so it makes one view for the
whole sheet. Here the vision AI looks at the sheet and lists each drawing: its box, its title and the scale printed
under it; notes, schedules, legends and the title block are told apart from drawings.

Two steps, like everything that changes the plans:
1. find_views(sheet_id) - one AI call; nothing changes. Returns the proposed views.
2. apply_views(sheet_id, views, confirm) - asks first, then adds each drawing as its own view (store.add_viewport),
   and gives it a scale:
   the printed scale (1/4" = 1'-0") is set as written - plans are PDF or CAD drawings, true to their paper size
   (photos of plans, which needed calibrating view by view, were removed 2026-12-12).
   A sheet with no drawings (general notes, a schedule) gets its views marked not-to-scale (NTS), so the Director stops
   asking for a scale there. The engine's whole-sheet view is marked NTS too once every drawing on the sheet has its
   own view (what is left in it is text and title block), unless a person already gave it a scale.
"""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import ConfirmationRequired, EstimatorError, InvalidInput

ROLE = "llm_takeoff"                       # the AI role and budget (the same as AI measuring and the auto calibrator)
DRAWING_KINDS = ("plan", "elevation", "section", "detail")
OTHER_KINDS = ("notes", "schedule", "legend", "title_block")
KINDS = DRAWING_KINDS + OTHER_KINDS
MAX_VIEWS = 16
MIN_SIDE_IN = 0.5                          # a box smaller than this (sheet inches) isn't a drawing

SYSTEM = ("You are looking at one sheet of construction drawings to find the separate drawings on it. "
          "Reply with ONLY one JSON object, nothing else.")


class FindViewsError(EstimatorError):
    """The AI couldn't run or answer. The message is safe to show."""
    code = "ai_failed"


def _user_prompt(iw: int, ih: int) -> str:
    return (f"This image is {iw} x {ih} pixels: one sheet of building plans (it may be a scan, slightly tilted). "
            "List every separate drawing and every block of text on it, up to " + str(MAX_VIEWS) + ". For each give: "
            "\"title\" - the drawing's title as written (e.g. FLOOR PLAN, TYPICAL WALL SECTION, FRONT ELEVATION, "
            "FOOTING DETAIL); \"kind\" - one of plan, elevation, section, detail, schedule, notes, legend, title_block; "
            "\"box\" - [x0, y0, x1, y1] in pixels around the whole drawing with its dimensions but not its neighbours; "
            "\"scale\" - the scale printed with that drawing exactly as written (e.g. 1/4\" = 1'-0\", 3/4\"=1'-0\", NTS), "
            "or null when none is printed. Boxes of different drawings must not overlap much. Reply with ONLY: "
            "{\"views\": [{\"title\": \"FLOOR PLAN\", \"kind\": \"plan\", \"box\": [x0, y0, x1, y1], "
            "\"scale\": \"1/4\\\" = 1'-0\\\"\"}], \"notes\": \"one line\"}. Never guess a scale that isn't printed.")


def _sheet_and_plan_set(conn, ctx, sheet_id: int):
    from estimator.drawing_model import store
    sheet = store._load_sheet(conn, ctx, sheet_id)
    ps = store.load_plan_set(conn, ctx, sheet["plan_set_id"])
    return sheet, ps


def _clean(obj: dict, kx: float, ky: float, sw: float, sh: float) -> list[dict]:
    from estimator.drawing_model import geometry as geo
    out = []
    for v in (obj.get("views") or [])[:MAX_VIEWS]:
        if not isinstance(v, dict):
            continue
        kind = str(v.get("kind") or "").strip().lower().replace(" ", "_")
        if kind not in KINDS:
            kind = "detail" if kind else "notes"
        box = v.get("box")
        try:
            x0, y0, x1, y1 = [float(n) for n in box]
        except (TypeError, ValueError):
            continue
        b = [max(0.0, min(x0, x1) / kx), max(0.0, min(y0, y1) / ky), min(sw, max(x0, x1) / kx), min(sh, max(y0, y1) / ky)]
        if b[2] - b[0] < MIN_SIDE_IN or b[3] - b[1] < MIN_SIDE_IN:
            continue
        scale = v.get("scale")
        scale = str(scale).strip()[:60] if scale not in (None, "") else None
        nts = False
        if scale:
            try:
                _ratio, _up, nts = geo.parse_scales(scale)
            except Exception:  # noqa: BLE001 - a scale the parser can't read stays a note for the person
                pass
        out.append({"title": (str(v.get("title") or "").strip()[:80] or kind.replace("_", " ").title()),
                    "kind": kind, "bbox": [round(n, 3) for n in b], "scale": scale, "scale_nts": bool(nts),
                    "is_drawing": kind in DRAWING_KINDS})
    return out


def find_views(conn, ctx: RequestContext, sheet_id: int, *, run: dict | None = None) -> dict:
    """Show the sheet to the vision AI and get back the drawings on it (proposed views). Changes nothing."""
    from estimator.agents import ai_log, providers, roles
    from estimator.drawing_model import crops, store
    from estimator.takeoff import llm_takeoff as lt
    store._role(ctx, store.EDIT_ROLES, "find views on plans")
    sheet, ps = _sheet_and_plan_set(conn, ctx, sheet_id)
    name = sheet["sheet_no"] or f"page {sheet['page_no']}"
    if sheet["units"] != "paper_in":
        return {"ok": True, "status": "not_needed", "sheet_id": sheet["id"], "views": [],
                "say": f"Sheet {name} is a CAD drawing in real {sheet['units']}; its views need no scales."}
    if not sheet["image_path"]:
        raise InvalidInput(f"sheet {name} has no picture yet: read the plans first", sheet_id=sheet["id"])
    cfg = roles.get_role(conn, ctx.company_id, ROLE)
    if cfg["provider"] not in providers.API_PROVIDERS:
        raise InvalidInput("AI measuring is off, so the AI can't look at the sheet. Turn it on in AI-Prowler's "
                           "🏗 Estimator tab → 🤖 AI agents and budget: AI measuring → Suggest.")
    if ctx.agent and run is None:
        raise InvalidInput("an agent working on its own can't show the sheet to the AI; a person starts Find the views")
    person = replace(ctx, agent=None)
    sw, sh = float(sheet["width"]), float(sheet["height"])
    purpose = f"Find the views: the separate drawings on sheet {name} and their printed scales"
    try:
        prep = crops.prepare(conn, person, sheet["id"], purpose=purpose, provider=cfg["provider"], whole_sheet=True,
                             user_asked=True)
    except EstimatorError as exc:
        raise FindViewsError(exc.message) from None
    iw, ih = prep["width_px"], prep["height_px"]
    run_like = {"id": (run or {}).get("id"), "estimate_id": ps["estimate_id"]}
    try:
        text, _prov, _model, log_id = lt._call(conn, person, cfg, run_like, SYSTEM, _user_prompt(iw, ih),
                                               [lt._image_payload(Path(prep["file_path"]))], purpose=purpose,
                                               images_refs=[lt._image_ref(prep)], step="find", flow="auto_calibrate")
        obj = lt._parse_json_object(text)
    except lt.LlmTakeoffError as exc:
        raise FindViewsError(str(exc)) from None
    ai_log.set_parsed(conn, ctx.company_id, log_id, obj)
    views = _clean(obj, iw / sw, ih / sh, sw, sh)
    drawings = [v for v in views if v["is_drawing"]]
    if drawings:
        say = (f"The AI found {len(drawings)} drawing(s) on sheet {name}: "
               + "; ".join(v["title"] + (f" ({v['scale']})" if v["scale"] else "") for v in drawings) + ". "
               + "Each gets the scale printed with it."
               + " Check the boxes, then add them.")
    else:
        say = (f"The AI found no drawings to measure on sheet {name} (only "
               + (", ".join(sorted({v["kind"].replace("_", " ") for v in views})) or "text") + "). "
               "Adding marks the sheet not to scale (NTS), so it isn't asked for a scale.")
    return {"ok": True, "status": "proposed", "sheet_id": sheet["id"], "sheet_no": sheet["sheet_no"],
            "views": views, "drawings": len(drawings), "notes": str(obj.get("notes") or "")[:300],
            "ai_log_id": log_id, "say": say}


def apply_views(conn, ctx: RequestContext, sheet_id: int, views: list, *, confirm: bool = False,
                run: dict | None = None) -> dict:
    """Add the drawings found (or chosen by the person) as views and give each a scale. Asks first."""
    from estimator.drawing_model import geometry as geo
    from estimator.drawing_model import store
    store._role(ctx, store.EDIT_ROLES, "add views to plans")
    sheet, ps = _sheet_and_plan_set(conn, ctx, sheet_id)
    name = sheet["sheet_no"] or f"page {sheet['page_no']}"
    if not isinstance(views, list):
        raise InvalidInput("views must be the list find_views gave (each with title, kind, bbox, scale)")
    drawings = []
    for i, v in enumerate(views[:MAX_VIEWS]):
        if not isinstance(v, dict):
            raise InvalidInput(f"views[{i}] must be an object")
        kind = str(v.get("kind") or "detail").lower()
        if kind not in DRAWING_KINDS:
            continue
        bbox = v.get("bbox")
        if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
            raise InvalidInput(f"views[{i}].bbox must be [x0, y0, x1, y1] in sheet inches")
        drawings.append({"title": str(v.get("title") or f"View {i + 1}").strip()[:80], "bbox": list(bbox),
                         "scale": (str(v["scale"]).strip()[:60] if v.get("scale") else None)})
    engine_views = [dict(r) for r in conn.execute("SELECT * FROM viewports WHERE sheet_id = ? AND drawn_by IS NULL",
                                                  (sheet["id"],))]
    if drawings:
        how = "given the scale printed with it"
        question = (f"Add {len(drawings)} view(s) on sheet {name} - " + "; ".join(
            d["title"] + (f" ({d['scale']})" if d["scale"] else "") for d in drawings) + f" - each {how}? "
            "The rest of the sheet (text, title block) is marked not to scale unless it already has a scale.")
    else:
        question = (f"Sheet {name} has no drawings to measure (notes, schedules). Mark it not to scale (NTS) so it "
                    "isn't asked for a scale?")
    if not confirm:
        raise ConfirmationRequired(question + " Call again with confirm=true.", sheet_id=sheet["id"],
                                   views=len(drawings))
    added, results = [], []
    for d in drawings:
        out = store.add_viewport(conn, ctx, sheet["id"], d["bbox"], label=d["title"], confirm=True)
        vp = out["viewport"]
        added.append(vp["id"])
        row = {"viewport_id": vp["id"], "title": d["title"], "printed_scale": d["scale"], "objects": out["objects"]}
        nts = False
        if d["scale"]:
            try:
                _r, _up, nts = geo.parse_scales(d["scale"])
            except Exception:  # noqa: BLE001
                nts = None
        if nts:
            store.set_scale(conn, ctx, vp["id"], scale_note="NTS", confirm=True)
            row["scale"] = "NTS"
        elif d["scale"]:
            try:
                store.set_scale(conn, ctx, vp["id"], scale_note=d["scale"], confirm=True)
                row["scale"] = d["scale"]
            except EstimatorError as exc:
                row["scale"], row["why"] = None, f"the printed scale {d['scale']!r} couldn't be used: {exc.message}"
        else:
            row["scale"], row["why"] = None, "no scale is printed with it"
        results.append(row)
    marked = []
    for v in engine_views:                                   # the rest of the sheet: text, title block
        if v["scale_ratio"] or v["is_nts"] or v.get("scale_set_by"):
            continue
        store.set_scale(conn, ctx, v["id"], scale_note="NTS", confirm=True)
        marked.append(v["id"])
    need = [r for r in results if not r.get("scale")]
    say = (f"Added {len(results)} view(s) on sheet {name}." if results else f"Sheet {name} marked not to scale.")
    if need:
        say += " Calibrate by hand: " + "; ".join(r["title"] + f" ({r.get('why')})" for r in need) + "."
    return {"ok": True, "sheet_id": sheet["id"], "added": results, "marked_nts": marked, "need_scale": len(need), "say": say}


def _area(b) -> float:
    return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1]) if b else 0.0


def _box(bbox_json):
    try:
        b = json.loads(bbox_json) if isinstance(bbox_json, str) else bbox_json
        return [float(x) for x in b] if b and len(b) == 4 else None
    except (TypeError, ValueError):
        return None


def _overlap_share(inner, outer) -> float:
    """How much of the inner box lies inside the outer one, 0..1."""
    if inner is None or outer is None:
        return 0.0
    w = min(inner[2], outer[2]) - max(inner[0], outer[0])
    h = min(inner[3], outer[3]) - max(inner[1], outer[1])
    a = _area(inner)
    return (max(0.0, w) * max(0.0, h) / a) if a else 0.0
