"""The shared drawing model (spec: Blueprint processing, stage 8, and Data model).

A plan set is processed once; every trade reads the same sheets, viewports, drawing objects, schedules and legends.

Who writes what:
- The Estimator (this file) stores uploads, checks and saves the plan engine's results, measures every object in real
  units with the scale of the viewport it sits in, links schedule rows to the tags on the plans, and answers queries.
- The plan engine (Coder 2 track) reads the file and returns plain results; see estimator/drawing_model/engine.py for
  the exact format. It never touches the database, so it can be built and tested on its own.

Rules from the spec:
- Scale lives on the viewport, because one sheet often mixes scales. An object is measured with its own viewport's
  scale; NTS viewports and unscaled paper geometry are never measured (real_units stays empty, with the reason).
- A person can set a viewport's scale or calibrate it from two points; every object in that viewport is re-measured.
- Schedule rows link to plan tags by mark (door tag "D3" finds row D3). A corrected row is marked reviewed.
- Re-processing replaces the drawing model of that plan set; corrections to its schedules are lost, so it asks first.
"""
from __future__ import annotations

import json
import math
import shutil
from datetime import datetime, timezone
from decimal import Decimal

from estimator.context import RequestContext
from estimator.drawing_model import geometry as geo
from estimator.drawing_model import uploads
from estimator.errors import ConfirmationRequired, InvalidInput, NotFound, PermissionDenied
from estimator.estimating import service

UPLOAD_ROLES = ("owner", "manager", "staff")
EDIT_ROLES = service.EDIT_ROLES                      # owner, manager, staff: scales, schedule fixes, processing
DISCIPLINES = ("architectural", "structural", "plumbing", "electrical", "mechanical", "landscape", "roof", "site",
               "civil", "fire", "general", "other")
KINDS = ("line", "polyline", "polygon", "room", "wall", "opening", "symbol", "text", "dimension")
SOURCES = ("cad", "vector", "raster", "ai", "manual")
SCALE_METHODS = ("note", "bar", "dimension", "calibration", "cad", "ai", "manual", "none")
SCHEDULE_TYPES = ("door", "window", "finish", "plumbing", "lighting", "panel", "equipment", "wall-type", "plant",
                  "other")                         # plant: Coder 2 Sprint 15 (trees and shrubs for landscaping)
MAX_SHEETS = 2000
MAX_OBJECTS = 200000
MAX_TEXT = 300
MAX_FIELDS = 60
OBJECT_LIMIT = 1000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _role(ctx: RequestContext, roles, what: str) -> None:
    if ctx.role not in roles:
        raise PermissionDenied(f"only {', '.join(roles)} can {what}", role=ctx.role)


def _confirm(confirm: bool, message: str, **details) -> None:
    if not confirm:
        raise ConfirmationRequired(message + " Call again with confirm=true.", **details)


# ---------------------------------------------------------------- loading with company checks

def load_plan_set(conn, ctx: RequestContext, plan_set_id: int) -> dict:
    row = conn.execute("SELECT * FROM plan_sets WHERE id = ? AND company_id = ?",
                       (int(plan_set_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"plan set {plan_set_id} not found", plan_set_id=plan_set_id)
    return dict(row)


def _load_sheet(conn, ctx, sheet_id: int) -> dict:
    row = conn.execute("SELECT * FROM sheets WHERE id = ? AND company_id = ?", (int(sheet_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"sheet {sheet_id} not found", sheet_id=sheet_id)
    return dict(row)


def _load_viewport(conn, ctx, viewport_id: int) -> dict:
    row = conn.execute("SELECT * FROM viewports WHERE id = ? AND company_id = ?",
                       (int(viewport_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"viewport {viewport_id} not found", viewport_id=viewport_id)
    return dict(row)


# ---------------------------------------------------------------- upload

def upload(conn, ctx: RequestContext, estimate_id: int, file_path: str, supersedes_plan_set_id: int | None = None,
           confirm: bool = False, design_firm: str | None = None, keep_old: bool = False) -> dict:
    """Attach a plan file (PDF, image, DXF, DWG) to an estimate after checking it. Asks first.
    design_firm: the architect or engineer who drew it (a revision keeps the firm of the set it replaces).

    A revised set (supersedes_plan_set_id) REPLACES the old one (2026-11-21, David: keeping Rev 1 and Rev 2 side by
    side "is too complex and problematic for most users and confusing"): once the new file is attached, the old plan
    set is removed with everything that came from it - its sheets and every measurement on them, approved or not
    (plan_delete.delete_plan_set). The person then measures the new plans from scratch (AI Auto Measure/Count, ⚡ Run wiring),
    approves, and prices with 🔄 Update from the plans. The priced estimate itself is untouched until then. The question
    says exactly what goes, and replacing needs a role that may remove plans.
    keep_old=True keeps the old set beside the new one (the older Rev A / Rev B compare report, drawing_model.revisions,
    needs both); the app's screens and the plan_upload tool never pass it."""
    _role(ctx, UPLOAD_ROLES, "upload plans")
    firm = _clean_firm(design_firm) if design_firm else None
    est = service._load_row(conn, ctx, int(estimate_id))
    checked = uploads.check_file(file_path)
    dup = conn.execute("SELECT id FROM plan_sets WHERE company_id = ? AND estimate_id = ? AND sha256 = ?",
                       (ctx.company_id, est["id"], checked["sha256"])).fetchone()
    if dup:
        raise InvalidInput(f"{checked['name']} is already on this estimate as plan set #{plan_set_number(conn, ctx.company_id, est['id'], dup['id'])}",
                           plan_set_id=dup["id"])
    revision, prev, gone = 1, None, None
    if supersedes_plan_set_id:
        if not keep_old:
            _role(ctx, EDIT_ROLES, "replace plans with a new revision (it removes the old plans and their measurements)")
        prev = load_plan_set(conn, ctx, int(supersedes_plan_set_id))
        if prev["estimate_id"] != est["id"]:
            raise InvalidInput("a revised plan set must replace one on the same estimate")
        revision = prev["revision"] + 1
        if not keep_old:
            from estimator.takeoff import plan_delete
            gone = plan_delete.plan_set_counts(conn, ctx, prev)
    firm_source = "typed" if firm else None
    if firm:
        firm = _known_spelling(conn, ctx, firm)
    elif prev and prev.get("design_firm"):
        firm, firm_source = prev["design_firm"], f"plan set {plan_set_label(conn, prev)}"
    summary = {"file": checked["name"], "file_type": checked["file_type"],
               "size_mb": round(checked["size"] / (1024 * 1024), 2), "revision": revision,
               "warnings": checked["warnings"]}
    if firm:
        summary["design_firm"] = firm
    question = (f"Attach {checked['name']} ({checked['file_type'].upper()}, {summary['size_mb']} MB) to "
                f"estimate {est['id']}" + (f" as revision {revision}, replacing plan set {plan_set_label(conn, prev)}"
                                           f" ({prev['original_name']})" if prev else "") + "?")
    if gone is not None:
        n, ok = gone["measurements"], gone["measurements_approved"]
        what = ", ".join(b for b in (
            f"{gone['sheets']} sheet{'s' if gone['sheets'] != 1 else ''}" if gone["sheets"] else "",
            (f"{n} measurement{'s' if n != 1 else ''}" + (f" ({ok} approved)" if ok else "")) if n else "") if b)
        question += (" The old plans are removed" + (f" with {what}" if what else "") + ", and this can't be undone."
                     " Then measure the new plans from scratch (AI Auto Measure/Count, ⚡ Run wiring), approve the counts, and"
                     " click 🔄 Update from the plans on the estimate. The estimate's prices stay as they are until then.")
        summary["replaces"] = {"plan_set_id": prev["id"], "file": prev["original_name"], "sheets": gone["sheets"],
                               "measurements": n, "measurements_approved": ok}
    _confirm(confirm, question, **summary)
    folder = uploads.plans_folder(est["id"])
    with service.transaction(conn):
        cur = conn.execute(
            "INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size, sha256,"
            " revision, supersedes_plan_set_id, validation_json, uploaded_by, created_at)"
            " VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ctx.company_id, est["id"], checked["name"], checked["file_type"], checked["size"], checked["sha256"],
             revision, prev["id"] if prev else None, json.dumps({"warnings": checked["warnings"]}), ctx.actor,
             _now()))
        plan_set_id = cur.lastrowid
        dest = folder / uploads.stored_name(plan_set_id, checked["name"])
        try:
            shutil.copy2(checked["path"], dest)
        except OSError as exc:
            raise InvalidInput(f"the file couldn't be copied into the Estimator's folder: {exc}") from None
        conn.execute("UPDATE plan_sets SET file_path = ?, design_firm = ?, design_firm_source = ? WHERE id = ?",
                     (str(dest), firm, firm_source, plan_set_id))
        service._log(conn, ctx, est["id"], "plan_uploaded",
                     {"plan_set_id": plan_set_id, "file": checked["name"], "revision": revision,
                      "design_firm": firm})
    removed = None
    if gone is not None:                           # the new file is safely in: now the old plans go, measurements and all
        from estimator.takeoff import plan_delete
        removed = plan_delete.delete_plan_set(conn, ctx, prev["id"], confirm=True)
        if prev["file_type"] == "dxf":                # the wiring run's routes were on the old drawing
            from estimator.takeoff import wiring_run
            wiring_run.clear(est["id"])
    out = {"ok": True, "plan_set_id": plan_set_id, "estimate_id": est["id"],
           "number": plan_set_number(conn, ctx.company_id, est["id"], plan_set_id),   # the project's #, as shown
           "status": "uploaded", **summary,
           "next": "plan_process to read the sheets (needs the plan engine), then plan_get_sheets"}
    if removed:
        out["replaced"] = removed["summary"]
        out["next"] += ("; then measure them again (AI Auto Measure/Count, wiring run), approve, and price the estimate with the "
                        "approved measurements (Update from the plans)")
    if ctx.mode == "server":                       # heavy work: queued for a processing PC (spec: compute limits)
        from estimator.drawing_model import server_jobs
        q = server_jobs.enqueue(conn, ctx, load_plan_set(conn, ctx, plan_set_id), "uploaded in Server mode")
        out.update(queued_for=q["queued_for"], pcs_online=q["pcs_online"],
                   next=f"it's queued for plan processing on {q['queued_for']}'s PC; plan_status shows progress")
    return out


# ---------------------------------------------------------------- design firm

FIRM_MAX = 120


def _clean_firm(name) -> str:
    firm = " ".join(str(name or "").split())
    if not firm:
        raise InvalidInput("give the design firm's name", field="design_firm")
    if len(firm) > FIRM_MAX:
        raise InvalidInput(f"a firm name is at most {FIRM_MAX} characters", field="design_firm")
    return firm


def _known_spelling(conn, ctx: RequestContext, firm: str) -> str:
    """The same firm typed differently ("smith & co" / "Smith & Co") is kept as one firm: the first spelling wins."""
    row = conn.execute("SELECT design_firm FROM plan_sets WHERE company_id = ? AND design_firm IS NOT NULL AND"
                       " lower(design_firm) = lower(?) ORDER BY id LIMIT 1", (ctx.company_id, firm)).fetchone()
    return row["design_firm"] if row else firm


def design_firms(conn, ctx: RequestContext) -> dict:
    """Every design firm on the company's plan sets, with how many sets and estimates each has."""
    rows = [dict(r) for r in conn.execute(
        "SELECT design_firm AS name, COUNT(*) AS plan_sets, COUNT(DISTINCT estimate_id) AS estimates,"
        " MAX(created_at) AS last_seen FROM plan_sets WHERE company_id = ? AND design_firm IS NOT NULL"
        " GROUP BY design_firm ORDER BY lower(design_firm)", (ctx.company_id,))]
    unset = conn.execute("SELECT COUNT(*) FROM plan_sets WHERE company_id = ? AND design_firm IS NULL",
                         (ctx.company_id,)).fetchone()[0]
    return {"ok": True, "firms": rows, "count": len(rows), "plan_sets_without_firm": unset}


def set_design_firm(conn, ctx: RequestContext, plan_set_id: int, design_firm: str | None, *,
                    source: str = "typed", confirm: bool = False) -> dict:
    """Record (or clear, with an empty name) the architect or engineer who drew a plan set. Symbol learning keeps a
    profile per firm, so the next set from the same firm starts from what was learned. Asks first."""
    _role(ctx, EDIT_ROLES, "set a plan set's design firm")
    ps = load_plan_set(conn, ctx, plan_set_id)
    firm = _known_spelling(conn, ctx, _clean_firm(design_firm)) if design_firm not in (None, "") else None
    if firm == ps.get("design_firm"):
        return {"ok": True, "plan_set_id": ps["id"], "design_firm": firm, "changed": False}
    others = conn.execute("SELECT COUNT(*) FROM plan_sets WHERE company_id = ? AND design_firm = ? AND id != ?",
                          (ctx.company_id, firm, ps["id"])).fetchone()[0] if firm else 0
    what = (f"Record {firm} as the design firm of plan set {plan_set_label(conn, ps)} ({ps['original_name']})"
            if firm else f"Clear the design firm of plan set {plan_set_label(conn, ps)} (was {ps.get('design_firm')})")
    if firm and ps.get("design_firm"):
        what += f", replacing {ps['design_firm']}"
    _confirm(confirm, what + "?", design_firm=firm, previous=ps.get("design_firm"), same_firm_plan_sets=others)
    with service.transaction(conn):
        conn.execute("UPDATE plan_sets SET design_firm = ?, design_firm_source = ? WHERE id = ?",
                     (firm, source if firm else None, ps["id"]))
        service._log(conn, ctx, ps["estimate_id"], "plan_design_firm_set",
                     {"plan_set_id": ps["id"], "design_firm": firm}, before={"design_firm": ps.get("design_firm")})
    return {"ok": True, "plan_set_id": ps["id"], "design_firm": firm, "previous": ps.get("design_firm"),
            "changed": True, "same_firm_plan_sets": others}


def list_plan_sets(conn, ctx: RequestContext, estimate_id: int) -> dict:
    service._load_row(conn, ctx, int(estimate_id))
    rows = [_plan_set_out(conn, dict(r)) for r in conn.execute(
        "SELECT * FROM plan_sets WHERE company_id = ? AND estimate_id = ? ORDER BY id", (ctx.company_id,
                                                                                      int(estimate_id)))]
    return {"ok": True, "estimate_id": int(estimate_id), "count": len(rows), "plan_sets": rows}


def plan_set_number(conn, company_id: str, estimate_id: int, plan_set_id: int) -> int:
    """A plan set's number within its project (1-based, by upload order): the number the
    project page shows in its "#" column — not the plan set's global id, which counts
    every plan set on every project. Computed at read time, so deleting a set renumbers
    the survivors (delete #1, the old #2 becomes #1)."""
    n = conn.execute(
        "SELECT COUNT(*) FROM plan_sets WHERE company_id = ? AND estimate_id = ? AND id < ?",
        (company_id, int(estimate_id), int(plan_set_id))).fetchone()[0]
    return int(n) + 1


def plan_set_label(conn, ps: dict) -> str:
    """How messages name a plan set: "#1", its number within its project (as the project page's "#" column shows it),
    never the global id (2026-11-20, David: "all numbering of plans should be based on the project")."""
    return f"#{plan_set_number(conn, ps['company_id'], ps['estimate_id'], ps['id'])}"


def display_sheet_title(title, plan_set_id: int, number: int, file_type: str) -> str | None:
    """The title a sheet shows. For the file types whose title comes from the stored
    filename (DXF/DWG/images), the stored title starts with the plan set's global id
    ("4 house wiring..." — uploads.stored_name() names the file "{id}_{stem}" and the
    reader turns the stem into the title). That exact prefix is swapped for the plan
    set's number within its project, so the picker and the sheets tables agree with the
    project page. Title-block titles (PDF, and OCR'd images) never carry the prefix and
    are untouched — a title like "11 TO RAFTER CONNECTION DETAIL" keeps its own number."""
    if not title or (file_type or "").lower() not in ("dxf", "dwg", "image"):
        return title
    prefix = f"{int(plan_set_id)} "
    if not title.startswith(prefix):
        return title
    rest = title[len(prefix):]
    return f"{int(number)} {rest}" if rest else title


def _plan_set_out(conn, ps: dict) -> dict:
    from estimator.drawing_model.engine import reading_state
    counts = conn.execute(
        "SELECT COUNT(DISTINCT s.id) AS sheets, COUNT(DISTINCT v.id) AS viewports FROM sheets s"
        " LEFT JOIN viewports v ON v.sheet_id = s.id WHERE s.plan_set_id = ?", (ps["id"],)).fetchone()
    objects = conn.execute("SELECT COUNT(*) FROM drawing_objects o JOIN sheets s ON s.id = o.sheet_id"
                           " WHERE s.plan_set_id = ?", (ps["id"],)).fetchone()[0]
    return {"id": ps["id"], "number": plan_set_number(conn, ps["company_id"], ps["estimate_id"], ps["id"]), "estimate_id": ps["estimate_id"], "file": ps["original_name"], "file_type": ps["file_type"],
            "revision": ps["revision"], "supersedes_plan_set_id": ps["supersedes_plan_set_id"],
            "status": ps["status"], "reading": reading_state(ps), "error": ps["error"], "engine": ps["engine"], "page_count": ps["page_count"],
            "sheets": counts["sheets"], "viewports": counts["viewports"], "objects": objects,
            "warnings": json.loads(ps["validation_json"] or "{}").get("warnings", []),
            "uploaded_by": ps["uploaded_by"], "created_at": ps["created_at"], "processed_at": ps["processed_at"],
            # 2026-12-11 (David): the sheets' numbers and titles, so a list of plan sets shows what is in each
            # (a photo's file name says nothing); the first 6 only.
            "sheet_names": [{"sheet_no": r["sheet_no"], "title": r["title"], "discipline": r["discipline"]}
                            for r in conn.execute("SELECT sheet_no, title, discipline FROM sheets WHERE plan_set_id = ?"
                                                  " ORDER BY page_no LIMIT 6", (ps["id"],))]}


def status(conn, ctx: RequestContext, plan_set_id: int) -> dict:
    ps = load_plan_set(conn, ctx, plan_set_id)
    out = _plan_set_out(conn, ps)
    unscaled = [s["id"] for s in sheets(conn, ctx, ps["id"])["sheets"] if s["needs_scale"]]
    say = {"uploaded": "Uploaded, not read yet. Start it with plan_process.",
           "processing": "The plan engine is reading the sheets.",
           "processed": f"Read: {out['sheets']} sheet(s), {out['objects']} object(s).",
           "failed": f"Reading failed: {ps['error']}"}[ps["status"]]
    if out["reading"] == "waiting":
        say = "Waiting its turn: plans are read one at a time."
    elif out["reading"] == "stopped":
        from estimator.drawing_model.engine import STOPPED_SAY
        say = STOPPED_SAY
    if ps["status"] == "processed" and unscaled:
        say += f" {len(unscaled)} sheet(s) need a scale before measuring (plan_set_scale)."
    from estimator.drawing_model import server_jobs
    queue = server_jobs.describe(conn, ctx, ps)
    if queue and ps["status"] != "processed":
        say = queue["say"]
    elif queue:
        say += " " + queue["say"]
    return {"ok": True, **out, "sheets_needing_scale": unscaled, "queue": queue, "say": say}


# ---------------------------------------------------------------- the plan engine's results

def _text(value, field: str, required: bool = False) -> str | None:
    if value is None or value == "":
        if required:
            raise InvalidInput(f"{field} is required", field=field)
        return None
    if not isinstance(value, (str, int, float)):
        raise InvalidInput(f"{field} must be text", field=field)
    text = str(value).strip()
    if len(text) > MAX_TEXT:
        raise InvalidInput(f"{field} is longer than {MAX_TEXT} characters", field=field)
    return text or None


def _confidence(value, field: str) -> str | None:
    if value is None or value == "":
        return None
    d = geo.dec(value, field)
    if d < 0 or d > 1:
        raise InvalidInput(f"{field} must be between 0 and 1", field=field)
    return str(d)


def _bbox(value, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) != 4:
        raise InvalidInput(f"{field} must be [x0, y0, x1, y1]", field=field)
    nums = [geo.dec(v, field) for v in value]
    return json.dumps([int(n) if n == n.to_integral_value() else float(n) for n in nums])


def _check_results(results) -> list[dict]:
    """Validate everything before anything is written, so a bad result never leaves half a drawing model."""
    if not isinstance(results, dict) or not isinstance(results.get("sheets"), list):
        raise InvalidInput("plan engine results must be an object with a 'sheets' list")
    sheets_in = results["sheets"]
    if len(sheets_in) > MAX_SHEETS:
        raise InvalidInput(f"a plan set can have at most {MAX_SHEETS} sheets")
    total_objects, pages, out = 0, set(), []
    for si, s in enumerate(sheets_in):
        where = f"sheets[{si}]"
        if not isinstance(s, dict):
            raise InvalidInput(f"{where} must be an object")
        page = s.get("page_no")
        if not isinstance(page, int) or isinstance(page, bool) or page < 1:
            raise InvalidInput(f"{where}.page_no must be a whole number from 1", field=f"{where}.page_no")
        if page in pages:
            raise InvalidInput(f"page {page} appears twice", field=f"{where}.page_no")
        pages.add(page)
        discipline = (s.get("discipline") or "other").strip().lower()
        if discipline not in DISCIPLINES:
            raise InvalidInput(f"{where}.discipline must be one of {', '.join(DISCIPLINES)}", field=f"{where}.discipline")
        units = (s.get("units") or "paper_in").strip().lower()
        if units not in geo.SHEET_UNITS:
            raise InvalidInput(f"{where}.units must be one of {', '.join(geo.SHEET_UNITS)}", field=f"{where}.units")
        sheet = {"page_no": page, "sheet_no": _text(s.get("sheet_no"), f"{where}.sheet_no"),
                 "title": _text(s.get("title"), f"{where}.title"), "discipline": discipline,
                 "revision": _text(s.get("revision"), f"{where}.revision"),
                 "revision_date": _text(s.get("revision_date"), f"{where}.revision_date"), "units": units,
                 "width": str(geo.dec(s["width"], f"{where}.width")) if s.get("width") is not None else None,
                 "height": str(geo.dec(s["height"], f"{where}.height")) if s.get("height") is not None else None,
                 "image_path": _text(s.get("image_path"), f"{where}.image_path"),
                 "confidence": _confidence(s.get("confidence"), f"{where}.confidence"),
                 "viewports": [], "objects": [], "schedules": [], "legends": []}
        keys = set()
        for vi, v in enumerate(s.get("viewports") or []):
            vw = f"{where}.viewports[{vi}]"
            if not isinstance(v, dict):
                raise InvalidInput(f"{vw} must be an object")
            key = _text(v.get("key"), f"{vw}.key", required=True)
            if key in keys:
                raise InvalidInput(f"viewport key '{key}' appears twice on page {page}", field=f"{vw}.key")
            keys.add(key)
            ratio, up, is_nts, note = None, None, bool(v.get("is_nts")), _text(v.get("scale_note"), f"{vw}.scale_note")
            if note:
                ratio, up, nts_from_note = geo.parse_scales(note)
                is_nts = is_nts or nts_from_note
            if v.get("scale_ratio") not in (None, ""):
                ratio = geo.dec(v["scale_ratio"], f"{vw}.scale_ratio")
                if ratio <= 0:
                    raise InvalidInput(f"{vw}.scale_ratio must be more than zero", field=f"{vw}.scale_ratio")
                up = None                                    # given on its own: the same both ways, unless said next
            if v.get("scale_ratio_v") not in (None, ""):
                up = geo.dec(v["scale_ratio_v"], f"{vw}.scale_ratio_v")
                if up <= 0:
                    raise InvalidInput(f"{vw}.scale_ratio_v must be more than zero", field=f"{vw}.scale_ratio_v")
            method = (v.get("scale_method") or ("note" if note else "none")).strip().lower()
            if method not in SCALE_METHODS:
                raise InvalidInput(f"{vw}.scale_method must be one of {', '.join(SCALE_METHODS)}",
                                   field=f"{vw}.scale_method")
            sheet["viewports"].append({
                "key": key, "label": _text(v.get("label"), f"{vw}.label"), "bbox_json": _bbox(v.get("bbox"),
                                                                                               f"{vw}.bbox"),
                "scale_note": note, "scale_ratio": None if is_nts or ratio is None else ratio, "is_nts": is_nts,
                "scale_ratio_v": None if is_nts or ratio is None or up == ratio else up,
                "scale_method": method, "scale_confidence": _confidence(v.get("scale_confidence"),
                                                                        f"{vw}.scale_confidence")})
        for oi, o in enumerate(s.get("objects") or []):
            ow = f"{where}.objects[{oi}]"
            if not isinstance(o, dict):
                raise InvalidInput(f"{ow} must be an object")
            kind = o.get("kind")
            if kind not in KINDS:
                raise InvalidInput(f"{ow}.kind must be one of {', '.join(KINDS)}", field=f"{ow}.kind")
            source = o.get("source")
            if source not in SOURCES:
                raise InvalidInput(f"{ow}.source must be one of {', '.join(SOURCES)}", field=f"{ow}.source")
            vkey = _text(o.get("viewport"), f"{ow}.viewport")
            if vkey is not None and vkey not in keys:
                raise InvalidInput(f"{ow}.viewport '{vkey}' isn't a viewport on page {page}", field=f"{ow}.viewport")
            sheet["objects"].append({
                "viewport": vkey, "kind": kind, "geometry": geo.check_geometry(o.get("geometry")),
                "layer": _text(o.get("layer"), f"{ow}.layer"), "block_name": _text(o.get("block_name"),
                                                                                   f"{ow}.block_name"),
                "label": _text(o.get("label"), f"{ow}.label"), "tag": _text(o.get("tag"), f"{ow}.tag"),
                "source": source, "confidence": _confidence(o.get("confidence"), f"{ow}.confidence")})
        total_objects += len(sheet["objects"])
        if total_objects > MAX_OBJECTS:
            raise InvalidInput(f"a plan set can have at most {MAX_OBJECTS} drawing objects")
        for ci, sc in enumerate(s.get("schedules") or []):
            cw = f"{where}.schedules[{ci}]"
            if not isinstance(sc, dict):
                raise InvalidInput(f"{cw} must be an object")
            stype = (sc.get("schedule_type") or "").strip().lower()
            if stype not in SCHEDULE_TYPES:
                raise InvalidInput(f"{cw}.schedule_type must be one of {', '.join(SCHEDULE_TYPES)}",
                                   field=f"{cw}.schedule_type")
            rows = []
            for ri, r in enumerate(sc.get("rows") or []):
                rw = f"{cw}.rows[{ri}]"
                if not isinstance(r, dict):
                    raise InvalidInput(f"{rw} must be an object")
                rows.append({"mark": _text(r.get("mark"), f"{rw}.mark"), "fields": _fields(r.get("fields"), rw),
                             "confidence": _confidence(r.get("confidence"), f"{rw}.confidence")})
            sheet["schedules"].append({"schedule_type": stype, "title": _text(sc.get("title"), f"{cw}.title"),
                                       "bbox_json": _bbox(sc.get("bbox"), f"{cw}.bbox"),
                                       "confidence": _confidence(sc.get("confidence"), f"{cw}.confidence"),
                                       "rows": rows})
        for li, lg in enumerate(s.get("legends") or []):
            lw = f"{where}.legends[{li}]"
            if not isinstance(lg, dict):
                raise InvalidInput(f"{lw} must be an object")
            d = (lg.get("discipline") or "").strip().lower() or None
            if d is not None and d not in DISCIPLINES:
                raise InvalidInput(f"{lw}.discipline must be one of {', '.join(DISCIPLINES)}", field=f"{lw}.discipline")
            sheet["legends"].append({"discipline": d, "title": _text(lg.get("title"), f"{lw}.title"),
                                     "bbox_json": _bbox(lg.get("bbox"), f"{lw}.bbox"),
                                     "confidence": _confidence(lg.get("confidence"), f"{lw}.confidence")})
        out.append(sheet)
    return out


def _fields(value, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InvalidInput(f"{where}.fields must be an object", field=f"{where}.fields")
    if len(value) > MAX_FIELDS:
        raise InvalidInput(f"{where}.fields can have at most {MAX_FIELDS} columns", field=f"{where}.fields")
    out = {}
    for k, v in value.items():
        key = _text(k, f"{where}.fields key", required=True)
        if v is not None and not isinstance(v, (str, int, float, bool)):
            raise InvalidInput(f"{where}.fields['{key}'] must be text, a number or true/false", field=f"{where}.fields")
        out[key] = v.strip()[:MAX_TEXT] if isinstance(v, str) else v
    return out


def _real_units(units: str, viewport: dict | None, geometry: dict) -> str | None:
    if units == "paper_in":
        if viewport is None:
            return None
        ratio, up = geo.real_scales(viewport)
        factor = geo.feet_per_unit(units, ratio, bool(viewport["is_nts"]))
        if up is not None:
            measured = geo.measure(geometry, factor, geo.feet_per_unit(units, up, bool(viewport["is_nts"])))
            return None if measured is None else json.dumps(measured)
    else:
        factor = geo.feet_per_unit(units, None, False)
    measured = geo.measure(geometry, factor)
    return None if measured is None else json.dumps(measured)


def save_results(conn, ctx: RequestContext, plan_set_id: int, results: dict, engine_name: str = "") -> dict:
    """Check the plan engine's results and replace this plan set's drawing model with them, in one transaction."""
    ps = load_plan_set(conn, ctx, plan_set_id)
    checked = _check_results(results)
    page_count = results.get("page_count")
    if page_count is not None and (not isinstance(page_count, int) or isinstance(page_count, bool) or page_count < 0):
        raise InvalidInput("page_count must be a whole number")
    counts = {"sheets": 0, "viewports": 0, "objects": 0, "measured": 0, "schedules": 0, "schedule_rows": 0,
              "linked_rows": 0, "legends": 0}
    company = ctx.company_id
    with service.transaction(conn):
        from estimator.takeoff import measurements
        reread = measurements.plan_set_reread(conn, ctx, ps["id"])            # approved ones are flagged, never lost
        conn.execute("DELETE FROM sheets WHERE plan_set_id = ?", (ps["id"],))     # cascades to everything below
        conn.execute("DELETE FROM symbol_definitions WHERE plan_set_id = ?", (ps["id"],))   # the old dictionary
        saved = []
        fixes = name_fixes(conn, company, ps["id"])          # a person's sheet name fixes survive reading again
        views_kept = view_fixes(conn, company, ps["id"])     # 2026-12-10: and the views and scales a person set
        for s in checked:
            fix = fixes.get(int(s["page_no"]))
            if fix:
                s = {**s, **{k: fix[k] for k in ("sheet_no", "title", "discipline") if fix[k] is not None}}
            sheet_id = conn.execute(
                "INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, discipline, revision,"
                " revision_date, units, width, height, image_path, confidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (company, ps["id"], s["page_no"], s["sheet_no"], s["title"], s["discipline"], s["revision"],
                 s["revision_date"], s["units"], s["width"], s["height"], s["image_path"], s["confidence"])).lastrowid
            counts["sheets"] += 1
            vp_rows = {}
            for v in s["viewports"]:
                vid = conn.execute(
                    "INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_note, scale_ratio,"
                    " scale_method, scale_confidence, is_nts, scale_ratio_v) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (company, sheet_id, v["label"], v["bbox_json"], v["scale_note"],
                     str(v["scale_ratio"]) if v["scale_ratio"] is not None else None, v["scale_method"],
                     v["scale_confidence"], int(v["is_nts"]), str(v["scale_ratio_v"]) if v["scale_ratio_v"] else None)).lastrowid
                vp_rows[v["key"]] = {"id": vid, "scale_ratio": str(v["scale_ratio"]) if v["scale_ratio"] else None,
                                     "scale_ratio_v": str(v["scale_ratio_v"]) if v["scale_ratio_v"] else None,
                                     "is_nts": v["is_nts"], "label": v["label"], "_box": _box(v["bbox_json"])}
                counts["viewports"] += 1
            drawn = []
            if s["units"] == "paper_in" and views_kept.get(int(s["page_no"])):
                drawn = _apply_view_fixes(conn, company, sheet_id, views_kept[int(s["page_no"])], vp_rows)
                counts["viewports"] += len(drawn)
            saved.append({"page_no": s["page_no"], "sheet_id": sheet_id, "object_ids": [], "legend_ids": []})
            for o in s["objects"]:
                vp = vp_rows.get(o["viewport"]) if o["viewport"] else None
                geometry_json = json.dumps(geo.to_json_geometry(o["geometry"]))
                if drawn:
                    vp = _view_for(_center(geometry_json), drawn, vp)
                real = _real_units(s["units"], vp, o["geometry"])
                saved[-1]["object_ids"].append(conn.execute(
                    "INSERT INTO drawing_objects (company_id, sheet_id, viewport_id, kind, geometry_json,"
                    " real_units_json, layer, block_name, label, tag, source, confidence)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (company, sheet_id, vp["id"] if vp else None, o["kind"],
                     geometry_json, real, o["layer"], o["block_name"], o["label"],
                     o["tag"], o["source"], o["confidence"])).lastrowid)
                counts["objects"] += 1
                counts["measured"] += real is not None and real != "{}"
            for sc in s["schedules"]:
                sid = conn.execute(
                    "INSERT INTO schedules (company_id, sheet_id, schedule_type, title, bbox_json, confidence)"
                    " VALUES (?,?,?,?,?,?)", (company, sheet_id, sc["schedule_type"], sc["title"], sc["bbox_json"],
                                              sc["confidence"])).lastrowid
                counts["schedules"] += 1
                for r in sc["rows"]:
                    conn.execute("INSERT INTO schedule_rows (company_id, schedule_id, mark, fields_json, confidence)"
                                 " VALUES (?,?,?,?,?)", (company, sid, r["mark"], json.dumps(r["fields"]),
                                                         r["confidence"]))
                    counts["schedule_rows"] += 1
            for lg in s["legends"]:
                saved[-1]["legend_ids"].append(conn.execute(
                    "INSERT INTO legends (company_id, sheet_id, discipline, title, bbox_json, confidence)"
                    " VALUES (?,?,?,?,?,?)", (company, sheet_id, lg["discipline"], lg["title"],
                                              lg["bbox_json"], lg["confidence"])).lastrowid)
                counts["legends"] += 1
        counts["linked_rows"] = _link_rows(conn, ps["id"])
        # Coder 2 Sprint 10: the plan-set symbol dictionary and the symbols found (estimator/symbols/results.py).
        from estimator.symbols import results as symbol_results
        counts.update(symbol_results.save(conn, ctx, ps, results, saved))
        conn.execute("UPDATE plan_sets SET status = 'processed', error = NULL, processed_at = ?, engine = ?,"
                     " page_count = COALESCE(?, page_count, ?) WHERE id = ?",
                     (_now(), engine_name or None, page_count, counts["sheets"], ps["id"]))
        service._log(conn, ctx, ps["estimate_id"], "plan_processed", {"plan_set_id": ps["id"], **counts})
    return {"ok": True, "plan_set_id": ps["id"], "status": "processed", **counts,
            "measurements": reread}


def _link_rows(conn, plan_set_id: int, only_row_id: int | None = None) -> int:
    """Link schedule rows to plan objects whose tag equals the row's mark (same plan set, case and spaces ignored)."""
    tags: dict[str, list[int]] = {}
    for r in conn.execute("SELECT o.id, o.tag FROM drawing_objects o JOIN sheets s ON s.id = o.sheet_id"
                          " WHERE s.plan_set_id = ? AND o.tag IS NOT NULL ORDER BY o.id", (plan_set_id,)):
        tags.setdefault(_norm(r["tag"]), []).append(r["id"])
    sql = ("SELECT r.id, r.mark FROM schedule_rows r JOIN schedules c ON c.id = r.schedule_id"
           " JOIN sheets s ON s.id = c.sheet_id WHERE s.plan_set_id = ?")
    args = [plan_set_id]
    if only_row_id is not None:
        sql += " AND r.id = ?"
        args.append(only_row_id)
    linked = 0
    for r in conn.execute(sql, args).fetchall():
        ids = tags.get(_norm(r["mark"]), []) if r["mark"] else []
        conn.execute("UPDATE schedule_rows SET linked_object_ids = ? WHERE id = ?", (json.dumps(ids), r["id"]))
        linked += bool(ids)
    return linked


def _norm(text: str | None) -> str:
    return "".join((text or "").split()).upper()


def mark_processing(conn, ctx: RequestContext, plan_set_id: int, engine_name: str) -> None:
    conn.execute("UPDATE plan_sets SET status = 'processing', error = NULL, engine = ? WHERE id = ? AND company_id = ?",
                 (engine_name, int(plan_set_id), ctx.company_id))


def mark_failed(conn, ctx: RequestContext, plan_set_id: int, reason: str) -> None:
    conn.execute("UPDATE plan_sets SET status = 'failed', error = ? WHERE id = ? AND company_id = ?",
                 (str(reason)[:500], int(plan_set_id), ctx.company_id))


# ---------------------------------------------------------------- reading the drawing model

def _vp_out(v: dict) -> dict:
    return {"id": v["id"], "sheet_id": v["sheet_id"], "label": v["label"],
            "bbox": json.loads(v["bbox_json"]) if v["bbox_json"] else None, "scale_note": v["scale_note"],
            "scale_ratio": v["scale_ratio"], "scale_ratio_v": v.get("scale_ratio_v"), "scale_method": v["scale_method"],
            "scale_confidence": v["scale_confidence"], "is_nts": bool(v["is_nts"]),
            "measurable": bool(v["scale_ratio"]) and not v["is_nts"], "scale_set_by": v["scale_set_by"],
            "drawn_by": v.get("drawn_by"), "auto_calibration": _cal(v)}


def _cal(v: dict) -> dict | None:
    """The auto calibrator's last result for this view (2026-11-13), or None."""
    try:
        raw = v["calibration_json"] if "calibration_json" in v.keys() else None
        return json.loads(raw) if raw else None
    except (ValueError, TypeError):
        return None


def sheets(conn, ctx: RequestContext, plan_set_id: int, discipline: str | None = None) -> dict:
    ps = load_plan_set(conn, ctx, plan_set_id)
    number = plan_set_number(conn, ctx.company_id, ps["estimate_id"], ps["id"])
    sql, args = "SELECT * FROM sheets WHERE plan_set_id = ?", [ps["id"]]
    if discipline:
        sql += " AND discipline = ?"
        args.append(discipline.strip().lower())
    out = []
    for s in conn.execute(sql + " ORDER BY page_no", args).fetchall():
        vps = [_vp_out(dict(v)) for v in conn.execute("SELECT * FROM viewports WHERE sheet_id = ? ORDER BY id",
                                                     (s["id"],))]
        n_objects = conn.execute("SELECT COUNT(*) FROM drawing_objects WHERE sheet_id = ?", (s["id"],)).fetchone()[0]
        paper = s["units"] == "paper_in"
        needs = paper and (not vps or any(not v["measurable"] and not v["is_nts"] for v in vps))
        out.append({"id": s["id"], "page_no": s["page_no"], "sheet_no": s["sheet_no"], "title": display_sheet_title(s["title"], ps["id"], number, ps["file_type"]),
                    "discipline": s["discipline"], "revision": s["revision"], "revision_date": s["revision_date"],
                    "units": s["units"], "has_image": bool(s["image_path"]), "objects": n_objects,
                    "viewports": [{k: v[k] for k in ("id", "label", "scale_note", "scale_ratio", "scale_ratio_v", "is_nts",
                                                     "measurable")} for v in vps],
                    "needs_scale": bool(needs)})
    fixed = name_fixes(conn, ctx.company_id, ps["id"])
    for o in out:
        o["renamed_by"] = fixed[o["page_no"]]["set_by"] if o["page_no"] in fixed else None
    return {"ok": True, "plan_set_id": ps["id"], "status": ps["status"], "count": len(out), "sheets": out}


# ---------------------------------------------------------------- sheet name fixes (2026-12-03, takeoff parity F1)

def name_fixes(conn, company_id: str, plan_set_id: int) -> dict:
    """{page_no: fix} - the sheet numbers, titles and disciplines a person corrected for a plan set."""
    try:
        rows = conn.execute("SELECT * FROM sheet_name_fixes WHERE company_id = ? AND plan_set_id = ?",
                            (company_id, int(plan_set_id))).fetchall()
    except Exception:  # noqa: BLE001 - a database older than migration 34 has no fixes
        return {}
    return {int(r["page_no"]): dict(r) for r in rows}


def rename_sheets(conn, ctx: RequestContext, changes: list, confirm: bool = False) -> dict:
    """Fix sheets the title block was read wrong on: [{"sheet_id": 12, "sheet_no": "A-101", "title": "First Floor
    Plan", "discipline": "architectural"}, ...]. Only the fields given change; "" clears a number or title. The fix is
    kept by plan set and page, so reading the plans again keeps it. Asks first."""
    _role(ctx, EDIT_ROLES, "rename sheets")
    if isinstance(changes, dict):
        changes = [changes]
    if not isinstance(changes, list) or not changes:
        raise InvalidInput('give changes as [{"sheet_id": 12, "sheet_no": "A-101", "title": "First Floor Plan"}]')
    if len(changes) > 500:
        raise InvalidInput("at most 500 sheets at a time")
    plan = []
    for i, ch in enumerate(changes):
        where = f"changes[{i}]"
        if not isinstance(ch, dict) or not ch.get("sheet_id"):
            raise InvalidInput(f"{where} needs a sheet_id", field=f"{where}.sheet_id")
        unknown = set(ch) - {"sheet_id", "sheet_no", "title", "discipline"}
        if unknown:
            raise InvalidInput(f"{where}: unknown fields {sorted(unknown)}; use sheet_no, title, discipline")
        s = _load_sheet(conn, ctx, ch["sheet_id"])
        new = {}
        if "sheet_no" in ch:
            v = str(ch["sheet_no"] or "").strip()
            if len(v) > 20:
                raise InvalidInput(f"{where}.sheet_no is too long (20 characters at most)", field=f"{where}.sheet_no")
            new["sheet_no"] = v or None
        if "title" in ch:
            v = str(ch["title"] or "").strip()
            if len(v) > MAX_TEXT:
                raise InvalidInput(f"{where}.title is too long", field=f"{where}.title")
            new["title"] = v or None
        if "discipline" in ch:
            d = str(ch["discipline"] or "").strip().lower()
            if d not in DISCIPLINES:
                raise InvalidInput(f"{where}.discipline must be one of {', '.join(DISCIPLINES)}",
                                   field=f"{where}.discipline")
            new["discipline"] = d
        if not new:
            raise InvalidInput(f"{where}: give sheet_no, title or discipline to change")
        changed = {k: v for k, v in new.items() if v != s[k]}
        if changed:
            plan.append((s, changed))
    if not plan:
        return {"ok": True, "changed": [], "message": "Nothing to change."}
    words = [f"page {s['page_no']}: " + ", ".join(f"{k} {s[k] or '—'} → {v or '—'}" for k, v in c.items())
             for s, c in plan]
    _confirm(confirm, f"Rename {len(plan)} sheet(s)? " + "; ".join(words[:20]) + (" …" if len(words) > 20 else ""),
             changes=words)
    now = _now()
    with service.transaction(conn):
        for s, c in plan:
            conn.execute(f"UPDATE sheets SET {', '.join(f'{k} = ?' for k in c)} WHERE id = ?", [*c.values(), s["id"]])
            row = {**{k: s[k] for k in ("sheet_no", "title", "discipline")}, **c}
            conn.execute(
                "INSERT INTO sheet_name_fixes (company_id, plan_set_id, page_no, sheet_no, title, discipline, set_by,"
                " set_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (company_id, plan_set_id, page_no) DO UPDATE SET"
                " sheet_no = excluded.sheet_no, title = excluded.title, discipline = excluded.discipline,"
                " set_by = excluded.set_by, set_at = excluded.set_at",
                (ctx.company_id, s["plan_set_id"], s["page_no"], row["sheet_no"], row["title"], row["discipline"],
                 ctx.actor, now))
        ps = load_plan_set(conn, ctx, plan[0][0]["plan_set_id"])
        service._log(conn, ctx, ps["estimate_id"], "sheets_renamed", {"changes": words})
    return {"ok": True, "changed": words, "count": len(words),
            "note": "Kept if the plans are read again."}


def sheet_image(conn, ctx: RequestContext, sheet_id: int) -> dict:
    from pathlib import Path
    s = _load_sheet(conn, ctx, sheet_id)
    path = Path(s["image_path"]) if s["image_path"] else None
    if path is None or not path.is_file():
        return {"ok": False, "error": "not_available", "sheet_id": s["id"],
                "message": "this sheet has no rendered image yet; the plan engine makes one when it reads the plans"}
    return {"ok": True, "sheet_id": s["id"], "sheet_no": s["sheet_no"], "path": str(path),
            "size_kb": round(path.stat().st_size / 1024, 1)}


def viewports(conn, ctx: RequestContext, sheet_id: int) -> dict:
    s = _load_sheet(conn, ctx, sheet_id)
    vps = [_vp_out(dict(v)) for v in conn.execute("SELECT * FROM viewports WHERE sheet_id = ? ORDER BY id",
                                                  (s["id"],))]
    return {"ok": True, "sheet_id": s["id"], "sheet_no": s["sheet_no"], "units": s["units"], "count": len(vps),
            "viewports": vps}


def _obj_out(r: dict, units: str, vp: dict | None, include_geometry: bool) -> dict:
    real = json.loads(r["real_units_json"]) if r["real_units_json"] else None
    out = {"id": r["id"], "sheet_id": r["sheet_id"], "viewport_id": r["viewport_id"], "kind": r["kind"],
           "layer": r["layer"], "block_name": r["block_name"], "label": r["label"], "tag": r["tag"],
           "source": r["source"], "confidence": r["confidence"], "real_units": real}
    if real is None:
        if vp is None:
            out["not_measured"] = "not inside a viewport, so its scale is unknown"
        elif vp["is_nts"]:
            out["not_measured"] = "its viewport is marked NTS (not to scale)"
        else:
            out["not_measured"] = "its viewport has no scale yet; set one with plan_set_scale"
    if include_geometry:
        out["geometry"] = json.loads(r["geometry_json"])
    return out


def _intersects(geom: dict, box: list) -> bool:
    xs = [p[0] for p in geom["points"]]
    ys = [p[1] for p in geom["points"]]
    x0, y0, x1, y1 = min(box[0], box[2]), min(box[1], box[3]), max(box[0], box[2]), max(box[1], box[3])
    return not (max(xs) < x0 or min(xs) > x1 or max(ys) < y0 or min(ys) > y1)


def objects(conn, ctx: RequestContext, plan_set_id: int | None = None, sheet_id: int | None = None,
            kind: str | None = None, layer: str | None = None, tag: str | None = None,
            viewport_id: int | None = None, area: list | None = None, include_geometry: bool = False,
            limit: int = 200, offset: int = 0) -> dict:
    """Query the drawing model by plan set or sheet, kind, layer, tag, viewport or an area of the sheet."""
    if not plan_set_id and not sheet_id:
        raise InvalidInput("give a plan_set_id or a sheet_id")
    sql = ("SELECT o.*, s.units, s.plan_set_id FROM drawing_objects o JOIN sheets s ON s.id = o.sheet_id"
           " WHERE o.company_id = ?")
    args: list = [ctx.company_id]
    if sheet_id:
        s = _load_sheet(conn, ctx, sheet_id)
        sql += " AND o.sheet_id = ?"
        args.append(s["id"])
    if plan_set_id:
        ps = load_plan_set(conn, ctx, plan_set_id)
        sql += " AND s.plan_set_id = ?"
        args.append(ps["id"])
    if kind:
        kinds = [k.strip() for k in str(kind).split(",") if k.strip()]
        bad = [k for k in kinds if k not in KINDS]
        if bad:
            raise InvalidInput(f"kind must be one of {', '.join(KINDS)}", field="kind")
        sql += f" AND o.kind IN ({','.join('?' for _ in kinds)})"
        args += kinds
    if layer:
        sql += " AND o.layer = ?"
        args.append(layer)
    if tag:
        sql += " AND REPLACE(UPPER(o.tag), ' ', '') = ?"
        args.append(_norm(tag))
    if viewport_id:
        sql += " AND o.viewport_id = ?"
        args.append(int(viewport_id))
    box = None
    if area is not None:
        box = [float(geo.dec(v, "area")) for v in area] if isinstance(area, (list, tuple)) and len(area) == 4 else None
        if box is None:
            raise InvalidInput("area must be [x0, y0, x1, y1] on the sheet", field="area")
        if not sheet_id:
            raise InvalidInput("an area only makes sense on one sheet; give sheet_id too", field="area")
    limit = max(1, min(int(limit), OBJECT_LIMIT))
    rows = [dict(r) for r in conn.execute(sql + " ORDER BY o.sheet_id, o.id", args)]
    if box is not None:
        rows = [r for r in rows if _intersects(json.loads(r["geometry_json"]), box)]
    totals: dict[str, dict] = {}
    for r in rows:
        t = totals.setdefault(r["kind"], {"count": 0, "measured": 0, "area_sqft": Decimal(0),
                                          "length_ft": Decimal(0)})
        t["count"] += 1
        real = json.loads(r["real_units_json"]) if r["real_units_json"] else None
        if real:
            t["measured"] += 1
            t["area_sqft"] += Decimal(real.get("area_sqft", "0"))
            t["length_ft"] += Decimal(real.get("length_ft", "0"))
    page = rows[int(offset):int(offset) + limit]
    vp_ids = sorted({r["viewport_id"] for r in page if r["viewport_id"]})
    vps = {v["id"]: dict(v) for v in conn.execute(
        f"SELECT * FROM viewports WHERE id IN ({','.join('?' for _ in vp_ids)})", vp_ids)} if vp_ids else {}
    return {"ok": True, "count": len(rows), "returned": len(page), "offset": int(offset),
            "totals": {k: {"count": v["count"], "measured": v["measured"], "area_sqft": geo.q(v["area_sqft"]),
                           "length_ft": geo.q(v["length_ft"])} for k, v in totals.items()},
            "objects": [_obj_out(r, r["units"], vps.get(r["viewport_id"]), include_geometry) for r in page]}


def schedules(conn, ctx: RequestContext, plan_set_id: int, schedule_type: str | None = None) -> dict:
    ps = load_plan_set(conn, ctx, plan_set_id)
    sql = ("SELECT c.*, s.sheet_no, s.page_no FROM schedules c JOIN sheets s ON s.id = c.sheet_id"
           " WHERE s.plan_set_id = ?")
    args = [ps["id"]]
    if schedule_type:
        sql += " AND c.schedule_type = ?"
        args.append(schedule_type.strip().lower())
    out = []
    for c in conn.execute(sql + " ORDER BY s.page_no, c.id", args).fetchall():
        rows = [{"id": r["id"], "mark": r["mark"], "fields": json.loads(r["fields_json"]),
                 "linked_object_ids": json.loads(r["linked_object_ids"]), "confidence": r["confidence"],
                 "reviewed_by": r["reviewed_by"]}
                for r in conn.execute("SELECT * FROM schedule_rows WHERE schedule_id = ? ORDER BY id", (c["id"],))]
        out.append({"id": c["id"], "sheet_id": c["sheet_id"], "sheet_no": c["sheet_no"], "page_no": c["page_no"],
                    "schedule_type": c["schedule_type"], "title": c["title"], "confidence": c["confidence"],
                    "rows": rows, "unlinked_marks": [r["mark"] for r in rows if r["mark"]
                                                     and not r["linked_object_ids"]]})
    return {"ok": True, "plan_set_id": ps["id"], "count": len(out), "schedules": out}


def legends(conn, ctx: RequestContext, plan_set_id: int) -> dict:
    ps = load_plan_set(conn, ctx, plan_set_id)
    out = [{"id": r["id"], "sheet_id": r["sheet_id"], "sheet_no": r["sheet_no"], "discipline": r["discipline"],
            "title": r["title"], "bbox": json.loads(r["bbox_json"]) if r["bbox_json"] else None,
            "confidence": r["confidence"]}
           for r in conn.execute("SELECT l.*, s.sheet_no FROM legends l JOIN sheets s ON s.id = l.sheet_id"
                                 " WHERE s.plan_set_id = ? ORDER BY s.page_no, l.id", (ps["id"],))]
    entries = _symbol_dictionary(conn, ps["id"])
    if entries is None:
        return {"ok": True, "plan_set_id": ps["id"], "count": len(out), "legends": out,
                "symbol_dictionary": None, "note": "no symbol dictionary yet: the plan engine builds one from the "
                                                   "legends when it reads the plans"}
    return {"ok": True, "plan_set_id": ps["id"], "count": len(out), "legends": out, "symbol_dictionary": entries,
            "note": "dictionary entries were read from the legends; ones marked needs_confirming want a person"}


def _symbol_dictionary(conn, plan_set_id: int) -> list[dict] | None:
    """The plan engine's symbol dictionary (Sprint 9, Coder 2): symbol_dictionary.json beside the sheet images, until
    the spec's symbol_definitions table exists. Entries: {sheet_no, legend, code, description, item_type, trade,
    has_symbol, confidence, needs_confirming}."""
    from pathlib import Path
    from estimator.symbols import service as symbols
    table = symbols.dictionary(conn, plan_set_id)            # Sprint 10: symbol_definitions (the file is the fallback)
    if table is not None:
        return table
    r = conn.execute("SELECT image_path FROM sheets WHERE plan_set_id = ? AND image_path IS NOT NULL ORDER BY page_no"
                     " LIMIT 1", (plan_set_id,)).fetchone()
    if not r or not r["image_path"]:
        return None
    path = Path(r["image_path"]).parent / "symbol_dictionary.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    keep = ("code", "description", "item_type", "trade", "has_symbol", "confidence", "needs_confirming")
    return [{"sheet_no": lg.get("sheet_no"), "legend": lg.get("title"), **{k: e.get(k) for k in keep}}
            for lg in data.get("legends", []) for e in lg.get("entries", [])][:2000]


# ---------------------------------------------------------------- corrections by a person

def set_scale(conn, ctx: RequestContext, viewport_id: int, scale_note: str | None = None,
              scale_ratio=None, calibration: dict | None = None, confirm: bool = False, scale_note_v: str | None = None) -> dict:
    """Set a viewport's scale from a note (1/4" = 1'-0"), a ratio (48) or two points and a real distance, then
    re-measure every object in it. NTS marks it not-to-scale (nothing in it is measured).

    A profile's two scales: one note with both (HORIZONTAL/VERTICAL = 20'/2'), scale_note across with scale_note_v up and
    down, or a calibration for each: {"h": {p1, p2, distance}, "v": {...}} both in one go, or one of them with "axis": "h"
    or "v"; the other direction keeps what it had."""
    _role(ctx, EDIT_ROLES, "set plan scales")
    vp = _load_viewport(conn, ctx, viewport_id)
    sheet = _load_sheet(conn, ctx, vp["sheet_id"])
    given = [x for x in (scale_note, scale_ratio, calibration) if x not in (None, "", {})]
    if len(given) != 1:
        raise InvalidInput("give exactly one of scale_note, scale_ratio or calibration")
    is_nts, method, up, both_note, one_way = False, "manual", None, scale_note, False
    if scale_note_v and not scale_note:
        raise InvalidInput("give the horizontal scale too")
    if scale_note:
        ratio, up, is_nts = geo.parse_scales(scale_note)
        if scale_note_v:
            up, up2, nts_v = geo.parse_scales(scale_note_v)
            if is_nts or nts_v or up2 is not None:
                raise InvalidInput("give one scale for across and one for up and down, such as 1\" = 20' and 1\" = 2'")
            both_note = f"H: {scale_note.strip()}  V: {scale_note_v.strip()}"
        method = "note"
    elif scale_ratio not in (None, ""):
        ratio = geo.dec(scale_ratio, "scale_ratio")
        if ratio <= 0:
            raise InvalidInput("scale_ratio must be more than zero", field="scale_ratio")
    else:
        if not isinstance(calibration, dict):
            raise InvalidInput("calibration must be {\"p1\": [x, y], \"p2\": [x, y], \"distance\": \"12'-6\\\"\"}")
        two = {a: calibration[a] for a in ("h", "v") if calibration.get(a)}          # each way with its own two points
        if two and not all(isinstance(c, dict) for c in two.values()):
            raise InvalidInput("calibration h and v each need p1, p2 and distance")
        if len(two) == 2:
            ratio, up = (geo.calibrate(two[a].get("p1"), two[a].get("p2"), two[a].get("distance"), a) for a in ("h", "v"))
        elif two:
            (a, c), = two.items()
            calibration = {**c, "axis": a}
        axis = None if len(two) == 2 else calibration.get("axis") or None
        if len(two) < 2:
            ratio = geo.calibrate(calibration.get("p1"), calibration.get("p2"), calibration.get("distance"), axis)
        if axis:                                             # one direction; the other keeps what it had
            across, was_up = geo.real_scales(vp)
            one_way = across is None
            was_up = was_up if was_up is not None else across
            ratio, up = (ratio, was_up) if axis == "h" else (across if across is not None else ratio, ratio)
        method = "calibration"
    if up is not None and up == ratio:
        up = None
    if sheet["units"] != "paper_in":
        raise InvalidInput(f"sheet {sheet['sheet_no'] or sheet['page_no']} is a CAD drawing in real {sheet['units']}; "
                           "it doesn't need a scale")
    n = conn.execute("SELECT COUNT(*) FROM drawing_objects WHERE viewport_id = ?", (vp["id"],)).fetchone()[0]
    others = conn.execute("SELECT COUNT(*) FROM viewports WHERE sheet_id = ? AND id != ?", (sheet["id"], vp["id"])).fetchone()[0]
    page = f"sheet {sheet['sheet_no'] or sheet['page_no']}"
    # 2026-12-23 (David: "I was only calibrating D2 ... is that what it means by applying it to the 129 objects?"): say what it covers
    label, covers = ((f"{vp['label'] or 'the view'} on {page}", " Only what's inside its box; the other drawings keep their own scale." if others else "")
                     if vp["label"] or vp.get("drawn_by") else
                     (f"the rest of {page} (outside the boxed drawings)", "") if others else
                     (f"the whole of {page}", " It counts for every drawing on this sheet. For one drawing only, put a box around it first."))
    what = "not to scale (NTS)" if is_nts else f"1 paper inch = {geo.q(ratio)} real inches"
    if up is not None:
        what = (f"1 paper inch = {geo.feet_text(ratio)} across (horizontal) and {geo.feet_text(up)} up and down (vertical)")
    elif one_way:
        what = f"1 paper inch = {geo.feet_text(ratio)} both across and up and down (the other way has no scale of its own yet)"
    elif not is_nts and geo.real_scales(vp)[1] is not None:
        what += " both ways (it had a vertical scale of its own)"
    _confirm(confirm, f"Set {label} to {what} and re-measure its {n} object(s)?{covers}", viewport_id=vp["id"], scale_ratio=None if is_nts else geo.q(ratio), is_nts=is_nts,
             objects=n, scale_ratio_v=None if up is None else geo.q(up))

    def text(r):
        return f"{r.normalize() if r == r.to_integral_value() else r:f}"          # 240, not 2.4E+2
    new_ratio, new_up = None if is_nts else text(ratio), None if is_nts or up is None else text(up)
    with service.transaction(conn):
        conn.execute("UPDATE viewports SET scale_ratio = ?, is_nts = ?, scale_method = ?, scale_confidence = '1',"
                     " scale_note = COALESCE(?, scale_note), scale_set_by = ?, scale_set_at = ?,"
                     " calibration_json = NULL, scale_ratio_v = ? WHERE id = ?",
                     (new_ratio, int(is_nts), method, both_note if both_note else None, ctx.actor, _now(), new_up, vp["id"]))
        vp_now = {"scale_ratio": new_ratio, "scale_ratio_v": new_up, "is_nts": is_nts}
        measured = 0
        changed = []
        for o in conn.execute("SELECT id, geometry_json FROM drawing_objects WHERE viewport_id = ?",
                              (vp["id"],)).fetchall():
            changed.append(o["id"])
            g = geo.check_geometry(json.loads(o["geometry_json"]))
            real = _real_units(sheet["units"], vp_now, g)
            conn.execute("UPDATE drawing_objects SET real_units_json = ? WHERE id = ?", (real, o["id"]))
            measured += real is not None and real != "{}"
        from estimator.takeoff import measurements
        affected = measurements.objects_changed(conn, ctx, changed)
        ps = load_plan_set(conn, ctx, sheet["plan_set_id"])
        _keep_view_fix(conn, ctx, sheet, _load_viewport(conn, ctx, vp["id"]))   # 2026-12-10: kept when read again
        service._log(conn, ctx, ps["estimate_id"], "plan_scale_set",
                     {"viewport_id": vp["id"], "scale_ratio": new_ratio, "is_nts": is_nts, "method": method,
                      **({"scale_ratio_v": new_up} if new_up else {})})
    return {"ok": True, "viewport": _vp_out(_load_viewport(conn, ctx, vp["id"])), "objects": n, "measured": measured,
            "measurements": affected, "note": "Kept if the plans are read again."}


# ---------------------------------------------------------------- views a person draws (2026-12-10, David: NSB Home)
# A scanned or drawn sheet often holds several drawings at different scales (a floor plan at 1/4", details
# at 3/4"), but the plan engine finds one view on it. A person draws a box around each drawing to make it its own
# view with its own scale; the objects inside the box move into it. The views and scales a person sets are kept by
# plan set and page (sheet_view_fixes), so reading the plans again keeps them.

def _center(geometry_json: str):
    try:
        g = json.loads(geometry_json)
    except (TypeError, ValueError):
        return None
    pts = g.get("points") or ([g["point"]] if g.get("point") else None) or (
        [[g["x"], g["y"]]] if "x" in g and "y" in g else None)
    if not pts:
        return None
    try:
        xs, ys = [float(p[0]) for p in pts], [float(p[1]) for p in pts]
    except (TypeError, ValueError, IndexError):
        return None
    return (min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2


def _box(bbox_json):
    try:
        b = json.loads(bbox_json) if isinstance(bbox_json, str) else bbox_json
        return [float(x) for x in b] if b and len(b) == 4 else None
    except (TypeError, ValueError):
        return None


def _inside(b, pt) -> bool:
    return b is not None and pt is not None and b[0] <= pt[0] <= b[2] and b[1] <= pt[1] <= b[3]


def _area(b) -> float:
    return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1]) if b else float("inf")


def _overlap(a, b) -> float:
    """How much two boxes overlap: intersection over union, 0..1."""
    if a is None or b is None:
        return 1.0 if a is None and b is None else 0.0
    w = min(a[2], b[2]) - max(a[0], b[0])
    h = min(a[3], b[3]) - max(a[1], b[1])
    inter = max(0.0, w) * max(0.0, h)
    union = _area(a) + _area(b) - inter
    return inter / union if union > 0 else 0.0


def _view_for(pt, drawn: list[dict], fallback):
    """The smallest drawn view whose box holds the point, else the view the engine put the object in."""
    best = None
    for v in drawn:
        b = v["_box"]
        if _inside(b, pt) and (best is None or _area(b) < _area(best["_box"])):
            best = v
    return best if best is not None else fallback


def view_fixes(conn, company_id: str, plan_set_id: int) -> dict:
    """{page_no: [fix, ...]} - the views a person drew and the scales a person set for a plan set."""
    try:
        rows = conn.execute("SELECT * FROM sheet_view_fixes WHERE company_id = ? AND plan_set_id = ? ORDER BY id",
                            (company_id, int(plan_set_id))).fetchall()
    except Exception:  # noqa: BLE001 - a database older than migration 42 has no fixes
        return {}
    out: dict = {}
    for r in rows:
        out.setdefault(int(r["page_no"]), []).append(dict(r))
    return out


def _keep_view_fix(conn, ctx, sheet: dict, vp: dict) -> None:
    """Remember a view a person drew, or a scale a person set, by plan set and page."""
    added = 1 if vp.get("drawn_by") else 0
    try:
        conn.execute("DELETE FROM sheet_view_fixes WHERE company_id = ? AND plan_set_id = ? AND page_no = ? AND added = ?"
                     " AND label IS ? AND bbox_json IS ?", (ctx.company_id, sheet["plan_set_id"], sheet["page_no"],
                                                            added, vp["label"], vp["bbox_json"]))
        conn.execute("INSERT INTO sheet_view_fixes (company_id, plan_set_id, page_no, added, label, bbox_json, scale_note,"
                     " scale_ratio, scale_method, is_nts, set_by, set_at, scale_ratio_v) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (ctx.company_id, sheet["plan_set_id"], sheet["page_no"], added, vp["label"], vp["bbox_json"],
                      vp["scale_note"], vp["scale_ratio"], vp["scale_method"] if vp["scale_ratio"] or vp["is_nts"]
                      else None, int(bool(vp["is_nts"])), ctx.actor, _now(), vp.get("scale_ratio_v")))
    except Exception:  # noqa: BLE001 - a database older than migration 42: the change itself still stands
        pass


def _move_objects(conn, sheet: dict, object_views: dict) -> list[int]:
    """Put objects in new views ({object_id: view row or None}) and measure them with that view's scale."""
    changed = []
    for oid, (vp, geometry_json) in object_views.items():
        g = geo.check_geometry(json.loads(geometry_json))
        real = _real_units(sheet["units"], vp, g)
        conn.execute("UPDATE drawing_objects SET viewport_id = ?, real_units_json = ? WHERE id = ?",
                     (vp["id"] if vp else None, real, oid))
        changed.append(oid)
    return changed


def add_viewport(conn, ctx: RequestContext, sheet_id: int, bbox, label: str | None = None,
                 confirm: bool = False) -> dict:
    """Draw a view on a sheet: a box [x0, y0, x1, y1] in sheet inches around one drawing, so it gets its own scale.
    Objects whose middle is inside the box move into the new view (not measured until its scale is set). Asks first."""
    _role(ctx, EDIT_ROLES, "add views to plans")
    sheet = _load_sheet(conn, ctx, sheet_id)
    if sheet["units"] != "paper_in":
        raise InvalidInput(f"sheet {sheet['sheet_no'] or sheet['page_no']} is a CAD drawing in real {sheet['units']}; "
                           "it doesn't need views with their own scales")
    box = _box(_bbox(bbox, "bbox"))
    x0, y0, x1, y1 = min(box[0], box[2]), min(box[1], box[3]), max(box[0], box[2]), max(box[1], box[3])
    w, h = float(sheet["width"] or 0), float(sheet["height"] or 0)
    if w and h:
        x0, y0, x1, y1 = max(0.0, x0), max(0.0, y0), min(w, x1), min(h, y1)
    if x1 - x0 < 0.25 or y1 - y0 < 0.25:
        raise InvalidInput("the box is too small: drag it around the whole drawing (at least 1/4\" each way)",
                           field="bbox")
    box = [round(x0, 3), round(y0, 3), round(x1, 3), round(y1, 3)]
    name = _text(label, "label") or f"View {len(conn.execute('SELECT id FROM viewports WHERE sheet_id = ?', (sheet['id'],)).fetchall()) + 1}"
    rows = conn.execute("SELECT id, geometry_json FROM drawing_objects WHERE sheet_id = ?", (sheet["id"],)).fetchall()
    inside = [r for r in rows if _inside(box, _center(r["geometry_json"]))]
    sheet_name = sheet["sheet_no"] or f"page {sheet['page_no']}"
    _confirm(confirm, f"Add the view \"{name}\" on sheet {sheet_name} and move the {len(inside)} object(s) inside the box"
             " into it? Set its scale next; until then they aren't measured.", sheet_id=sheet["id"], bbox=box,
             label=name, objects=len(inside))
    with service.transaction(conn):
        vid = conn.execute("INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_method, is_nts, drawn_by)"
                           " VALUES (?,?,?,?,?,?,?)", (ctx.company_id, sheet["id"], name, json.dumps(box), "none", 0,
                                                       ctx.actor)).lastrowid
        vp = _load_viewport(conn, ctx, vid)
        changed = _move_objects(conn, sheet, {r["id"]: (vp, r["geometry_json"]) for r in inside})
        from estimator.takeoff import measurements
        affected = measurements.objects_changed(conn, ctx, changed) if changed else []
        _keep_view_fix(conn, ctx, sheet, vp)
        ps = load_plan_set(conn, ctx, sheet["plan_set_id"])
        service._log(conn, ctx, ps["estimate_id"], "plan_view_added",
                     {"sheet_id": sheet["id"], "viewport_id": vid, "label": name, "bbox": box, "objects": len(changed)})
    return {"ok": True, "viewport": _vp_out(vp), "objects": len(changed), "measurements": affected,
            "note": "Set this view's scale next. Kept if the plans are read again."}


def remove_viewport(conn, ctx: RequestContext, viewport_id: int, confirm: bool = False) -> dict:
    """Take off a view a person drew. Its objects go back to the view around them (or the sheet's main view)."""
    _role(ctx, EDIT_ROLES, "remove views from plans")
    vp = _load_viewport(conn, ctx, viewport_id)
    if not vp.get("drawn_by"):
        raise InvalidInput("only a view a person drew can be taken off; the plan engine's views come back when the plans"
                           " are read again", viewport_id=vp["id"])
    sheet = _load_sheet(conn, ctx, vp["sheet_id"])
    rows = conn.execute("SELECT id, geometry_json FROM drawing_objects WHERE viewport_id = ?", (vp["id"],)).fetchall()
    _confirm(confirm, f"Take off the view \"{vp['label']}\"? Its {len(rows)} object(s) go back to the view around them.",
             viewport_id=vp["id"], objects=len(rows))
    others = [dict(v, _box=_box(v["bbox_json"])) for v in conn.execute(
        "SELECT * FROM viewports WHERE sheet_id = ? AND id != ? ORDER BY id", (sheet["id"], vp["id"]))]
    main = next((v for v in others if v["_box"] is None), None) or max(others, key=lambda v: _area(v["_box"]) if
                                                                       v["_box"] else 0, default=None)
    with service.transaction(conn):
        changed = _move_objects(conn, sheet, {r["id"]: (_view_for(_center(r["geometry_json"]), others, main),
                                                        r["geometry_json"]) for r in rows})
        from estimator.takeoff import measurements
        affected = measurements.objects_changed(conn, ctx, changed) if changed else []
        conn.execute("DELETE FROM viewports WHERE id = ?", (vp["id"],))
        try:
            conn.execute("DELETE FROM sheet_view_fixes WHERE company_id = ? AND plan_set_id = ? AND page_no = ?"
                         " AND added = 1 AND bbox_json IS ?", (ctx.company_id, sheet["plan_set_id"], sheet["page_no"],
                                                                vp["bbox_json"]))
        except Exception:  # noqa: BLE001 - older database
            pass
        ps = load_plan_set(conn, ctx, sheet["plan_set_id"])
        service._log(conn, ctx, ps["estimate_id"], "plan_view_removed",
                     {"sheet_id": sheet["id"], "viewport_id": vp["id"], "label": vp["label"], "objects": len(changed)})
    return {"ok": True, "removed": vp["id"], "objects": len(changed), "measurements": affected}


def _apply_view_fixes(conn, company: str, sheet_id: int, fixes: list[dict], engine_rows: dict) -> list[dict]:
    """After reading the plans again: put back the scales a person set on the engine's views (matched by name and
    box) and the views a person drew. Returns the drawn views (with _box) so objects can be put in them."""
    engine = list(engine_rows.values())
    scale_fixes = [f for f in fixes if not f["added"]]
    for f in scale_fixes:
        fb = _box(f["bbox_json"])
        match = None
        for v in engine:
            if (v["label"] or None) == (f["label"] or None) and _overlap(v["_box"], fb) >= 0.8:
                match = v
                break
        if match is None and len(engine) == 1 and len(scale_fixes) == 1:
            match = engine[0]                                     # one view on the sheet before and after
        if match is None:
            continue
        conn.execute("UPDATE viewports SET scale_ratio = ?, is_nts = ?, scale_method = ?, scale_confidence = '1',"
                     " scale_note = COALESCE(?, scale_note), scale_set_by = ?, scale_set_at = ?, scale_ratio_v = ? WHERE id = ?",
                     (f["scale_ratio"], f["is_nts"], f["scale_method"] or "manual", f["scale_note"], f["set_by"],
                      f["set_at"], f.get("scale_ratio_v"), match["id"]))
        match["scale_ratio"], match["is_nts"] = f["scale_ratio"], bool(f["is_nts"])
        match["scale_ratio_v"] = f.get("scale_ratio_v")
    drawn = []
    for f in fixes:
        if not f["added"]:
            continue
        vid = conn.execute("INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_note, scale_ratio,"
                           " scale_method, scale_confidence, is_nts, scale_set_by, scale_set_at, drawn_by, scale_ratio_v)"
                           " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (company, sheet_id, f["label"], f["bbox_json"], f["scale_note"], f["scale_ratio"],
                            f["scale_method"] or "none", "1" if f["scale_ratio"] or f["is_nts"] else None, f["is_nts"],
                            f["set_by"] if f["scale_ratio"] or f["is_nts"] else None,
                            f["set_at"] if f["scale_ratio"] or f["is_nts"] else None, f["set_by"], f.get("scale_ratio_v"))).lastrowid
        drawn.append({"id": vid, "label": f["label"], "scale_ratio": f["scale_ratio"], "scale_ratio_v": f.get("scale_ratio_v"), "is_nts": bool(f["is_nts"]),
                      "_box": _box(f["bbox_json"])})
    return drawn


def update_schedule_row(conn, ctx: RequestContext, row_id: int, fields: dict | None = None, mark: str | None = None,
                        confirm: bool = False) -> dict:
    """Correct a schedule row read from the plans (its mark or some of its columns). The row is marked reviewed."""
    _role(ctx, EDIT_ROLES, "correct schedules")
    row = conn.execute("SELECT r.*, s.plan_set_id FROM schedule_rows r JOIN schedules c ON c.id = r.schedule_id"
                       " JOIN sheets s ON s.id = c.sheet_id WHERE r.id = ? AND r.company_id = ?",
                       (int(row_id), ctx.company_id)).fetchone()
    if row is None:
        raise NotFound(f"schedule row {row_id} not found", row_id=row_id)
    if fields is None and mark is None:
        raise InvalidInput("give the corrected fields and/or mark")
    current = json.loads(row["fields_json"])
    changes = _fields(fields, "fields") if fields is not None else {}
    new_fields = {**current, **changes}
    new_mark = _text(mark, "mark") if mark is not None else row["mark"]
    _confirm(confirm, f"Change schedule row {row['mark'] or row['id']}"
             + (f" to mark {new_mark}" if new_mark != row["mark"] else "")
             + (f": {', '.join(f'{k} = {v}' for k, v in changes.items())}" if changes else "") + "?",
             row_id=row["id"], before={"mark": row["mark"], "fields": current},
             after={"mark": new_mark, "fields": new_fields})
    with service.transaction(conn):
        conn.execute("UPDATE schedule_rows SET mark = ?, fields_json = ?, confidence = '1', reviewed_by = ?,"
                     " reviewed_at = ? WHERE id = ?", (new_mark, json.dumps(new_fields), ctx.actor, _now(), row["id"]))
        _link_rows(conn, row["plan_set_id"], only_row_id=row["id"])
        ps = load_plan_set(conn, ctx, row["plan_set_id"])
        service._log(conn, ctx, ps["estimate_id"], "schedule_row_corrected",
                     {"row_id": row["id"], "mark": new_mark, "fields": changes},
                     before={"mark": row["mark"], "fields": current})
    r = conn.execute("SELECT * FROM schedule_rows WHERE id = ?", (row["id"],)).fetchone()
    return {"ok": True, "row": {"id": r["id"], "mark": r["mark"], "fields": json.loads(r["fields_json"]),
                                "linked_object_ids": json.loads(r["linked_object_ids"]),
                                "reviewed_by": r["reviewed_by"]}}
