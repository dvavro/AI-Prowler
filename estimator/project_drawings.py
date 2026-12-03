"""The drawings the app makes for a project - the wiring drawing and schematic from a wiring run, and AI designs - kept
with the project (2026-12-02, David: "can these DXF drawings always be downloaded automatically to AI-Prowler ... project
database folders like uploaded plans and pictures").

The app works on them in its own folders (wiring/, design/); every time one is made or redrawn a copy with a plain name
goes to projects/estimate_NNNN/drawings/, next to plans/ and bids/:

    Wiring drawing.dxf, Wiring schematic.dxf                          (the last wiring run; replaced by the next one)
    Electrical AI design v3 - plan.dxf, ... - panel schedule.dxf     (each version kept)
    C-101 SITE PLAN - AI design v2.dxf ...                             (plans from a description, each version kept)

entries() is what the project page lists (drawings_api); save_copies() is called after a wiring run and whenever an AI
design is saved. Copying never fails the work that made the drawing.
"""
from __future__ import annotations

import logging
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

from estimator import config

log = logging.getLogger("estimator.project_drawings")


def folder(estimate_id: int) -> Path:
    return config.data_dir() / "projects" / f"estimate_{int(estimate_id):04d}" / "drawings"


def _made(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
    except OSError:
        return None


def _safe(name: str) -> str:
    return re.sub(r'[<>:"/\\|?*]+', "-", name).strip() or "drawing"


def entries(estimate_id: int, current_only: bool = True) -> list[dict]:
    """Every generated drawing of the project that isn't one of its plan sets, with where it is (path), what to call it
    (title, file), and the API paths to show (svg) or download (dxf) it. current_only=False also gives approved AI
    designs (they're plan sets too, but their copy belongs in drawings/ as well)."""
    from estimator.design import draw_plans, runs
    from estimator.takeoff import wiring_run

    eid = int(estimate_id)
    out: list[dict] = []
    for what, title, note in (
            ("dxf", "Wiring drawing", "every circuit's route on the floor plan, from the last ⚡ wiring run"),
            ("schematic", "Wiring schematic", "the panel, its breakers and every circuit's conductors, from the last "
                                              "⚡ wiring run")):
        p = wiring_run.schematic_path(eid) if what == "schematic" else wiring_run.dxf_path(eid)
        if p.is_file():
            out.append({"key": f"wiring-{what}", "trade": "electrical", "title": title, "note": note, "path": p,
                        "file": f"{title}.dxf", "made_at": _made(p),
                        "svg": f"/wiring/{eid}/{what}/svg", "dxf": f"/wiring/{eid}/{what}"})
    for trade, t in runs.TRADES.items():
        if not t.get("ready"):
            continue
        st = runs.load(eid, trade)
        if not st or not st.get("rev") or st.get("status") in ("discarded", "working"):
            continue
        rev = int(st["rev"])
        approved = runs.approved_rev(st) == rev
        if approved and current_only:
            continue                                     # approved: it's a plan set already
        label = f"{t['label']} AI design (v{rev}, {'approved' if approved else 'not approved yet'})"
        note = ("the project's plans now" if approved
                else "approve it on the Measure screen to make it the project's plans")
        if trade == runs.PLANS:
            for key in draw_plans.SHEETS:
                name = draw_plans.sheet_title(key, st.get("design"))
                p = runs.sheet_path(eid, rev, key)
                if p.is_file():
                    out.append({"key": f"design-plans-{key}", "trade": trade, "title": f"{name} — {label}",
                                "note": note, "path": p, "file": f"{name} - AI design v{rev}.dxf",
                                "made_at": _made(p), "svg": f"/design/{eid}/plans/sheet/{key}/svg",
                                "dxf": f"/design/{eid}/plans/sheet/{key}"})
            continue
        for what, name in (("plan", "plan"), ("panel", "panel schedule")):
            p = runs.file_path(eid, trade, rev, what)
            if p.is_file():
                out.append({"key": f"design-{trade}-{what}", "trade": trade, "title": f"{label} — {name}",
                            "note": note, "path": p, "file": f"{t['label']} AI design v{rev} - {name}.dxf",
                            "made_at": _made(p), "svg": f"/design/{eid}/{trade}/{what}/svg",
                            "dxf": f"/design/{eid}/{trade}/{what}"})
    return out


PDF_PAGE = "17in 11in"                     # ANSI B / tabloid landscape: a drawing reads well printed at this size


def pdf(estimate_id: int, key: str, title_prefix: str = "") -> Path:
    """The drawing `key` (an entries() key) as a PDF, kept next to its DXF copy in drawings/ - made once, and again only
    when the drawing changes (2026-12-02, David: "give the option to download not only the DXF drawing but also a PDF
    of the same drawing"). Printed by the same headless browser as the quotes' PDFs (bids/render.write_pdf).
    NotFound if there's no such drawing; InvalidInput when no PDF can be made on this PC (no Edge or Chrome)."""
    import base64
    import html
    import tempfile

    from estimator.bids import render
    from estimator.errors import InvalidInput, NotFound
    from estimator.takeoff import wiring_svg

    e = next((x for x in entries(estimate_id, current_only=False) if x["key"] == key), None)
    if e is None:
        raise NotFound(f"there's no drawing '{key}' on this project")
    src: Path = e["path"]
    dest_dir = folder(estimate_id)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / _safe(Path(e["file"]).stem + ".pdf")
    if dest.is_file() and dest.stat().st_size > 0 and dest.stat().st_mtime >= src.stat().st_mtime:
        return dest
    svg = wiring_svg.get(src)
    pic = "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")
    title = html.escape((title_prefix + " — " if title_prefix else "") + e["title"])
    # The picture box is sized in inches: in print the browser doesn't stretch a flex box to the page (2026-12-02: a
    # real print filled only the top-left 60%). 17 x 11 page, 0.35 in margins, title and note take ~0.6 in.
    page = (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{title}</title><style>"
            f"@page {{ size: {PDF_PAGE}; margin: 0.35in; }} html, body {{ margin: 0; }}"
            "body { font: 11pt Arial, sans-serif; }"
            "h1 { font-size: 13pt; margin: 0 0 4px; } .made { color: #555; font-size: 9pt; margin: 0 0 4px; }"
            ".pic { width: 16.3in; height: 9.55in; display: flex; align-items: center; justify-content: center; }"
            "img { width: 100%; height: 100%; object-fit: contain; }"
            f"</style></head><body><h1>{title}</h1>"
            f"<p class='made'>{html.escape(e.get('note') or '')}</p>"
            f"<div class='pic'><img src='{pic}' alt='{title}'></div></body></html>")
    tmp = dest.with_suffix(".tmp.pdf")
    with tempfile.TemporaryDirectory(prefix="estimator_drawing_", ignore_cleanup_errors=True) as d:
        page_path = Path(d) / "drawing.html"
        page_path.write_text(page, encoding="utf-8")
        why = render.write_pdf(page_path, tmp)
    if why or not tmp.is_file():
        try:
            tmp.unlink()
        except OSError:
            pass
        raise InvalidInput("the PDF couldn't be made on this PC (it needs Microsoft Edge or Google Chrome)"
                           + (f": {why.split(' (')[0]}" if why else "") + " - the DXF download still works")
    tmp.replace(dest)
    return dest


def save_copies(estimate_id: int) -> list[Path]:
    """Copy the project's generated drawings into its drawings/ folder (only what's new or changed). Never raises."""
    done: list[Path] = []
    try:
        items = entries(estimate_id, current_only=False)
        if not items:
            return done
        dest_dir = folder(estimate_id)
        dest_dir.mkdir(parents=True, exist_ok=True)
        for e in items:
            src, dest = e["path"], dest_dir / _safe(e["file"])
            try:
                if dest.is_file() and dest.stat().st_size == src.stat().st_size \
                        and dest.stat().st_mtime >= src.stat().st_mtime:
                    continue
                shutil.copy2(src, dest)
                done.append(dest)
            except OSError as exc:
                log.warning("drawing %s not copied to the project folder: %s", src.name, exc)
    except Exception as exc:  # noqa: BLE001 - keeping a copy must never break the run that made the drawing
        log.warning("project drawings for estimate %s not copied: %s", estimate_id, exc)
    return done
