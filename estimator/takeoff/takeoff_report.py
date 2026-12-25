"""The takeoff report (takeoff parity F7, 2026-12-03): what was measured, where, by whom - to hand to a customer, a GC or
a crew, the way zzTakeoff and PlanSwift users print theirs.

est_export(kind="takeoff") writes it to the Estimator's exports folder as:
- pdf  - a scope summary at the top, then per trade and sheet every approved measurement (quantity, unit, slope and
         the true quantity along it, where it came from, who approved it and when) with a small picture of the sheet
         area with the measurement drawn on it. Made with the same headless browser as the bid PDF; with no browser
         the HTML is kept and the result says so;
- html - the same page;
- what to check before relying on it, and what a person looked at and said is OK (takeoff_checks.py), after the scope;
- xlsx - a Summary sheet (the scope summary and the priced totals per trade question) and a Measurements sheet;
- csv  - the measurement rows.

The scope summary is drafted from the approved totals ("Concrete: 1,850 sq ft slab area, 168 lf footing ...").
The person (or the AI, in chat) edits it before export; whatever text is given is printed as it is. Waiting
(proposed) measurements are left out unless asked for, and then marked "not approved". Read only: nothing changes.
"""
from __future__ import annotations

import base64
import html
import io
import json
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import InvalidInput
from estimator.estimating import service

FORMATS = ("pdf", "html", "xlsx", "csv")
COLUMNS = ("Trade", "Sheet", "Measurement", "Question", "Quantity", "Unit", "Slope", "Along the slope", "Room",
           "Source", "Status", "Approved by", "Approved")
AGENT_SOURCES = {"llm-takeoff": "AI (read from the plans)", "wiring-takeoff": "AI (wiring run)"}
SNAP_PX = 460                     # the picture's long side
MAX_SNAPSHOTS = 400              # 2026-12-24: a civil job has close to 200; past the limit the report says pictures were left out


def _registry():
    from estimator.modules import get_registry
    return get_registry()


def _num(v) -> str:
    d = Decimal(str(v))
    return f"{d:,.2f}".rstrip("0").rstrip(".") if d != d.to_integral_value() else f"{int(d):,}"


def source_of(m: dict) -> str:
    calc = json.loads(m.get("calc_json") or "{}")
    if calc.get("import"):
        return "imported (" + str(calc["import"].get("source") or "takeoff file") + ")"
    if calc.get("source") == "llm" or m.get("method") == "ai" or (m.get("proposed_by") or "") in AGENT_SOURCES:
        return AGENT_SOURCES.get(m.get("proposed_by") or "", "AI")
    if (m.get("proposed_by") or "").startswith("agent:"):
        return "agent"
    if m.get("method") == "typed":
        return "typed in"
    return "measured on the plans"


def gather(conn, ctx: RequestContext, estimate_id: int, include_waiting: bool = False) -> dict:
    """The report's content: the estimate, trades -> sheets -> measurement rows, and the approved totals."""
    from estimator.takeoff import measurements as ms
    est = service.get_estimate(conn, ctx, int(estimate_id))
    reg = _registry()
    statuses = ("approved", "proposed") if include_waiting else ("approved",)
    rows = [dict(r) for r in conn.execute(
        f"SELECT * FROM measurements WHERE company_id = ? AND estimate_id = ? AND status IN "
        f"({','.join('?' * len(statuses))}) ORDER BY module_id, sheet_id, feeds, id",
        (ctx.company_id, est["id"], *statuses))]
    sheet_ids = sorted({r["sheet_id"] for r in rows if r["sheet_id"]})
    sheets = {}
    if sheet_ids:
        for s in conn.execute(f"SELECT id, plan_set_id, page_no, sheet_no, title, units, width, height, image_path"
                              f" FROM sheets WHERE id IN ({','.join('?' * len(sheet_ids))})", sheet_ids):
            sheets[s["id"]] = dict(s)
    trades: dict[str, dict] = {}
    for r in rows:
        mid = r["module_id"] or "other"
        try:
            mod = reg.get(mid)
            trade, qlabel = mod.name, (mod.question(r["feeds"]).label if r["feeds"] else "")
        except Exception:  # noqa: BLE001 - a trade or question that's gone: name it as stored
            trade, qlabel = mid.replace("_", " ").title(), (r["feeds"] or "").replace("_", " ")
        out = ms._out(r)
        s = sheets.get(r["sheet_id"]) or {}
        sheet_name = (s.get("sheet_no") or (f"page {s['page_no']}" if s.get("page_no") else "")) if s else ""
        item = {"id": r["id"], "trade": trade, "module_id": mid, "sheet": sheet_name or "no sheet",
                "sheet_title": s.get("title") or "", "sheet_id": r["sheet_id"], "label": r["label"] or qlabel,
                "question": qlabel, "qty": r["qty"], "unit": r["unit"], "slope": out.get("slope"),
                "true_qty": out.get("true_qty"), "room": r["room"] or "", "source": source_of(r),
                "status": r["status"], "approved_by": r["approved_by"] or "",
                "approved_at": (r["approved_at"] or "")[:10], "geometry": _geometry(conn, r)}
        t = trades.setdefault(mid, {"module_id": mid, "trade": trade, "sheets": {}})
        t["sheets"].setdefault(item["sheet"], {"sheet": item["sheet"], "title": item["sheet_title"],
                                               "sheet_id": r["sheet_id"], "rows": []})["rows"].append(item)
    approved = ms.approved_answers(conn, ctx, est["id"])
    totals = []
    for mid, answers in approved.items():
        try:
            mod = reg.get(mid)
        except Exception:  # noqa: BLE001
            continue
        for qid, v in answers.items():
            try:
                q = mod.question(qid)
            except KeyError:
                continue
            if qid == ms.PITCH_FACTOR_QUESTION:
                continue
            totals.append({"module_id": mid, "trade": mod.name, "question": q.label, "qty": v, "unit": q.unit or ""})
    return {"estimate": {"id": est["id"], "title": est.get("title") or f"Estimate {est['id']}",
                         "revision": est.get("revision"), "status": est.get("status")},
            "trades": [{**t, "sheets": list(t["sheets"].values())} for t in trades.values()],
            "totals": totals, "count": len(rows), "sheets": sheets, "include_waiting": include_waiting}


def _geometry(conn, m: dict) -> list | None:
    """Shapes to draw for a measurement: its own drawn shape, else the drawing objects it was measured from."""
    shapes = []
    if m.get("geometry_json"):
        try:
            g = json.loads(m["geometry_json"])
            if g.get("points"):
                shapes.append(g)
        except ValueError:
            pass
    if not shapes:
        try:
            ids = [int(i) for i in json.loads(m.get("source_object_ids") or "[]")][:200]
        except (ValueError, TypeError):
            ids = []
        if ids:
            for o in conn.execute(f"SELECT geometry_json FROM drawing_objects WHERE id IN ({','.join('?' * len(ids))})",
                                  ids):
                try:
                    g = json.loads(o["geometry_json"] or "{}")
                except ValueError:
                    continue
                if g.get("points"):
                    shapes.append(g)
    return shapes or None


def draft_summary(data: dict) -> str:
    """One paragraph from the approved totals - the person edits it before it's printed."""
    unit_words = {"sqft": "sq ft", "lf": "lf", "ft": "ft", "ea": "", "cuyd": "cu yd", "sq": "squares", "sy": "sq yd"}
    by_trade: dict[str, list[str]] = {}
    for t in data["totals"]:
        if not t["qty"]:
            continue
        u = unit_words.get(t["unit"], t["unit"])
        by_trade.setdefault(t["trade"], []).append(f"{_num(t['qty'])}{(' ' + u) if u else ''} {t['question'].lower()}")
    if not by_trade:
        return f"{data['estimate']['title']}: no approved measurements yet."
    parts = [f"{trade}: {', '.join(items)}" for trade, items in by_trade.items()]
    return f"{data['estimate']['title']} - " + "; ".join(parts) + "."


# ---------------------------------------------------------------- the sheet pictures

def snapshot(sheet: dict, shapes: list) -> str | None:
    """A PNG (base64) of the sheet around the shapes, with them drawn on it; None when there's no picture to cut."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None
    path = Path(sheet.get("image_path") or "")
    try:
        w, h = float(sheet.get("width") or 0), float(sheet.get("height") or 0)
    except (TypeError, ValueError):
        return None
    if not shapes or not path.is_file() or w <= 0 or h <= 0:
        return None
    pts = [(float(p[0]), float(p[1])) for g in shapes for p in g["points"] if len(p) >= 2]
    if not pts:
        return None
    try:
        with Image.open(path) as src:
            img = src.convert("RGB")
    except Exception:  # noqa: BLE001 - a picture that won't open is no picture
        return None
    kx, ky = img.width / w, img.height / h
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    pad = max(max(xs) - min(xs), max(ys) - min(ys)) * 0.25 + 0.75 * (w / 36)
    x0, x1 = max(0, (min(xs) - pad) * kx), min(img.width, (max(xs) + pad) * kx)
    y0, y1 = max(0, (min(ys) - pad) * ky), min(img.height, (max(ys) + pad) * ky)
    if x1 - x0 < 4 or y1 - y0 < 4:
        return None
    crop = img.crop((int(x0), int(y0), int(x1), int(y1)))
    draw = ImageDraw.Draw(crop, "RGBA")
    lw = max(2, int(max(crop.width, crop.height) / 150))
    for g in shapes:
        q = [((float(p[0]) * kx - x0), (float(p[1]) * ky - y0)) for p in g["points"] if len(p) >= 2]
        if g.get("type") == "point":                         # places, not a shape: the pipe notes or inlets it was read from, each circled
            r = lw * 3
            for x, y in q:
                draw.ellipse((x - r, y - r, x + r, y + r), outline=(220, 38, 38, 255), width=lw)
        elif g.get("type") == "polygon" and len(q) >= 3:
            draw.polygon(q, fill=(220, 38, 38, 40), outline=(220, 38, 38, 255))
            draw.line(q + [q[0]], fill=(220, 38, 38, 255), width=lw)
        elif len(q) >= 2:
            draw.line(q, fill=(220, 38, 38, 255), width=lw)
        else:
            r = lw * 3
            draw.ellipse((q[0][0] - r, q[0][1] - r, q[0][0] + r, q[0][1] + r), outline=(220, 38, 38, 255), width=lw)
    scale = SNAP_PX / max(crop.width, crop.height)
    if scale < 1:
        crop = crop.resize((max(1, int(crop.width * scale)), max(1, int(crop.height * scale))))
    buf = io.BytesIO()
    crop.save(buf, "PNG", optimize=True)
    return base64.b64encode(buf.getvalue()).decode("ascii")


# ---------------------------------------------------------------- writing

def _e(t) -> str:
    return html.escape(str(t if t is not None else ""))


def _checks_html(got: dict | None) -> str:
    if not got or not (got["open"] or got["passed"]):
        return ""
    from estimator.takeoff.takeoff_checks import line
    out = ["<div class='check'><h2>Check before you rely on this</h2>"]
    out.append("<ul>" + "".join(f"<li>{_e(line(c))}</li>" for c in got["open"]) + "</ul>" if got["open"] else "<p>Nothing is left to check.</p>")
    if got["passed"]:
        out.append("<h3>Looked at, and OK</h3><ul class='d'>" + "".join(
            f"<li>{_e(line(c))} <b>OK</b>, {_e(c['waived_by'])} {_e(c['waived_at'][:10])}{': ' + _e(c['reason']) if c['reason'] else ''}</li>" for c in got["passed"]) + "</ul>")
    return "".join(out) + "</div>"


def report_html(data: dict, summary: str, company: str = "", snapshots: bool = True) -> str:
    est = data["estimate"]
    made = left_out = 0
    parts = [f"<h1>Takeoff report</h1><p class='sub'>{_e(est['title'])} &middot; estimate {est['id']}"
             f"{' rev ' + _e(est['revision']) if est.get('revision') else ''}"
             f"{' &middot; ' + _e(company) if company else ''} &middot; {datetime.now():%B %d, %Y}</p>",
             f"<div class='summary'><h2>Scope</h2><p>{_e(summary)}</p></div>", _checks_html(data.get("checks"))]
    if data["totals"]:
        parts.append("<h2>Totals (approved, priced)</h2><table><tr><th>Trade</th><th>Quantity</th>"
                     "<th class='n'>Amount</th></tr>"
                     + "".join(f"<tr><td>{_e(t['trade'])}</td><td>{_e(t['question'])}</td>"
                               f"<td class='n'>{_num(t['qty'])} {_e(t['unit'])}</td></tr>" for t in data["totals"])
                     + "</table>")
    for t in data["trades"]:
        parts.append(f"<h2>{_e(t['trade'])}</h2>")
        for s in t["sheets"]:
            parts.append(f"<h3>Sheet {_e(s['sheet'])}{(' - ' + _e(s['title'])) if s['title'] else ''}</h3>")
            for r in s["rows"]:
                pic = None
                sheet = data["sheets"].get(r["sheet_id"]) if r["sheet_id"] else None
                if snapshots and sheet and r["geometry"] and made >= MAX_SNAPSHOTS:
                    left_out += 1
                elif snapshots and sheet and r["geometry"]:
                    pic = snapshot(sheet, r["geometry"])
                    made += 1 if pic else 0
                slope = (f"<br>at {_e(r['slope'])}: <b>{_num(r['true_qty'])} {_e(r['unit'])}</b> along the slope"
                         if r["slope"] and r["slope"] != "flat" and r["true_qty"] else "")
                waiting = "" if r["status"] == "approved" else " <span class='waiting'>not approved</span>"
                parts.append(
                    "<div class='m'>" + (f"<img src='data:image/png;base64,{pic}' alt=''>" if pic else "")
                    + f"<div><b>{_e(r['label'])}</b>{waiting}<br><span class='q'>{_num(r['qty'])} {_e(r['unit'])}</span>"
                    + f"{slope}<br><span class='d'>{_e(r['question'])}{(' &middot; ' + _e(r['room'])) if r['room'] else ''}"
                    + f" &middot; {_e(r['source'])}"
                    + (f" &middot; approved by {_e(r['approved_by'])} {_e(r['approved_at'])}" if r["approved_by"] else "")
                    + "</span></div></div>")
    if left_out:
        parts.append(f"<p class='d'>The last {left_out} measurements have no picture, to keep the file a size that can be emailed.</p>")
    if not data["trades"]:
        parts.append("<p>No approved measurements yet.</p>")
    css = ("body{font-family:Segoe UI,Arial,sans-serif;color:#1f2933;margin:28px;font-size:12px}"
           "h1{margin:0;font-size:22px}h2{font-size:16px;margin:22px 0 6px;border-bottom:1px solid #d6dbe1}"
           "h3{font-size:13px;margin:14px 0 6px;color:#3e4c59}.sub{color:#616e7c;margin:2px 0 14px}"
           ".summary{background:#f4f7fb;border:1px solid #d6dbe1;border-radius:6px;padding:4px 12px}"
           "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #e4e7eb;padding:4px 6px;text-align:left}"
           ".check{border:1px solid #e0a83a;background:#fffaf0;border-radius:6px;padding:4px 12px;margin-top:12px}.check li{margin:3px 0}"
           ".n{text-align:right}.m{display:flex;gap:12px;align-items:flex-start;padding:8px 0;border-bottom:1px solid #eef0f3;"
           "page-break-inside:avoid}.m img{width:230px;border:1px solid #d6dbe1;border-radius:4px}.q{font-size:15px}"
           ".d{color:#616e7c}.waiting{color:#a35d00;font-weight:600}@page{margin:14mm}")
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>Takeoff report - {_e(est['title'])}</title>"
            f"<style>{css}</style></head><body>" + "".join(parts) + "</body></html>")


def _rows(data: dict) -> list[tuple]:
    out = []
    for t in data["trades"]:
        for s in t["sheets"]:
            for r in s["rows"]:
                out.append((t["trade"], r["sheet"], r["label"], r["question"], r["qty"], r["unit"], r["slope"] or "",
                            r["true_qty"] or "", r["room"], r["source"], r["status"], r["approved_by"], r["approved_at"]))
    return out


def export(conn, ctx: RequestContext, estimate_id: int, fmt: str = "pdf", *, summary: str | None = None,
           include_waiting: bool = False, snapshots: bool = True, include_checks: bool = True) -> dict:
    from estimator import exports
    from estimator.takeoff import takeoff_checks
    fmt = (fmt or "pdf").lower().lstrip(".")
    if fmt not in FORMATS:
        raise InvalidInput("a takeoff report can be pdf, html, xlsx or csv", field="format")
    data = gather(conn, ctx, estimate_id, include_waiting)
    data["checks"] = takeoff_checks.printed(takeoff_checks.checks(conn, ctx, estimate_id)) if include_checks else None
    text = (summary or "").strip() or draft_summary(data)
    if len(text) > 3000:
        raise InvalidInput("keep the scope summary under 3,000 characters", field="summary")
    est = data["estimate"]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = f"takeoff_{est['id']}_v{est.get('revision') or 1}_{stamp}"
    folder = exports.exports_dir()
    note = None
    rows = _rows(data)
    if fmt in ("pdf", "html"):
        from estimator.bids import render
        page = folder / f"{base}.html"
        company = ""
        try:
            from estimator.bids import service as bid_service
            company = (bid_service._company(conn, ctx.company_id) or {}).get("name") or ""
        except Exception:  # noqa: BLE001 - no company profile: the report just has no company name
            company = ""
        page.write_text(report_html(data, text, company, snapshots), encoding="utf-8")
        path = page
        if fmt == "pdf":
            pdf = folder / f"{base}.pdf"
            why = render.write_pdf(page, pdf)
            if why is None:
                path = pdf
            else:
                note = why.replace("HTML bid", "HTML report") + "; the HTML report is ready to print instead"
                fmt = "html"
    elif fmt == "xlsx":
        path = folder / f"{base}.xlsx"
        exports._write_xlsx(path, {
            "Summary": (("Item", "Amount"), [("Scope", text)] + [(f"{t['trade']}: {t['question']}",
                                                                   f"{_num(t['qty'])} {t['unit']}") for t in data["totals"]]),
            **({"Check": (("Check before you rely on this", "OK'd by", "Why"), [(takeoff_checks.line(c), "", "") for c in data["checks"]["open"]] + [
                (takeoff_checks.line(c), f"{c['waived_by']} {c['waived_at'][:10]}", c["reason"]) for c in data["checks"]["passed"]])} if data["checks"] and (data["checks"]["open"] or data["checks"]["passed"]) else {}),
            "Measurements": (COLUMNS, rows)})
    else:
        path = folder / f"{base}.csv"
        exports._write_csv(path, {"Measurements": (COLUMNS, rows)})
    return {"ok": True, "path": str(path), "file": path.name, "format": fmt, "summary": text,
            "what": f"takeoff report for estimate {est['id']} ({est['title']}): {len(rows)} measurement(s)",
            "measurements": len(rows), **({"note": note} if note else {})}
