"""The plan sheets of a trade's project as pictures to look at on a phone (2026-12-29, the owner: "if an estimate is done on a trade will those images
be available on the cell phone to view just like you did for the services").

A service job has its marked-up maps and photos (estimating/job_pictures.py); a trade has plan sheets with what was measured on them. Each measured
sheet is shown whole, every trade's approved measurements drawn in a color of its own, the trades named on top. When nothing was measured from the
plans, the sheets themselves. Drawn when asked for, so it's always how the project is now. No sizes of money, so field crew may see them.
"""
from __future__ import annotations

import io
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import NotFound

MOST = 20                             # sheets on one job; a plan set can have hundreds
MAX_PX = 2600                         # the long side: still sharp when a phone is held close
COLORS = ((220, 38, 38), (37, 99, 235), (22, 163, 74), (217, 119, 6), (147, 51, 234), (8, 145, 178), (219, 39, 119), (101, 67, 33))
_SHEET = ("SELECT s.id, s.page_no, s.sheet_no, s.title, s.width, s.height, s.image_path FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id"
          " WHERE p.company_id = ? AND p.estimate_id = ?")


def _estimate(conn, ctx, estimate_id: int) -> int:
    from estimator.estimating import service
    return int(service._load_row(conn, ctx, int(estimate_id))["id"])          # NotFound unless it's this company's


def _trade(module_id: str) -> str:
    from estimator.modules import get_registry
    try:
        return get_registry().get(module_id).name
    except Exception:  # noqa: BLE001 - a trade that's gone: as it's stored
        return str(module_id or "Other").replace("_", " ").capitalize()


def _there(s) -> bool:
    return bool(s["image_path"]) and Path(s["image_path"]).is_file()


def _name(s) -> str:
    return " ".join(x for x in (s["sheet_no"] or f"Page {s['page_no']}", s["title"] or "") if x)


def listing(conn, ctx: RequestContext, estimate_id: int) -> list[dict]:
    """[{sheet_id, name, trades}]: the measured sheets, or every sheet of the newest plans when none was measured."""
    eid = _estimate(conn, ctx, estimate_id)
    on: dict[int, set] = {}
    for r in conn.execute("SELECT DISTINCT sheet_id, module_id FROM measurements WHERE company_id = ? AND estimate_id = ? AND status = 'approved' AND sheet_id IS NOT NULL"
                          " AND (geometry_json IS NOT NULL OR COALESCE(source_object_ids, '[]') NOT IN ('', '[]'))", (ctx.company_id, eid)):
        on.setdefault(r[0], set()).add(r[1])
    rows = [s for s in conn.execute(_SHEET + (f" AND s.id IN ({','.join('?' * len(on))})" if on else
                                             " AND p.id NOT IN (SELECT supersedes_plan_set_id FROM plan_sets WHERE supersedes_plan_set_id IS NOT NULL)")
                                    + " ORDER BY p.id, s.page_no", (ctx.company_id, eid, *on)) if _there(s)]
    return [{"sheet_id": s["id"], "estimate_id": eid, "name": _name(s), "trades": sorted(_trade(m) for m in on.get(s["id"], ()))} for s in rows[:MOST]]


def _font(px: int):
    from PIL import ImageFont
    try:
        return ImageFont.load_default(size=px)
    except TypeError:                                                         # pragma: no cover - a Pillow from before 10.1
        return ImageFont.load_default()


def picture(conn, ctx: RequestContext, estimate_id: int, sheet_id: int) -> bytes:
    """The whole sheet as a JPEG with its approved measurements on it."""
    from PIL import Image, ImageDraw

    from estimator.takeoff.takeoff_report import _geometry
    eid = _estimate(conn, ctx, estimate_id)
    s = conn.execute(_SHEET + " AND s.id = ?", (ctx.company_id, eid, int(sheet_id))).fetchone()
    if s is None or not _there(s):
        raise NotFound("this sheet has no picture", sheet_id=sheet_id)
    with Image.open(s["image_path"]) as src:
        img = src.convert("RGB")
    img.thumbnail((MAX_PX, MAX_PX))
    trades: dict[str, list] = {}
    for m in conn.execute("SELECT * FROM measurements WHERE company_id = ? AND estimate_id = ? AND sheet_id = ? AND status = 'approved' ORDER BY id", (ctx.company_id, eid, s["id"])):
        shapes = _geometry(conn, dict(m))
        if shapes:
            trades.setdefault(_trade(m["module_id"]), []).extend(shapes)
    try:
        kx, ky = img.width / float(s["width"]), img.height / float(s["height"])
    except (TypeError, ValueError, ZeroDivisionError):
        trades = {}
    if trades:
        draw, lw = ImageDraw.Draw(img, "RGBA"), max(3, max(img.size) // 500)
        color = {t: COLORS[i % len(COLORS)] for i, t in enumerate(sorted(trades))}
        for t, shapes in trades.items():
            c = color[t]
            for g in shapes:
                q = [(float(p[0]) * kx, float(p[1]) * ky) for p in g["points"] if len(p) >= 2]
                if g.get("type") == "polygon" and len(q) >= 3:
                    draw.polygon(q, fill=c + (60,))
                    draw.line(q + [q[0]], fill=c + (255,), width=lw, joint="curve")
                elif g.get("type") != "point" and len(q) >= 2:
                    draw.line(q, fill=c + (255,), width=lw, joint="curve")
                else:                                                          # places, each circled
                    for x, y in q:
                        draw.ellipse((x - lw * 3, y - lw * 3, x + lw * 3, y + lw * 3), outline=c + (255,), width=lw)
        # the trades and their colors, on a strip over the sheet so nothing of it is covered
        px = max(18, img.width // 34)                                          # readable on a phone without coming closer
        font, pad, x, y, spots = _font(px), px // 2, px // 2, px // 2, []
        for t, c in sorted(color.items()):
            wide = int(draw.textlength(t, font=font)) + px * 3
            if x > pad and x + wide > img.width:
                x, y = pad, y + px * 2
            spots.append((x, y, t, c))
            x += wide
        out = Image.new("RGB", (img.width, img.height + y + px * 2), "white")
        out.paste(img, (0, y + px * 2))
        top = ImageDraw.Draw(out)
        for x, y, t, c in spots:
            top.rectangle((x, y, x + px, y + px), fill=c)
            top.text((x + px * 1.4, y - px * 0.1), t, fill=(20, 20, 20), font=font)
        img = out
    f = io.BytesIO()
    img.save(f, "JPEG", quality=85)
    return f.getvalue()
