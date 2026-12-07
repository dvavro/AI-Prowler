"""Roof plans (2026-12-04, human-style fixtures F1): the roof's outer outline is the roof area, seen from above.

A roof plan draws the eaves as one closed outline and the hips, valleys and ridges inside it. Read as a floor plan, those
lines cut the outline into facets and a material note ("ARCHITECTURAL SHINGLES") picked only the facet it sat in - a hip
roof read at a third of its size. Here every closed piece of the view is joined, and each joined outline is one roof
area (layer ROOF, labelled "roof · <note> (<n> facets)"), so the area is the same whether the hips are drawn or not.
The plan area is level; the roof's pitch is set on the measurement or in the trade (slope = pitch factor).
"""
from __future__ import annotations

import re

from estimator.plan_engine import site

ROOF_VIEW_RE = re.compile(r"\bROOF\s+PLAN\b", re.I)
NOT_ROOF_RE = re.compile(r"\bFRAMING\b|\bELEVATIONS?\b|\bSECTIONS?\b|\bDETAILS?\b", re.I)
ROOF_NOTE_RE = re.compile(r"SHINGLE|METAL|TILE|MEMBRANE|TPO|EPDM|\bPVC\b|MOD(IFIED)?\s*BIT|BUILT[- ]UP|SLATE|SHAKE|"
                          r"STANDING\s+SEAM|ROOFING|\bROOF\b", re.I)
MIN_ROOF_SQFT = 40.0


def is_roof_view(label: str | None, discipline: str | None = None) -> bool:
    lab = label or ""
    if NOT_ROOF_RE.search(lab):
        return False
    if ROOF_VIEW_RE.search(lab):
        return True
    return discipline == "roof" and not site.NOT_SITE_RE.search(lab)     # a roof sheet's unnamed or "MAIN" view


def outlines(segments, *, min_area: float, max_area: float):
    """[(outline polygon, facet count)] from the line work: the closed pieces joined into outer outlines."""
    try:
        from shapely.geometry import LineString, MultiPolygon, Polygon
        from shapely.ops import polygonize, unary_union
    except ImportError:
        return None
    segs = site.drop_hatching(segments)
    if len(segs) < 3:
        return []
    faces = [p for p in polygonize(unary_union([LineString(s) for s in segs])) if p.area > 1e-9]
    if not faces:
        return []
    joined = unary_union([f.buffer(0) for f in faces])
    parts = list(joined.geoms) if isinstance(joined, MultiPolygon) else [joined]
    out = []
    for part in parts:
        shell = Polygon(part.exterior)                      # holes (a skylight, a chimney) are still roof to buy
        if not (min_area <= shell.area <= max_area):
            continue
        n = sum(1 for f in faces if f.area >= 0.01 * shell.area and shell.buffer(1e-6).contains(f))
        out.append((shell, max(n, 1)))
    return out


def find(page, vp: dict, segments, ratio: float | None) -> tuple[list[dict], list[str]]:
    """(objects, notes) for one roof plan view of a PDF page. ratio: real inches per paper inch."""
    label = (vp.get("label") or vp.get("key") or "roof plan").strip()
    vb = vp["bbox"]
    view_area = (vb[2] - vb[0]) * (vb[3] - vb[1])
    min_area = MIN_ROOF_SQFT * 144 / (ratio * ratio) if ratio else 0.25
    got = outlines(segments, min_area=min_area, max_area=0.95 * view_area)
    if got is None:
        return [], [f"{label}: the roof outline needs the 'shapely' package"]
    if not got:
        return [], [f"{label}: no closed roof outline found - draw the roof in Measure"]
    from shapely.geometry import Point
    notes_in = []
    for ln in page.lines:
        cx, cy = (ln.x0 + ln.x1) / 2, (ln.top + ln.bottom) / 2
        t = ln.text.strip()
        if vb[0] <= cx <= vb[2] and vb[1] <= cy <= vb[3] and t and ROOF_NOTE_RE.search(t) and not ROOF_VIEW_RE.search(t):
            notes_in.append((t, Point(cx, cy)))
    objects, notes = [], []
    for shell, n in sorted(got, key=lambda g: -g[0].area):
        note = next((t for t, p in notes_in if shell.contains(p)), "")
        pts = site._ring(shell, 0.005)
        if len(pts) < 3:
            continue
        text = "roof" + (f" · {site._clean(note)}" if note else "") + (f" ({n} facets)" if n > 1 else "")
        objects.append({"viewport": vp["key"], "kind": "polygon", "layer": "ROOF", "label": text[:100],
                        "geometry": {"type": "polygon", "points": pts}, "source": "vector", "confidence": 0.65})
    if not ratio:
        notes.append(f"{label}: no scale, so the roof area can't be measured; set the scale")
    notes.append(f"{label}: read as a roof plan - the outline is the roof area seen from above; set the pitch for "
                 "the true area")
    return objects, notes
