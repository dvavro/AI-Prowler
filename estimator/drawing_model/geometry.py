"""Measuring the drawing model: scale notes, typed distances, lengths and areas.

Everything is exact Decimal math (no floats), and results are in feet, square feet and counts.

Units on a sheet:
- "paper_in": the geometry is in inches on the paper (PDFs, scans, photos). A viewport's scale turns it into real
  size: scale_ratio is real length per paper length, so 1/4" = 1'-0" is 48 and 1" = 20' is 240.
- "ft", "in", "m", "cm", "mm": the geometry is already real size (CAD drawings); no scale is needed.

A viewport marked NTS ("not to scale") is never measured, and paper geometry with no known scale isn't either:
those objects keep real_units = None so nothing guesses a size.
"""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation

from estimator.errors import InvalidInput

GEOMETRY_TYPES = ("point", "line", "polyline", "polygon")
MIN_POINTS = {"point": 1, "line": 2, "polyline": 2, "polygon": 3}
MAX_POINTS = 20000
REAL_UNITS = {"ft": Decimal(1), "in": Decimal(1) / 12, "m": Decimal("3.280839895013123"),
              "cm": Decimal("0.03280839895013123"), "mm": Decimal("0.003280839895013123")}
SHEET_UNITS = ("paper_in",) + tuple(REAL_UNITS)
TWO = Decimal("0.01")
NTS_RE = re.compile(r"^\s*(?:n\.?\s*t\.?\s*s\.?|not\s+to\s+scale)\s*$", re.I)


def dec(value, field: str = "value") -> Decimal:
    try:
        d = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        raise InvalidInput(f"{field} must be a number", field=field) from None
    if not d.is_finite():
        raise InvalidInput(f"{field} must be a number", field=field)
    return d


def q(d: Decimal) -> str:
    return str(d.quantize(TWO))


# ---------------------------------------------------------------- scale notes and typed distances

_FRACTION = r"(\d+(?:\.\d+)?(?:[\s-]+\d+/\d+)?|\d+/\d+)"


def _number(text: str) -> Decimal:
    """'1/4', '1-1/2', '1 1/2', '3', '0.25' -> Decimal."""
    text = text.strip()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)[\s-]+(\d+)/(\d+)", text)
    if m:
        return Decimal(m.group(1)) + Decimal(m.group(2)) / Decimal(m.group(3))
    m = re.fullmatch(r"(\d+)/(\d+)", text)
    if m:
        if Decimal(m.group(2)) == 0:
            raise InvalidInput("a fraction can't divide by zero")
        return Decimal(m.group(1)) / Decimal(m.group(2))
    return dec(text)


def parse_scale(note: str) -> tuple[Decimal | None, bool]:
    """A scale note from a drawing -> (scale_ratio, is_nts).

    1/4" = 1'-0" -> 48;  3/16" = 1'-0" -> 64;  1" = 20' -> 240;  1:100 -> 100;  NTS -> (None, True).
    """
    if note is None or not str(note).strip():
        raise InvalidInput("the scale note is empty")
    text = str(note).strip()
    text = re.sub(r"^\s*scale\s*[:=]?\s*", "", text, flags=re.I).strip()
    if NTS_RE.match(text):
        return None, True
    if re.fullmatch(r"full(\s+size)?", text, re.I):
        return Decimal(1), False
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*:\s*(\d+(?:\.\d+)?)", text)
    if m:
        a, b = Decimal(m.group(1)), Decimal(m.group(2))
        if a <= 0 or b <= 0:
            raise InvalidInput(f"'{note}' isn't a scale I can use")
        return b / a, False
    if "=" in text:
        left, right = (s.strip() for s in text.split("=", 1))
        paper_in = parse_length(left, default_unit="in") * 12
        real_in = parse_length(right, default_unit="ft") * 12
        if paper_in <= 0 or real_in <= 0:
            raise InvalidInput(f"'{note}' isn't a scale I can use")
        return real_in / paper_in, False
    raise InvalidInput(f"I can't read the scale note '{note}'. Try 1/4\" = 1'-0\", 1\" = 20', 1:100 or NTS")


# 2026-12-23 (David: "support both vertical and horizontal scaling where they can be different"): profiles and cross
# sections stretch the heights. HORIZONTAL/VERTICAL = 20'/2' · H: 1"=20' V: 1"=5' · 1"=40' HORIZ., 1"=4' VERT.
_ACROSS, _UP = r"(?:HORIZONTAL|HORIZ|HOR|H)\b\.?", r"(?:VERTICAL|VERT|V)\b\.?"
_ONE_SCALE = (r"(\d+(?:\s*-?\s*\d+/\d+|/\d+)?\s*(?:\"|IN\b\.?)\s*=\s*\d+(?:\.\d+)?\s*(?:'|FT\b\.?|FEET\b)(?:\s*-?\s*\d+(?:\s*\d+/\d+)?\s*\")?"
              r"|\d+\s*:\s*\d+(?:\.\d+)?)")
_BOTH = re.compile(_ACROSS + r"\s*[/&]\s*" + _UP + r"\s*(?:SCALE)?\s*[:=]?\s*(?:1\s*\"\s*=\s*)?(\d+(?:\.\d+)?)\s*(?:'|FT\b\.?)?\s*/\s*(?:1\s*\"\s*=\s*)?(\d+(?:\.\d+)?)\s*(?:'|FT\b\.?)")


def _plain(note) -> str:
    s = str(note or "").upper()
    for a, b in (("’", "'"), ("′", "'"), ("‘", "'"), ("”", '"'), ("″", '"'), ("“", '"'), ("''", '"')):
        s = s.replace(a, b)
    return re.sub(r"\s+", " ", s).strip()


def one_way(note, up: bool) -> str | None:
    """The scale written for one direction: '1"=5\'' from "VERT. SCALE: 1"=5'" (up) - or None."""
    word, s = _UP if up else _ACROSS, _plain(note)
    m = re.search(r"\b" + word + r"\s*(?:SCALE)?\s*[:=]?\s*" + _ONE_SCALE, s) or re.search(_ONE_SCALE + r"\s*\(?\s*" + word, s)
    return m.group(1) if m else None


def parse_scales(note: str) -> tuple[Decimal | None, Decimal | None, bool]:
    """A scale note -> (horizontal ratio, vertical ratio when it's another one, is_nts). Any note parse_scale reads works
    too, with None for the vertical: the same both ways."""
    s = _plain(note)
    m = _BOTH.search(s)
    if m:
        across, up = Decimal(m.group(1)) * 12, Decimal(m.group(2)) * 12
        if across <= 0 or up <= 0:
            raise InvalidInput(f"'{note}' isn't a scale I can use")
        return across, None if across == up else up, False
    # "1"=40' HORIZ., 1"=4' VERT." and "H: 1"=40' V: 1"=4'": which way round the words stand is the same for both
    for pat in (_ACROSS + r"\s*(?:SCALE)?\s*[:=]?\s*" + _ONE_SCALE + r".*?\b" + _UP + r"\s*(?:SCALE)?\s*[:=]?\s*" + _ONE_SCALE,
                _ONE_SCALE + r"\s*\(?\s*" + _ACROSS + r".*?" + _ONE_SCALE + r"\s*\(?\s*" + _UP):
        m = re.search(r"(?<![A-Z])" + pat, s)
        if m:
            across, up = parse_scale(m.group(1))[0], parse_scale(m.group(2))[0]
            return across, None if across == up else up, False
    for pat in (_UP + r"\s*(?:SCALE)?\s*[:=]?\s*" + _ONE_SCALE + r".*?\b" + _ACROSS + r"\s*(?:SCALE)?\s*[:=]?\s*" + _ONE_SCALE,
                _ONE_SCALE + r"\s*\(?\s*" + _UP + r".*?" + _ONE_SCALE + r"\s*\(?\s*" + _ACROSS):
        m = re.search(r"(?<![A-Z])" + pat, s)
        if m:
            up, across = parse_scale(m.group(1))[0], parse_scale(m.group(2))[0]
            return across, None if across == up else up, False
    ratio, nts = parse_scale(note)
    return ratio, None, nts


def parse_length(text, default_unit: str = "ft") -> Decimal:
    """A typed distance -> feet. 12'-6", 12' 6", 12.5 ft, 150 in, 6", 3.5 m, 350 cm. A bare number uses default_unit."""
    if isinstance(text, (int, float, Decimal)):
        text = str(text)
    s = str(text or "").strip().lower().replace("’", "'").replace("”", '"').replace("″", '"').replace("′", "'")
    if not s:
        raise InvalidInput("the distance is empty")
    m = re.fullmatch(_FRACTION + r"\s*(?:'|ft|feet|foot)\s*-?\s*(?:" + _FRACTION + r"\s*(?:\"|in|inch|inches)?)?", s)
    if m:
        feet = _number(m.group(1))
        inches = _number(m.group(2)) if m.group(2) else Decimal(0)
        return feet + inches / 12
    m = re.fullmatch(_FRACTION + r"\s*(\"|in|inch|inches|m|meters?|metres?|cm|mm)", s)
    if m:
        value, unit = _number(m.group(1)), m.group(2)
        if unit in ('"', "in", "inch", "inches"):
            return value / 12
        unit = {"meter": "m", "meters": "m", "metre": "m", "metres": "m"}.get(unit, unit)
        return value * REAL_UNITS[unit]
    m = re.fullmatch(_FRACTION, s)
    if m:
        value = _number(m.group(1))
        return value if default_unit == "ft" else value * REAL_UNITS[default_unit]
    raise InvalidInput(f"I can't read the distance '{text}'. Try 12'-6\", 12.5 ft, 150 in or 3.5 m")


# ---------------------------------------------------------------- geometry

def check_geometry(geometry) -> dict:
    """Validate {"type": point|line|polyline|polygon, "points": [[x, y], ...]} and return it with Decimal-safe numbers."""
    if not isinstance(geometry, dict):
        raise InvalidInput("geometry must be an object like {\"type\": \"polygon\", \"points\": [[x, y], ...]}")
    gtype = geometry.get("type")
    if gtype not in GEOMETRY_TYPES:
        raise InvalidInput(f"geometry type must be one of {', '.join(GEOMETRY_TYPES)}", field="geometry.type")
    points = geometry.get("points")
    if not isinstance(points, list) or len(points) < MIN_POINTS[gtype]:
        raise InvalidInput(f"a {gtype} needs at least {MIN_POINTS[gtype]} point(s)", field="geometry.points")
    if len(points) > MAX_POINTS:
        raise InvalidInput(f"a shape can have at most {MAX_POINTS} points", field="geometry.points")
    clean = []
    for p in points:
        if not isinstance(p, (list, tuple)) or len(p) != 2:
            raise InvalidInput("each point must be [x, y]", field="geometry.points")
        clean.append([dec(p[0], "x"), dec(p[1], "y")])
    return {"type": gtype, "points": clean}


def to_json_geometry(geometry: dict) -> dict:
    """Decimal points -> plain numbers for storage (ints stay ints)."""
    def num(d: Decimal):
        return int(d) if d == d.to_integral_value() else float(d)
    return {"type": geometry["type"], "points": [[num(x), num(y)] for x, y in geometry["points"]]}


def _dist(a, b) -> Decimal:
    return ((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2).sqrt()


def path_length(points) -> Decimal:
    return sum((_dist(points[i], points[i + 1]) for i in range(len(points) - 1)), Decimal(0))


def polygon_area(points) -> Decimal:
    """Shoelace formula; works whichever way the points go round."""
    n = len(points)
    twice = sum(points[i][0] * points[(i + 1) % n][1] - points[(i + 1) % n][0] * points[i][1] for i in range(n))
    return abs(twice) / 2


def polygon_perimeter(points) -> Decimal:
    closed = points if points[0] == points[-1] else points + [points[0]]
    return path_length(closed)


def feet_per_unit(sheet_units: str, scale_ratio: Decimal | None, is_nts: bool) -> Decimal | None:
    """How many real feet one drawing unit is, or None when it can't be measured (NTS or no scale)."""
    if sheet_units in REAL_UNITS:
        return REAL_UNITS[sheet_units]
    if sheet_units != "paper_in":
        raise InvalidInput(f"sheet units must be one of {', '.join(SHEET_UNITS)}", field="units")
    if is_nts or scale_ratio is None or scale_ratio <= 0:
        return None
    return scale_ratio / 12


def feet_text(ratio: Decimal) -> str:
    """How much one paper inch is, the way it's said on site plans: 240 -> 20 ft."""
    return f"{(ratio / 12).quantize(Decimal('0.001')).normalize():f} ft"


def real_scales(viewport) -> tuple[Decimal | None, Decimal | None]:
    """(horizontal, vertical or None when it's the same) of a viewport row."""
    keys = viewport.keys()
    v = viewport["scale_ratio_v"] if "scale_ratio_v" in keys else None
    return (Decimal(viewport["scale_ratio"]) if viewport["scale_ratio"] else None), (Decimal(v) if v else None)


def measure(geometry: dict, factor: Decimal | None, factor_v: Decimal | None = None) -> dict | None:
    """Real size of a shape: length_ft for lines and paths; area_sqft and perimeter_ft for closed shapes.

    factor_v: feet per drawing unit up and down the sheet, when that isn't the same as across it (a profile). Then a line
    also says how far it runs (run_ft, as stations count), how far it rises or falls (rise_ft) and its slope_pct."""
    if factor is None:
        return None
    pts = geometry["points"]
    gtype = geometry["type"]
    if factor_v is not None and factor_v != factor:
        pts = [[x * factor, y * factor_v] for x, y in pts]
        if gtype in ("line", "polyline"):
            run = sum((abs(pts[i + 1][0] - pts[i][0]) for i in range(len(pts) - 1)), Decimal(0))
            rise = abs(pts[-1][1] - pts[0][1])
            return {"length_ft": q(path_length(pts)), "run_ft": q(run), "rise_ft": q(rise),
                    **({"slope_pct": q(rise / run * 100)} if run > 0 else {})}
        if gtype == "polygon":
            return {"area_sqft": q(polygon_area(pts)), "perimeter_ft": q(polygon_perimeter(pts))}
        return {}
    if gtype in ("line", "polyline"):
        return {"length_ft": q(path_length(pts) * factor)}
    if gtype == "polygon":
        return {"area_sqft": q(polygon_area(pts) * factor * factor), "perimeter_ft": q(polygon_perimeter(pts) * factor)}
    return {}


def calibrate(p1, p2, real_distance, axis: str | None = None) -> Decimal:
    """Two-point calibration: two points on the paper (inches) and the real distance between them -> scale_ratio.
    axis: "h" counts only how far apart they are across the sheet, "v" only up and down it."""
    a = [dec(p1[0], "p1.x"), dec(p1[1], "p1.y")] if isinstance(p1, (list, tuple)) and len(p1) == 2 else None
    b = [dec(p2[0], "p2.x"), dec(p2[1], "p2.y")] if isinstance(p2, (list, tuple)) and len(p2) == 2 else None
    if a is None or b is None:
        raise InvalidInput("calibration needs two points, each [x, y]")
    if axis not in (None, "", "h", "v"):
        raise InvalidInput("axis must be h (across), v (up and down) or left out")
    paper = abs(a[0] - b[0]) if axis == "h" else abs(a[1] - b[1]) if axis == "v" else _dist(a, b)
    if paper == 0:
        raise InvalidInput("the two calibration points are the same point" if not axis or _dist(a, b) == 0 else
                           "the two points are straight above each other; pick two side by side" if axis == "h" else
                           "the two points are level with each other; pick one above the other")
    real_ft = parse_length(real_distance)
    if real_ft <= 0:
        raise InvalidInput("the real distance must be more than zero")
    return (real_ft * 12 / paper).quantize(Decimal("0.0001"))
