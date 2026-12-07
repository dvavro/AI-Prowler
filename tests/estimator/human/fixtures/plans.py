"""Multi-sheet plan sets for the human-style tests (spec §5.5, build step 4): one small PDF per auto-run trade group,
all of the same house, so a test can walk a whole job from plans to quote.

The house is the browser tests' Smith residence grown into a set: 40 x 28 ft, five rooms, 6 in walls, 1/4" = 1'-0".
Every sheet prints its own dimensions, and DESIGN below holds the quantities a person would take off by hand. What the
plan engine actually measures from each sheet is recorded beside the PDFs in expected.json (make_fixtures.py), and
test_human_fixtures.py checks the engine still reads them the same way.

Groups (spec §5.5): A (floor plan, elevations, roof plan), S (foundation, framing), E (power, lighting), P (plumbing),
M (mechanical), CL (site, landscape), D (demolition).
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "plan_engine"))
from pdfmaker import make_pdf, title_block  # noqa: E402  (tests/estimator/plan_engine)

W, H = 36, 24
QUARTER = 'SCALE: 1/4" = 1\'-0"'
SITE = 'SCALE: 1" = 20\'-0"'
X0, Y0 = 3.0, 4.0                       # where the house's top-left corner sits on the sheet, inches
FT = 0.25                               # paper inches per foot at 1/4" = 1'-0"
WALL = 0.5                              # 6 in walls, in feet

# ---------------------------------------------------------------- the house, in feet from its top-left corner
ROOMS = [("LIVING", 0, 0, 24, 18), ("KITCHEN", 24, 0, 40, 18), ("BED 1", 0, 18, 20, 28), ("BED 2", 20, 18, 30, 28),
         ("BATH", 30, 18, 40, 28)]
EXTERIOR = [(0, 0, 40, 0), (40, 0, 40, 28), (40, 28, 0, 28), (0, 28, 0, 0)]
INTERIOR = [(24, 0, 24, 18), (0, 18, 40, 18), (20, 18, 20, 28), (30, 18, 30, 28)]

# What a person takes off by hand (nominal, centreline). The engine's own readings are in expected.json.
DESIGN = {
    "house": {"width_ft": 40, "depth_ft": 28, "floor_sqft": 1120, "exterior_wall_lf": 136, "interior_wall_lf": 78,
              "wall_height_ft": 9, "rooms": {r[0]: (r[3] - r[1]) * (r[4] - r[2]) for r in ROOMS}},
    "roof": {"overhang_ft": 2, "plan_sqft": 44 * 32, "pitch": "6/12", "shape": "hip", "ridge_lf": 44 - 32,
             "eaves_lf": 2 * 44 + 2 * 32},
    "foundation": {"slab_sqft": 1120, "slab_in": 4, "footing_lf": 136, "anchor_bolts": 24},
    "electrical": {"duplex_receptacle": 12, "duplex_receptacle_gfci": 3, "smoke_detector": 3, "thermostat": 1},
    "plumbing": {"WC": 1, "LAV": 2, "TUB": 1, "KS": 1, "WH": 1, "HB": 2},
    "mechanical": {"SR": 6, "RG": 2, "thermostat": 1},
    "site": {"lot_sqft": 80 * 120, "driveway_sqft": 20 * 30, "sod_sqft": 1500, "shrubs": 8, "trees": 2},
    "demolition": {"walls_removed_lf": 24, "floor_removed_sqft": 432},
}


def at(x_ft, y_ft):
    return X0 + x_ft * FT, Y0 + y_ft * FT


def rect(x0, y0, x1, y1):
    a, b = at(x0, y0)
    c, d = at(x1, y1)
    return (a, b, c, d)


def wall_faces(segments):
    """A wall as two face lines, half a wall each side of its centreline (how the Smith plan draws them)."""
    out, h = [], WALL / 2
    for (xa, ya, xb, yb) in segments:
        lo_x, hi_x, lo_y, hi_y = min(xa, xb), max(xa, xb), min(ya, yb), max(ya, yb)
        if xa == xb:
            for dx in (-h, h):
                out.append((*at(xa + dx, lo_y - h), *at(xa + dx, hi_y + h)))
        else:
            for dy in (-h, h):
                out.append((*at(lo_x - h, ya + dy), *at(hi_x + h, ya + dy)))
    return out


def room_outlines(rooms=ROOMS):
    """Each room's outline, set back half a wall from the wall centrelines, with its name in the middle."""
    rects, texts = [], []
    h = WALL / 2
    for name, x0, y0, x1, y1 in rooms:
        rects.append(rect(x0 + h, y0 + h, x1 - h, y1 - h))
        cx, cy = at((x0 + x1) / 2, (y0 + y1) / 2)
        texts.append((cx - 0.3, cy - 0.08, 9, name))
    return rects, texts


def dimensions():
    """The overall 40'-0" and 28'-0" dimensions with their lines."""
    (ax, ay), (bx, _) = at(0, -4), at(40, -4)
    (cx, cy), (_, dy) = at(-4, 0), at(-4, 28)
    lines = [(ax, ay, bx, ay), (ax, ay - 0.1, ax, ay + 0.1), (bx, ay - 0.1, bx, ay + 0.1),
             (cx, cy, cx, dy), (cx - 0.1, cy, cx + 0.1, cy), (cx - 0.1, dy, cx + 0.1, dy)]
    texts = [((ax + bx) / 2 - 0.3, ay - 0.3, 9, "40'-0\""), (cx - 0.9, (cy + dy) / 2, 9, "28'-0\"")]
    return lines, texts


SHAPES = {   # the same symbol drawings as tests/estimator/plan_engine/test_plan_engine_sprint10.py
    "recept": [(-.1, -.1, .1, -.1), (.1, -.1, .1, .1), (.1, .1, -.1, .1), (-.1, .1, -.1, -.1),
               (-.04, -.06, -.04, .06), (.04, -.06, .04, .06)],
    "tri": [(-.1, .08, .1, .08), (.1, .08, 0, -.1), (0, -.1, -.1, .08)],
}


def shape(kind, x, y):
    return [(x + a, y + b, x + c, y + d) for (a, b, c, d) in SHAPES[kind]]


def legend(rows, title, x=20, y=12):
    """rows: [(shape or None, code or None, description)] -> texts, lines (as the sprint 10 tests draw legends)."""
    texts, lines = [(x, y, 12, title)], []
    for i, (kind, code, desc) in enumerate(rows):
        top = y + 0.45 + 0.3 * i
        if kind:
            lines += shape(kind, x + 0.2, top + 0.05)
        if code:
            texts.append((x + 0.5, top, 9, code))
        texts.append((x + 1.0, top, 9, desc))
    return texts, lines


def sheet(sheet_no, title, texts=(), lines=(), rects=(), scale=QUARTER):
    t = title_block(sheet_no, title, rev="A", date="12/01/2026") + [(3, 2.2, 14, title)] + list(texts)
    if scale:
        t.append((3, 2.6, 9, scale))
    return {"w": W, "h": H, "texts": t, "lines": list(lines), "rects": list(rects)}


def floor_plan(sheet_no="A-101", title="FIRST FLOOR PLAN", extra_texts=(), extra_lines=()):
    rr, rt = room_outlines()
    dl, dt = dimensions()
    return sheet(sheet_no, title, texts=rt + dt + list(extra_texts),
                 lines=wall_faces(EXTERIOR + INTERIOR) + dl + list(extra_lines), rects=rr)


def codes(code, points):
    """A code standing alone at each point (WC, SR, SH...): the engine counts the ones its legend names."""
    return [(at(x, y)[0], at(x, y)[1], 8, code) for (x, y) in points]


# ---------------------------------------------------------------- the sets
def set_a():
    elev = sheet("A-201", "EXTERIOR ELEVATIONS", texts=[
        (3, 5.0, 10, "FRONT ELEVATION"), (3, 5.4, 9, "PLATE HEIGHT 9'-0\""), (3, 5.7, 9, "ROOF PITCH 6/12"),
        (3, 6.0, 9, "SIDING: FIBER CEMENT LAP"), (3, 10.0, 10, "SIDE ELEVATION")],
        rects=[(3, 6.5, 3 + 40 * FT, 6.5 + 9 * FT), (3, 10.5, 3 + 28 * FT, 10.5 + 9 * FT)])
    # a hip roof with 2 ft overhangs: 44 x 32 ft, ridge 12 ft, hips from each corner to the ridge ends
    roof = sheet("A-301", "ROOF PLAN", rects=[rect(-2, -2, 42, 30)],
                 texts=[(at(18, 12)[0], at(18, 12)[1], 10, "6/12 PITCH"),
                        (at(14, 8)[0], at(14, 8)[1], 9, "ARCHITECTURAL SHINGLES"),
                        (at(17, 15)[0], at(17, 15)[1], 8, "RIDGE 12'-0\"")],
                 lines=[(*at(14, 14), *at(26, 14)), (*at(-2, -2), *at(14, 14)), (*at(42, -2), *at(26, 14)),
                        (*at(-2, 30), *at(14, 14)), (*at(42, 30), *at(26, 14))])
    return [floor_plan(), elev, roof]


def set_s():
    dl, dt = dimensions()
    # 24 bolts: 8 along each long side, 4 along each short side (2026-12-04: was 20 - the design and the Bluebeam
    # export both say 24)
    bolts = [(x, 0) for x in range(2, 40, 5)] + [(x, 28) for x in range(2, 40, 5)] + \
        [(0, y) for y in range(4, 28, 6)] + [(40, y) for y in range(4, 28, 6)]
    assert len(bolts) == DESIGN["foundation"]["anchor_bolts"]
    # the slab edge alone (no wall faces inside it, so its area is the slab's: 40 x 28 = 1,120 sq ft)
    lt, _ = legend([(None, "AB", "ANCHOR BOLT")], "FOUNDATION LEGEND")
    found = sheet("S-101", "FOUNDATION PLAN", rects=[rect(0, 0, 40, 28)], lines=dl,
                  texts=dt + lt + [(at(14, 12)[0], at(14, 12)[1], 9, "4\" SLAB ON GRADE"),
                                   (at(14, 13)[0], at(14, 13)[1], 8, "THICKENED EDGE FOOTING")] + codes("AB", bolts[:24]))
    framing = floor_plan("S-201", "FRAMING PLAN", extra_texts=[(at(10, 30)[0], at(10, 30)[1], 9, "2X6 STUDS @ 16\" O.C.")])
    return [found, framing]


def set_e():
    lt, ll = legend([("recept", None, "DUPLEX RECEPTACLE"), ("recept", "GFI", "DUPLEX RECEPTACLE, GFCI"),
                     ("tri", None, "THERMOSTAT")], "ELECTRICAL LEGEND")
    plain = [(4, 2), (12, 2), (20, 2), (2, 10), (2, 15), (10, 17), (5, 26), (15, 26), (22, 26), (28, 26), (36, 10),
             (28, 10)]
    gfi = [(30, 2), (36, 2), (35, 26)]
    lines = ll + [seg for (x, y) in plain + gfi for seg in shape("recept", *at(x, y))] + shape("tri", *at(12, 10))
    texts = lt + [(at(x, y)[0] + 0.15, at(x, y)[1] - 0.05, 7, "GFI") for (x, y) in gfi]
    power = floor_plan("E-101", "POWER PLAN", extra_texts=texts, extra_lines=lines)
    lt2, _ = legend([(None, "SD", "SMOKE DETECTOR")], "LIGHTING LEGEND")
    light = floor_plan("E-102", "LIGHTING PLAN", extra_texts=lt2 + codes("SD", [(10, 23), (25, 23), (12, 9)]))
    return [power, light]


def set_p():
    lt, _ = legend([(None, "WC", "WATER CLOSET"), (None, "LAV", "LAVATORY"), (None, "TUB", "BATHTUB"),
                    (None, "KS", "KITCHEN SINK"), (None, "WH", "WATER HEATER"), (None, "HB", "HOSE BIB")],
                   "PLUMBING LEGEND")
    texts = lt + codes("WC", [(37, 25)]) + codes("LAV", [(33, 25), (35, 20)]) + codes("TUB", [(38, 20)]) + \
        codes("KS", [(32, 2)]) + codes("WH", [(26, 16)]) + codes("HB", [(-1, 10), (41, 10)])
    return [floor_plan("P-101", "PLUMBING PLAN", extra_texts=texts)]


def set_m():
    lt, ll = legend([(None, "SR", "SUPPLY REGISTER"), (None, "RG", "RETURN GRILLE"), ("tri", None, "THERMOSTAT")],
                    "MECHANICAL LEGEND")
    texts = lt + codes("SR", [(6, 6), (18, 6), (30, 6), (8, 23), (25, 23), (35, 23)]) + codes("RG", [(22, 10), (22, 20)])
    return [floor_plan("M-101", "MECHANICAL PLAN", extra_texts=texts, extra_lines=ll + shape("tri", *at(12, 10)))]


def set_cl():
    s = 1 / 20                                           # 1" = 20'-0": paper inches per foot

    def r(x0, y0, x1, y1):
        return (4 + x0 * s, 5 + y0 * s, 4 + x1 * s, 5 + y1 * s)

    site = sheet("C-101", "SITE PLAN", scale=SITE, rects=[r(0, 0, 80, 120), r(20, 30, 60, 58), r(30, 90, 50, 120)],
                 texts=[(4 + 35 * s, 5 + 42 * s, 8, "HOUSE"), (4 + 34 * s, 5 + 104 * s, 8, "DRIVEWAY"),
                        (4 + 30 * s, 5 - 0.3, 9, "80'-0\""), (4 - 0.8, 5 + 60 * s, 9, "120'-0\""),
                        (4 + 31 * s, 5 + 112 * s, 7, "20' X 30' CONC. DRIVEWAY")])
    lt, _ = legend([(None, "SH", "SHRUB, 5 GAL"), (None, "TR", "TREE, 24\" BOX")], "LANDSCAPE LEGEND")
    # far enough apart (and off one line) that each code is a word of its own, not one run of "SH SH SH ..."
    shrubs = [(15, 92), (35, 95), (55, 92), (70, 95), (15, 104), (65, 104), (20, 40), (60, 40)]
    trees = [(10, 10), (70, 10)]
    land = sheet("L-101", "LANDSCAPE PLAN", scale=SITE, rects=[r(0, 0, 80, 120), r(10, 64, 70, 89)],
                 texts=lt + [(4 + 35 * s, 5 + 75 * s, 8, "SOD 1,500 SF")] +
                 [(4 + x * s, 5 + y * s, 7, "SH") for (x, y) in shrubs] + [(4 + x * s, 5 + y * s, 7, "TR") for (x, y) in trees])
    return [site, land]


def set_d():
    rr, rt = room_outlines([("LIVING", 0, 0, 24, 18)])
    return [sheet("D-101", "DEMOLITION PLAN", rects=rr, lines=wall_faces(EXTERIOR + INTERIOR),
                  texts=rt + [(at(24, 9)[0] + 0.1, at(24, 9)[1], 8, "REMOVE WALL (24 LF)"),
                              (at(6, 9)[0], at(6, 9)[1], 8, "REMOVE FLOORING 432 SF"),
                              (3, 3.0, 9, "DEMOLITION NOTES: REMOVE EXISTING WALL BETWEEN LIVING AND KITCHEN")])]


SETS = {"A": ("architectural", set_a), "S": ("structural", set_s), "E": ("electrical", set_e), "P": ("plumbing", set_p),
        "M": ("mechanical", set_m), "CL": ("site and landscape", set_cl), "D": ("demolition", set_d)}


def build(out_dir: Path = HERE) -> dict:
    """Write smith_set_<group>.pdf for every group; returns {group: path}."""
    out_dir.mkdir(parents=True, exist_ok=True)
    return {g: make_pdf(out_dir / f"smith_set_{g}.pdf", fn()) for g, (_, fn) in SETS.items()}


if __name__ == "__main__":
    for g, p in build().items():
        print(g, p)
