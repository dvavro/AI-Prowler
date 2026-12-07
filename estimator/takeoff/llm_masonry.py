"""LLM-assisted masonry takeoff: read the brick, stone and block walls off the elevations.

2026-12-04 (takeoff parity F8). The flow is the shared quantity flow
(estimator/takeoff/llm_quantities.py): find the elevations sheet, read it with the
AI, propose one measurement per quantity found. This module is only what is
masonry's own - the questions, the prompts, the parsing.

The AI reads each wall face the elevations mark as brick, stone or block (its
printed width and height - only the masonry part of a wall, e.g. a stone
wainscot's own height), the height of each outside corner of that masonry, and
counts the windows and doors in those faces. The app does all the maths: the
wall area is the faces' areas added up, the wall length is their widths added up,
and the corner length is the corner heights added up - never the AI's numbers.

The choices (block, brick, stone or repoint; wall height; tear-off; permit;
inspections) stay user-answered - the auto-run fills quantities only. There is
no calibration: the AI reads printed dimensions.
"""

from __future__ import annotations

from decimal import Decimal

from estimator.context import RequestContext
from estimator.takeoff import llm_quantities as lq
from estimator.takeoff import llm_takeoff as lt

MODULE_ID = "masonry"

# The Masonry manifest's quantity questions, in manifest order:
# (question id, the manifest's label, the short plural used in labels and the summary, measurement kind, unit).
QUESTIONS = (
    ("wall_sqft", "Wall face area", "sq ft of masonry wall", "area", "sqft"),
    ("wall_lf", "Block wall length (for the footing)", "lf of masonry wall", "length", "lf"),
    ("corners_lf", "Stone outside corners", "lf of outside corners", "length", "lf"),
    ("openings", "Openings needing a lintel", "openings", "count", "ea"),
)
QUESTION_IDS = tuple(q[0] for q in QUESTIONS)
LABELS = {q[0]: q[1] for q in QUESTIONS}
PLURALS = {q[0]: q[2] for q in QUESTIONS}

MASONRY_CLASSIFY_SYSTEM = ("You are reading construction plan sheets to find the elevations that show brick,"
                           " stone or block walls. Reply with ONLY one JSON object, nothing else.")

MASONRY_READ_SYSTEM = ("You are reading building elevations to measure the brick, stone and block walls. "
                       "Reply with ONLY one JSON object, nothing else.")


def parse_masonry_classification(text: str, sheet_ids) -> tuple[int | None, str]:
    """(elevations sheet id or None, notes). An id that wasn't shown is treated as no match."""
    return lq.parse_classification(text, sheet_ids, "masonry_sheet_id")


def _text(item: dict, key: str, where: str) -> str:
    v = item.get(key)
    if v is None:
        raise lt.LlmTakeoffError(f"the AI's answer is missing {where} {key}")
    if not isinstance(v, str) or not v.strip():
        raise lt.LlmTakeoffError(f"the AI's answer has {where} {key} = {v!r}, not text")
    return v.strip()


def _parse_list(value, key: str, sides: tuple[str, ...]) -> list[dict]:
    """A list of named things the AI read off the plan, each with printed dimension strings."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise lt.LlmTakeoffError(f"the AI's answer has {key} = {value!r}, not a list")
    out = []
    for i, item in enumerate(value):
        where = f"{key}[{i}]"
        if not isinstance(item, dict):
            raise lt.LlmTakeoffError(f"the AI's answer has {where} = {item!r}, not an object")
        name = item.get("name")
        if name is not None and not isinstance(name, str):
            raise lt.LlmTakeoffError(f"the AI's answer has {where} name = {name!r}, not text")
        row = {"name": (name or "").strip()[:80]}
        for side in sides:
            row[side] = _text(item, side, where)
            lq.dimension_inches(row[side], f"{key} {row['name'] or '?'} {side}")     # a hedged dimension rejects
        mat = item.get("material")
        row["material"] = mat.strip()[:40] if isinstance(mat, str) else ""
        out.append(row)
    return out


def parse_masonry_reading(text: str, sheet_id: int) -> dict:
    """The read call's answer, validated: the masonry faces (printed width and height), the outside corners
    (printed height), the openings count (a whole number, 0 when there are none), the evidence for each
    quantity, confidence 0-1 (or None), notes. Any defect rejects the whole answer."""
    obj = lt._parse_json_object(text)
    faces = _parse_list(obj.get("faces"), "faces", ("width_ft", "height_ft"))
    corners = _parse_list(obj.get("corners"), "corners", ("height_ft",))
    if "openings" not in obj:
        raise lt.LlmTakeoffError("the AI's answer is missing the openings count")
    n = obj["openings"]
    if isinstance(n, bool) or not isinstance(n, int):
        raise lt.LlmTakeoffError(f"the AI's answer has openings = {n!r}, not a whole number")
    if n < 0:
        raise lt.LlmTakeoffError(f"the AI's answer has openings = {n}, a negative count")
    ev = lq.parse_evidence(obj, QUESTION_IDS)
    conf, notes = lq.parse_confidence_notes(obj)
    sheet_id, notes = lq.parse_sheet_id(obj, "masonry_sheet_id", sheet_id, notes)
    return {"masonry_sheet_id": sheet_id, "faces": faces, "corners": corners, "openings": n,
            "evidence": ev, "confidence": conf, "notes": notes}


def read_prompt(sheet: dict) -> str:
    """What the reader is asked: the masonry faces, corner heights and openings, as printed."""
    return (
        f"This is {lt._sheet_label(sheet)} of a plan set. Find every wall face these elevations mark as brick,"
        " stone or block (masonry, veneer, CMU, cultured stone). For each, give its printed width and the height"
        " of the masonry part only (a stone wainscot is only its own height). Give the printed height of every"
        " outside corner of that masonry, and count the windows and doors inside those faces."
        " When nothing is shown, answer an empty list (or 0) - never null, never a guess. Read the dimensions"
        " exactly as printed, as feet'-inches\" strings like \"40'-0\\\"\" - never compute an area or a total;"
        " the app does the maths."
        " Reply with ONLY this JSON: {\"masonry_sheet_id\": " + str(sheet["id"])
        + ", \"faces\": [{\"name\": \"Front\", \"material\": \"brick\", \"width_ft\": \"40'-0\\\"\","
          " \"height_ft\": \"9'-0\\\"\"}], \"corners\": [{\"name\": \"Front left\", \"height_ft\": \"9'-0\\\"\"}],"
          " \"openings\": 6, \"confidence\": 0.9, \"notes\": \"one line\","
          " \"evidence\": {\"wall_sqft\": \"which faces, which printed dimensions\", \"wall_lf\": \"...\","
          " \"corners_lf\": \"...\", \"openings\": \"...\"}}."
          " Rules: openings is a whole number - 0 when there are none; every list is empty when nothing is shown."
          " evidence says what was read for each number, so a person can check it; confidence is 0-1.")


def _sum(rows: list[dict], key: str, label: str, area_with: str | None = None) -> str:
    """Rows' dimensions added up to 0.01 (widths x heights when area_with is given) - the app's maths."""
    total = Decimal(0)
    for r in rows:
        a = Decimal(lq.dimension_inches(r[key], f"{label} {r['name'] or '?'} {key}")) / Decimal(12)
        if area_with:
            a *= Decimal(lq.dimension_inches(r[area_with], f"{label} {r['name'] or '?'} {area_with}")) / Decimal(12)
        total += a
    return str(total.quantize(Decimal("0.01")))


def quantities_from_reading(reading: dict) -> dict:
    """All four quantities: area = the faces' areas added up, length = their widths, corners = corner heights."""
    return {"values": {
        "wall_sqft": _sum(reading["faces"], "width_ft", "faces", area_with="height_ft"),
        "wall_lf": _sum(reading["faces"], "width_ft", "faces"),
        "corners_lf": _sum(reading["corners"], "height_ft", "corners"),
        "openings": int(reading["openings"]),
    }}


SPEC = {
    "module_id": MODULE_ID,
    "label": "Masonry",
    "sheet_phrase": "the elevations sheet",
    "questions": QUESTIONS,
    "classify_system": MASONRY_CLASSIFY_SYSTEM,
    "classify_question": "Which sheet shows the elevations with brick, stone or block walls (or masonry wall sections)?",
    "read_system": MASONRY_READ_SYSTEM,
    "read_prompt": read_prompt,
    "parse_reading": parse_masonry_reading,
    "quantities_from_reading": quantities_from_reading,
}


def run_llm_masonry(conn, ctx: RequestContext, run: dict, on_step=None) -> dict:
    """Read the elevations with the AI and propose the masonry quantity measurements."""
    return lq.run_llm_quantities(conn, ctx, run, SPEC, on_step=on_step)


def masonry_results(conn, ctx, row: dict) -> dict | None:
    """What a finished masonry run read, with all four quantities - zeros included. Nothing here is approved."""
    return lq.generic_results(conn, ctx, row, SPEC)
