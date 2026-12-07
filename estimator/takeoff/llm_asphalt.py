"""LLM-assisted asphalt takeoff: read the paved areas and parking lines off the site plan.

2026-12-04 (takeoff parity F8). The flow is the shared quantity flow
(estimator/takeoff/llm_quantities.py): find the site plan, read it with the AI,
propose one measurement per quantity found. This module is only what is asphalt's
own - the questions, the prompts, the parsing.

The AI splits the asphalt into rectangles and reads each one's printed length and
width, and reads each run of parking lines (a stall line's printed length and how
many of them). The app does the maths - the paved area is the rectangles added
up, the striping is length x count added up - never the AI's numbers.

The work (new, repave, overlay, sealcoat), thicknesses, milling, cracks, permit and
inspections stay user-answered - cracks aren't on a plan. No calibration: the AI
reads printed dimensions.
"""

from __future__ import annotations

from decimal import Decimal

from estimator.context import RequestContext
from estimator.takeoff import llm_quantities as lq
from estimator.takeoff import llm_takeoff as lt

MODULE_ID = "asphalt"

# The Asphalt Paving manifest's quantity questions the plan can answer, in manifest order:
# (question id, the manifest's label, the short plural used in labels and the summary, measurement kind, unit).
QUESTIONS = (
    ("area_sqft", "Paved area", "sq ft of asphalt", "area", "sqft"),
    ("stripe_lf", "Line striping", "lf of parking lines", "length", "lf"),
)
QUESTION_IDS = tuple(q[0] for q in QUESTIONS)
LABELS = {q[0]: q[1] for q in QUESTIONS}
PLURALS = {q[0]: q[2] for q in QUESTIONS}

ASPHALT_CLASSIFY_SYSTEM = ("You are reading construction plan sheets to find the site plan that shows the asphalt"
                           " paving. Reply with ONLY one JSON object, nothing else.")

ASPHALT_READ_SYSTEM = ("You are reading a site plan to measure the asphalt paving and the parking lines. "
                       "Reply with ONLY one JSON object, nothing else.")


def parse_asphalt_classification(text: str, sheet_ids) -> tuple[int | None, str]:
    """(site plan sheet id or None, notes). An id that wasn't shown is treated as no match."""
    return lq.parse_classification(text, sheet_ids, "asphalt_sheet_id")


def _items(value, key: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise lt.LlmTakeoffError(f"the AI's answer has {key} = {value!r}, not a list")
    for i, item in enumerate(value):
        if not isinstance(item, dict):
            raise lt.LlmTakeoffError(f"the AI's answer has {key}[{i}] = {item!r}, not an object")
    return value


def _dim(item: dict, side: str, where: str) -> str:
    v = item.get(side)
    if v is None:
        raise lt.LlmTakeoffError(f"the AI's answer is missing {where} {side}")
    if not isinstance(v, str) or not v.strip():
        raise lt.LlmTakeoffError(f"the AI's answer has {where} {side} = {v!r}, not text")
    lq.dimension_inches(v.strip(), f"{where} {side}")          # a hedged dimension rejects the whole answer
    return v.strip()


def _name(item: dict, where: str) -> str:
    n = item.get("name")
    if n is not None and not isinstance(n, str):
        raise lt.LlmTakeoffError(f"the AI's answer has {where} name = {n!r}, not text")
    return (n or "").strip()[:80]


def parse_asphalt_reading(text: str, sheet_id: int) -> dict:
    """The read call's answer, validated: the paved rectangles (printed length and width), the parking line runs
    (printed length and a whole-number count), the evidence, confidence 0-1 (or None), notes. Any defect rejects
    the whole answer."""
    obj = lt._parse_json_object(text)
    areas = []
    for i, a in enumerate(_items(obj.get("areas"), "areas")):
        where = f"areas[{i}]"
        areas.append({"name": _name(a, where), "length_ft": _dim(a, "length_ft", where),
                      "width_ft": _dim(a, "width_ft", where)})
    lines = []
    for i, ln in enumerate(_items(obj.get("lines"), "lines")):
        where = f"lines[{i}]"
        n = ln.get("count")
        if isinstance(n, bool) or not isinstance(n, int) or n < 0:
            raise lt.LlmTakeoffError(f"the AI's answer has {where} count = {n!r}, not a whole number")
        lines.append({"name": _name(ln, where), "length_ft": _dim(ln, "length_ft", where), "count": n})
    ev = lq.parse_evidence(obj, QUESTION_IDS)
    conf, notes = lq.parse_confidence_notes(obj)
    sheet_id, notes = lq.parse_sheet_id(obj, "asphalt_sheet_id", sheet_id, notes)
    return {"asphalt_sheet_id": sheet_id, "areas": areas, "lines": lines,
            "evidence": ev, "confidence": conf, "notes": notes}


def read_prompt(sheet: dict) -> str:
    """What the reader is asked: the asphalt as rectangles and the parking line runs, as printed."""
    return (
        f"This is {lt._sheet_label(sheet)} of a plan set. Find the asphalt paving (driveways, drive aisles, parking)."
        " Split it into rectangles and give each one's printed length and width - leave out concrete, pavers,"
        " buildings and landscaping. Then list the parking stall lines: each run's printed stall line length and how"
        " many lines there are in it. When nothing is shown, answer an empty list - never null, never a guess. Read"
        " the dimensions exactly as printed, as feet'-inches\" strings like \"60'-0\\\"\" - never compute an area or"
        " a total; the app does the maths."
        " Reply with ONLY this JSON: {\"asphalt_sheet_id\": " + str(sheet["id"])
        + ", \"areas\": [{\"name\": \"Drive aisle\", \"length_ft\": \"120'-0\\\"\", \"width_ft\": \"24'-0\\\"\"}],"
          " \"lines\": [{\"name\": \"North row\", \"length_ft\": \"18'-0\\\"\", \"count\": 12}],"
          " \"confidence\": 0.9, \"notes\": \"one line\","
          " \"evidence\": {\"area_sqft\": \"which rectangles, which printed dimensions\", \"stripe_lf\": \"...\"}}."
          " Rules: every count is a whole number; every list is empty when nothing is shown. evidence says what was"
          " read for each number, so a person can check it; confidence is 0-1.")


def _ft(dim: str, label: str) -> Decimal:
    return Decimal(lq.dimension_inches(dim, label)) / Decimal(12)


def quantities_from_reading(reading: dict) -> dict:
    """Area = the rectangles' length x width added up; striping = each run's line length x count, added up."""
    area = sum((_ft(a["length_ft"], f"areas {a['name'] or '?'} length") * _ft(a["width_ft"], f"areas {a['name'] or '?'} width")
                for a in reading["areas"]), Decimal(0))
    stripe = sum((_ft(ln["length_ft"], f"lines {ln['name'] or '?'} length") * ln["count"] for ln in reading["lines"]),
                 Decimal(0))
    return {"values": {"area_sqft": str(area.quantize(Decimal("0.01"))),
                       "stripe_lf": str(stripe.quantize(Decimal("0.01")))}}


SPEC = {
    "module_id": MODULE_ID,
    "label": "Asphalt Paving",
    "sheet_phrase": "the site plan sheet",
    "questions": QUESTIONS,
    "classify_system": ASPHALT_CLASSIFY_SYSTEM,
    "classify_question": "Which sheet shows the site plan with the asphalt paving and parking?",
    "read_system": ASPHALT_READ_SYSTEM,
    "read_prompt": read_prompt,
    "parse_reading": parse_asphalt_reading,
    "quantities_from_reading": quantities_from_reading,
}


def run_llm_asphalt(conn, ctx: RequestContext, run: dict, on_step=None) -> dict:
    """Read the site plan with the AI and propose the paved area and striping measurements."""
    return lq.run_llm_quantities(conn, ctx, run, SPEC, on_step=on_step)


def asphalt_results(conn, ctx, row: dict) -> dict | None:
    """What a finished asphalt run read, with both quantities - zeros included. Nothing here is approved."""
    return lq.generic_results(conn, ctx, row, SPEC)
