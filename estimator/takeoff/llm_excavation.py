"""LLM-assisted excavation and sitework takeoff: read the digs, fills, grading, trenches and silt fence off the plan.

2026-12-04 (takeoff parity F8). The shared quantity flow (estimator/takeoff/llm_quantities.py) finds the grading or
site plan, reads it with the AI and proposes one measurement per quantity found. This module is only what is
excavation's own.

The AI reads rectangles with their printed sizes and depths: areas to dig (length, width, depth), areas to fill
(length, width, fill depth) and areas to fine grade (length, width), plus the printed lengths of each trench run and
silt fence run. The app does every multiplication: cubic yards = length x width x depth / 27 - never the AI's numbers.
Rock, clearing, haul-off, permit and inspections stay user-answered: a plan rarely shows them.
"""

from __future__ import annotations

from decimal import Decimal

from estimator.context import RequestContext
from estimator.takeoff import llm_quantities as lq
from estimator.takeoff import llm_takeoff as lt

MODULE_ID = "excavation"

QUESTIONS = (
    ("cut_cy", "Dirt to dig out", "cy to dig", "volume", "cy"),
    ("fill_cy", "Fill to bring in and compact", "cy of fill", "volume", "cy"),
    ("grade_sqft", "Fine grading", "sq ft of fine grading", "area", "sqft"),
    ("trench_lf", "Trenching", "lf of trench", "length", "lf"),
    ("silt_lf", "Silt fence", "lf of silt fence", "length", "lf"),
)
QUESTION_IDS = tuple(q[0] for q in QUESTIONS)
LABELS = {q[0]: q[1] for q in QUESTIONS}

# what the AI lists -> the printed dimensions each item needs
LISTS = {"digs": ("length_ft", "width_ft", "depth_ft"), "fills": ("length_ft", "width_ft", "depth_ft"),
         "grading": ("length_ft", "width_ft"), "trenches": ("length_ft",), "silt_fence": ("length_ft",)}

EXCAVATION_CLASSIFY_SYSTEM = ("You are reading construction plan sheets to find the grading or site plan. "
                              "Reply with ONLY one JSON object, nothing else.")
EXCAVATION_READ_SYSTEM = ("You are reading a grading or site plan to measure the earthwork. "
                          "Reply with ONLY one JSON object, nothing else.")


def parse_excavation_classification(text: str, sheet_ids) -> tuple[int | None, str]:
    return lq.parse_classification(text, sheet_ids, "excavation_sheet_id")


def parse_dimension_lists(obj: dict, lists: dict) -> dict:
    """Each named list the AI gave, every item an object with a name and the printed dimension strings it needs.
    A hedged or missing dimension rejects the whole answer. Shared with the steel reader."""
    out = {}
    for key, sides in lists.items():
        value = obj.get(key)
        if value is None:
            out[key] = []
            continue
        if not isinstance(value, list):
            raise lt.LlmTakeoffError(f"the AI's answer has {key} = {value!r}, not a list")
        rows = []
        for i, item in enumerate(value):
            where = f"{key}[{i}]"
            if not isinstance(item, dict):
                raise lt.LlmTakeoffError(f"the AI's answer has {where} = {item!r}, not an object")
            name = item.get("name")
            if name is not None and not isinstance(name, str):
                raise lt.LlmTakeoffError(f"the AI's answer has {where} name = {name!r}, not text")
            row = {"name": (name or "").strip()[:80]}
            for side in sides:
                v = item.get(side)
                if v is None:
                    raise lt.LlmTakeoffError(f"the AI's answer is missing {where} {side}")
                if not isinstance(v, str) or not v.strip():
                    raise lt.LlmTakeoffError(f"the AI's answer has {where} {side} = {v!r}, not text")
                lq.dimension_inches(v.strip(), f"{where} {side}")
                row[side] = v.strip()
            rows.append(row)
        out[key] = rows
    return out


def feet(dim: str, label: str) -> Decimal:
    return Decimal(lq.dimension_inches(dim, label)) / Decimal(12)


def parse_excavation_reading(text: str, sheet_id: int) -> dict:
    obj = lt._parse_json_object(text)
    lists = parse_dimension_lists(obj, LISTS)
    ev = lq.parse_evidence(obj, QUESTION_IDS)
    conf, notes = lq.parse_confidence_notes(obj)
    sheet_id, notes = lq.parse_sheet_id(obj, "excavation_sheet_id", sheet_id, notes)
    return {"excavation_sheet_id": sheet_id, **lists, "evidence": ev, "confidence": conf, "notes": notes}


def read_prompt(sheet: dict) -> str:
    return (
        f"This is {lt._sheet_label(sheet)} of a plan set. Read the earthwork shown, as rectangles with their printed"
        " sizes: areas to dig out (length, width and depth of the cut), areas to fill (length, width and fill depth),"
        " and areas to fine grade (length and width). Also give the printed length of each utility or drain trench"
        " run and each silt fence run. When nothing is shown, answer an empty list - never null, never a guess. Read"
        " the dimensions exactly as printed, as feet'-inches\" strings like \"40'-0\\\"\" - never compute a volume, an"
        " area or a total; the app does the maths."
        " Reply with ONLY this JSON: {\"excavation_sheet_id\": " + str(sheet["id"])
        + ", \"digs\": [{\"name\": \"Basement\", \"length_ft\": \"40'-0\\\"\", \"width_ft\": \"28'-0\\\"\","
          " \"depth_ft\": \"8'-0\\\"\"}], \"fills\": [{\"name\": \"Garage pad\", \"length_ft\": \"24'-0\\\"\","
          " \"width_ft\": \"24'-0\\\"\", \"depth_ft\": \"1'-6\\\"\"}], \"grading\": [{\"name\": \"Yard\","
          " \"length_ft\": \"60'-0\\\"\", \"width_ft\": \"40'-0\\\"\"}], \"trenches\": [{\"name\": \"Water line\","
          " \"length_ft\": \"85'-0\\\"\"}], \"silt_fence\": [{\"name\": \"Perimeter\", \"length_ft\": \"320'-0\\\"\"}],"
          " \"confidence\": 0.8, \"notes\": \"one line\", \"evidence\": {\"cut_cy\": \"which areas, which printed"
          " dimensions\", \"fill_cy\": \"...\", \"grade_sqft\": \"...\", \"trench_lf\": \"...\", \"silt_lf\": \"...\"}}."
          " Rules: every list is empty when nothing is shown. evidence says what was read for each number, so a"
          " person can check it; confidence is 0-1.")


def _volume_cy(rows, label) -> Decimal:
    return sum((feet(r["length_ft"], f"{label} length") * feet(r["width_ft"], f"{label} width")
                * feet(r["depth_ft"], f"{label} depth") for r in rows), Decimal(0)) / Decimal(27)


def quantities_from_reading(reading: dict) -> dict:
    q = Decimal("0.01")
    area = sum((feet(r["length_ft"], "grading length") * feet(r["width_ft"], "grading width")
                for r in reading["grading"]), Decimal(0))
    return {"values": {
        "cut_cy": str(_volume_cy(reading["digs"], "digs").quantize(q)),
        "fill_cy": str(_volume_cy(reading["fills"], "fills").quantize(q)),
        "grade_sqft": str(area.quantize(q)),
        "trench_lf": str(sum((feet(r["length_ft"], "trench") for r in reading["trenches"]), Decimal(0)).quantize(q)),
        "silt_lf": str(sum((feet(r["length_ft"], "silt fence") for r in reading["silt_fence"]), Decimal(0)).quantize(q)),
    }}


SPEC = {
    "module_id": MODULE_ID,
    "label": "Excavation and Sitework",
    "sheet_phrase": "the grading plan sheet",
    "questions": QUESTIONS,
    "classify_system": EXCAVATION_CLASSIFY_SYSTEM,
    "classify_question": "Which sheet shows the grading, earthwork or site plan?",
    "read_system": EXCAVATION_READ_SYSTEM,
    "read_prompt": read_prompt,
    "parse_reading": parse_excavation_reading,
    "quantities_from_reading": quantities_from_reading,
}


def run_llm_excavation(conn, ctx: RequestContext, run: dict, on_step=None) -> dict:
    return lq.run_llm_quantities(conn, ctx, run, SPEC, on_step=on_step)


def excavation_results(conn, ctx, row: dict) -> dict | None:
    return lq.generic_results(conn, ctx, row, SPEC)
