"""LLM-assisted structural steel takeoff: read the beams, columns and deck off the framing plan or beam schedule.

2026-12-04 (takeoff parity F8). The shared quantity flow (estimator/takeoff/llm_quantities.py) finds the structural
sheet, reads it with the AI and proposes one measurement per quantity found. This module is only what is steel's own.

The AI lists each member as printed: beam or column, its size (W10x26), its printed length and how many. The app reads
the weight per foot out of the size (the number after the x in a W, S, M, HP, C or MC shape); for a member whose size
doesn't carry its weight (a tube or pipe), the AI must give the weight per foot printed in the schedule, or the
member is refused. The app works out the totals: the measured weight = length x count x weight per foot added up (the
module prices from it), beam and column lengths, column base plates = the column count, deck = rectangles added up.
Fireproofing, crane days, permit and inspections stay user-answered.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation

from estimator.context import RequestContext
from estimator.takeoff import llm_quantities as lq
from estimator.takeoff import llm_takeoff as lt
from estimator.takeoff.llm_excavation import feet, parse_dimension_lists

MODULE_ID = "steel"

# The weight goes in as measured pounds (it adds up across sheets, where averages per foot would not); the lengths
# go in too, so a person sees them - the module prices from measured_lb whenever it's set.
QUESTIONS = (
    ("measured_lb", "Steel weight measured from the plans (lb)", "lb of steel", "other", "lb"),
    ("beam_lf", "Beams (total length)", "lf of beams", "length", "lf"),
    ("column_lf", "Columns (total length)", "lf of columns", "length", "lf"),
    ("column_bases", "Column base plates", "column base plates", "count", "ea"),
    ("deck_sqft", "Metal deck", "sq ft of metal deck", "area", "sqft"),
)
QUESTION_IDS = tuple(q[0] for q in QUESTIONS)
LABELS = {q[0]: q[1] for q in QUESTIONS}

SHAPE = re.compile(r"^(W|S|M|HP|C|MC)\s*\d+(?:\.\d+)?\s*[xX×]\s*(\d+(?:\.\d+)?)$")

STEEL_CLASSIFY_SYSTEM = ("You are reading construction plan sheets to find the structural framing plan or the beam"
                         " and column schedule. Reply with ONLY one JSON object, nothing else.")
STEEL_READ_SYSTEM = ("You are reading a structural framing plan to list the steel members. "
                     "Reply with ONLY one JSON object, nothing else.")


def parse_steel_classification(text: str, sheet_ids) -> tuple[int | None, str]:
    return lq.parse_classification(text, sheet_ids, "steel_sheet_id")


def weight_plf(size: str, given) -> Decimal:
    """The member's weight per foot: from a W/S/M/HP/C/MC size, else the printed weight the AI gave."""
    m = SHAPE.match((size or "").strip().upper().replace(" ", ""))
    if m:
        return Decimal(m.group(2))
    if given is None:
        raise lt.LlmTakeoffError(f"the AI's answer has no weight per foot for {size!r} (not a W, S, M, HP, C or MC"
                                 " size) - give the weight printed in the schedule")
    try:
        w = Decimal(str(given))
    except InvalidOperation:
        raise lt.LlmTakeoffError(f"the AI's answer has weight_plf = {given!r} for {size!r}, not a number") from None
    if isinstance(given, bool) or w <= 0:
        raise lt.LlmTakeoffError(f"the AI's answer has weight_plf = {given!r} for {size!r}")
    return w


def parse_steel_reading(text: str, sheet_id: int) -> dict:
    obj = lt._parse_json_object(text)
    members = obj.get("members")
    if members is None:
        members = []
    if not isinstance(members, list):
        raise lt.LlmTakeoffError(f"the AI's answer has members = {members!r}, not a list")
    out = []
    for i, mem in enumerate(members):
        where = f"members[{i}]"
        if not isinstance(mem, dict):
            raise lt.LlmTakeoffError(f"the AI's answer has {where} = {mem!r}, not an object")
        kind = mem.get("kind")
        if kind not in ("beam", "column"):
            raise lt.LlmTakeoffError(f"the AI's answer has {where} kind = {kind!r}, not beam or column")
        size = mem.get("size")
        if not isinstance(size, str) or not size.strip():
            raise lt.LlmTakeoffError(f"the AI's answer has {where} size = {size!r}, not text")
        n = mem.get("count")
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise lt.LlmTakeoffError(f"the AI's answer has {where} count = {n!r}, not a whole number of 1 or more")
        length = mem.get("length_ft")
        if not isinstance(length, str) or not length.strip():
            raise lt.LlmTakeoffError(f"the AI's answer has {where} length_ft = {length!r}, not text")
        lq.dimension_inches(length.strip(), f"{where} length")
        out.append({"mark": str(mem.get("mark") or "")[:40], "kind": kind, "size": size.strip()[:40],
                    "length_ft": length.strip(), "count": n,
                    "weight_plf": str(weight_plf(size, mem.get("weight_plf")))})
    deck = parse_dimension_lists(obj, {"deck": ("length_ft", "width_ft")})["deck"]
    ev = lq.parse_evidence(obj, QUESTION_IDS)
    conf, notes = lq.parse_confidence_notes(obj)
    sheet_id, notes = lq.parse_sheet_id(obj, "steel_sheet_id", sheet_id, notes)
    return {"steel_sheet_id": sheet_id, "members": out, "deck": deck, "evidence": ev, "confidence": conf,
            "notes": notes}


def read_prompt(sheet: dict) -> str:
    return (
        f"This is {lt._sheet_label(sheet)} of a plan set. List every structural steel member shown: whether it is a"
        " beam or a column, its mark, its size exactly as printed (like W10x26), its printed length and how many of"
        " that member there are. For a member whose size has no weight in it (a tube like HSS4x4x1/4 or a pipe), add"
        " weight_plf only when the schedule prints it - otherwise leave the member's weight out and say so in the"
        " notes. Also give any metal deck areas as rectangles with their printed length and width. When nothing is"
        " shown, answer an empty list - never null, never a guess. Read dimensions as printed feet'-inches\" strings"
        " - never compute a weight or a total; the app does the maths."
        " Reply with ONLY this JSON: {\"steel_sheet_id\": " + str(sheet["id"])
        + ", \"members\": [{\"kind\": \"beam\", \"mark\": \"B1\", \"size\": \"W10x26\", \"length_ft\": \"22'-0\\\"\","
          " \"count\": 3}, {\"kind\": \"column\", \"mark\": \"C1\", \"size\": \"HSS4x4x1/4\", \"weight_plf\": 12.21,"
          " \"length_ft\": \"9'-0\\\"\", \"count\": 4}], \"deck\": [{\"name\": \"Roof\", \"length_ft\": \"60'-0\\\"\","
          " \"width_ft\": \"40'-0\\\"\"}], \"confidence\": 0.85, \"notes\": \"one line\", \"evidence\": {\"beam_lf\":"
          " \"which marks, which printed lengths\", \"column_lf\": \"...\", \"deck_sqft\": \"...\"}}."
          " Rules: count is a whole number of 1 or more; every list is empty when nothing is shown. evidence says what"
          " was read for each number, so a person can check it; confidence is 0-1.")


def quantities_from_reading(reading: dict) -> dict:
    q = Decimal("0.01")
    totals = {"beam": [Decimal(0), Decimal(0)], "column": [Decimal(0), Decimal(0)]}      # [lf, lb]
    bases = 0
    for m in reading["members"]:
        lf = feet(m["length_ft"], f"{m['mark'] or m['size']} length") * m["count"]
        totals[m["kind"]][0] += lf
        totals[m["kind"]][1] += lf * Decimal(m["weight_plf"])
        if m["kind"] == "column":
            bases += m["count"]
    deck = sum((feet(d["length_ft"], "deck length") * feet(d["width_ft"], "deck width") for d in reading["deck"]),
               Decimal(0))

    pounds = totals["beam"][1] + totals["column"][1]
    return {"values": {"measured_lb": str(pounds.quantize(q)), "beam_lf": str(totals["beam"][0].quantize(q)),
                       "column_lf": str(totals["column"][0].quantize(q)), "column_bases": bases,
                       "deck_sqft": str(deck.quantize(q))}}


SPEC = {
    "module_id": MODULE_ID,
    "label": "Structural Steel",
    "sheet_phrase": "the structural framing sheet",
    "questions": QUESTIONS,
    "classify_system": STEEL_CLASSIFY_SYSTEM,
    "classify_question": "Which sheet shows the structural steel framing plan or the beam and column schedule?",
    "read_system": STEEL_READ_SYSTEM,
    "read_prompt": read_prompt,
    "parse_reading": parse_steel_reading,
    "quantities_from_reading": quantities_from_reading,
}


def run_llm_steel(conn, ctx: RequestContext, run: dict, on_step=None) -> dict:
    return lq.run_llm_quantities(conn, ctx, run, SPEC, on_step=on_step)


def steel_results(conn, ctx, row: dict) -> dict | None:
    return lq.generic_results(conn, ctx, row, SPEC)
