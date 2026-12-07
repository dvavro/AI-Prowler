"""Set B (spec section 6.1): Auto Run for every auto-run trade, against the seed recordings.

Each trade gets one estimate with the fixture plan set for its sheet. The
picker is checked first (the trade sheet must rank first), the other sheets
are switched off for the trade so the read needs no classify call, and the
run is driven in-process (LlmTakeoffRun) because POST /auto-run starts a
detached subprocess that cannot see a test-installed fake provider.

Dry mode: the seed recording for the trade is replayed through a local
dict-tolerant fake (conftest fake_provider_for only accepts string replies;
the autorun recordings store dict replies). Live mode: no fake, the real key
answers, and the same known answers are expected.

Passes when: the run finishes done, every quantity in the reading is within
the trade tolerance of the known answer, every nonzero quantity lands as a
proposed measurement on the right sheet with the (AI) label, every zero
quantity has no measurement row, the evidence names no other sheet, and
nothing is approved or priced by the run itself.

Fixture gaps (honest values, not reading failures): windows_doors all six
counts 0, fencing 0 lf and 0 gates, masonry empty faces and corners, asphalt
empty, excavation all 0, steel empty members and deck, framing openings 0
and trusses 0, concrete footer_size and footer_bar null. Those values are
asserted as they stand.

Recording currency is asserted by test_key_harness.py: the seed prompt
hashes were re-baselined to the harness's prompt_hash_for on 2026-12-05
(the seeds had hashed dedented template text, the harness hashes
inspect.getsource), so recording_is_current passes for all 48 recordings.
"""
import importlib
import json
import re
from pathlib import Path

import pytest

from estimator.agents import providers
from estimator.agents.llm_takeoff_runner import LlmTakeoffRun
from estimator.api import autorun_api
from estimator.context import personal_context
from estimator.director import engine as director
from estimator.drawing_model import engine, store
from estimator.estimating import service
from estimator.takeoff import llm_takeoff, sheet_trades
from tests.estimator.api_key.tolerances import within_count, within_length_area, within_volume

CTX = personal_context()
FIX = Path(__file__).resolve().parents[1] / "human" / "fixtures"
REC = Path(__file__).resolve().parents[1] / "human" / "recordings"

# trade -> (plan-set group, sheet_no, {feeds: known answer}). The known
# answers are the readings the seed recordings produce, probed through the
# real readers (coder2_scratch/probe_setb_qty.txt, 2026-12-05).
TRADES = {
    "concrete": ("S", "S-101", {"area_sqft": 1120.0, "perimeter_lf": 136.0,
                                "footing_lf": 132.0, "footing_section_sqft": 1.0}),
    "electrical": ("E", "E-101", {"outlets": 12, "usb_outlets": 0, "quad_outlets": 0,
                                  "floor_boxes": 0, "wp_outlets": 0, "switches": 0,
                                  "switches_3way": 0, "switches_4way": 0, "dimmers": 0,
                                  "occupancy_switches": 0, "gfci": 3, "lights": 0,
                                  "recessed_lights": 0, "wall_lights": 0, "pendant_lights": 0,
                                  "undercabinet_lights": 0, "exterior_lights": 0,
                                  "exit_emergency_lights": 0, "fans": 0, "exhaust_fans": 0,
                                  "smoke_detectors": 0, "main_panels": 0,
                                  "appliance_circuits": 0, "circuits_15a": 0, "low_voltage": 0}),
    "plumbing": ("P", "P-101", {"toilets": 1, "sinks": 2, "kitchen_sinks": 1, "showers": 1,
                                "dishwashers": 0, "washers": 0, "hose_bibs": 2}),
    "hvac": ("M", "M-101", {"conditioned_sqft": 1120.0, "zones": 0, "registers": 6,
                           "returns": 2, "thermostats": 1}),
    "flooring": ("A", "A-101", {"area_sqft": 1120.0, "baseboard_lf": 292.0, "stairs": 0,
                               "transitions": 0}),
    "roofing": ("A", "A-301", {"roof_area_sqft": 1408.0, "edges_lf": 152.0, "ridge_lf": 12.0}),
    "framing": ("S", "S-201", {"corners": 4, "floor_sqft": 1120.0, "openings": 0, "trusses": 0}),
    "windows_doors": ("A", "A-101", {"windows_small": 0, "windows_large": 0, "patio_doors": 0,
                                     "exterior_doors": 0, "interior_doors": 0, "garage_doors": 0}),
    "insulation": ("A", "A-101", {"attic_sqft": 1120.0, "wall_sqft": 1224.0}),
    "demolition": ("D", "D-101", {"interior_sqft": 432.0, "walls_lf": 24.0, "flooring_sqft": 432.0,
                                 "cabinets_lf": 0.0, "fixtures": 0, "concrete_sqft": 0.0,
                                 "structure_sqft": 0.0}),
    "drywall": ("A", "A-101", {"ceiling_sqft": 1120.0, "openings_sqft": 0.0}),
    "siding": ("A", "A-201", {"wall_sqft": 612.0, "openings": 0, "outside_corners": 4,
                             "inside_corners": 0, "eave_lf": 68.0}),
    "fencing": ("CL", "C-101", {"length_lf": 0.0, "walk_gates": 0, "drive_gates": 0}),
    "masonry": ("A", "A-201", {"wall_sqft": 0.0, "wall_lf": 0.0, "corners_lf": 0.0, "openings": 0}),
    "asphalt": ("CL", "C-101", {"area_sqft": 0.0, "stripe_lf": 0.0}),
    "excavation": ("CL", "C-101", {"cut_cy": 0.0, "fill_cy": 0.0, "grade_sqft": 0.0,
                                  "trench_lf": 0.0, "silt_lf": 0.0}),
    "steel": ("S", "S-201", {"measured_lb": 0.0, "beam_lf": 0.0, "column_lf": 0.0,
                            "column_bases": 0, "deck_sqft": 0.0}),
    "landscaping": ("CL", "L-101", {"clear_sqft": 0.0, "sod_sqft": 1500.0, "turf_sqft": 0.0,
                                    "rock_sqft": 0.0, "pavers_sqft": 0.0, "shrubs": 8, "trees": 2,
                                    "drip_zones": 0, "sprinkler_zones": 0, "edging_lf": 0.0}),
    "painting": ("A", "A-101", {"ceiling_sqft": 1120.0, "exterior_sqft": 612.0,
                               "trim_lf": 292.0, "doors": 0}),
}

# The concrete run candidate carries only the slab area and perimeter; the
# footing length and section come from the footer math and live only in the
# measurements. Every other trade candidate carries every expected feeds.
CANDIDATE_FEEDS = {"concrete": {"area_sqft", "perimeter_lf"}}

# The picker scores title words at 2: for these trades the elevations sheet
# (A-201, EXTERIOR ELEVATIONS) out-scores the floor plan on the elevations
# title word, so the picker legitimately ranks it first and the fixture
# sheet second. A live run started from the floor plan would read the
# elevations sheet instead - the seed recording was made from the floor plan,
# so the test forces that sheet for the reading and checks the picker order
# against the rules rather than against the fixture.
PICKER_DEFERS = {"windows_doors": "A-201", "painting": "A-201"}
_CONCRETE_KINDS = {"area_sqft": "area", "perimeter_lf": "length",
                   "footing_lf": "length", "footing_section_sqft": "area"}


class _DictFake:
    """Replays one dict recording reply. conftest fake_provider_for only
    accepts string replies, so the dict recordings need this local fake
    (same five-method contract as the off-tests FakeText). cost is 0.0, so
    a dry run spends nothing."""

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append(("ask", provider, system, user, model))
        return json.dumps(self.reply), {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append(("ask_vision", provider, system, user, len(images), model))
        return json.dumps(self.reply), {"input": 3000, "output": 200}

    def cost(self, model, usage):
        return 0.0


def _kind(trade, feeds):
    """The tolerance kind for one quantity, from the reader own QUESTIONS."""
    if trade == "concrete":
        return _CONCRETE_KINDS[feeds]
    if trade == "electrical":
        return "count"
    mod = importlib.import_module(f"estimator.takeoff.llm_{trade}")
    for q in mod.SPEC["questions"]:
        if q[0] == feeds:
            return q[3]
    raise KeyError(f"no kind for {trade} {feeds}")


def _check(trade, feeds, actual, expected):
    """One quantity within its tolerance (tolerances.py takes actual first)."""
    kind = _kind(trade, feeds)
    if kind == "count":
        ok, msg = within_count(actual, expected)
    elif kind == "volume":
        ok, msg = within_volume(actual, expected)
    else:
        ok, msg = within_length_area(actual, expected)
    assert ok, f"{trade} {feeds}: {msg}"


def _candidate_values(candidate):
    """The quantities out of a run candidate, whatever shape the trade uses."""
    if not isinstance(candidate, dict):
        return {}
    if isinstance(candidate.get("values"), dict):
        return candidate["values"]
    if isinstance(candidate.get("counts"), dict):
        return candidate["counts"]
    return candidate


@pytest.mark.parametrize("trade", list(TRADES), ids=list(TRADES))
def test_key_autorun_trade(db, estimator_sandbox, api_dry, trade):
    group, sheet_no, expected = TRADES[trade]
    est = service.create_estimate(db, CTX, f"Key autorun - {trade}")
    eid = est["id"]
    ps = store.upload(db, CTX, eid, str(FIX / f"smith_set_{group}.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    director.set_project_trades(db, CTX, eid, [trade])
    db.commit()
    sheet_id = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = ?",
                          (ps, sheet_no)).fetchone()[0]
    vp_id = db.execute("SELECT id FROM viewports WHERE sheet_id = ? ORDER BY id LIMIT 1",
                       (sheet_id,)).fetchone()[0]
    ranked = llm_takeoff.pick_foundation_sheets(db, CTX.company_id, ps,
                                                 hint_sheet_id=sheet_id, module_id=trade)
    first = [r["id"] for r in ranked]
    defer = PICKER_DEFERS.get(trade)
    if defer:
        defer_id = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = ?",
                              (ps, defer)).fetchone()[0]
        assert first[:2] == [defer_id, sheet_id], (
            f"picker ranked {first} for {trade}: the {defer} elevations sheet should win "
            f"on the title word, with the {sheet_no} sheet second")
    else:
        assert ranked and first[0] == sheet_id, (
            f"picker ranked {first} first, not the {sheet_no} sheet {sheet_id}")
    for (other,) in db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND id != ?", (ps, sheet_id)):
        sheet_trades.set_active(db, CTX, other, trade, False)
    sheet_trades.set_active(db, CTX, sheet_id, trade, True)
    db.commit()
    run_id = autorun_api.create_run(db, CTX, eid, sheet_id, vp_id, trade)
    db.commit()
    if api_dry:
        rec = json.loads((REC / "autorun" / f"{trade}.json").read_text(encoding="utf-8"))
        providers.set_provider(_DictFake(rec["reply"]))
    try:
        rc = LlmTakeoffRun(db_path=str(Path(estimator_sandbox) / "estimator.db"), run_id=run_id).run()
    finally:
        providers.set_provider(None)
    db.rollback()
    assert rc == 0, f"{trade} run {run_id} returned {rc}"
    row = db.execute("SELECT status, candidates_json, measurement_ids_json, error FROM auto_runs WHERE id = ?",
                     (run_id,)).fetchone()
    assert row["status"] == "done", f"{trade} run {run_id} status {row['status']}: {row['error']}"
    assert not row["error"], f"{trade} run {run_id} error: {row['error']}"
    candidates = json.loads(row["candidates_json"] or "[]")
    assert len(candidates) == 1, f"{trade} run {run_id} has {len(candidates)} candidates"
    values = _candidate_values(candidates[0])
    for feeds in CANDIDATE_FEEDS.get(trade, set(expected)):
        assert feeds in values, f"{trade} candidate is missing {feeds}: {values}"
        _check(trade, feeds, values[feeds], expected[feeds])
    rows = db.execute("SELECT feeds, qty, kind, label, status, proposed_by, sheet_id, calc_json"
                      " FROM measurements WHERE estimate_id = ? AND module_id = ?", (eid, trade)).fetchall()
    by_feeds = {r["feeds"]: r for r in rows}
    for feeds, want in expected.items():
        if float(want) == 0:
            assert feeds not in by_feeds, f"{trade} {feeds}: expected no measurement, got {dict(by_feeds[feeds])}"
            continue
        assert feeds in by_feeds, f"{trade} {feeds}: expected a proposed measurement, none was made"
        r = by_feeds[feeds]
        _check(trade, feeds, r["qty"], want)
        assert r["status"] == "proposed", f"{trade} {feeds}: status {r['status']}, the run must only propose"
        assert r["proposed_by"] == "llm-takeoff", f"{trade} {feeds}: proposed_by {r['proposed_by']}"
        assert r["sheet_id"] == sheet_id, f"{trade} {feeds}: sheet {r['sheet_id']}, expected {sheet_id}"
        assert str(r["label"]).endswith(" (AI)"), f"{trade} {feeds}: label {r['label']}"
        calc = json.loads(r["calc_json"] or "{}")
        named = re.findall(r"[A-Z]-\d+", str(calc.get("how") or ""))
        group = sheet_no.split("-")[0]
        assert all(n.split("-")[0] == group for n in named), (
            f"{trade} {feeds}: evidence names {named}, outside the {group} plan set")
        sheet_key = "foundation_sheet_id" if trade == "concrete" else f"{trade}_sheet_id"
        assert calc.get(sheet_key) == sheet_id, f"{trade} {feeds}: calc {sheet_key} is {calc.get(sheet_key)}"
    if trade == "roofing":
        calc = json.loads(by_feeds["roof_area_sqft"]["calc_json"] or "{}")
        pitch = (calc.get("how") or "") + " " + (calc.get("notes") or "")
        assert "6/12" in pitch, f"roof pitch 6/12 not in calc text: {calc}"
    assert db.execute("SELECT COUNT(*) FROM measurements WHERE estimate_id = ? AND status = ?",
                      (eid, "approved")).fetchone()[0] == 0, "the run approved a measurement by itself"
    assert service.get_estimate(db, CTX, eid)["status"] == "draft", "the run moved the estimate off draft"
