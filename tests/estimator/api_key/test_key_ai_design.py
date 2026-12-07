"""Set B (spec section 6.1): AI design - fence design from a site plan and electrical design from a floor plan.

There is no fencing design trade: the fence design maps to the plans trade
(description to drawn sheets, fences on L-FENCE). The electrical design
maps to the electrical trade.

Dry mode: the seed recording is replayed through a local dict-tolerant fake
(conftest fake_provider_for only accepts string replies). The electrical run
needs two AI calls, and the seed recording is only the DESIGN reply, so the
fake answers the first call (read the building from the plan) with a
building reply built by hand from the fixture own published geometry
(tests/estimator/human/fixtures/plans.py: house 40 x 28 ft, five rooms).
Live mode: no fake, both calls are real.

Passes when: the run proposes a drawable design; the device and fence
quantities are within plus or minus 15 percent of the reference; the drawn
DXF files exist; and nothing is priced before the design is approved.

Coordinates are asserted as quantities, not raw coordinates: the seed
coordinates are in the fixture own plan coordinates (feet, origin
front-left), and the design is checked through the counts the app itself
publishes (runs.get counts), not through the raw device points.

Not asserted: recording currency (see test_key_autorun.py). Whether the
check reports error-level findings on the seed designs is decided by the
first dry run (see the errors assertion below).
"""
import json
from pathlib import Path

import pytest

import estimator.design.runs as runs
from estimator.agents import providers
from estimator.context import personal_context
from estimator.design import building as bmod
from estimator.design import electrical as emod
from estimator.director import engine as director
from estimator.drawing_model import engine, store
from estimator.estimating import service
from tests.estimator.api_key.tolerances import within_judged

CTX = personal_context()
FIX = Path(__file__).resolve().parents[1] / "human" / "fixtures"
REC = Path(__file__).resolve().parents[1] / "human" / "recordings"

# The Smith residence as the fixture publishes it (plans.py ROOMS and
# EXTERIOR): one storey, 40 x 28 ft, five rooms, 9 ft ceilings. The building
# read answers with this; the design is then checked against it.
BUILDING_REPLY = {
    "name": "Smith residence",
    "kind": "dwelling",
    "floors": [{"name": "GROUND",
                "outline": [[0, 0], [40, 0], [40, 28], [0, 28]],
                "ceiling_ft": 9,
                "rooms": [{"name": "LIVING", "x0": 0, "y0": 0, "x1": 24, "y1": 18},
                          {"name": "KITCHEN", "x0": 24, "y0": 0, "x1": 40, "y1": 18},
                          {"name": "BED 1", "x0": 0, "y0": 18, "x1": 20, "y1": 28},
                          {"name": "BED 2", "x0": 20, "y0": 18, "x1": 30, "y1": 28},
                          {"name": "BATH", "x0": 30, "y0": 18, "x1": 40, "y1": 28}]}],
}

ELECTRICAL_DEVICES = {"outlet": 18, "light_led": 5, "switch": 5, "outlet_gfci": 3,
                      "smoke": 3, "light_exterior": 2, "range_outlet": 1,
                      "outlet_wp": 1, "exhaust_fan": 1}
ELECTRICAL_REQUEST = ("Design the electrical layout for the Smith residence (40 x 28 ft, one storey, "
                      "five rooms): 200 A main panel in the kitchen, 20 A receptacle and lighting circuits, "
                      "GFCI protection in the kitchen and bath, a 30 A range circuit, and hardwired smoke "
                      "detectors in both bedrooms and outside the sleeping area.")
PLANS_REQUEST = ("Fence the Smith lot at 1500 Shadow Pines Dr, New Smyrna Beach FL: 6 ft wood privacy "
                 "fence along the back and both sides behind the house, a 4 ft walk gate on the west side "
                 "and a 12 ft drive gate at the back, sod the back yard.")


class _DesignFake:
    """Replays the seed design reply. Electrical mode also answers the
    building-read call that comes first (the seed has no recording for it).
    The design step itself is text-only (ask); only the building read shows
    the AI pictures (ask_vision). Same five-method contract as the off-tests
    fakes; cost is 0.0."""

    def __init__(self, design_reply, mode):
        self.design_reply = design_reply
        self.mode = mode
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append(("ask", provider, system, user, model))
        return json.dumps(self.design_reply), {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append(("ask_vision", provider, system, user, len(images), model))
        if self.mode == "electrical" and system == bmod.READ_SYSTEM:
            return json.dumps(BUILDING_REPLY), {"input": 3000, "output": 200}
        return json.dumps(self.design_reply), {"input": 3000, "output": 200}

    def cost(self, model, usage):
        return 0.0


def _check_judged(label, actual, expected):
    ok, msg = within_judged(actual, expected, 15)
    assert ok, f"{label}: {msg}"


def test_key_ai_design_electrical(db, api_dry):
    est = service.create_estimate(db, CTX, "Key AI design - electrical")
    eid = est["id"]
    ps = store.upload(db, CTX, eid, str(FIX / "smith_set_A.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    director.set_project_trades(db, CTX, eid, ["electrical"])
    db.commit()
    fake = None
    if api_dry:
        rec = json.loads((REC / "ai_design" / "electrical.json").read_text(encoding="utf-8"))
        fake = _DesignFake(rec["reply"], "electrical")
        providers.set_provider(fake)
    old_inline = runs.RUN_INLINE
    runs.RUN_INLINE = True
    try:
        runs.start(db, CTX, eid, "electrical", ELECTRICAL_REQUEST, plan_set_id=ps)
        state = runs.get(db, CTX, eid, "electrical")
    finally:
        runs.RUN_INLINE = old_inline
        providers.set_provider(None)
    db.rollback()
    assert state is not None, "no design state was stored"
    assert state["status"] == "proposed", f"design status {state['status']}: {state.get('error')}"
    assert state["building"]["rooms"] == ["LIVING", "KITCHEN", "BED 1", "BED 2", "BATH"], (
        f"building rooms {state['building']['rooms']}")
    assert state["building"]["size"] == "40" + chr(39) + " x 28" + chr(39), f"building size {state['building']['size']}"
    counts = state["counts"]
    for device, want in ELECTRICAL_DEVICES.items():
        _check_judged(f"electrical {device}", counts["devices"].get(device, 0), want)
    _check_judged("electrical total devices", counts["total"], 39)
    _check_judged("electrical circuits", counts["circuits"], 7)
    assert counts["panel"] == "200 A main panel", f"panel {counts['panel']}"
    assert state["has_drawings"] is True, "the design drew no plan DXF"
    assert state["errors"] == 0, f"the check reported {state['errors']} errors: {state['findings']}"
    assert state["approved_rev"] is None, "the design is approved before anyone approved it"
    for kind in ("plan", "panel"):
        path = runs.file_path(eid, "electrical", state["rev"], kind)
        assert path.is_file(), f"drawn {kind} DXF is missing: {path}"
    # The drawn design is measured from its own plan: one proposed row per
    # device kind, counted from the drawn symbols (calc from plans) - proposed,
    # never approved, so nothing is priced while the design is proposed
    # (runs.py:18). The fence design draws no such rows (see below).
    rows = db.execute("SELECT feeds, qty, status FROM measurements WHERE estimate_id = ?",
                      (eid,)).fetchall()
    assert all(r["status"] == "proposed" for r in rows), (
        f"the design approved a measurement before approval: {[dict(r) for r in rows]}")
    drawn = {r["feeds"]: float(r["qty"]) for r in rows}
    want_drawn = {"outlets": 18, "gfci": 3, "wp_outlets": 1, "exhaust_fans": 1,
                  "exterior_lights": 2, "lights": 5, "main_panels": 1,
                  "range_receptacles": 1, "smoke_detectors": 3, "switches": 5}
    assert set(drawn) == set(want_drawn), f"the drawn design measured {sorted(drawn)}"
    for feeds, want in want_drawn.items():
        _check_judged(f"drawn {feeds}", drawn[feeds], want)
    assert service.get_estimate(db, CTX, eid)["status"] == "draft", "the design moved the estimate off draft"
    if api_dry:
        assert 2 <= len(fake.calls) <= 3, f"{len(fake.calls)} AI calls (building read + design + optional fix turn)"
        assert fake.calls[0][2] == bmod.READ_SYSTEM, "the first call did not read the building"
        assert fake.calls[1][2] == emod.DESIGN_SYSTEM, "the second call was not the design call"


def test_key_ai_design_plans_fence(db, api_dry):
    est = service.create_estimate(db, CTX, "Key AI design - fence")
    eid = est["id"]
    db.commit()
    fake = None
    if api_dry:
        rec = json.loads((REC / "ai_design" / "plans.json").read_text(encoding="utf-8"))
        fake = _DesignFake(rec["reply"], "plans")
        providers.set_provider(fake)
    old_inline = runs.RUN_INLINE
    runs.RUN_INLINE = True
    try:
        runs.start(db, CTX, eid, "plans", PLANS_REQUEST, plan_set_id=None)
        state = runs.get(db, CTX, eid, "plans")
    finally:
        runs.RUN_INLINE = old_inline
        providers.set_provider(None)
    db.rollback()
    assert state is not None, "no design state was stored"
    assert state["status"] == "proposed", f"design status {state['status']}: {state.get('error')}"
    counts = state["counts"]
    _check_judged("fence length", counts["fence_lf"], 244)
    assert counts["gates"] == 2, f"gates {counts['gates']}, expected a walk gate and a drive gate"
    _check_judged("sod area", counts["zones_sqft"], 1500)
    assert state["has_drawings"] is True, "the design drew no sheets"
    assert state["errors"] == 0, f"the check reported {state['errors']} errors: {state['findings']}"
    assert state["approved_rev"] is None, "the design is approved before anyone approved it"
    assert all(s["ready"] for s in state["sheets"]), f"not all drawn sheets are ready: {state['sheets']}"
    assert db.execute("SELECT COUNT(*) FROM measurements WHERE estimate_id = ?", (eid,)).fetchone()[0] == 0, (
        "the design priced measurements before approval")
    assert service.get_estimate(db, CTX, eid)["status"] == "draft", "the design moved the estimate off draft"
    if api_dry:
        assert 1 <= len(fake.calls) <= 2, f"{len(fake.calls)} AI calls (design + optional fix turn)"
