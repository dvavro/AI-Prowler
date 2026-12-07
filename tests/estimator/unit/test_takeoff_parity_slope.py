"""Takeoff parity F4 (2026-12-03): slope and pitch on measurements.

A length or area measured from above can carry its slope (a roof pitch like 6/12, a ramp in degrees). It then feeds its
true quantity along the slope - except to a trade that applies the pitch itself (roofing: "roof area seen from above" x
Roof pitch), which gets the plan area plus the measured planes' pitch factor in place of its Roof pitch question, so the
slope is never counted twice.
"""
import json
import math
from decimal import Decimal

import pytest

from estimator.context import personal_context
from estimator.errors import ConfirmationRequired, InvalidInput
from estimator.estimating import service
from estimator.mcp_tools import est_tools as t
from estimator.takeoff import measurements as ms

CTX = personal_context()


@pytest.mark.parametrize("text, want", [
    ("6/12", (6.0, 12.0)), ("6:12", (6.0, 12.0)), ("6 in 12", (6.0, 12.0)), ("flat", (0.0, 12.0)),
    ("none", None), ("", None),
])
def test_parse_slope(text, want):
    assert ms.parse_slope(text) == want


def test_degrees_and_bad_slopes():
    rise, run = ms.parse_slope("26.57°")
    assert run == 12.0 and abs(rise - 6.0) < 0.01
    for bad in ("steep", "-3/12", "85°", "6/0"):
        with pytest.raises(InvalidInput):
            ms.parse_slope(bad)


def test_slope_factor_matches_the_roof_table():
    assert ms.slope_factor(6, 12).quantize(Decimal("0.001")) == Decimal("1.118")
    assert ms.slope_factor(12, 12).quantize(Decimal("0.001")) == Decimal("1.414")
    assert ms.slope_factor(None, None) == 1 and ms.slope_text(6, 12) == "6/12" and ms.slope_text(0, 12) == "flat"


def _typed(db, est, module_id, feeds, qty, unit, kind):
    out = ms.manual(db, CTX, est, module_id, feeds=feeds, qty=qty, unit=unit, kind=kind, label=feeds, confirm=True)
    return out["measurement"]["id"] if "measurement" in out else out["measurement_id"]


def test_a_sloped_area_feeds_its_true_area(db):
    est = service.create_estimate(db, CTX, "Ramp")["id"]
    mid = _typed(db, est, "concrete", "area_sqft", "400", "sqft", "area")
    with pytest.raises(ConfirmationRequired) as ask:
        ms.edit(db, CTX, mid, slope="1/12")
    assert "slope none → 1/12" in ask.value.message and "along the slope" in ask.value.message
    out = ms.edit(db, CTX, mid, slope="1/12", confirm=True)["measurement"]
    assert out["slope"] == "1/12" and out["qty"] == "400.00"
    assert out["true_qty"] == str((Decimal(400) * ms.slope_factor(1, 12)).quantize(Decimal("0.01")))
    ms.confirm_measurements(db, CTX, [mid], confirm=True)
    got = ms.approved_answers(db, CTX, est)["concrete"]["area_sqft"]
    assert abs(got - 400 * math.sqrt(145) / 12) < 0.01                 # 401.39 sq ft along the ramp
    # taking the slope off goes back to the plan area; a person changes an approved one, and it's logged
    ms.edit(db, CTX, mid, slope="none", confirm=True)
    assert ms.approved_answers(db, CTX, est)["concrete"]["area_sqft"] == 400.0
    acts = [r[0] for r in db.execute("SELECT action FROM estimate_events WHERE estimate_id = ?", (est,))]
    assert acts.count("measurement_slope_set") == 2


def test_counts_have_no_slope(db):
    est = service.create_estimate(db, CTX, "Count")["id"]
    mid = _typed(db, est, "electrical", "outlets", "12", "ea", "count")
    with pytest.raises(InvalidInput, match="only lengths and areas"):
        ms.edit(db, CTX, mid, slope="6/12", confirm=True)


def test_roofing_gets_plan_area_and_the_planes_pitch_factor(db):
    est = service.create_estimate(db, CTX, "Hip roof")["id"]
    a = _typed(db, est, "roofing", "roof_area_sqft", "1200", "sqft", "area")      # front planes 6/12
    b = _typed(db, est, "roofing", "roof_area_sqft", "800", "sqft", "area")       # porch 4/12
    ms.edit(db, CTX, a, slope="6/12", confirm=True)
    ms.confirm_measurements(db, CTX, [a, b], confirm=True)
    ans = ms.approved_answers(db, CTX, est)["roofing"]
    assert ans["roof_area_sqft"] == 2000.0                                          # plan area: roofing adds pitch
    assert "measured_pitch_factor" not in ans                                       # the porch has no pitch yet
    ms.edit(db, CTX, b, slope="4/12", confirm=True)
    ans = ms.approved_answers(db, CTX, est)["roofing"]
    want = (1200 * math.sqrt(180) / 12 + 800 * math.sqrt(160) / 12) / 2000          # area-weighted
    assert ans["roof_area_sqft"] == 2000.0 and abs(ans["measured_pitch_factor"] - want) < 0.0001


def test_takeoff_edit_tool_takes_a_slope(db, fake_host):
    est = service.create_estimate(db, CTX, "Tool")["id"]
    mid = _typed(db, est, "concrete", "area_sqft", "100", "sqft", "area")
    ask = json.loads(t.takeoff_edit(mid, slope="6/12"))
    assert ask["error"] == "needs_confirmation" and ask["changes"]["slope"] == "6/12"
    done = json.loads(t.takeoff_edit(mid, slope="6/12", confirm=True))
    assert done["ok"] and done["measurement"]["slope"] == "6/12" and done["measurement"]["true_qty"] == "111.80"
