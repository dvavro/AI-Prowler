"""Tolerances for Set B (paid) Estimator tests - spec §6.2.

An AI answer is not exact, so a paid test checks the model's reading against a
tolerance, not an exact value. A test that misses its tolerance FAILS and is kept
in the report with the model's reading and the tolerance, so a person can decide
whether the fixture or the prompt is wrong (§6.2).

Every helper returns (ok, message): ok is True when the reading is within
tolerance, message always names the model's reading, the expected value and the
tolerance, so a failure reads plainly in the report.
"""
from __future__ import annotations


def _numbers(actual, expected):
    """(actual, expected) as floats, or (None, None, message) when they are not numbers."""
    if actual is None:
        return None, None, f"no reading (expected {expected})"
    try:
        return float(actual), float(expected), ""
    except (TypeError, ValueError):
        return None, None, f"not a number: got {actual!r}, expected {expected!r}"


def within_count(actual, expected):
    """Counts (outlets, openings, fixtures, symbols): exact, or ±1 when the
    fixture has 20 or more (§6.2)."""
    actual_f, expected_f, err = _numbers(actual, expected)
    if err:
        return False, err
    tol = 1 if expected_f >= 20 else 0
    ok = abs(actual_f - expected_f) <= tol
    return ok, (f"count {actual_f:g} vs expected {expected_f:g} "
                f"(tolerance ±{tol} — {'within' if ok else 'outside'} tolerance)")


def within_pct(actual, expected, pct):
    """A reading within ±pct% of the expected value. An expected value of 0
    needs an exact 0 (a percentage of nothing is nothing)."""
    actual_f, expected_f, err = _numbers(actual, expected)
    if err:
        return False, err
    if expected_f == 0:
        ok = actual_f == 0
        return ok, (f"{actual_f:g} vs expected 0 "
                    f"(tolerance ±{pct:g}% of 0, so exactly 0 — {'within' if ok else 'outside'} tolerance)")
    tol = abs(expected_f) * pct / 100.0
    ok = abs(actual_f - expected_f) <= tol
    return ok, (f"{actual_f:g} vs expected {expected_f:g} "
                f"(tolerance ±{pct:g}% = ±{tol:g} — {'within' if ok else 'outside'} tolerance)")


def within_length_area(actual, expected):
    """Lengths and areas from printed dimensions: ±2% (§6.2). The app does the
    maths; only reading errors remain."""
    ok, msg = within_pct(actual, expected, 2.0)
    return ok, "length/area: " + msg


def within_volume(actual, expected):
    """Volumes (excavation) and weights (steel): ±5% (§6.2). Several
    dimensions multiply, so the tolerance is wider."""
    ok, msg = within_pct(actual, expected, 5.0)
    return ok, "volume/weight: " + msg


def within_scale(actual, expected):
    """Scale: ±0.5% (§6.2, the Phase 1 gate). actual and expected are scale
    ratios (real inches per paper inch, e.g. 48 for 1/4" = 1'-0", 240 for
    1" = 20'-0" — recon §11)."""
    ok, msg = within_pct(actual, expected, 0.5)
    return ok, "scale: " + msg


def within_judged(actual, expected, pct=20.0):
    """Things the model judges (design layout, wire runs): ±15–20% (§6.2).
    The default is the wide end, 20%; pass pct=15 where the reference is
    firmer. There is no single right answer, so the tolerance is wide."""
    ok, msg = within_pct(actual, expected, pct)
    return ok, "judged: " + msg
