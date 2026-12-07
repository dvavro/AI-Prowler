"""2026-12-04 (David): a Price Book item added "per Each" couldn't replace a trade's "ea" line. Units are compared as codes."""
import pytest

from estimator.core.units.units import unit_code


@pytest.mark.parametrize("typed, code", [
    ("Each", "ea"), ("each", "ea"), (" EA ", "ea"), ("ea.", "ea"), ("pcs", "ea"), ("piece", "ea"),
    ("sq ft", "sqft"), ("SF", "sqft"), ("square feet", "sqft"), ("sqft", "sqft"),
    ("lin ft", "lf"), ("linear feet", "lf"), ("LF", "lf"), ("hours", "hr"), ("Hour", "hr"),
    ("box", "box"), ("", ""), (None, ""),
])
def test_unit_code(typed, code):
    assert unit_code(typed) == code
