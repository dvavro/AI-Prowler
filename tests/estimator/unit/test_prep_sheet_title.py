"""AI design's D sheet: "CONCRETE GRINDING & PREP PLAN" for prep-only work (2026-12-02, David: a garage floor coating job
got a "DEMOLITION PLAN" - "lets call the Demolition Plan Concrete Grinding and prep, removal is only for the grinding
dust"); a real tear-out keeps DEMOLITION PLAN."""
import pytest

from estimator.agent_manager.configs import DEFAULT_SHEET_RULES
from estimator.design import draw_plans as dp

GARAGE = {"demolition": [  # what AI design made for David's Flooring project (estimate 13)
    {"what": "Diamond grind existing painted floor coating to bare concrete (CSP 2-3), dust-co", "qty": 800.0, "unit": "sqft"},
    {"what": "Rout/chase and fill slab cracks (3 cracks) with polyurea crack filler, grind flu", "qty": 20.0, "unit": "lf"},
    {"what": "Remove and reinstall water heater (drain, disconnect, set aside, reconnect, refi", "qty": 1.0, "unit": "ea"},
    {"what": "Remove and reinstall water softener (bypass, disconnect, set aside, reconnect, t", "qty": 1.0, "unit": "ea"}]}
SHED = {"demolition": [{"what": "Demolish the old 10 x 12 wood shed and haul away", "qty": 1, "unit": "ea"},
                       {"what": "Break up and remove the old shed slab", "qty": 120, "unit": "sqft"}]}


def test_a_floor_coating_prep_sheet_is_called_grinding_and_prep():                     # PREP-01
    assert dp.is_prep(GARAGE)
    assert dp.sheet_title("demolition", GARAGE) == "D-101 CONCRETE GRINDING & PREP PLAN"
    assert dp.sheet_title("site", GARAGE) == "C-101 SITE PLAN"                       # the other sheets don't change


@pytest.mark.parametrize("design", [SHED, {"demolition": [{"what": "Remove the old chain link fence", "qty": 120,
                                                           "unit": "lf"}]},
                                    {"demolition": [{"what": "Grind the slab", "qty": 1, "unit": "ea"},
                                                    {"what": "Tear out the old deck", "qty": 1, "unit": "ea"}]},
                                    {"demolition": []}, None])
def test_a_real_tear_out_keeps_demolition_plan(design):                                # PREP-02
    assert dp.sheet_title("demolition", design) == "D-101 DEMOLITION PLAN"


def test_the_drawn_sheet_says_grinding_dust_not_debris(tmp_path):                      # PREP-03
    pytest.importorskip("ezdxf")
    import ezdxf
    out = tmp_path / "d.dxf"
    dp.draw_demolition(GARAGE, str(out), "Flooring")
    text = " ".join(e.dxf.text for e in ezdxf.readfile(str(out)).modelspace() if e.dxftype() in ("TEXT", "MTEXT")
                    for _ in [0] if hasattr(e.dxf, "text"))
    assert "D-101 CONCRETE GRINDING & PREP PLAN" in text and "GRINDING DUST" in text
    assert "HAUL AWAY" not in text and "DEBRIS" not in text
    dp.draw_demolition(SHED, str(out), "Shed")
    text = " ".join(e.dxf.text for e in ezdxf.readfile(str(out)).modelspace() if e.dxftype() == "TEXT")
    assert "D-101 DEMOLITION PLAN" in text and "HAUL AWAY" in text


def test_the_flooring_trade_reads_the_prep_sheet():                                    # PREP-04
    title = dp.PREP_TITLE.lower()
    assert any(w in title for w in DEFAULT_SHEET_RULES["flooring"]["titles"])
    assert any(w in title for w in DEFAULT_SHEET_RULES["demolition"]["titles"])
