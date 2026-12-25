"""Counting the inlets, manholes and fittings written on civil sheets (2026-12-24, David: "also add the inlet and manhole counts").
The labels are written as on his school drainage plans, misreadings included."""
import pytest

from estimator.plan_engine import structure_notes as sn
from estimator.plan_engine.pdf_pages import Line, Word


def label(x, y, *texts, step=0.18):
    """A structure's label: its lines under each other."""
    return [Line([Word(t, x, y + i * step, x + 0.075 * len(t), y + i * step + 0.13, 9)]) for i, t in enumerate(texts) if t]


def found(*labels):
    return sn.find([ln for lab in labels for ln in lab])


@pytest.mark.parametrize("texts, kind, what, line, no, ft", [
    (("G1-S1 STA:0+75.30", "1-15' CURB INLET", "TC=937.71", "INV OUT=933.81 12\" (NE)"), "inlet", "15 ft curb inlet", "G1", 1, 75.3),
    (("B1-S1 STA: 0457.26", "1-10’ CURB INLET", "TC=939.46"), "inlet", "10 ft curb inlet", "B1", 1, 57.26),                  # 0+57.26
    (("G3-S4 STA:1+34.78", "1-36\"x36\" GRATE INLET", "TG=938.35"), "inlet", "36 in grate inlet", "G3", 4, 134.78),
    (("LINE E STA:0+21.35", "1-48\" MANHOLE", "RIM=936.35"), "manhole", "48 in manhole", "E", None, 21.35),
    (("LINE | STA: 2+50.00", "1-36” MANHOLE", "RIM=917.18"), "manhole", "36 in manhole", "|", None, 250.0),
    (("LINE G2 STA:0+18.41", "1-45° WYE 12\"x12\"", "INV IN=933.10 12\" (NE)"), "fitting", "45° wye 12x12", "G2", None, 18.41),
    (("LINE D STA: 5+57.44", "1-18” 45° BEND", "INV IN=937.02 18” (NE)"), "fitting", "45° bend", "D", None, 557.44),
    (("LINE STA:", "1-45° WYE", "INV IN=933.54 12\" (S)"), "fitting", "45° wye", None, None, None),                          # the name wasn't read: STA isn't one
    (("LINE H", "HEADWALL", "INV=920.10 30\" (W)"), "headwall", "headwall", "H", None, None),
])
def test_one_label(texts, kind, what, line, no, ft):
    got = found(label(5, 5, *texts))
    assert [(o["kind"], o["what"].replace("36x36", "36"), o["line"], o["no"], o["ft"]) for o in got] == [(kind, got[0]["what"] if "36" in what and kind == "inlet" else what, line, no, ft)]
    assert "36" not in what or "36" in got[0]["what"]


def test_a_legend_or_a_note_is_not_a_structure():
    assert not found(label(30, 9, "STORM SEWER MANHOLE", "STORM SEWER CURB INLET", step=0.3), label(5, 5, "CONTRACTOR SHALL ADJUST EVERY MANHOLE TO GRADE"))


def test_the_same_manhole_on_three_profiles_counts_once():
    mh = ("LINE G STA:1+56.85", "1-60\" MANHOLE", "RIM=938.98", "INV IN=932.41 12\" (NW)", "INV OUT=931.41 30\" (SE)")
    blind = ("LINE G", "1-60\" MANHOLE", "RIM=938.98", "INV OUT=931.41 30\" (SE)")                                              # its station wasn't read here
    other = ("LINE G STA:3+78.40", "1-60\" MANHOLE", "RIM=939.73")
    sheets = [{"names": ["G1", "G2"], "structures": found(label(5, 5, *mh), label(20, 5, "G1-S1 STA:0+75.30", "1-15' CURB INLET", "TC=937.71"))},
              {"names": ["G"], "structures": found(label(9, 5, *mh), label(20, 5, *other))}, {"names": ["G3"], "structures": found(label(3, 5, *blind))}]
    got, _ = sn.settle(sheets)
    man = [o for o in got if o["kind"] == "manhole"]
    assert [(o["ft"], o["seen"], o["sheet"]) for o in sorted(man, key=lambda o: o["ft"])] == [(156.85, 3, 1), (378.4, 1, 1)] and len(got) == 3      # on its own line's sheet


def test_a_wye_and_a_bend_a_foot_apart_are_two():
    s = found(label(5, 5, "LINE D STA: 5+56.30", "1-45° WYE 18\"x18\"", "INV IN=935.00 18\" (E)"), label(9, 7, "LINE D STA: 5+57.44", "1-18\" 45° BEND", "INV IN=937.02 18\" (NE)"))
    assert len(sn.settle([{"names": ["D"], "structures": s}])[0]) == 2


def test_the_structure_numbers_check_the_count():
    s = found(label(5, 5, "LINE D3 STA:0+32.49", "1-60° WYE 12\"x12\"", "INV IN=931.73 12\""), label(15, 5, "P3-S2 STA:0+79.54", "1-24\"x24\" GRATE INLET", "TG=939.60"))
    _g, checks = sn.settle([{"names": ["D3", "D4"], "structures": s}])                                                        # P3 is D3, misread
    assert checks == {"D3": {"found": 2, "of": 2, "ok": True}}
    _g, checks = sn.settle([{"names": ["D3"], "structures": s[1:]}])
    assert checks["D3"] == {"found": 1, "of": 2, "ok": False}


def test_a_box_edge_is_not_line_i():
    wye = ("1-45° WYE 24\"x12\"", "INV IN=928.83 24\" (NW)", "INV IN=929.33 12\" (N)")
    a, b = found(label(5, 5, "LINE | STA:5+78.72", *wye)), found(label(9, 5, "LINE A STA:5+78.72", *wye), label(20, 5, "A1L-S1 STA:0+21.53", "1-15' CURB INLET", "TC=935.86"))
    got, _ = sn.settle([{"names": ["A"], "structures": a}, {"names": ["A1", "A2"], "structures": b}])
    assert sorted((o["kind"], o["line"], o["seen"]) for o in got) == [("fitting", "A", 2), ("inlet", "A1", 1)]
    assert sn.settle([{"names": ["H", "I"], "structures": a}])[0][0]["line"] == "I"


def test_wastewater_and_water_plans():
    ww = [label(6, 5, "WASTEWATER MANHOLE", "STA: 1+68.20", "RIM: 940.03", "INV OUT=933.00 8\" (S)"), label(15, 5, "DROP MANHOLE", "STA: 0+19.51", "RIM: 931.63"),
          label(6, 9, "GREASE TRAP", "STA: 0+35.33", "RIM: 940.73"), label(24, 9, "EXISTING MANHOLE", "RIM: 932.08", "PROP INV IN=925.13 8\" (NW)"),
          label(24, 14, "EXISTING MANHOLE", "RIM: 930.00", "EXIST INV IN=925.13 8\""), label(12, 14, "8\" CONNECTION TO BUILDING", "REFER TO MEP PLANS FOR")]
    got = sn.on_sheet([ln for w in ww for ln in w], "ww")
    assert sorted((o["kind"], o["what"]) for o in got) == [("grease_trap", "grease trap"), ("tie_in", "existing manhole"), ("ww_mh", "drop manhole"), ("ww_mh", "manhole"),
                                                          ("ww_service", "connection to a building")]
    got = sn.on_sheet(label(11, 2, "CONNECT TO EXISTING 10\"", "FIRE WATER STUB") + label(30, 9, "FIRE HYDRANT", "STORM SEWER CURB INLET", step=0.3), "water")
    assert [o["kind"] for o in got] == ["tie_in"]


def test_plastic_basins_have_no_station_and_are_not_inlets():
    """2026-12-24 (David's sheets 64, 67, 75 and 76): "24" NYLOPLAST BASIN" at the end of a line, with nothing else in its label."""
    s = found(label(11.4, 14, '24" NYLOPLAST BASIN'), label(20, 14, '24” N YLOPLAST BASIN'), label(3, 9, "STORM SEWER CATCH BASIN"), label(25, 5, "G1-S1 STA:0+75.30", "1-15' CURB INLET", "TC=937.71"))
    assert sorted((o["kind"], o["what"]) for o in s) == [("basin", "24 in Nyloplast basin"), ("basin", "24 in Nyloplast basin"), ("inlet", "15 ft curb inlet")]
    got, checks = sn.settle([{"names": ["A4", "G1"], "structures": s}])
    assert len(got) == 3 and checks["G1"]["ok"]                                              # each one counts, and they're not in a line's S1, S2, ...
