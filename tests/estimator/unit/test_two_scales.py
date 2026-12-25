"""Different horizontal and vertical scales (2026-12-23, David: "support both vertical and horizontal scaling where they can be different")."""
import json
from decimal import Decimal as D

import pytest

from estimator.context import personal_context
from estimator.drawing_model import geometry as geo
from estimator.drawing_model import sheet_names, store
from estimator.errors import ConfirmationRequired, InvalidInput
from estimator.estimating import service
from estimator.plan_engine import scale_text, viewports
from estimator.plan_engine.pdf_pages import Line, Page, Word
from estimator.takeoff import measurements

CTX = personal_context()
TWO = "HORIZONTAL/VERTICAL = 20'/2'"


@pytest.mark.parametrize("note,want", [
    (TWO, (240, 24)), ("Horizontal / Vertical: 40 / 4'", (480, 48)), ("H: 1\"=20' V: 1\"=5'", (240, 60)), ("1\"=40' HORIZ., 1\"=4' VERT.", (480, 48)),
    ("VERT. SCALE: 1\"=4' HORIZ. SCALE: 1\"=40'", (480, 48)), ("SCALE: 1\"=20' H, 1\"=20' V", (240, None)), ("HORIZ: 1/8\" = 1'-0\" VERT: 1/4\" = 1'-0\"", (96, 48)),
    ("1:100 (H) 1:10 (V)", (100, 10)), ("1/4\" = 1'-0\"", (48, None)), ("1\" = 20'", (240, None))])
def test_notes(note, want):
    h, v, nts = geo.parse_scales(note)
    assert (h, v, nts) == (D(want[0]), None if want[1] is None else D(want[1]), False)


def test_one_scale_notes_read_as_before():
    assert geo.parse_scales("NTS") == (None, None, True)
    with pytest.raises(InvalidInput):
        geo.parse_scales("AS NOTED")


def test_a_pipe_on_a_profile():
    line = geo.check_geometry({"type": "line", "points": [[2, 5], [8, 4]]})                       # 6" across, 1" up
    assert geo.measure(line, D(20), D(2)) == {"length_ft": "120.02", "run_ft": "120.00", "rise_ft": "2.00", "slope_pct": "1.67"}
    box = geo.check_geometry({"type": "polygon", "points": [[0, 0], [5, 0], [5, 3], [0, 3]]})
    assert geo.measure(box, D(20), D(2)) == {"area_sqft": "600.00", "perimeter_ft": "212.00"}
    assert geo.measure(line, D(20), D(20)) == geo.measure(line, D(20)) == {"length_ft": "121.66"}


def test_calibrating_one_way():
    assert geo.calibrate([0, 0], [5, 3], "100 ft", "h") == 240 and geo.calibrate([0, 0], [5, 3], "6 ft", "v") == 24
    with pytest.raises(InvalidInput, match="level"):
        geo.calibrate([0, 1], [5, 1], "6 ft", "v")
    with pytest.raises(InvalidInput, match="above"):
        geo.calibrate([5, 1], [5, 3], "6 ft", "h")


@pytest.fixture
def job(db, tmp_path):
    est = service.create_estimate(db, CTX, "Drainage")["id"]
    f = tmp_path / "p.dxf"
    f.write_text("0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n")
    ps = store.upload(db, CTX, est, str(f), confirm=True)["plan_set_id"]
    res = {"sheets": [{"page_no": 1, "discipline": "civil", "units": "paper_in", "width": 36, "height": 24, "viewports": [{"key": "m"}],
                       "objects": [{"kind": "wall", "viewport": "m", "source": "vector", "geometry": {"type": "line", "points": [[2, 5], [8, 4]]}}]}]}
    store.save_results(db, CTX, ps, res, "fake")
    vp, sheet = db.execute("SELECT id, sheet_id FROM viewports").fetchone()
    return {"est": est, "ps": ps, "vp": vp, "sheet": sheet, "res": res}


def real(db):
    return json.loads(db.execute("SELECT real_units_json FROM drawing_objects").fetchone()[0] or "null")


def test_set_measured_and_kept_when_read_again(db, job):
    with pytest.raises(ConfirmationRequired) as e:
        store.set_scale(db, CTX, job["vp"], scale_note=TWO)
    assert "20 ft across" in e.value.message and "2 ft up and down" in e.value.message
    v = store.set_scale(db, CTX, job["vp"], scale_note=TWO, confirm=True)["viewport"]
    assert (v["scale_ratio"], v["scale_ratio_v"], v["measurable"]) == ("240", "24", True) and real(db)["rise_ft"] == "2.00"
    store.save_results(db, CTX, job["ps"], job["res"], "fake")
    assert tuple(db.execute("SELECT scale_ratio, scale_ratio_v FROM viewports").fetchone()) == ("240", "24") and real(db)["length_ft"] == "120.02"


def test_two_boxes_two_calibrations_and_back_to_one(db, job):
    def go(**k):
        v = store.set_scale(db, CTX, job["vp"], confirm=True, **k)["viewport"]
        return v["scale_ratio"], v["scale_ratio_v"]
    assert go(scale_note="1\" = 20'", scale_note_v="1\" = 5'") == ("240", "60")
    assert go(calibration={"p1": [0, 0], "p2": [0, 2], "distance": "4 ft", "axis": "v"}) == ("240", "24")
    assert go(calibration={"p1": [0, 0], "p2": [5, 0], "distance": "200 ft", "axis": "h"}) == ("480", "24")
    assert go(scale_note="1\" = 20'") == ("240", None) and "rise_ft" not in real(db)
    with pytest.raises(InvalidInput):
        go(scale_note_v="1\" = 5'")
    with pytest.raises(InvalidInput):
        go(scale_note="NTS", scale_note_v="1\" = 5'")


def test_a_line_a_person_draws_on_it(db, job):
    store.set_scale(db, CTX, job["vp"], scale_note=TWO, confirm=True)
    m = measurements.manual(db, CTX, job["est"], "excavation", feeds="trench_lf", viewport_id=job["vp"], confirm=True,
                            geometry={"type": "line", "points": [[2, 5], [8, 4]]})["measurement"]
    assert m["qty"] == "120.02"
    calc = json.loads(db.execute("SELECT calc_json FROM measurements WHERE id = ?", (m["id"],)).fetchone()[0])
    assert (calc["run_ft"], calc["slope_pct"], calc["scale_ratio_v"]) == ("120.00", "1.67", "24") and "2 ft up and down" in calc["how"]


def test_floor_plan_tools_leave_profiles_alone(db, job):
    from estimator.building import model
    from estimator.takeoff import slab_find
    store.set_scale(db, CTX, job["vp"], scale_note=TWO, confirm=True)
    row = db.execute("SELECT * FROM viewports").fetchone()
    assert slab_find._scale_ratio(row) is None and model._factors(db, {"id": job["sheet"], "units": "paper_in"}) == {}


def test_using_read_scales(db, job):
    views = [{"title": "LINE A PROFILE", "bbox": [1, 1, 15, 10], "scale": TWO}, {"title": "PLAN", "bbox": [1, 11, 15, 20], "scale": "1\" = 20'"}]
    with pytest.raises(ConfirmationRequired):
        sheet_names.use_scales(db, CTX, job["sheet"], views)
    assert sheet_names.use_scales(db, CTX, job["sheet"], views, confirm=True)["set"] == 2 and real(db)["rise_ft"] == "2.00"
    with pytest.raises(InvalidInput, match="already"):
        sheet_names.use_scales(db, CTX, job["sheet"], views, confirm=True)
    with pytest.raises(InvalidInput):
        sheet_names.use_scales(db, CTX, job["sheet"], [{"title": "x"}], confirm=True)


@pytest.mark.parametrize("text,want", [("HORIZONTAL/VERTICAL = 20°/2’", (240, 24)), ("HORIZONTAL /VERTICAL = 20°72’", (240, 24)), ("HORIZONTAL/VERTICAL = 20'/72'", None),
                                       ("SCALE: 1” = 20’", (240, None)), ("1/4\" = 1'-0\"", (48, None)), ("SCALE 1\" = 27'", None), ("45° HORIZONTAL BEND", None), ("0+75", None)])
def test_what_a_reader_of_tiny_letters_says(text, want):
    n = scale_text.note_in(text)
    assert (None if n is None else (int(n[1]), None if n[2] is None else int(n[2]))) == want


def test_two_lines_make_one_note_and_the_title_may_be_under_it():
    def ln(t, x, y):
        return Line([Word(t, x, y, x + 3, y + .15, 10)])
    pg = Page(page_no=1, width=36, height=24)
    pg.lines = [ln("STORM LINE A PROFILE", 4, 8), ln("HORIZ. SCALE: 1\" = 40'", 4, 8.3), ln("VERT. SCALE: 1\" = 4'", 4, 8.6),
                ln(TWO, 20, 8), ln("STORM DRAIN - LINE B PROFILE", 20, 8.4)]
    got = viewports.find(pg, None)
    assert [(v["label"], [int(r) for r in geo.parse_scales(v["scale_note"])[:2]]) for v in sorted(got, key=lambda v: v["bbox"])] == [
        ("STORM LINE A PROFILE", [480, 48]), ("STORM DRAIN - LINE B PROFILE", [240, 24])]


# ---------------------------------------------------------------- one drawing of several, both ways in one go (2026-12-23, David's Line D2)
D2 = {"h": {"p1": [2, 8], "p2": [7, 8], "distance": "100'"}, "v": {"p1": [2, 3], "p2": [2, 4], "distance": "2'"}}


def asked(db, vp, **k):
    with pytest.raises(ConfirmationRequired) as e:
        store.set_scale(db, CTX, vp, **k)
    return e.value.message


def test_both_ways_in_one_go_say_both_before_anything_changes(db, job):
    say = asked(db, job["vp"], calibration=D2)
    assert "20 ft across (horizontal) and 2 ft up and down (vertical)" in say
    assert db.execute("SELECT scale_ratio FROM viewports").fetchone()[0] is None
    v = store.set_scale(db, CTX, job["vp"], calibration=D2, confirm=True)["viewport"]
    assert (v["scale_ratio"], v["scale_ratio_v"], v["scale_method"]) == ("240", "24", "calibration")
    one = store.set_scale(db, CTX, job["vp"], calibration={"v": {**D2["v"], "distance": "4'"}}, confirm=True)["viewport"]
    assert (one["scale_ratio"], one["scale_ratio_v"]) == ("240", "48")
    with pytest.raises(InvalidInput):
        store.set_scale(db, CTX, job["vp"], calibration={"h": "20'", "v": D2["v"]})


def test_one_way_with_no_scale_yet_says_it_counts_both_ways(db, job):
    say = asked(db, job["vp"], calibration={**D2["v"], "axis": "v"})
    assert "2 ft both across and up and down" in say


def test_it_says_what_it_covers_and_a_box_keeps_the_others(db, job):
    whole = db.execute("SELECT id FROM viewports WHERE label IS NULL").fetchone()
    if whole is None:
        db.execute("UPDATE viewports SET label = NULL")
        db.commit()
    say = asked(db, job["vp"], calibration=D2)
    assert "the whole of sheet" in say and "every drawing on this sheet" in say and "viewport" not in say
    box = store.add_viewport(db, CTX, job["sheet"], [1, 6, 20, 14], "LINE D2 PROFILE", confirm=True)["viewport"]["id"]
    say = asked(db, box, calibration=D2)
    assert "LINE D2 PROFILE on sheet" in say and "the other drawings keep their own scale" in say
    store.set_scale(db, CTX, box, calibration=D2, confirm=True)
    assert [tuple(r) for r in db.execute("SELECT scale_ratio, scale_ratio_v FROM viewports ORDER BY id")] == [(None, None), ("240", "24")]
    assert "the rest of sheet" in asked(db, job["vp"], scale_note="1\" = 20'")
