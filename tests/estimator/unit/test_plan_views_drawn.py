"""Views a person draws on a sheet, and views and scales kept when the plans are read again (2026-12-10, David: the
NSB Home phone photos - one photo holds a floor plan and details at different scales, but the engine finds one view).
"""
import json

import pytest

from estimator.context import RequestContext, personal_context
from estimator.drawing_model import store
from estimator.errors import ConfirmationRequired, InvalidInput, PermissionDenied
from estimator.estimating import service

CTX = personal_context()
FIELD = RequestContext(role="field", user_id="fred", mode="server")
NOW = "2026-12-10T10:00:00+00:00"


def _wall(x1, y1, x2, y2):
    return {"viewport": "main", "kind": "wall", "source": "raster",
            "geometry": {"type": "line", "points": [[x1, y1], [x2, y2]]}}


# A 36" x 24" photo: the floor plan on the left (walls in x 1..20) and a wall section on the right (x 26..34).
RESULTS = {"sheets": [{"page_no": 1, "sheet_no": "A-1", "title": "FLOOR PLAN", "units": "paper_in", "width": 36,
                       "height": 24, "viewports": [{"key": "main", "label": None, "bbox": [0, 0, 36, 24]}],
                       "objects": [_wall(1, 1, 20, 1), _wall(20, 1, 20, 15), _wall(1, 15, 20, 15),
                                   _wall(26, 2, 34, 2), _wall(26, 2, 26, 20)]}]}


@pytest.fixture
def plans(db, tmp_path):
    est = service.create_estimate(db, CTX, "NSB Home")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, ?, 'plan1.pdf', 'pdf', 1, 'aa',"
                    " 'processing', 'owner', ?)", (est, str(tmp_path / "plan1.jpeg"), NOW)).lastrowid
    store.save_results(db, CTX, ps, json.loads(json.dumps(RESULTS)), "fake")
    sheet = store.sheets(db, CTX, ps)["sheets"][0]
    return {"est": est, "ps": ps, "sheet": sheet["id"]}


def _views(db, sheet_id):
    return store.viewports(db, CTX, sheet_id)["viewports"]


def _in(db, vp_id):
    return db.execute("SELECT COUNT(*) FROM drawing_objects WHERE viewport_id = ?", (vp_id,)).fetchone()[0]


def _sheet(db, ps):
    return store.sheets(db, CTX, ps)["sheets"][0]["id"]


def test_drawing_a_view_asks_first_then_moves_the_objects_inside_it(db, plans):
    with pytest.raises(ConfirmationRequired) as ask:
        store.add_viewport(db, CTX, plans["sheet"], [25, 1, 35, 21], label="Wall section")
    assert ask.value.details["objects"] == 2 and "Wall section" in str(ask.value)
    assert len(_views(db, plans["sheet"])) == 1                                     # nothing changed yet
    got = store.add_viewport(db, CTX, plans["sheet"], [25, 1, 35, 21], label="Wall section", confirm=True)
    vp = got["viewport"]
    assert got["objects"] == 2 and vp["drawn_by"] == CTX.actor and not vp["measurable"]
    main = next(v for v in _views(db, plans["sheet"]) if not v["drawn_by"])
    assert _in(db, vp["id"]) == 2 and _in(db, main["id"]) == 3
    # each view gets its own scale: the plan at 1/4", the section at 3/4"
    store.set_scale(db, CTX, main["id"], scale_note="1/4\" = 1'-0\"", confirm=True)
    store.set_scale(db, CTX, vp["id"], scale_note="3/4\" = 1'-0\"", confirm=True)
    shortest = {}
    for r in db.execute("SELECT viewport_id, real_units_json FROM drawing_objects WHERE sheet_id = ?", (plans["sheet"],)):
        ft = float(json.loads(r["real_units_json"])["length_ft"])
        shortest[r["viewport_id"]] = min(ft, shortest.get(r["viewport_id"], ft))
    assert shortest[vp["id"]] == pytest.approx(8 * 16 / 12, abs=0.01)          # 8" of paper at 3/4" = 1'-0" is 10'-8"
    assert shortest[main["id"]] == pytest.approx(14 * 4)                # 14" of paper at 1/4" = 1'-0" is 56'


def test_a_box_too_small_or_a_field_user_is_refused(db, plans):
    with pytest.raises(InvalidInput):
        store.add_viewport(db, CTX, plans["sheet"], [5, 5, 5.1, 5.1], confirm=True)
    with pytest.raises(InvalidInput):
        store.add_viewport(db, CTX, plans["sheet"], [1, 2, 3], confirm=True)
    with pytest.raises(PermissionDenied):
        store.add_viewport(db, FIELD, plans["sheet"], [25, 1, 35, 21], confirm=True)


def test_taking_off_a_drawn_view_puts_its_objects_back(db, plans):
    vp = store.add_viewport(db, CTX, plans["sheet"], [25, 1, 35, 21], label="Wall section", confirm=True)["viewport"]
    main = next(v for v in _views(db, plans["sheet"]) if not v["drawn_by"])
    with pytest.raises(InvalidInput):
        store.remove_viewport(db, CTX, main["id"], confirm=True)                 # the engine's own view stays
    with pytest.raises(ConfirmationRequired):
        store.remove_viewport(db, CTX, vp["id"])
    got = store.remove_viewport(db, CTX, vp["id"], confirm=True)
    assert got["objects"] == 2 and _in(db, main["id"]) == 5 and len(_views(db, plans["sheet"])) == 1
    # and it isn't put back when the plans are read again
    store.save_results(db, CTX, plans["ps"], json.loads(json.dumps(RESULTS)), "fake")
    assert len(_views(db, _sheet(db, plans["ps"]))) == 1


def test_reading_the_plans_again_keeps_drawn_views_and_scales(db, plans):
    vp = store.add_viewport(db, CTX, plans["sheet"], [25, 1, 35, 21], label="Wall section", confirm=True)["viewport"]
    main = next(v for v in _views(db, plans["sheet"]) if not v["drawn_by"])
    store.set_scale(db, CTX, main["id"], scale_ratio="48", confirm=True)
    store.set_scale(db, CTX, vp["id"], scale_note="3/4\" = 1'-0\"", confirm=True)
    store.save_results(db, CTX, plans["ps"], json.loads(json.dumps(RESULTS)), "fake")    # read again
    sid = _sheet(db, plans["ps"])
    views = {(v["label"] or "main"): v for v in _views(db, sid)}
    assert set(views) == {"main", "Wall section"}
    assert views["main"]["scale_ratio"] == "48" and views["main"]["measurable"]
    assert views["Wall section"]["drawn_by"] == CTX.actor and views["Wall section"]["measurable"]
    assert views["Wall section"]["scale_ratio"] == "16"
    assert _in(db, views["Wall section"]["id"]) == 2 and _in(db, views["main"]["id"]) == 3
    # the objects are measured with their own view's scale right away
    unmeasured = db.execute("SELECT COUNT(*) FROM drawing_objects WHERE sheet_id = ? AND (real_units_json IS NULL"
                            " OR real_units_json = '{}')", (sid,)).fetchone()[0]
    assert unmeasured == 0


def test_a_scale_set_before_this_change_is_kept_too(db, plans):
    """Migration 42 copies the scales people set before it into the kept fixes; here: the one view, set by hand."""
    main = _views(db, plans["sheet"])[0]
    db.execute("UPDATE viewports SET scale_ratio = '76.1592', scale_method = 'calibration', scale_set_by = 'owner',"
               " scale_set_at = ? WHERE id = ?", (NOW, main["id"]))
    db.execute("INSERT INTO sheet_view_fixes (company_id, plan_set_id, page_no, added, label, bbox_json, scale_ratio,"
               " scale_method, is_nts, set_by, set_at) SELECT v.company_id, s.plan_set_id, s.page_no, 0, v.label,"
               " v.bbox_json, v.scale_ratio, v.scale_method, v.is_nts, v.scale_set_by, v.scale_set_at FROM viewports v"
               " JOIN sheets s ON s.id = v.sheet_id WHERE v.scale_set_by IS NOT NULL")
    other = json.loads(json.dumps(RESULTS))
    other["sheets"][0]["viewports"][0]["bbox"] = [0.5, 0, 36, 24]          # the engine's box moved a little
    store.save_results(db, CTX, plans["ps"], other, "fake")
    v = _views(db, _sheet(db, plans["ps"]))[0]
    assert v["scale_ratio"] == "76.1592" and v["scale_method"] == "calibration" and v["scale_set_by"] == "owner"


def test_the_migration_copies_scales_people_set(db):
    from estimator.database import migrations
    sql = dict((n, s) for n, _name, s in migrations.MIGRATIONS)[42]
    assert "sheet_view_fixes" in sql and "auto-calibrator" in sql and "drawn_by" in sql
