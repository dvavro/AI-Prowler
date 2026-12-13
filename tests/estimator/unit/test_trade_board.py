"""📐 Estimate from the plans, trade by trade (2026-12-11, David: "how to run the individual estimates and how to see
what uploaded images are used and counted ... we need buttons to run estimates using the plans").

A project quoting framing and roofing, with two read sheets: A-1 a floor plan at 1/4" = 1'-0" (a 30' x 20' house: two
rooms, its walls) and A-2 a roof plan. Each trade's card says which sheets it uses, how it can be measured, what is
waiting and what is priced, and the next step.
"""
import pytest

from estimator.context import personal_context
from estimator.director import engine
from estimator.drawing_model import store
from estimator.errors import ConfirmationRequired, InvalidInput
from estimator.estimating import service
from estimator.modules.registry import ModuleRegistry
from estimator.takeoff import measurements as ms
from estimator.takeoff import sheet_trades
from estimator.takeoff import trade_board as tb

CTX = personal_context()
REG = ModuleRegistry().load()
NOW = "2026-12-11T10:00:00+00:00"
Q = 1 / 48 * 12          # 1 ft at 1/4" = 1'-0" is 0.25 paper inch


def _pt(x, y):
    return [round(1 + x * 0.25, 4), round(1 + y * 0.25, 4)]


def _house():
    walls = [((0, 0), (30, 0)), ((30, 0), (30, 20)), ((30, 20), (0, 20)), ((0, 20), (0, 0)), ((15, 0), (15, 20))]
    objs = [{"viewport": "fp", "kind": "wall", "source": "vector", "label": "6\" wall",
             "geometry": {"type": "line", "points": [_pt(*a), _pt(*b)]}} for a, b in walls]
    for name, x0, x1 in (("LIVING", 0.25, 14.8), ("BEDROOM", 15.2, 29.75)):
        objs.append({"viewport": "fp", "kind": "room", "source": "vector", "label": name,
                     "geometry": {"type": "polygon", "points": [_pt(x0, 0.25), _pt(x1, 0.25), _pt(x1, 19.75), _pt(x0, 19.75)]}})
    return objs


@pytest.fixture
def project(db):
    est = service.create_estimate(db, CTX, "NSB Home", address="1 Main St")
    engine.adopt(db, CTX, est["id"], registry=REG)
    engine.set_project_trades(db, CTX, est["id"], ["framing", "roofing"], registry=REG)
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.pdf', 'house.pdf', 'pdf', 1,"
                    " 'aa', 'processing', 'owner', ?)", (est["id"], NOW)).lastrowid
    results = {"sheets": [
        {"page_no": 1, "sheet_no": "A-1", "title": "FLOOR PLAN", "discipline": "architectural", "units": "paper_in",
         "width": 17, "height": 11, "viewports": [{"key": "fp", "label": "FLOOR PLAN", "bbox": [0, 0, 17, 11],
                                                    "scale_note": "1/4\" = 1'-0\""}], "objects": _house()},
        {"page_no": 2, "sheet_no": "A-2", "title": "ROOF PLAN", "discipline": "architectural", "units": "paper_in",
         "width": 17, "height": 11, "viewports": [{"key": "rp", "label": "ROOF PLAN", "bbox": [0, 0, 17, 11]}],
         "objects": []}]}
    store.save_results(db, CTX, ps, results, "fake")
    sheets = {s["sheet_no"]: s["id"] for s in store.sheets(db, CTX, ps)["sheets"]}
    return {"eid": est["id"], "ps": ps, "a1": sheets["A-1"], "a2": sheets["A-2"]}


def _trade(b, t):
    return next(x for x in b["trades"] if x["module_id"] == t)


def test_each_trade_lists_its_sheets_and_how_it_can_be_measured(db, project):                  # TB-01
    b = tb.board(db, CTX, project["eid"], registry=REG)
    assert [t["module_id"] for t in b["trades"]] == ["framing", "roofing"] and b["sheets"] == 2
    fr, rf = _trade(b, "framing"), _trade(b, "roofing")
    assert fr["can_model"] and fr["can_ai"] and not rf["can_model"] and rf["can_ai"]
    a1 = next(s for s in fr["sheets"] if s["id"] == project["a1"])
    a2 = next(s for s in fr["sheets"] if s["id"] == project["a2"])
    assert a1["on"] and a1["model_uses"] and a1["measurable_views"] == 1 and not a1["needs_scale"]
    assert a2["needs_scale"] and not a2["model_uses"]                   # the roof plan has no scale yet
    assert b["model"]["rooms"] == 2 and project["a1"] in b["model"]["used"]
    assert fr["next"] == "measure" and rf["next"] == "measure" and fr["measurements"]["proposed"] == 0


def test_a_sheet_switched_off_for_a_trade_shows_off_and_all_off_asks_for_sheets(db, project):   # TB-02
    sheet_trades.set_active(db, CTX, project["a2"], "roofing", False)
    rf = _trade(tb.board(db, CTX, project["eid"], registry=REG), "roofing")
    assert rf["sheets_on"] == 1 and not next(s for s in rf["sheets"] if s["id"] == project["a2"])["on"]
    sheet_trades.set_active(db, CTX, project["a1"], "roofing", False)
    rf = _trade(tb.board(db, CTX, project["eid"], registry=REG), "roofing")
    assert rf["sheets_on"] == 0 and rf["next"] == "sheets"
    assert _trade(tb.board(db, CTX, project["eid"], registry=REG), "framing")["sheets_on"] == 2   # other trades untouched


def test_measure_from_the_model_asks_then_waits_for_approval_then_prices(db, project):         # TB-03
    with pytest.raises(ConfirmationRequired) as ask:
        tb.measure_from_model(db, CTX, project["eid"], "framing")
    assert "Propose Framing" in ask.value.message
    out = tb.measure_from_model(db, CTX, project["eid"], "framing", confirm=True)
    assert out["measurements"]
    fr = _trade(tb.board(db, CTX, project["eid"], registry=REG), "framing")
    assert fr["next"] == "approve" and fr["measurements"]["proposed"] == len(out["measurements"])
    assert fr["measurements"]["from_model"] == len(out["measurements"]) and fr["measurements"]["waiting"]
    ms.confirm_measurements(db, CTX, fr["measurements"]["waiting_ids"], confirm=True)
    fr = _trade(tb.board(db, CTX, project["eid"], registry=REG), "framing")
    assert fr["next"] == "price" and fr["can_price"] and fr["priced"] is None
    # Price it the way the page does (the estimate's use-measurements): then it's done.
    from estimator.api import links
    from estimator.estimating import quick
    est = service.get_estimate(db, CTX, project["eid"])
    answers, _changes = links.answers_from_measurements(db, CTX, est, "framing", REG)
    quick.answer(db, CTX, project["eid"], "framing", answers, est["rev"], REG)
    fr = _trade(tb.board(db, CTX, project["eid"], registry=REG), "framing")
    assert fr["next"] == "done" and fr["priced"]["lines"] > 0 and not fr["can_price"]


def test_the_model_doesnt_measure_roofing(db, project):                                          # TB-04
    with pytest.raises(InvalidInput):
        tb.measure_from_model(db, CTX, project["eid"], "roofing")


def test_the_director_sends_a_trade_to_estimate_from_the_plans_when_there_are_plans(db, project):  # TB-05
    r = engine.adopt(db, CTX, project["eid"], registry=REG)
    todo = {t["key"]: t for t in r["next_step"]["todo"]}
    assert todo["price_framing"]["link"] == f"#/plan-estimate/{project['eid']}?module=framing"
    assert "from the plans" in todo["price_framing"]["text"]
    assert todo["measure"]["link"] == f"#/plan-estimate/{project['eid']}"     # two trades: one card each
