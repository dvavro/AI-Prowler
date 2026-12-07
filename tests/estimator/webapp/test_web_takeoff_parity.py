"""Takeoff parity Phase 1 on the web (2026-12-03, David: "Deployed, continue"): the same three tools as the MCP server -
fix a sheet's name, set a view's scale from a clicked dimension, import a takeoff (Bluebeam markups in the plan PDF, or a
PlanSwift / zzTakeoff / Bluebeam CSV or Excel export). Every change asks first."""
import json

import pytest

from estimator.api import nav, staging
from estimator.context import personal_context
from estimator.estimating import service

API = "/estimator-api"
CTX = personal_context()
NOW = "2026-12-03T10:00:00+00:00"


@pytest.fixture(autouse=True)
def clean_stages():
    staging.reset()
    yield
    staging.reset()


@pytest.fixture
def ps(db):
    """A read plan set: two sheets, one viewport on sheet 1 with two dimension lines drawn at 1/4" = 1'-0"."""
    est = service.create_estimate(db, CTX, "Parity house")["id"]
    pid = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                     " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.png', 'x.png', 'image', 1,"
                     " 'cc', 'processed', 'owner', ?)", (est, NOW)).lastrowid
    s1 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, discipline, units, width,"
                    " height) VALUES ('default', ?, 1, 'A-1', 'PLAN', 'architectural', 'paper_in', '36', '24')",
                    (pid,)).lastrowid
    s2 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, discipline, units, width,"
                    " height) VALUES ('default', ?, 2, 'A-2', 'ROOF', 'architectural', 'paper_in', '36', '24')",
                    (pid,)).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_note, scale_method, is_nts)"
                    " VALUES ('default', ?, 'FLOOR PLAN', '[0, 0, 36, 24]', 'NTS', 'note', 0)", (s1,)).lastrowid
    for label, a, b in (("40'-0\"", (2.0, 20.0), (12.0, 20.0)), ("24'-0\"", (30.0, 2.0), (30.0, 8.0))):
        db.execute("INSERT INTO drawing_objects (company_id, sheet_id, viewport_id, kind, label, geometry_json, source)"
                   " VALUES ('default', ?, ?, 'dimension', ?, ?, 'vector')",
                   (s1, vp, label, json.dumps({"type": "line", "points": [list(a), list(b)]})))
    db.commit()
    return {"est": est, "ps": pid, "s1": s1, "s2": s2, "vp": vp}


def test_nav_lists_the_new_tools():                                                          # WTP-01
    plans = next(s for s in nav.SCREENS if s["id"] == "plans")
    sheet = next(p for p in nav.PAGES if p["id"] == "sheet")
    assert {"plan_rename_sheets", "takeoff_import"} <= set(plans["tools"])
    assert "plan_scale_from_dimension" in sheet["tools"]


def test_rename_sheets_asks_first_and_is_shown(call, ps):                                    # WTP-02
    path = f"{API}/plan-sets/{ps['ps']}/rename-sheets"
    change = {"changes": [{"sheet_id": ps["s1"], "sheet_no": "A-101", "title": "First Floor Plan"}]}
    ask = call("POST", path, change).json()
    assert ask["needs_confirmation"] is True
    sheets = call("GET", f"{API}/plan-sets/{ps['ps']}").json()["sheets"]
    assert next(s for s in sheets if s["id"] == ps["s1"])["sheet_no"] == "A-1"                 # nothing changed yet
    done = call("POST", path, {**change, "confirm": True})
    assert done.status == 200 and done.json()["count"] == 1
    s1 = next(s for s in call("GET", f"{API}/plan-sets/{ps['ps']}").json()["sheets"] if s["id"] == ps["s1"])
    assert (s1["sheet_no"], s1["title"]) == ("A-101", "First Floor Plan")


def test_rename_refuses_bad_input_and_other_plan_sets(call, ps, db):                         # WTP-03
    path = f"{API}/plan-sets/{ps['ps']}/rename-sheets"
    assert call("POST", path, {"changes": []}).status == 400
    assert call("POST", path, {"changes": ["A-1"]}).status == 400
    other = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                       " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'y.png', 'y.png', 'image', 1,"
                       " 'dd', 'processed', 'owner', ?)", (ps["est"], NOW)).lastrowid
    db.commit()
    r = call("POST", f"{API}/plan-sets/{other}/rename-sheets", {"changes": [{"sheet_id": ps["s1"], "title": "X"}]})
    assert r.status == 400 and "isn't in this plan set" in r.json()["message"]


def test_scale_from_a_clicked_dimension(call, ps):                                           # WTP-04
    path = f"{API}/viewports/{ps['vp']}/scale-from-dimension"
    ask = call("POST", path, {"x": 7.0, "y": 20.2}).json()
    assert ask["needs_confirmation"] is True and ask["dimension"] == "40'-0\"" and ask["scale"] == "1/4\" = 1'-0\""
    done = call("POST", path, {"x": 7.0, "y": 20.2, "confirm": True}).json()
    assert done["status"] == "calibrated" and abs(float(done["scale_ratio"]) - 48.0) < 0.01
    far = call("POST", path, {"x": 20.0, "y": 12.0})
    assert far.status == 400 and "no written dimension line" in far.json()["message"]
    assert call("POST", path, {"x": "7"}).status == 400


def test_import_pasted_csv_previews_then_imports(call, ps, db):                              # WTP-05
    path = f"{API}/plan-sets/{ps['ps']}/import-takeoff"
    csv_text = "Item,Qty,Units,Page\nRoof shingles area,1850,SF,A-2\nRidge cap,62,LF,2\nMystery item,5,EA,1\n"
    ask = call("POST", path, {"csv_text": csv_text}).json()
    assert ask["needs_confirmation"] is True
    to = {r["name"]: r for r in ask["to_import"]}
    assert to["Roof shingles area"]["feeds"] == "roof_area_sqft" and to["Roof shingles area"]["sheet_id"] == ps["s2"]
    assert {u["name"] for u in ask["unmapped"]} >= {"Mystery item"}
    done = call("POST", path, {"csv_text": csv_text, "mapping": {"Ridge cap": "roofing.ridge_lf",
                                                                   "Mystery item": "skip"}, "confirm": True}).json()
    assert done["imported"] == 2
    rows = db.execute("SELECT status FROM measurements WHERE estimate_id = ?", (ps["est"],)).fetchall()
    assert [r[0] for r in rows] == ["proposed", "proposed"]                                    # nothing priced yet


def test_import_a_staged_export_file(call, ps):                                              # WTP-06
    data = b"Name,Quantity,Unit\nRoof area,1200,SF\n"
    st = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff/stage?name=takeoff.csv", raw=data)
    assert st.status == 200, st.body
    s = st.json()
    assert s["row_count"] == 1 and s["columns"] == ["Name", "Quantity", "Unit"]
    assert s["found_columns"]["name"] == "Name" and s["found_columns"]["qty"] == "Quantity"
    path = f"{API}/plan-sets/{ps['ps']}/import-takeoff"
    ask = call("POST", path, {"file_path": s["stage_id"]}).json()
    assert ask["needs_confirmation"] is True and ask["to_import"][0]["feeds"] == "roof_area_sqft"
    done = call("POST", path, {"file_path": s["stage_id"], "confirm": True}).json()
    assert done["imported"] == 1
    assert staging.count() == 0                                                                # the file is dropped


def test_a_staged_csv_report_with_a_title_line_finds_its_columns(call, ps):                 # WTP-06b
    """2026-12-04 (human-style import walk-through): the upload step read a zzTakeoff CSV report's one-cell title line
    as the header, so the person was asked to pick columns that the import itself would have found."""
    data = (b"Smith Residence - Takeoff Report\n\nName,Qty,Unit,Sheet\nPlumbing,3,ea,\nToilets,1,ea,P-101\n"
            b"Bathroom Sinks,2,ea,P-101\nTotal,3,ea,\n")
    s = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff/stage?name=report.csv", raw=data).json()
    assert s["columns"] == ["Name", "Qty", "Unit", "Sheet"]
    assert (s["found_columns"]["name"], s["found_columns"]["qty"]) == ("Name", "Qty")
    ask = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff", {"file_path": s["stage_id"]}).json()
    assert sorted(t["name"] for t in ask["to_import"]) == ["Bathroom Sinks", "Toilets"]   # group and total left out


def test_the_pages_wire_the_new_buttons():                                                   # WTP-08
    from estimator.api import router
    app = (router.WEB_DIR / "app.js").read_text(encoding="utf-8")
    # plan set page: Import a takeoff (owner/estimator, read plans only) and a rename button on each sheet row
    assert 'id: "plan-import-takeoff"' in app and 'if (r.can_edit && ps.status === "processed")' in app
    assert '"data-rename-sheet": s.id' in app and '"/plan-sets/" + planSetId + "/rename-sheets"' in app
    # sheet page: pick a dimension, posted in sheet inches
    assert '"data-scale-dim": v.id' in app and '"/viewports/" + v.id + "/scale-from-dimension"' in app
    # import: Bluebeam from the PDF, a staged export, a column picker, matches for unmatched names, confirm last
    for needle in ('"import-takeoff-read-pdf"', '"/import-takeoff/stage?name="', "function importColumnPicker",
                   '"import-map-trade"', '"import-confirm"', "confirm: true"):
        assert needle in app, needle


def test_measure_screen_f3_wiring():                                                         # WTP-09
    """F3: count all like this (right-click menu, symbol card, C key), PlanSwift-style tool keys, layer badges, and
    the Reviews grid's best-first sort with Approve all at or above N%."""
    from estimator.api import router
    review = (router.WEB_DIR / "review.js").read_text(encoding="utf-8")
    verify = (router.WEB_DIR / "verify.js").read_text(encoding="utf-8")
    assert 'const TOOL_KEYS = { s: "select", p: "pan", z: "zoomwin", l: "length", a: "area", r: "rect"' in review
    assert 'box.addEventListener("contextmenu", ev => countMenu(ev))' in review
    assert "this_sheet_only: !!thisSheet" in review and '"/symbol-detections/similar"' in review
    assert 'id: "bp-count-all-sheet"' in review and "sort=best" in review
    assert "bp-layer-badge" in review
    # never while typing, never with Ctrl / Cmd / Alt
    assert "e.ctrlKey || e.metaKey || e.altKey" in review and "INPUT|TEXTAREA|SELECT" in review
    assert '["best", "Best match first"]' in verify and 'id: "symrev-above-pct"' in verify


def test_symbols_similar_route_passes_this_sheet_only(monkeypatch, call):                  # WTP-10
    from estimator.symbols import review
    seen = {}

    def fake(conn, ctx, detection_id, sheet_id, box, item_type, confirm, this_sheet_only=False):
        seen.update(detection_id=detection_id, this_sheet_only=this_sheet_only)
        return {"ok": True, "added": 0}
    monkeypatch.setattr(review, "find_similar", fake)
    r = call("POST", f"{API}/symbol-detections/similar", {"detection_id": 7, "this_sheet_only": True, "confirm": True})
    assert r.status == 200, r.body
    assert seen == {"detection_id": 7, "this_sheet_only": True}


def test_stage_refuses_wrong_types_and_both_sources(call, ps):                               # WTP-07
    bad = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff/stage?name=plans.pdf", raw=b"%PDF-1.4")
    assert bad.status == 400 and "Bluebeam markups" in bad.json()["message"]
    empty = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff/stage?name=t.csv", raw=b"")
    assert empty.status == 400
    st = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff/stage?name=t.csv", raw=b"Item,Qty,Unit\nA,1,EA\n").json()
    both = call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff", {"file_path": st["stage_id"],
                                                                        "csv_text": "Item,Qty\nA,1\n"})
    assert both.status == 400
    assert call("POST", f"{API}/plan-sets/{ps['ps']}/import-takeoff", {"mapping": "x"}).status == 400
