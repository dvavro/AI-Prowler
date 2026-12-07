"""Takeoff parity with zzTakeoff, Phase 1 (2026-12-03, David):

* takeoff_import - Bluebeam measurement markups read straight from the PDF, and PlanSwift / zzTakeoff / Bluebeam
  summary spreadsheets, brought in as PROPOSED measurements; item names matched to trade questions (given, remembered,
  guessed) and remembered once a person confirms.
* plan_scale_from_dimension - a view's scale from the written dimension nearest a click.
* plan_rename_sheets - a person's fix to a sheet's number, title or discipline, kept when the plans are read again.
"""
import json
from decimal import Decimal

import pytest

from estimator.context import RequestContext, personal_context
from estimator.drawing_model import store
from estimator.errors import ConfirmationRequired, InvalidInput, PermissionDenied
from estimator.estimating import service
from estimator.mcp_tools import est_tools as t
from estimator.takeoff import auto_calibrate as ac
from estimator.takeoff import measurements as ms
from estimator.takeoff import takeoff_import as ti

CTX = personal_context()
FIELD = RequestContext(role="field", user_id="fred", mode="server")
NOW = "2026-12-03T10:00:00+00:00"


def j(s):
    return json.loads(s)


# ---------------------------------------------------------------- helpers

def _bluebeam_pdf(path, pages=1, markups=()):
    """A PDF with Bluebeam-style markups: (page_index, subtype, it, subject, contents)."""
    pypdf = pytest.importorskip("pypdf")
    from pypdf.generic import ArrayObject, DictionaryObject, FloatObject, NameObject, TextStringObject
    w = pypdf.PdfWriter()
    for _ in range(pages):
        w.add_blank_page(width=1224, height=792)
    for page, subtype, it, subj, contents in markups:
        a = DictionaryObject({
            NameObject("/Type"): NameObject("/Annot"), NameObject("/Subtype"): NameObject(subtype),
            NameObject("/Rect"): ArrayObject([FloatObject(100), FloatObject(100), FloatObject(300), FloatObject(300)]),
            NameObject("/Subj"): TextStringObject(subj), NameObject("/Contents"): TextStringObject(contents)})
        if it:
            a[NameObject("/IT")] = NameObject(it)
        w.add_annotation(page_number=page, annotation=a)
    with open(path, "wb") as f:
        w.write(f)
    return str(path)


def _plan_set(db, file_path, sheets=((1, "A-101", "FLOOR PLAN"),)):
    est = service.create_estimate(db, CTX, "Imported takeoff")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, ?, 'plans.pdf', 'pdf', 1, 'aa',"
                    " 'processed', 'owner', ?)", (est, str(file_path), NOW)).lastrowid
    ids = {}
    for page, no, title in sheets:
        ids[page] = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, discipline)"
                               " VALUES ('default', ?, ?, ?, ?, 'architectural')", (ps, page, no, title)).lastrowid
    return {"est": est, "ps": ps, "sheets": ids}


MARKUPS = [
    (0, "/Polygon", "/PolygonDimension", "Roof Area", "1,234.5 sf"),
    (0, "/Polygon", "/PolygonDimension", "Roof Area", "765.5 sf"),
    (0, "/PolyLine", "/PolyLineDimension", "Ridge", "45'-6\""),
    (0, "/Circle", None, "Count - Outlets", ""),
    (0, "/Circle", None, "Count - Outlets", ""),
    (0, "/Circle", None, "Count - Outlets", ""),
    (0, "/Polygon", None, "Cloud", "see detail 4"),                 # not a measurement: skipped
]


# ---------------------------------------------------------------- reading values

@pytest.mark.parametrize("text, unit, want", [
    ("1,234.56 sf", "", (Decimal("1234.56"), "sqft")),
    ("45'-6\"", "", (Decimal("45.5000"), "ft")),
    ("12", "", (Decimal("12"), "")),
    ("12", "EA", (Decimal("12"), "ea")),
    ("3.5 cy", "", (Decimal("3.5"), "cuyd")),
    ("88.25", "LF", (Decimal("88.25"), "ft")),
    ("abc", "", None),
    ("", "", None),
])
def test_parse_value(text, unit, want):
    assert ti.parse_value(text, unit) == want


# ---------------------------------------------------------------- Bluebeam markups inside the PDF

def test_reads_bluebeam_measurement_markups(tmp_path):
    pdf = _bluebeam_pdf(tmp_path / "bb.pdf", markups=MARKUPS)
    got = ti.read_pdf_markups(pdf)
    assert got["pages"] == 1 and got["skipped"] == 1                       # the cloud
    kinds = sorted((i["name"], i["kind"], str(i["qty"]), i["unit"]) for i in got["items"])
    assert kinds == [("Count - Outlets", "count", "1", "ea")] * 3 + [
        ("Ridge", "length", "45.5000", "ft"), ("Roof Area", "area", "1234.5", "sqft"),
        ("Roof Area", "area", "765.5", "sqft")]


def test_import_previews_then_brings_in_proposed_measurements(db, tmp_path):
    pdf = _bluebeam_pdf(tmp_path / "bb.pdf", markups=MARKUPS)
    p = _plan_set(db, pdf)
    with pytest.raises(ConfirmationRequired) as ask:
        ti.import_takeoff(db, CTX, p["est"], plan_set_id=p["ps"])
    d = ask.value.details
    to = {r["name"]: r for r in d["to_import"]}
    assert to["Roof Area"]["qty"] == "2000.00" and to["Roof Area"]["markups"] == 2          # grouped
    assert to["Roof Area"]["trade"] == "roofing" and to["Roof Area"]["feeds"] == "roof_area_sqft"
    assert to["Roof Area"]["matched_by"] == "guess" and d["guesses"] >= 1
    assert to["Roof Area"]["sheet_id"] == p["sheets"][1]
    # electrical's keywords include "outlets" and its outlets question takes a count: a guess
    assert (to["Count - Outlets"]["trade"], to["Count - Outlets"]["feeds"]) == ("electrical", "outlets")
    assert to["Count - Outlets"]["qty"] == "3.00" and to["Count - Outlets"]["markups"] == 3
    # Ridge (feet) is roofing but roofing has two length questions: not guessed
    assert [u["name"] for u in d["unmapped"]] == ["Ridge"]
    out = ti.import_takeoff(db, CTX, p["est"], plan_set_id=p["ps"], confirm=True,
                            mapping={"Ridge": "roofing.ridge_lf"})
    assert out["imported"] == 3 and len(out["measurement_ids"]) == 3
    got = {r["label"]: r for r in (dict(x) for x in db.execute(
        "SELECT label, module_id, feeds, qty, unit, status, method, sheet_id, calc_json FROM measurements"
        " WHERE estimate_id = ?", (p["est"],)))}
    assert got["Roof Area"]["status"] == "proposed" and got["Roof Area"]["qty"] == "2000.00"
    assert got["Count - Outlets"]["feeds"] == "outlets" and got["Count - Outlets"]["qty"] == "3.00"
    assert got["Ridge"]["unit"] == "ft" and got["Ridge"]["feeds"] == "ridge_lf"
    assert json.loads(got["Ridge"]["calc_json"])["import"]["source"] == "bluebeam"
    assert got["Ridge"]["method"] == "typed" and got["Ridge"]["sheet_id"] == p["sheets"][1]
    # nothing is priced until a person approves it; then it is, like any measurement
    assert all(r["status"] == "proposed" for r in got.values())
    roof = db.execute("SELECT id FROM measurements WHERE label = 'Roof Area' AND estimate_id = ?",
                      (p["est"],)).fetchone()[0]
    ms.confirm_measurements(db, CTX, [roof], confirm=True)
    assert ms.approved_answers(db, CTX, p["est"])["roofing"]["roof_area_sqft"] == Decimal("2000.00")


def test_confirmed_names_are_remembered(db, tmp_path):
    pdf = _bluebeam_pdf(tmp_path / "bb.pdf", markups=MARKUPS)
    p = _plan_set(db, pdf)
    ti.import_takeoff(db, CTX, p["est"], plan_set_id=p["ps"], confirm=True,
                      mapping={"Count - Outlets": "electrical.outlets", "Ridge": "skip"})
    # a second plan set: the names map without a mapping, Ridge stays skipped
    p2 = _plan_set(db, pdf)
    with pytest.raises(ConfirmationRequired) as ask:
        ti.import_takeoff(db, CTX, p2["est"], plan_set_id=p2["ps"])
    to = {r["name"]: r for r in ask.value.details["to_import"]}
    assert to["Count - Outlets"]["matched_by"] == "remembered" and to["Roof Area"]["matched_by"] == "remembered"
    assert "Ridge" in ask.value.details["skipped_names"]
    ti.forget_name(db, CTX, "count - outlets", confirm=True)
    assert "count outlets" not in ti.remembered(db, "default")


def test_spreadsheet_export_from_planswift_or_zztakeoff(db, tmp_path):
    p = _plan_set(db, tmp_path / "none.pdf", sheets=((1, "A-101", "PLAN"), (2, "A-102", "ROOF PLAN")))
    csv_text = ("Item,Qty,Units,Page\n"
                "Roof shingles area,1850,SF,A-102\n"
                "Ridge cap,62,LF,2\n"
                "Old notes,,,\n"
                "Mystery item,5,EA,1\n")
    with pytest.raises(ConfirmationRequired) as ask:
        ti.import_takeoff(db, CTX, p["est"], plan_set_id=p["ps"], csv_text=csv_text,
                          mapping={"Ridge cap": "roofing.ridge_lf"})
    d = ask.value.details
    to = {r["name"]: r for r in d["to_import"]}
    assert to["Roof shingles area"]["feeds"] == "roof_area_sqft" and to["Roof shingles area"]["sheet_id"] == p["sheets"][2]
    assert to["Ridge cap"]["sheet_id"] == p["sheets"][2] and to["Ridge cap"]["unit"] == "ft"
    assert [u["name"] for u in d["unmapped"]] == ["Mystery item"]
    assert d["columns"] == {"name": "Item", "qty": "Qty", "unit": "Units", "page": "Page"}


def test_spreadsheet_needs_name_and_quantity_columns(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf")
    with pytest.raises(InvalidInput, match="which columns"):
        ti.import_takeoff(db, CTX, p["est"], csv_text="Foo,Bar\n1,2\n")
    out = ti.import_takeoff(db, CTX, p["est"], csv_text="Thing,Amount\nA,1\n",
                            columns={"name": "Thing", "qty": "Amount"})
    assert out["imported"] == 0 and out["skipped_rows"][0]["reason"].startswith("no unit")


def test_a_wrong_unit_for_the_question_is_a_problem_not_an_import(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf")
    out = ti.import_takeoff(db, CTX, p["est"], csv_text="Item,Qty,Unit\nRidge,40,SF\n",
                            mapping={"Ridge": "roofing.ridge_lf"})
    assert out["imported"] == 0 and out["problems"][0]["name"] == "Ridge"


def test_field_staff_cant_import(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf")
    with pytest.raises(PermissionDenied):
        ti.import_takeoff(db, FIELD, p["est"], csv_text="Item,Qty,Unit\nA,1,EA\n")


def test_takeoff_import_tool(db, tmp_path, fake_host):
    pdf = _bluebeam_pdf(tmp_path / "bb.pdf", markups=MARKUPS)
    p = _plan_set(db, pdf)
    ask = j(t.takeoff_import(p["est"], plan_set_id=p["ps"]))
    assert ask["error"] == "needs_confirmation" and len(ask["to_import"]) == 2 and ask["unmapped"][0]["name"] == "Ridge"
    done = j(t.takeoff_import(p["est"], plan_set_id=p["ps"], mapping='{"Ridge": "roofing.ridge_lf"}', confirm=True))
    assert done["ok"] and done["imported"] == 3
    bad = j(t.takeoff_import(p["est"], plan_set_id=p["ps"], mapping='{"Ridge": 5}'))
    assert bad["error"] == "invalid_input"


# ---------------------------------------------------------------- scale from a clicked dimension

RATIO = 48.0                                     # 1/4" = 1'-0"


@pytest.fixture
def view(db):
    est = service.create_estimate(db, CTX, "Click scale")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.png', 'x.png', 'image', 1,"
                    " 'bb', 'processed', 'owner', ?)", (est, NOW)).lastrowid
    sid = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height)"
                     " VALUES ('default', ?, 1, 'A-1', 'PLAN', 'paper_in', '36', '24')", (ps,)).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_note, scale_method, is_nts)"
                    " VALUES ('default', ?, 'FLOOR PLAN', '[0, 0, 36, 24]', 'NTS', 'note', 0)", (sid,)).lastrowid

    def dim(label, a, b):
        db.execute("INSERT INTO drawing_objects (company_id, sheet_id, viewport_id, kind, label, geometry_json, source)"
                   " VALUES ('default', ?, ?, 'dimension', ?, ?, 'vector')",
                   (sid, vp, label, json.dumps({"type": "line", "points": [list(a), list(b)]})))
    # 40'-0" at 1/4" = 10 in on paper; 24'-0" = 6 in
    dim("40'-0\"", (2.0, 20.0), (12.0, 20.0))
    dim("24'-0\"", (30.0, 2.0), (30.0, 8.0))
    return {"sheet": sid, "vp": vp, "dim": dim}


def test_click_a_dimension_asks_then_sets_the_scale(db, view):
    with pytest.raises(ConfirmationRequired) as ask:
        ac.scale_from_point(db, CTX, view["vp"], 7.0, 20.2)                # just above the 40'-0" line
    d = ask.value.details
    assert d["dimension"] == "40'-0\"" and d["scale"] == "1/4\" = 1'-0\"" and d["disagree"] == []
    got = ac.scale_from_point(db, CTX, view["vp"], 7.0, 20.2, confirm=True)
    assert got["status"] == "calibrated" and abs(float(got["scale_ratio"]) - RATIO) < 0.01
    assert got["check"][0]["label"] == "24'-0\""
    v = store._vp_out(store._load_viewport(db, CTX, view["vp"]))
    assert v["measurable"] and v["scale_method"] == "calibration"


def test_a_disagreeing_dimension_is_reported(db, view):
    view["dim"]("30'-0\"", (2.0, 22.0), (14.0, 22.0))                     # 12 in for 30' - not 1/4" scale
    with pytest.raises(ConfirmationRequired) as ask:
        ac.scale_from_point(db, CTX, view["vp"], 7.0, 20.1)
    assert [x["label"] for x in ask.value.details["disagree"]] == ["30'-0\""]
    assert "don't agree" in ask.value.message


def test_a_click_far_from_any_dimension(db, view):
    with pytest.raises(InvalidInput, match="no written dimension line"):
        ac.scale_from_point(db, CTX, view["vp"], 20.0, 12.0)


def test_scale_from_dimension_tool(db, view, fake_host):
    assert j(t.plan_scale_from_dimension(view["vp"], 30.2, 5.0))["error"] == "needs_confirmation"
    out = j(t.plan_scale_from_dimension(view["vp"], 30.2, 5.0, confirm=True))
    assert out["ok"] and out["used"]["label"] == "24'-0\""


# ---------------------------------------------------------------- sheet name fixes

def test_rename_sheets_asks_and_is_kept(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf", sheets=((1, None, None), (2, "A-1O2", "ROOF")))
    s1, s2 = p["sheets"][1], p["sheets"][2]
    with pytest.raises(ConfirmationRequired) as ask:
        store.rename_sheets(db, CTX, [{"sheet_id": s1, "sheet_no": "A-101", "title": "First Floor Plan"},
                                      {"sheet_id": s2, "sheet_no": "A-102", "discipline": "roof"}])
    assert len(ask.value.details["changes"]) == 2
    out = store.rename_sheets(db, CTX, [{"sheet_id": s1, "sheet_no": "A-101", "title": "First Floor Plan"},
                                        {"sheet_id": s2, "sheet_no": "A-102", "discipline": "roof"}], confirm=True)
    assert out["count"] == 2
    listed = {s["page_no"]: s for s in store.sheets(db, CTX, p["ps"])["sheets"]}
    assert listed[1]["sheet_no"] == "A-101" and listed[2]["discipline"] == "roof"
    assert listed[1]["renamed_by"] == CTX.actor
    fixes = store.name_fixes(db, "default", p["ps"])
    assert fixes[1]["title"] == "First Floor Plan" and fixes[2]["sheet_no"] == "A-102"
    # nothing to change
    assert store.rename_sheets(db, CTX, [{"sheet_id": s1, "sheet_no": "A-101"}], confirm=True)["changed"] == []


def test_a_rename_is_kept_when_the_plans_are_read_again(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf")
    reading = {"sheets": [{"page_no": 1, "sheet_no": "A-1O1", "title": "FLR PLAN", "discipline": "architectural",
                           "units": "paper_in", "width": 36, "height": 24,
                           "viewports": [{"key": "v", "label": "PLAN", "scale_note": "1/4\" = 1'-0\""}],
                           "objects": []},
                          {"page_no": 2, "sheet_no": "E-1", "title": "POWER", "discipline": "electrical",
                           "units": "paper_in", "width": 36, "height": 24, "viewports": [], "objects": []}]}
    store.save_results(db, CTX, p["ps"], reading, "fake")
    s1 = next(s["id"] for s in store.sheets(db, CTX, p["ps"])["sheets"] if s["page_no"] == 1)
    store.rename_sheets(db, CTX, [{"sheet_id": s1, "sheet_no": "A-101", "title": "First Floor Plan"}], confirm=True)
    store.save_results(db, CTX, p["ps"], reading, "fake")                   # read again: same mistakes in the reading
    listed = {s["page_no"]: s for s in store.sheets(db, CTX, p["ps"])["sheets"]}
    assert (listed[1]["sheet_no"], listed[1]["title"]) == ("A-101", "First Floor Plan")
    assert listed[2]["sheet_no"] == "E-1" and listed[2]["renamed_by"] is None


def test_rename_sheets_checks_input(db, tmp_path):
    p = _plan_set(db, tmp_path / "x.pdf")
    s1 = p["sheets"][1]
    with pytest.raises(InvalidInput, match="discipline must be one of"):
        store.rename_sheets(db, CTX, [{"sheet_id": s1, "discipline": "kitchen"}])
    with pytest.raises(InvalidInput, match="unknown fields"):
        store.rename_sheets(db, CTX, [{"sheet_id": s1, "colour": "red"}])
    with pytest.raises(PermissionDenied):
        store.rename_sheets(db, FIELD, [{"sheet_id": s1, "title": "X"}])


def test_rename_sheets_tool(db, tmp_path, fake_host):
    p = _plan_set(db, tmp_path / "x.pdf")
    s1 = p["sheets"][1]
    assert j(t.plan_rename_sheets(json.dumps([{"sheet_id": s1, "title": "MAIN FLOOR"}])))["error"] == \
        "needs_confirmation"
    assert j(t.plan_rename_sheets([{"sheet_id": s1, "title": "MAIN FLOOR"}], confirm=True))["count"] == 1
