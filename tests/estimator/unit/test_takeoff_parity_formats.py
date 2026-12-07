"""Takeoff import against the layouts real programs export (2026-12-03, David: "we will have to find some" sample
exports). Until real files arrive, these are built from each program's documented layout:

* Bluebeam Revu - Markups list > Summary > CSV: Subject (the tool, e.g. "Area Measurement"), Label (the material,
  e.g. "Tile 1"), Page Label (the sheet, e.g. "A-101"), Page Index, Measurement with its unit ("1,234.50 sf"), and
  sometimes separate Length / Area / Count columns.
* PlanSwift - Export to Excel by Page: Page (the page name, e.g. "A-101 First Floor"), Digitizer Item (the takeoff
  name), Item Number, the value, Units, Color.
* zzTakeoff - Reports > Export (Excel or CSV): a title above the header row; the report expanded a level, so a group
  row sits above its items with their sum; a total row at the end.

When real exports arrive, add them under tests/estimator/fixtures/takeoff_exports/ and a case each here.
"""
import pytest

from estimator.context import personal_context
from estimator.errors import ConfirmationRequired
from estimator.estimating import service
from estimator.takeoff import takeoff_import as ti

CTX = personal_context()
NOW = "2026-12-03T10:00:00+00:00"


def _plan_set(db, sheets=((1, "A-101", "FIRST FLOOR"), (2, "E-101", "POWER PLAN"))):
    est = service.create_estimate(db, CTX, "Export formats")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.pdf', 'plans.pdf', 'pdf', 1, 'ff',"
                    " 'processed', 'owner', ?)", (est, NOW)).lastrowid
    ids = {}
    for page, no, title in sheets:
        ids[no] = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, discipline)"
                             " VALUES ('default', ?, ?, ?, ?, 'architectural')", (ps, page, no, title)).lastrowid
    return {"est": est, "ps": ps, "sheets": ids}


def _preview(db, p, **kw):
    with pytest.raises(ConfirmationRequired) as ask:
        ti.import_takeoff(db, CTX, p["est"], plan_set_id=p["ps"], **kw)
    return ask.value.details


BLUEBEAM_CSV = (
    "Subject,Label,Page Label,Page Index,Author,Date,Measurement,Comments\n"
    'Area Measurement,Roof Area,A-101,1,dv,12/3/2026,"1,234.50 sf",\n'
    'Area Measurement,Roof Area,A-101,1,dv,12/3/2026,"765.50 sf",\n'
    'Area Measurement,,A-101,1,dv,12/3/2026,"250 sf",north porch\n'          # no Label: the Subject names it
    'Polylength Measurement,Ridge,A-101,1,dv,12/3/2026,"45\' 6""",\n'
    "Count Measurement,Duplex outlets,E-101,2,dv,12/3/2026,12,\n"             # a count with no unit
    "Cloud,,A-101,1,dv,12/3/2026,,see detail 4\n"                            # not a measurement
)


def test_bluebeam_csv_summary(db):
    read = ti.read_spreadsheet(csv_text=BLUEBEAM_CSV)
    assert read["columns"]["name"] == "Subject" and read["columns"]["qty"] == "Measurement"
    assert read["columns"]["page"] == "Page Label"
    got = [(i["name"], str(i["qty"]), i["unit"], i["page"]) for i in read["items"]]
    assert got == [("Roof Area", "1234.50", "sqft", "A-101"), ("Roof Area", "765.50", "sqft", "A-101"),
                   ("Area Measurement", "250", "sqft", "A-101"), ("Ridge", "45.5000", "ft", "A-101"),
                   ("Duplex outlets", "12", "ea", "E-101")]
    assert [s["name"] for s in read["skipped"]] == ["Cloud"]
    p = _plan_set(db)
    d = _preview(db, p, csv_text=BLUEBEAM_CSV)
    to = {r["name"]: r for r in d["to_import"]}
    assert to["Roof Area"]["qty"] == "2000.00" and to["Roof Area"]["markups"] == 2
    assert to["Roof Area"]["sheet_id"] == p["sheets"]["A-101"] and to["Duplex outlets"]["sheet_id"] == p["sheets"]["E-101"]


def test_bluebeam_separate_length_area_count_columns():
    csv_text = ("Subject,Label,Page Index,Length,Area,Count\n"
                "Area Measurement,Slab,1,,1500 sf,\n"
                "Polylength Measurement,Footing,1,160' 0\",,\n"
                "Count Measurement,Anchor bolts,1,,,24\n")
    read = ti.read_spreadsheet(csv_text=csv_text)
    got = [(i["name"], str(i["qty"]), i["unit"]) for i in read["items"]]
    assert got == [("Slab", "1500", "sqft"), ("Footing", "160.0000", "ft"), ("Anchor bolts", "24", "ea")]


PLANSWIFT_CSV = (
    "Page,Digitizer Item,Item Number,Qty,Units,Color\n"
    "A-101 First Floor,Concrete Slab,03-100,1850.25,SF,Gray\n"
    "A-101 First Floor,Thickened Edge Footing,03-200,212.5,LF,Blue\n"
    "E-101 Power Plan,Duplex Receptacles,26-100,18,EA,Red\n"
)


def test_planswift_export_by_page(db):
    read = ti.read_spreadsheet(csv_text=PLANSWIFT_CSV)
    assert read["columns"] == {"name": "Digitizer Item", "qty": "Qty", "unit": "Units", "page": "Page"}
    p = _plan_set(db)
    d = _preview(db, p, csv_text=PLANSWIFT_CSV)
    to = {r["name"]: r for r in d["to_import"] + [dict(u, sheet_id=None) for u in d["unmapped"]]}
    # "A-101 First Floor" lands on sheet A-101: the sheet number is the page name's first word
    assert to["Concrete Slab"]["sheet_id"] == p["sheets"]["A-101"]
    assert to["Duplex Receptacles"]["qty"] == "18.00"


def test_zztakeoff_report_with_title_group_and_total_rows(db, tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    wb = openpyxl.Workbook()
    ws = wb.active
    for row in (["Smith House - Takeoff Report"], ["Exported 12/03/2026"], [],
                ["Name", "Qty", "Unit", "Page"],
                ["Flooring", 1500, "SF", ""],                     # the group row: the sum of the two below
                ["Carpet", 1000, "SF", "A-101"],
                ["Tile", 500, "SF", "A-101"],
                ["Duplex outlets", 3, "EA", "E-101 - POWER PLAN"],
                ["Grand Total", 1503, ""]):
        ws.append(row)
    path = tmp_path / "zz report.xlsx"
    wb.save(path)
    read = ti.read_spreadsheet(file_path=str(path))
    assert read["columns"] == {"name": "Name", "qty": "Qty", "unit": "Unit", "page": "Page"}
    assert [(i["name"], str(i["qty"])) for i in read["items"]] == [("Carpet", "1000"), ("Tile", "500"),
                                                                 ("Duplex outlets", "3")]
    why = {s["name"]: s["reason"] for s in read["skipped"]}
    assert "group total" in why["Flooring"] and "total row" in why["Grand Total"]
    p = _plan_set(db)
    d = _preview(db, p, file_path=str(path))
    every = d["to_import"] + d["unmapped"]
    assert sum(float(r["qty"]) for r in every if r["unit"] == "sqft") == 1500.0          # counted once, not twice
    assert next(r for r in d["to_import"] if r["name"] == "Duplex outlets")["sheet_id"] == p["sheets"]["E-101"]


def test_zztakeoff_report_saved_as_csv_with_a_title_line():
    """2026-12-04 (found by the human-style fixtures): the CSV version of the report starts with a one-cell title line,
    which was read as the header and cut every row to one column."""
    csv_text = ("Smith House - Takeoff Report\n\nName,Qty,Unit,Sheet\nFlooring,1500,SF,\nCarpet,1000,SF,A-101\n"
                "Tile,500,SF,A-101\nGrand Total,1500,SF,\n")
    read = ti.read_spreadsheet(csv_text=csv_text)
    assert read["columns"] == {"name": "Name", "qty": "Qty", "unit": "Unit", "page": "Sheet"}
    assert [(i["name"], str(i["qty"]), i["page"]) for i in read["items"]] == [("Carpet", "1000", "A-101"),
                                                                           ("Tile", "500", "A-101")]


def test_small_counts_that_happen_to_add_up_are_kept():
    csv_text = "Item,Qty,Unit\nOutlets,2,EA\nSwitches,1,EA\nDimmers,1,EA\n"
    read = ti.read_spreadsheet(csv_text=csv_text)
    assert [i["name"] for i in read["items"]] == ["Outlets", "Switches", "Dimmers"]
