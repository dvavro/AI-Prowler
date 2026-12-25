"""Takeoff parity F7 (2026-12-03): the takeoff report - a scope summary, then every approved measurement by trade and
sheet with its quantity, slope, source, approver and a picture of the plan area; PDF/HTML/Excel/CSV via est_export."""
import base64
import io
import json
from pathlib import Path

import pytest

from estimator.context import personal_context
from estimator.errors import InvalidInput
from estimator.estimating import service
from estimator.mcp_tools import est_tools as t
from estimator.takeoff import measurements as ms
from estimator.takeoff import takeoff_report as tr

CTX = personal_context()
NOW = "2026-12-03T10:00:00+00:00"


@pytest.fixture
def job(db, tmp_path):
    from PIL import Image
    est = service.create_estimate(db, CTX, "Shed slab")["id"]
    img = tmp_path / "sheet.png"
    Image.new("RGB", (360, 240), "white").save(img)                        # 36 x 24 in sheet at 10 px per inch
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa',"
                    " 'processed', 'owner', ?)", (est, NOW)).lastrowid
    sid = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height,"
                     " image_path) VALUES ('default', ?, 1, 'S-1', 'FOUNDATION PLAN', 'paper_in', '36', '24', ?)",
                     (ps, str(img))).lastrowid
    slab = ms.manual(db, CTX, est, "concrete", feeds="area_sqft", qty="400", unit="sqft", kind="area", label="Slab",
                     confirm=True)["measurement"]["id"]
    footing = ms.manual(db, CTX, est, "concrete", feeds="footing_lf", qty="80", unit="lf", kind="length",
                        label="Footing", confirm=True)["measurement"]["id"]
    roof = ms.manual(db, CTX, est, "roofing", feeds="roof_area_sqft", qty="300", unit="sqft", kind="area",
                     label="Roof", confirm=True)["measurement"]["id"]
    waiting = ms.manual(db, CTX, est, "concrete", feeds="perimeter_lf", qty="80", unit="lf", kind="length",
                        label="Forms", confirm=True)["measurement"]["id"]
    db.execute("UPDATE measurements SET sheet_id = ?, geometry_json = ? WHERE id = ?",
               (sid, json.dumps({"type": "polygon", "points": [[10, 8], [20, 8], [20, 16], [10, 16]]}), slab))
    db.execute("UPDATE measurements SET calc_json = ? WHERE id = ?",
               (json.dumps({"import": {"source": "bluebeam", "name": "Footing"}}), footing))
    db.commit()
    ms.edit(db, CTX, roof, slope="6/12", confirm=True)
    ms.confirm_measurements(db, CTX, [slab, footing, roof], confirm=True)
    return {"est": est, "sheet": sid, "slab": slab, "waiting": waiting}


def test_gather_groups_by_trade_and_sheet_with_sources(db, job):
    data = tr.gather(db, CTX, job["est"])
    assert data["count"] == 3                                               # the waiting one is left out
    trades = {x["module_id"]: x for x in data["trades"]}
    conc = {r["label"]: r for s in trades["concrete"]["sheets"] for r in s["rows"]}
    assert conc["Slab"]["sheet"] == "S-1" and conc["Slab"]["geometry"]
    assert conc["Footing"]["source"] == "imported (bluebeam)" and conc["Slab"]["source"] == "typed in"
    roof = trades["roofing"]["sheets"][0]["rows"][0]
    assert roof["slope"] == "6/12" and roof["true_qty"] == "335.41"
    with_waiting = tr.gather(db, CTX, job["est"], include_waiting=True)
    assert with_waiting["count"] == 4


def test_the_summary_draft_names_the_approved_totals(db, job):
    text = tr.draft_summary(tr.gather(db, CTX, job["est"]))
    assert text.startswith("Shed slab - ") and "Concrete: 400 sq ft" in text and "80 lf" in text and "Roofing: 300 sq ft" in text


def test_a_snapshot_crops_the_sheet_and_draws_the_shape(db, job):
    from PIL import Image
    data = tr.gather(db, CTX, job["est"])
    row = next(r for x in data["trades"] for s in x["sheets"] for r in s["rows"] if r["label"] == "Slab")
    png = tr.snapshot(data["sheets"][job["sheet"]], row["geometry"])
    im = Image.open(io.BytesIO(base64.b64decode(png)))
    assert 100 < im.width <= tr.SNAP_PX and im.getpixel((im.width // 2, im.height // 2)) != (255, 255, 255)   # tinted
    assert tr.snapshot({"image_path": "", "width": "36", "height": "24"}, row["geometry"]) is None


@pytest.mark.parametrize("fmt", ["html", "xlsx", "csv"])
def test_export_formats(db, job, fmt):
    out = tr.export(db, CTX, job["est"], fmt, summary="Slab and footing for a 20x20 shed.")
    p = Path(out["path"])
    assert p.is_file() and out["format"] == fmt and out["measurements"] == 3 and out["summary"].startswith("Slab and")
    if fmt == "html":
        page = p.read_text(encoding="utf-8")
        assert "Slab and footing for a 20x20 shed." in page and "data:image/png;base64," in page
        assert "335.41" in page and "imported (bluebeam)" in page
    if fmt == "xlsx":
        import openpyxl
        wb = openpyxl.load_workbook(p)
        assert wb.sheetnames == ["Summary", "Check", "Measurements"] and wb["Measurements"].max_row == 4      # what to check before relying on it (2026-12-24)
        assert wb["Check"].max_row > 1
        wb = openpyxl.load_workbook(tr.export(db, CTX, job["est"], fmt, summary="Slab.", include_checks=False)["path"])
        assert wb.sheetnames == ["Summary", "Measurements"]


def test_pdf_falls_back_to_html_without_a_browser(db, job, monkeypatch):
    from estimator.bids import render
    monkeypatch.setattr(render, "write_pdf", lambda html_path, pdf_path, **k: "no browser found to make the PDF (the HTML bid is ready)")
    out = tr.export(db, CTX, job["est"], "pdf")
    assert out["format"] == "html" and "HTML report" in out["note"] and out["file"].endswith(".html")

    def fake(html_path, pdf_path, **k):
        Path(pdf_path).write_bytes(b"%PDF-1.4 test")
        return None
    monkeypatch.setattr(render, "write_pdf", fake)
    out = tr.export(db, CTX, job["est"], "pdf")
    assert out["format"] == "pdf" and out["file"].endswith(".pdf") and "note" not in out


def test_bad_input(db, job):
    with pytest.raises(InvalidInput):
        tr.export(db, CTX, job["est"], "docx")
    with pytest.raises(InvalidInput):
        tr.export(db, CTX, job["est"], "html", summary="x" * 3001)


def test_est_export_takeoff_kind(db, job, fake_host):
    out = json.loads(t.est_export(job["est"], format="html", kind="takeoff"))
    assert out["ok"] and out["summary"].startswith("Shed slab") and out["file"].startswith("takeoff_")
    assert json.loads(t.est_export(0, kind="takeoff"))["error"] == "invalid_input"
    plain = json.loads(t.est_export(job["est"]))                             # the estimate export is unchanged
    assert plain["ok"] and plain["format"] == "csv"
