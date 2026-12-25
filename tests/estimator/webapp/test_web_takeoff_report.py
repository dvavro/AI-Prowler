"""The takeoff report on the Reports screen (takeoff parity F7, 2026-12-03): the drafted scope summary, the export
with the person's edited summary, and the download."""
from estimator.api import router
from estimator.context import personal_context
from estimator.estimating import service
from estimator.takeoff import measurements as ms

API = "/estimator-api"
CTX = personal_context()


def _job(db):
    est = service.create_estimate(db, CTX, "Garage slab")["id"]
    mid = ms.manual(db, CTX, est, "concrete", feeds="area_sqft", qty="576", unit="sqft", kind="area", label="Slab",
                    confirm=True)["measurement"]["id"]
    ms.confirm_measurements(db, CTX, [mid], confirm=True)
    return est


def test_summary_export_and_download(call, db):                                              # WTR-01
    est = _job(db)
    s = call("GET", f"{API}/reports/takeoff/{est}/summary").json()
    assert s["measurements"] == 1 and "576 sq ft" in s["summary"]
    out = call("POST", f"{API}/reports/export", {"kind": "takeoff", "estimate_id": est, "format": "html",
                                                 "summary": "24x24 garage slab, 4 in on gravel."}).json()
    assert out["ok"] and out["summary"] == "24x24 garage slab, 4 in on gravel." and out["url"].endswith(".html")
    got = call("GET", out["url"])
    assert got.status == 200 and got.content_type.startswith("text/html") and b"24x24 garage slab" in got.body
    bad = call("POST", f"{API}/reports/export", {"kind": "takeoff", "estimate_id": est, "format": "docx"})
    assert bad.status == 400
    assert call("POST", f"{API}/reports/export", {"kind": "takeoff", "format": "pdf"}).status == 400


def test_the_reports_page_has_the_takeoff_report_card():                                    # WTR-02
    js = (router.WEB_DIR / "reports.js").read_text(encoding="utf-8")
    assert "function takeoffReportCard(" in js and 'kind: "takeoff"' in js and 'id: "trr-summary"' in js
    assert '"/summary"' in js


def test_places_are_circled_not_joined_and_missing_pictures_are_said(tmp_path, monkeypatch):
    """2026-12-24 (David: "review the takeoff report for the civil quote"): a civil measurement is several pipe notes or inlets; the report drew a line
    through them as if it were the pipe, and after 120 pictures it left the rest out without a word."""
    import base64
    import io

    from PIL import Image

    from estimator.takeoff import takeoff_report as tr
    Image.new("RGB", (720, 480), "white").save(tmp_path / "s.png")
    sheet = {"image_path": str(tmp_path / "s.png"), "width": 36, "height": 24}
    got = {}
    for kind in ("point", "line"):
        img = Image.open(io.BytesIO(base64.b64decode(tr.snapshot(sheet, [{"type": kind, "points": [[10, 12], [20, 12]]}])))).convert("RGB")
        got[kind] = img.getpixel((img.width // 2, img.height // 2))
    assert got["point"] == (255, 255, 255) and got["line"] != (255, 255, 255)
    row = {"label": "Storm inlets", "qty": "2", "unit": "ea", "slope": None, "true_qty": None, "status": "approved", "question": "Inlets", "room": "", "source": "AI", "approved_by": "",
           "approved_at": "", "sheet_id": 1, "geometry": [{"type": "point", "points": [[10, 12]]}]}
    data = {"estimate": {"id": 1, "title": "T"}, "totals": [], "sheets": {1: sheet}, "trades": [{"trade": "Civil", "sheets": [{"sheet": "62", "title": "", "rows": [row] * 3}]}]}
    assert "have no picture" not in tr.report_html(data, "s")
    monkeypatch.setattr(tr, "MAX_SNAPSHOTS", 2)
    page = tr.report_html(data, "s")
    assert page.count("<img") == 2 and "The last 1 measurements have no picture" in page
