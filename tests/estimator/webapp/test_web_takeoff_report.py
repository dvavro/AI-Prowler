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
