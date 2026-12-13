"""Public bids on the web (2026-12-09): /estimator-api/bid-packages and the 🏛 Public bids screen.

The AI's reading is faked (bid_package.ASK); documents are uploaded as raw bodies the way the page sends them.
Pins: start -> upload -> read -> requirements / questions / price lines -> fill -> result, through the API;
uploads are streamed (router.is_upload), kept in the package's folder and never show the PC path; field crew are
refused; the menu has the screen and the page script is loaded.
"""
import json

import pytest

API = "/estimator-api"

ANSWER = {
    "due_at": "2027-01-15 14:00", "questions_due_at": "2027-01-05", "delivery_method": "sealed envelope",
    "scope": [{"text": "Clean all exterior windows twice a year", "trade": "window cleaning", "page": "p. 4"}],
    "requirements": [{"kind": "insurance", "text": "General liability insurance", "amount": "$1,000,000", "page": "p. 9"}],
    "forms": [{"text": "Bid form", "needs": "signature", "page": "p. 12"}],
    "price_schedule": [{"line_no": "1", "description": "Exterior windows, City Hall", "unit": "visit", "quantity": "2",
                        "page": "p. 13"}],
    "questions": [{"text": "Are the third-floor windows reachable from inside?", "page": "p. 4"}],
    "missing_documents": [],
}


@pytest.fixture(autouse=True)
def fake_ai(monkeypatch, tmp_path):
    from estimator.estimating import bid_package as bp
    monkeypatch.setenv("COMPLIANCE_DB_PATH", str(tmp_path / "jobs.db"))
    monkeypatch.setattr(bp, "ASK", lambda system, user: json.loads(json.dumps(ANSWER)))


def _ok(r):
    body = r.json()
    assert r.status == 200 and body.get("ok") is not False, body
    return body


def test_the_whole_flow_through_the_api(call):
    from estimator.api import router
    from estimator.estimating import bid_package as bp
    p = _ok(call("POST", f"{API}/bid-packages", {"title": "City Hall window cleaning", "agency": "City of Testville",
                                                 "due_at": "2027-01-15 14:00"}))
    pid = p["id"]
    assert router.is_upload("POST", f"{API}/bid-packages/{pid}/documents/upload?name=x.pdf")    # streamed
    up = _ok(call("POST", f"{API}/bid-packages/{pid}/documents/upload?name=ITB%2027-001.txt",
                  raw=b"INVITATION TO BID 27-001 - exterior window cleaning."))
    assert up["kind"] == "specifications"
    kept = bp.documents_dir(pid) / "ITB 27-001.txt"
    assert kept.is_file()
    one = _ok(call("GET", f"{API}/bid-packages/{pid}"))
    assert "file" not in one["documents"][0]                                  # no PC paths sent to the browser

    _ok(call("POST", f"{API}/bid-packages/{pid}/documents/read", {}))
    one = _ok(call("GET", f"{API}/bid-packages/{pid}"))
    assert {r["text"] for r in one["requirements"]} == {"General liability insurance", "Bid form"}
    assert one["price_schedule"][0]["agency_line_no"] == "1" and one["questions_due_at"] == "2027-01-05"

    form = next(r for r in one["requirements"] if r["kind"] == "form")
    _ok(call("POST", f"{API}/bid-packages/{pid}/requirements", {"requirement_id": form["id"], "status": "ready"}))
    _ok(call("POST", f"{API}/bid-packages/{pid}/requirements", {"text": "Three references", "kind": "experience"}))
    q = one["questions"][0]
    _ok(call("POST", f"{API}/bid-packages/{pid}/questions", {"question_id": q["id"], "status": "sent"}))
    _ok(call("POST", f"{API}/bid-packages/{pid}/price-lines", {"line_no": "1", "unit_price": "$350"}))
    bad = call("POST", f"{API}/bid-packages/{pid}/price-lines", {"line_no": "1", "unit_price": "lots"}).json()
    assert bad["ok"] is False and "dollars" in bad["message"]
    _ok(call("POST", f"{API}/bid-packages/{pid}/decide", {"decision": "bid"}))
    nobid = call("POST", f"{API}/bid-packages/{pid}/decide", {"decision": "no_bid"}).json()
    assert nobid["ok"] is False                                                # a no-bid says why

    one = _ok(call("GET", f"{API}/bid-packages/{pid}"))
    assert one["price_schedule"][0]["extended_cents"] == 70000
    assert {r["text"]: r["status"] for r in one["requirements"]}["Bid form"] == "ready"
    assert one["questions"][0]["status"] == "sent" and one["bid_decision"] == "bid"

    fill = _ok(call("GET", f"{API}/bid-packages/{pid}/fill"))
    assert fill["draft"] is True and {"field": "Total bid", "value": "$700.00"} in fill["fields"]
    saved = _ok(call("POST", f"{API}/bid-packages/{pid}/fill", {"save": True}))
    assert saved["file"].endswith(f"bid_package_{pid}_fill_sheet.md")

    _ok(call("POST", f"{API}/bid-packages/{pid}/result", {"submitted": True}))
    _ok(call("POST", f"{API}/bid-packages/{pid}/result", {"outcome": "lost", "our_price": "700", "winning_price": "650",
                                                          "rank": 2, "bidders": 5}))
    one = _ok(call("GET", f"{API}/bid-packages/{pid}"))
    assert one["status"] == "lost" and one["result"]["winning_price_cents"] == 65000

    rows = _ok(call("GET", f"{API}/bid-packages"))["packages"]
    assert [r["id"] for r in rows] == [pid] and rows[0]["ready"] is False


def test_addendum_upload_and_acknowledge(call):
    pid = _ok(call("POST", f"{API}/bid-packages", {"title": "Pier", "crm_bid_id": 7}))["id"]
    up = _ok(call("POST", f"{API}/bid-packages/{pid}/documents/upload?name=Addendum%201.txt&addendum_no=1",
                  raw=b"Addendum 1: the opening moves."))
    assert up["kind"] == "addendum"
    _ok(call("POST", f"{API}/bid-packages/{pid}/documents/{up['document_id']}/acknowledge", {}))
    doc = _ok(call("GET", f"{API}/bid-packages/{pid}"))["documents"][0]
    assert doc["acknowledged"] == 1
    assert [r["id"] for r in _ok(call("GET", f"{API}/bid-packages?crm_bid_id=7"))["packages"]] == [pid]
    assert _ok(call("GET", f"{API}/bid-packages?crm_bid_id=8"))["packages"] == []


def test_uploads_are_checked(call):
    pid = _ok(call("POST", f"{API}/bid-packages", {"title": "Pier"}))["id"]
    r = call("POST", f"{API}/bid-packages/{pid}/documents/upload?name=run.exe", raw=b"MZ")
    assert r.status == 400 and "can't be used" in r.json()["message"]
    r = call("POST", f"{API}/bid-packages/{pid}/documents/upload?name=a.pdf", raw=b"")
    assert r.status == 400
    r = call("POST", f"{API}/bid-packages/999/documents/upload?name=a.txt", raw=b"x")
    assert r.status == 404


def test_field_crew_are_refused(call, session_for, monkeypatch):
    monkeypatch.setenv("ESTIMATOR_MODE", "server")
    r = call("GET", f"{API}/bid-packages", headers=session_for("field"), ip="10.0.0.5")
    assert r.status == 403


def test_menu_and_page_script():
    from estimator.api import nav, router
    assert nav.can_open("staff", "bid_packages") and not nav.can_open("field", "bid_packages")
    page = (router.WEB_DIR / "index.html").read_text(encoding="utf-8")
    assert 'src="bid_packages.js"' in page
    js = (router.WEB_DIR / "bid_packages.js").read_text(encoding="utf-8")
    assert "SCREENS.bid_packages = renderBidPackages" in js and "innerHTML" not in js
