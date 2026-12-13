"""Public bids (2026-12-09): a person starts a bid package, adds the solicitation, has the AI read it, works the
checklist and prices the agency's line, then looks at the fill sheet.

The AI's reading is faked (bid_package.ASK) - no API key, no cost.
"""
import json

import pytest

from human import Walk

from estimator.estimating import bid_package as bp

ANSWER = {
    "due_at": "2027-01-15 14:00", "delivery_method": "sealed envelope",
    "scope": [{"text": "Clean all exterior windows twice a year", "trade": "window cleaning", "page": "p. 4"}],
    "requirements": [{"kind": "insurance", "text": "General liability insurance", "amount": "$1,000,000", "page": "p. 9"}],
    "forms": [{"text": "Bid form", "needs": "signature", "page": "p. 12"}],
    "price_schedule": [{"line_no": "1", "description": "Exterior windows, City Hall", "unit": "visit", "quantity": "2",
                        "page": "p. 13"}],
    "questions": [{"text": "Are the third-floor windows reachable from inside?", "page": "p. 4"}],
    "missing_documents": [],
}


@pytest.fixture
def fake_ai(monkeypatch, tmp_path):
    monkeypatch.setenv("COMPLIANCE_DB_PATH", str(tmp_path / "jobs.db"))
    monkeypatch.setattr(bp, "ASK", lambda system, user: json.loads(json.dumps(ANSWER)))


def test_human_bid_package(page, db, fake_ai, tmp_path):
    spec = tmp_path / "ITB 27-001 window cleaning.txt"
    spec.write_text("INVITATION TO BID 27-001\nExterior window cleaning of City Hall.\n", encoding="utf-8")
    w = Walk(page, "bid_packages", "Public bids", "feature", "start, documents, read, checklist, price, fill")
    w.goto("#/bid_packages", "#bp-new", "open 🏛 Public bids")
    assert page.locator("#bp-none").count() == 1
    w.type("#bp-new-title", "City Hall window cleaning")
    w.type("#bp-new-agency", "City of Testville")
    w.click("#bp-new-start", "#bp-documents", "press Start bid package", "Public bids")
    assert "City Hall window cleaning" in page.inner_text("#bp-title")

    page.set_input_files("#bp-doc-file", str(spec))
    w.click("#bp-doc-upload", "#bp-doc-list", "press ⬆ Add", "Public bid, documents")
    assert "specifications" in page.inner_text("#bp-doc-list")
    w.click("#bp-doc-read", "#bp-req-list", "press 🤖 Read the documents with AI", "Public bid, documents")
    assert "General liability insurance" in page.inner_text("#bp-req-list")
    assert "Are the third-floor windows" in page.inner_text("#bp-questions")
    assert "Exterior windows, City Hall" in page.inner_text("#bp-price-list")

    w.click("#bp-decide-bid", "#bp-decision p", "press ✔ We'll bid", "Public bid")
    line = page.locator("#bp-price-list tr[data-line='1']")
    line.locator("input").fill("350")
    w.click("#bp-price-list tr[data-line='1'] button", None, "press Save on line 1", "Public bid, prices")
    page.wait_for_function("() => (document.querySelector('#bp-price-total') || {}).textContent.includes('700')")

    w.click("#bp-fill-show", "#bp-fill-table", "press 📝 Show the fill sheet", "Public bid, fill sheet")
    assert page.locator("#bp-fill-draft").count() == 1                      # the estimate isn't approved yet
    assert "$700.00" in page.inner_text("#bp-fill-table")
    assert "⬜" in page.inner_text("#bp-checklist")                          # not ready: estimate, forms, ...
    w.reached("a fill sheet for the bid form")
