"""Won asks if a job should be made in the Jobs app (2026-12-29, David: the customer approved an estimate and no job came:
"make sure you ask if they want that estimate to create a job in a jobs app"). The host is the tests' stand-in."""
import json

import pytest

from e2e_helpers import CTX, dismiss_tour
from estimator.bids import service as bids
from estimator.director import engine
from estimator.estimating import quick, service
from estimator.integrations import host
from estimator.modules.registry import ModuleRegistry
from test_e2e_customer_picker import ROWS

REG = ModuleRegistry().load()
DAVID = "#cust-results [data-id='CUST-2026-616']"


@pytest.fixture
def sent(db, fake_host):
    """A quote with only an address, no name - as his was."""
    def find(query="", limit=25, customer_id=None):
        return [r for r in ROWS if (r["customer_id"] == customer_id if customer_id else query.lower() in str(r).lower())][:limit]
    host.set_host(dict(fake_host.funcs(), find_customers=find))
    e = service.create_estimate(db, CTX, "Test home")
    e = quick.answer(db, CTX, e["id"], "house_cleaning", {"bedrooms": 3, "bathrooms": 2, "sqft": 1800}, e["rev"], REG)
    service.set_status(db, CTX, e["id"], e["rev"], "approved")
    b = bids.generate(db, CTX, e["id"], customer={"address": ROWS[0]["street_address"]})
    bids.send(db, CTX, b["id"], to="d@example.com", confirm=True)
    db.commit()
    return b["id"], e["id"], fake_host


def _bid(db, bid_id):
    db.rollback()
    return bids._load(db, CTX, bid_id)


def _whole_on_screen(page, sel):
    r = page.evaluate("s => { const r = document.querySelector(s).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom, innerWidth, innerHeight]; }", sel)
    assert r[0] >= 0 and r[1] >= 0 and r[2] <= r[4] and r[3] <= r[5], r


def test_won_asks_then_makes_the_job(page, db, sent):
    bid_id, _, fh = sent
    page.set_viewport_size({"width": 390, "height": 760})                  # his phone
    page.goto(page.base + f"#/bids/{bid_id}")
    page.wait_for_selector("#bid-won")
    dismiss_tour(page)
    page.click("#bid-won")
    page.wait_for_selector("#make-job-ask")
    assert "create a job in the Jobs app" in page.inner_text("#make-job-ask")
    _whole_on_screen(page, "#make-job-ask")
    assert _bid(db, bid_id)["status"] == "won" and fh.named("create_job") == []        # asked, nothing made yet
    page.click("#make-job-yes")
    page.click(DAVID)
    page.wait_for_selector("#bid-confirm:not([disabled])")
    _whole_on_screen(page, "#bid-confirm-box")
    assert "AI Prowler LLC" in page.inner_text("#bid-confirm-box") and fh.named("create_job") == []
    page.fill("#bid-make-date", "2027-01-05")
    page.click("#bid-confirm")
    page.wait_for_function("() => document.body.innerText.includes('JOB-0001')")
    made = fh.named("create_job")
    assert len(made) == 1 and made[0]["updates"]["Service Date"] == "2027-01-05" and made[0]["updates"]["CustomerID"] == "CUST-2026-616"
    assert _bid(db, bid_id)["job_id"] == "JOB-0001"
    assert page.locator("#bid-confirm-box").count() == 0 and page.locator("#won-no-job").count() == 0


@pytest.mark.parametrize("leave", ["ask", "customer", "last"])
def test_not_now_keeps_it_won_and_says_it_is_no_job_yet(page, db, sent, leave):
    bid_id, _, fh = sent
    page.goto(page.base + f"#/bids/{bid_id}")
    page.wait_for_selector("#bid-won")
    dismiss_tour(page)
    page.click("#bid-won")
    page.wait_for_selector("#make-job-ask")
    if leave == "ask":
        page.click("#make-job-later")
    else:
        page.click("#make-job-yes")
        page.wait_for_selector(DAVID)
        if leave == "customer":
            page.click("#cust-close")
        else:
            page.click(DAVID)
            page.click("#bid-cancel")
    page.wait_for_function("() => document.body.innerText.includes('No job made')")
    assert page.locator(".cust-pop-back").count() == 0
    assert "not a job yet" in page.inner_text("#won-no-job") and page.is_visible("#bid-convert")
    assert _bid(db, bid_id)["status"] == "won" and fh.named("create_job") == [] and fh.named("create_customer") == []
    page.goto(page.base + "#/bids")
    page.wait_for_selector("#bids")
    assert "not a job yet" in page.inner_text(f"#bids tr[data-id='{bid_id}']")


def test_a_customer_who_is_not_on_the_list_is_made_first(page, db, sent):
    """David: "a customer should be created first before a job is entered"."""
    bid_id, _, fh = sent
    db.execute("UPDATE bids SET customer_json = ? WHERE id = ?", (json.dumps({"address": "7 Palm Ct, Edgewater, FL 32132"}), bid_id))
    db.commit()
    page.set_viewport_size({"width": 390, "height": 760})
    page.goto(page.base + f"#/bids/{bid_id}")
    page.wait_for_selector("#bid-won")
    dismiss_tour(page)
    page.click("#bid-won")
    page.click("#make-job-yes")
    page.wait_for_selector("#make-customer-ask")
    assert "create a new customer" in page.inner_text("#make-customer-ask")
    _whole_on_screen(page, "#make-customer-ask")
    page.click("#make-customer-yes")
    got = {k: page.input_value("#cust-new-" + k) for k in ("address", "city", "state", "zip", "email")}
    assert got == {"address": "7 Palm Ct", "city": "Edgewater", "state": "FL", "zip": "32132", "email": "d@example.com"}
    page.fill("#cust-new-first", "Ann")
    page.fill("#cust-new-last", "Lee")
    page.click("#cust-new-use")
    page.wait_for_selector("#bid-confirm:not([disabled])")
    assert "Ann Lee is added to your customer list first" in page.inner_text("#bid-confirm-box")
    _whole_on_screen(page, "#bid-confirm-box")
    assert fh.named("create_customer") == []                               # nothing until the last Yes
    page.click("#bid-confirm")
    page.wait_for_function("() => document.body.innerText.includes('JOB-0001')")
    order = [c[0] for c in fh.calls if c[0] in ("create_customer", "create_job")]
    assert order == ["create_customer", "create_job"]
    assert fh.named("create_job")[0]["updates"]["CustomerID"]


def test_or_pick_someone_from_the_whole_list(page, db, sent):
    bid_id, _, fh = sent
    db.execute("UPDATE bids SET customer_json = ? WHERE id = ?", (json.dumps({"name": "Nobody Known"}), bid_id))
    db.commit()
    page.goto(page.base + f"#/bids/{bid_id}")
    page.wait_for_selector("#bid-won")
    dismiss_tour(page)
    page.click("#bid-won")
    page.click("#make-job-yes")
    page.wait_for_selector("#make-customer-ask")
    assert "Nobody Known isn't on your customer list yet" in page.inner_text("#make-customer-ask")
    page.click("#make-customer-list")
    page.wait_for_selector(DAVID)
    assert page.locator("#cust-results .cust-row").count() == len(ROWS)
    page.click(DAVID)
    page.wait_for_selector("#bid-confirm:not([disabled])")
    page.click("#bid-confirm")
    page.wait_for_function("() => document.body.innerText.includes('JOB-0001')")
    assert fh.named("create_customer") == []


def test_customer_said_yes_on_the_project_asks_too(page, db, sent):
    bid_id, eid, fh = sent
    engine.adopt(db, CTX, eid)
    db.commit()
    page.goto(page.base + f"#/projects/{eid}")
    page.wait_for_selector("#job-won")
    dismiss_tour(page)
    page.click("#job-won")
    page.wait_for_selector("#make-job-yes")
    assert fh.named("create_job") == []
    page.click("#make-job-yes")
    page.click(DAVID)
    page.wait_for_selector("#job-confirm:not([disabled])")
    page.click("#job-confirm")
    page.wait_for_function("() => document.body.innerText.includes('JOB-0001')")
    assert len(fh.named("create_job")) == 1 and _bid(db, bid_id)["job_id"] == "JOB-0001"


def test_later_from_the_project_and_an_error_stays_in_the_popup(page, db, sent):
    bid_id, eid, fh = sent
    engine.adopt(db, CTX, eid)
    db.commit()
    page.goto(page.base + f"#/projects/{eid}")
    page.wait_for_selector("#job-won")
    dismiss_tour(page)
    page.click("#job-won")
    page.click("#make-job-later")
    page.wait_for_selector("#won-no-job")
    page.click("#job-convert")
    page.click(DAVID)
    page.wait_for_selector("#job-confirm:not([disabled])")
    page.route("**/next", lambda r: r.fulfill(status=500, content_type="application/json", body='{"ok": false, "error": "internal_error", "message": "try again"}'))
    page.click("#job-confirm")
    page.wait_for_function("() => { const b = document.querySelector('#job-confirm-box'); return b && b.innerText.includes('try again'); }")
    page.unroute("**/next")
    assert len(page.problems) == 2                                         # the answer that failed on purpose
    page.problems.clear()
    page.click("#job-confirm")
    page.wait_for_function("() => document.body.innerText.includes('JOB-0001')")
    assert len(fh.named("create_job")) == 1


def test_a_change_order_asks_to_add_it_to_its_job(page, db, sent):
    from estimator.estimating import change_orders
    bid_id, eid, fh = sent
    bids.set_status(db, CTX, bid_id, "won")
    bids.convert_to_job(db, CTX, bid_id, confirm=True, customer={"customer_id": "CUST-2026-616"})
    co = change_orders.create(db, CTX, eid, "also the garage", confirm=True)
    e = service.get_estimate(db, CTX, co["id"])
    e = quick.answer(db, CTX, e["id"], "house_cleaning", {"bedrooms": 1, "bathrooms": 1, "sqft": 500}, e["rev"], REG)
    service.set_status(db, CTX, e["id"], e["rev"], "approved")
    b = bids.generate(db, CTX, e["id"])
    bids.send(db, CTX, b["id"], to="d@example.com", confirm=True)
    db.commit()
    page.goto(page.base + f"#/bids/{b['id']}")
    page.wait_for_selector("#bid-won")
    dismiss_tour(page)
    page.click("#bid-won")
    page.wait_for_selector("#make-job-ask")
    assert "JOB-0001" in page.inner_text("#make-job-ask") and "add" in page.inner_text("#make-job-ask")
    page.click("#make-job-yes")
    page.wait_for_selector("#bid-confirm:not([disabled])")
    assert page.locator("#cust-picker").count() == 0                       # its customer is known
    page.click("#bid-confirm")
    page.wait_for_function("() => !document.querySelector('#bid-confirm-box')")
    assert len(fh.named("create_job")) == 1 and len(fh.named("create_quote")) == 2


def test_claude_is_told_to_ask_too(db, sent):
    from estimator.mcp_tools import est_tools
    out = json.loads(est_tools.bid_set_status(sent[0], "won"))
    assert out["status"] == "won" and "do you want to create a job" in out["say"]
