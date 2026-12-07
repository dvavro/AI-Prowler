"""§5.3 Bids (build step 5): a person takes a quote from made to won, with the customer asking for a change on the way.

* 📨 Bids lists the quote; opening it shows it as the customer will see it;
* Send… (asks first) - the sandbox mail recorder gets one message;
* the customer wants a change: on the estimate, ✏️ Reopen for changes…, change a line, approved again - the new quote
  (v2) replaces the one sent; send it;
* "Lost" asks first (Q1); Cancel leaves the quote alone;
* 👍 Won; Make it a job in AI-Prowler… with a new customer - the Jobs app (sandbox) gets a customer and a job.
"""
import pytest
import yaml

from human import Walk

from estimator.bids import service as bids
from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()


def _approved_floor(db, title):
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, title)
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], REG)
    service.set_status(db, CTX, est["id"], service.get_estimate(db, CTX, est["id"])["rev"], "approved")
    return est["id"]


@pytest.fixture
def quote(db):
    eid = _approved_floor(db, "Garcia living room floor")
    b = bids.generate(db, CTX, eid, customer={"name": "Maria Garcia", "email": "maria@example.com"})
    db.commit()
    return {"estimate_id": eid, "bid": b}


def _bid(db, bid_id):
    db.rollback()
    return bids._load(db, CTX, bid_id)


def _yes(w, prefix, where):
    w.click(f"#{prefix}-confirm", None, "press Yes", where)
    w.page.wait_for_function(f"() => !document.querySelector('#{prefix}-confirm-box')", timeout=20000)


def test_human_quote_to_job(page, db, quote, fake_host):
    eid, b = quote["estimate_id"], quote["bid"]
    from estimator.integrations import host                          # AI-Prowler's customer list: nobody yet
    host.set_host(dict(fake_host.funcs(), find_customers=lambda query="", limit=25, customer_id=None: []))
    w = Walk(page, "bids", "Bids", "feature", "send, change, send again, won, job")
    w.goto("#/bids", "#bids", "open 📨 Bids")
    assert b["number"] in page.inner_text("#bids")
    w.click(f"#bids tr[data-id='{b['id']}'] a", "#bid-actions", "open the quote", "Bids")
    assert page.locator("#bid-frame").count() == 1                     # as the customer will see it
    assert page.input_value("#bid-to") == "maria@example.com"           # the customer's email is filled in

    # Send it: asks first, then the recorder has one message.
    w.click("#bid-send", "#bid-confirm-box", "press 📨 Send…", "Quote")
    assert "maria@example.com" in page.inner_text("#bid-confirm-box")
    _yes(w, "bid", "Quote, send")
    assert len(fake_host.named("send_email")) == 1
    assert _bid(db, b["id"])["status"] == "sent"

    # The customer wants a change: reopen the estimate, change a line, approved again; the new quote replaces it.
    w.goto(f"#/estimates/{eid}", "#estimate-reopen", "open the estimate")
    w.click("#estimate-reopen", "#reopen-why", "press ✏️ Reopen for changes…", "Estimate")
    w.type("#reopen-why", "customer wants the hallway too")
    w.click("#reopen-go", "#reopen-confirm-box", "press Reopen it…", "Estimate")
    _yes(w, "reopen", "Estimate, reopen")
    page.wait_for_selector("[data-line-edit]")
    db.rollback()
    est = service.get_estimate(db, CTX, eid)
    first = next(s for s in est["sections"] if s["module_id"] == "flooring")["lines"][0]
    w.click(f"[data-line-edit='{first['id']}']", "tr.line-edit", "press Edit…", "Estimate, line")
    page.fill("tr.line-edit input[aria-label='Quantity']", str(float(first["quantity"]) + 60))
    w.type("tr.line-edit input[aria-label='Reason']", "hallway added")
    w.click("tr.line-edit button:has-text('Save the change')", "#line-confirm-box", "press Save the change…", "Estimate")
    _yes(w, "line", "Estimate, change a line")
    db.rollback()
    service.set_status(db, CTX, eid, service.get_estimate(db, CTX, eid)["rev"], "approved")
    b2 = bids.generate(db, CTX, eid, customer={"name": "Maria Garcia", "email": "maria@example.com"})
    db.commit()
    assert b2["id"] != b["id"] and b2["total_cents"] > b["total_cents"]

    w.goto("#/bids", "#bids", "open 📨 Bids")
    w.click(f"#bids tr[data-id='{b2['id']}'] a", "#bid-send", "open the new quote", "Bids")
    w.click("#bid-send", "#bid-confirm-box", "press 📨 Send…", "Quote v2")
    _yes(w, "bid", "Quote v2, send")
    assert len(fake_host.named("send_email")) == 2

    # Lost asks first; Cancel leaves it alone.
    page.wait_for_selector("#bid-lost")
    w.click("#bid-lost", "#bid-lost-box", "press Lost", "Quote v2")
    w.click("#bid-lost-no", None, "press Cancel", "Quote v2")
    assert _bid(db, b2["id"])["status"] == "sent"

    # Won, then a job with a new customer.
    w.click("#bid-won", None, "press 👍 Won", "Quote v2")
    page.wait_for_function("() => document.body.innerText.includes('marked won')", timeout=20000)
    page.wait_for_selector("#bid-convert")
    page.wait_for_timeout(500)
    w.click("#bid-convert", "#cust-picker", "press Make it a job in AI-Prowler…", "Quote v2")
    page.wait_for_selector("#cust-none")                               # Maria isn't a customer yet: it says so
    w.click("#cust-tab-new", "#cust-new-first", "pick ＋ New customer", "Who is the customer?")
    assert page.input_value("#cust-new-first") == "Maria" and page.input_value("#cust-new-last") == "Garcia"
    w.click("#cust-new-use", "#bid-confirm-box", "press Use this new customer", "Who is the customer?")
    _yes(w, "bid", "Quote v2, make it a job")
    assert fake_host.named("create_customer") and fake_host.named("create_job")
    got = _bid(db, b2["id"])
    assert got["status"] == "won" and got.get("job_id")
    w.reached("won and made a job")
