"""2026-12-01 (David): "I sent the quote but then the customer asked for windows and blinds added, I hit edit but it only
let me change the name ... the director has not shown me how I can add more items like blinds".

The Director's sent-quote step has a third answer, ✏️ Customer wants changes…, which reopens the quote in place (the sent
quote kept on record as replaced); and Windows and Doors has a Window blinds and shades list.

    browser_upload.bat tests\\estimator\\browser\\test_e2e_customer_wants_changes.py
"""
from e2e_helpers import dismiss_tour

from estimator.context import personal_context
from estimator.director import engine
from estimator.estimating import service
from estimator.modules import get_registry

CTX = personal_context()


def test_E2E_sent_quote_customer_wants_changes_reopens_it(page, db, fake_host):
    from estimator.integrations import host
    host.set_host(fake_host.funcs())
    reg = get_registry()
    r = engine.start(db, CTX, "pressure wash", registry=reg, answers={"driveway_sqft": 1000},
                     customer={"name": "Al", "email": "al@example.com"})
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, send=True, confirm=True,
                         registry=reg)
    assert r["job"]["stage"] == "follow_up"
    db.commit()
    jid, eid = r["job"]["id"], r["job"]["estimate_id"]
    page.goto(page.base + f"#/jobs/{jid}")
    page.wait_for_selector("#job-outcome")
    dismiss_tour(page)
    # the three answers a customer gives, in words a person reads (not outcome=won)
    assert page.locator("#job-won").is_visible() and page.locator("#job-lost").is_visible()
    assert "Customer wants changes" in page.inner_text("#job-say") and "outcome=" not in page.inner_text("#job-say")
    page.click("#job-changes")
    page.wait_for_selector("#job-changes-box")
    page.fill("#job-changes-why", "add blinds on the windows")
    page.click("#job-changes-go")
    page.wait_for_selector("#job-changes-confirm")                   # asks first: what reopening does
    assert "Reopen estimate" in page.inner_text("#job-changes-confirm-box")
    page.click("#job-changes-confirm")
    page.wait_for_function("() => !document.querySelector('#job-changes-confirm')")
    db.rollback()
    est = service.get_estimate(db, CTX, eid)
    assert est["status"] == "draft"                                  # changeable again
    assert db.execute("SELECT COUNT(*) FROM bids WHERE estimate_id = ? AND status = 'void'", (eid,)).fetchone()[0] >= 1


def _job(db, fake_host, **step):
    """A quick-quote Director job for a pressure wash, moved on with the given step(s)."""
    from estimator.integrations import host
    host.set_host(fake_host.funcs())
    reg = get_registry()
    r = engine.start(db, CTX, "pressure wash", registry=reg, answers={"driveway_sqft": 1000},
                     customer={"name": "Al", "email": "al@example.com"})
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, registry=reg, **step)
    db.commit()
    return r


def _open(page, jid):
    page.goto(page.base + f"#/jobs/{jid}")
    page.wait_for_selector("#job-changes")
    dismiss_tour(page)


def test_E2E_every_quote_state_has_a_way_to_change_it(page, db, fake_host):
    """2026-12-01 (David: "check other trades for the same issue"): approved but not sent, lost, and won all had no way
    to change the quote from the Director - now each has its own (any trade, any lane: the Director's controls)."""
    reg = get_registry()
    # approved, not sent yet: change it before sending - reopens it
    r = _job(db, fake_host)
    assert r["job"]["stage"] == "write_bid"
    _open(page, r["job"]["id"])
    assert page.inner_text("#job-changes") == "✏️ Change it before sending…"
    assert page.get_attribute("#job-changes", "data-change") == "reopen"
    # lost: the job is finished, but the quote can still be requoted with changes
    r = _job(db, fake_host, send=True, confirm=True)
    r = engine.next_step(db, CTX, r["job"]["id"], outcome="lost", registry=reg)
    db.commit()
    assert r["job"]["state"] == "done"
    _open(page, r["job"]["id"])
    assert page.inner_text("#job-changes") == "✏️ Requote with changes…"
    page.click("#job-changes")
    page.click("#job-changes-go")
    page.wait_for_selector("#job-changes-confirm")
    page.click("#job-changes-confirm")
    page.wait_for_function("() => !document.querySelector('#job-changes-confirm')")
    db.rollback()
    assert service.get_estimate(db, CTX, r["job"]["estimate_id"])["status"] == "draft"
    # won and made a job: more work is a change order
    r = _job(db, fake_host, send=True, confirm=True)
    r = engine.next_step(db, CTX, r["job"]["id"], outcome="won", registry=reg)
    r = engine.next_step(db, CTX, r["job"]["id"], convert=True, confirm=True, registry=reg)
    db.commit()
    assert r["job"]["state"] == "done"
    _open(page, r["job"]["id"])
    assert page.inner_text("#job-changes") == "➕ Customer wants more work…"
    page.click("#job-changes")
    page.click("#job-changes-go")                                   # a change order needs to say what's added
    assert page.locator("#job-changes-confirm").count() == 0
    page.fill("#job-changes-why", "add the back patio")
    page.click("#job-changes-go")
    page.wait_for_selector("#job-changes-confirm")
    page.click("#job-changes-confirm")
    page.wait_for_url("**#/estimates/*")
    db.rollback()
    new_id = int(page.url.rsplit("/", 1)[1].split("?")[0])
    assert new_id != r["job"]["estimate_id"]                       # the change order is its own estimate


def test_E2E_project_edit_says_where_items_are_added(page, db):
    e = service.create_estimate(db, CTX, "Edit note")
    db.commit()
    page.goto(page.base + f"#/projects/{e['id']}")
    page.wait_for_selector("#proj-edit", state="attached")
    dismiss_tour(page)
    note = page.text_content("#project-edit-note")
    assert "Customer wants changes" in note and "blinds" in note


def test_E2E_window_blinds_list_with_drawings_and_copy(page, db):
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-blinds")
    dismiss_tour(page)
    page.evaluate("Object.keys(localStorage).filter(k => k.startsWith('estimator-draft-')).forEach(k => localStorage.removeItem(k))")
    assert page.locator("[data-list-copy=blinds]").count() == 1            # Copy from the windows list
    thumb = "#q-blinds tr[data-row]:nth-child(1) img.choice-thumb"
    page.wait_for_function("s => { const i = document.querySelector(s); return i && !i.hidden && i.complete && i.naturalWidth > 0; }",
                           arg=thumb)
    assert "blinds/type/faux" in page.get_attribute(thumb, "data-url")      # faux wood by default
    page.select_option("#q-blinds tr[data-row]:nth-child(1) [data-col=type]", "cellular")
    assert "blinds/type/cellular" in page.get_attribute(thumb, "data-url")
