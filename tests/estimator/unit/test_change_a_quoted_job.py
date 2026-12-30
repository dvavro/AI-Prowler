"""A service quote that changes after it was priced (2026-12-29, the owner, on his second pressure washing quote): new sizes on the pictures, a voided
quote, "1 trade" for a service, and one more service from the Edit box. Nothing goes out."""
import base64
import io

import pytest
from PIL import Image

from estimator.bids import service as bids
from estimator.context import RequestContext, personal_context
from estimator.director import engine
from estimator.errors import ConfirmationRequired, InvalidInput, NotEditable, PermissionDenied
from estimator.estimating import job_pictures, picture_prices, quick, reopen, service, work_words
from estimator.runner import runner

CTX = personal_context()
OLD, NEW = 12208, 10982


def shot() -> str:
    out = io.BytesIO()
    Image.new("RGB", (60, 40), (90, 140, 80)).save(out, "PNG")
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


def highlight(db, eid, size, pid=None):
    info = {"totals": [{"key": "pressure_washing.driveway_sqft", "id": "driveway_sqft", "module": "pressure_washing", "label": "Driveway", "unit": "sqft", "value": size}]}
    if pid is None:
        pid = job_pictures.add(db, CTX, eid, shot(), source="satellite")["id"]
    job_pictures.mark(db, CTX, eid, pid, marked=shot(), marks=[{"t": "strip"}], info=info)
    db.commit()
    return pid


def priced(db, eid):
    est = service.get_estimate(db, CTX, eid)
    return est["status"], int(est["sections"][0]["answers"]["driveway_sqft"]), est["totals"]["total_cents"]


@pytest.fixture
def quoted(db):
    """Highlighted, priced, approved, and the quote is written: ready to send."""
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": OLD})
    job, eid = r["job"]["id"], r["job"]["estimate_id"]
    pid = highlight(db, eid, OLD)
    r = engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    assert r["job"]["stage"] == "write_bid" and "pictures_changed" not in r
    return {"job": job, "eid": eid, "pid": pid, "bid": bids.latest_for_estimate(db, CTX, eid)}


# ---- 1. new sizes on the pictures
def test_new_highlights_are_noticed_and_priced_again(db, quoted):
    eid, job = quoted["eid"], quoted["job"]
    before = priced(db, eid)
    highlight(db, eid, NEW, quoted["pid"])
    px = engine.next_step(db, CTX, job)["pictures_changed"]
    assert "12,208 \u2192 10,982 sq ft" in px["say"] and px["reopens"] and px["status"] == "approved"
    with pytest.raises(ConfirmationRequired, match="Careful: What's highlighted"):                       # sending it anyway says so
        bids.send(db, CTX, quoted["bid"]["id"], to="a@example.com")
    with pytest.raises(ConfirmationRequired, match="goes back to draft first"):
        picture_prices.reprice(db, CTX, eid, px["rev"])
    assert priced(db, eid) == before
    out = picture_prices.reprice(db, CTX, eid, px["rev"], confirm=True)
    status, size, total = priced(db, eid)
    assert (status, size) == ("draft", NEW) and total == out["total_cents"] < before[2] == out["before_cents"]
    assert bids.latest_for_estimate(db, CTX, eid) is None and picture_prices.pending(db, CTX, eid) is None      # the old quote is void, and it's settled
    r = engine.next_step(db, CTX, job)
    assert r["job"]["stage"] == "approve" and "pictures_changed" not in r
    r = engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    new = bids.latest_for_estimate(db, CTX, eid)
    assert r["job"]["stage"] == "write_bid" and new["number"] != quoted["bid"]["number"] and new["total_cents"] == total


def test_opening_it_once_more_keeps_the_new_size(db, quoted):
    """The Director kept its own copy of the answers: a second reopen put the old size back."""
    eid, job = quoted["eid"], quoted["job"]
    highlight(db, eid, NEW, quoted["pid"])
    picture_prices.reprice(db, CTX, eid, service.get_estimate(db, CTX, eid)["rev"], confirm=True)
    engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    reopen.reopen(db, CTX, eid, service.get_estimate(db, CTX, eid)["rev"], reason="again", confirm=True)
    engine.next_step(db, CTX, job)
    assert priced(db, eid)[:2] == ("draft", NEW)


def test_priced_on_the_estimate_page_the_director_knows(db):
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": 1000})
    eid = r["job"]["estimate_id"]
    quick.answer(db, CTX, eid, "pressure_washing", {"driveway_sqft": 1500}, service.get_estimate(db, CTX, eid)["rev"])
    engine.next_step(db, CTX, r["job"]["id"])
    assert priced(db, eid)[1] == 1500


def test_the_price_can_stay_until_something_else_is_measured(db, quoted):
    eid = quoted["eid"]
    assert picture_prices.keep(db, CTX, eid) == {"kept": False}                                          # nothing differs
    highlight(db, eid, NEW, quoted["pid"])
    assert picture_prices.keep(db, CTX, eid) == {"kept": True} and picture_prices.pending(db, CTX, eid) is None
    highlight(db, eid, NEW - 100, quoted["pid"])
    assert picture_prices.pending(db, CTX, eid)["changes"][0]["to"] == NEW - 100
    highlight(db, eid, 50)                                                                               # a second picture adds to it
    assert picture_prices.pending(db, CTX, eid)["changes"][0]["to"] == NEW - 50


def test_who_and_when_it_isnt_offered(db, quoted):
    eid = quoted["eid"]
    highlight(db, eid, NEW, quoted["pid"])
    viewer = RequestContext(company_id=CTX.company_id, user_id="v", role="viewer")
    assert picture_prices.pending(db, viewer, eid) is None
    with pytest.raises(PermissionDenied):
        picture_prices.reprice(db, viewer, eid, 1, confirm=True)
    with pytest.raises(PermissionDenied):
        picture_prices.keep(db, viewer, eid)
    with pytest.raises(service.StaleRevision):
        picture_prices.reprice(db, CTX, eid, 0, confirm=True)
    db.execute("UPDATE estimates SET status = 'won' WHERE id = ?", (eid,))
    assert picture_prices.pending(db, CTX, eid) is None                                                  # the customer agreed to that price
    with pytest.raises(NotEditable):
        picture_prices.reprice(db, CTX, eid, service.get_estimate(db, CTX, eid)["rev"], confirm=True)


# ---- 2. the quote was voided
def test_a_voided_quote_isnt_written_again_by_itself(db, quoted):
    eid, job = quoted["eid"], quoted["job"]
    bids.set_status(db, CTX, quoted["bid"]["id"], "void")
    for _ in range(2):                                                                                   # looking at it again changes nothing
        r = engine.next_step(db, CTX, job)
        assert r["next_step"]["voided"] == quoted["bid"]["number"] and "nothing to send" in r["next_step"]["show"]
        assert bids.latest_for_estimate(db, CTX, eid) is None and r["job"]["stage"] == "write_bid"
    r = engine.next_step(db, CTX, job, new_quote=True)                                                   # the same again, when asked
    new = bids.latest_for_estimate(db, CTX, eid)
    assert new["number"] != quoted["bid"]["number"] and new["total_cents"] == quoted["bid"]["total_cents"] and "voided" not in r["next_step"]


def test_a_voided_quote_changed_and_approved_gets_a_new_one(db, quoted):
    eid, job = quoted["eid"], quoted["job"]
    bids.set_status(db, CTX, quoted["bid"]["id"], "void")
    highlight(db, eid, NEW, quoted["pid"])
    r = engine.next_step(db, CTX, job)
    assert r["pictures_changed"] and r["next_step"]["voided"]
    picture_prices.reprice(db, CTX, eid, r["pictures_changed"]["rev"], confirm=True)
    r = engine.next_step(db, CTX, job, approve=True, confirm_sample_prices=True)
    assert "voided" not in r["next_step"] and bids.latest_for_estimate(db, CTX, eid)["status"] == "draft"


def test_voided_after_it_was_sent(db, quoted):
    """The customer had it: following it up makes no sense any more."""
    bid = quoted["bid"]
    db.execute("UPDATE bids SET status = 'sent', sent_at = '2026-12-29T08:00:00+00:00' WHERE id = ?", (bid["id"],))
    db.execute("UPDATE estimates SET status = 'sent' WHERE id = ?", (quoted["eid"],))
    db.commit()
    r = engine.next_step(db, CTX, quoted["job"])
    assert r["job"]["stage"] == "follow_up"
    bids.set_status(db, CTX, bid["id"], "void")
    r = engine.next_step(db, CTX, quoted["job"])
    assert r["job"]["stage"] == "write_bid" and r["next_step"]["voided"] == bid["number"]


# ---- 3. trades and services
def test_a_service_is_called_a_service(db, quoted):
    assert work_words.count(["pressure_washing"]) == "1 service" and work_words.heading(["pressure_washing"]) == "Services"
    assert work_words.count(["fencing", "pressure_washing", "window_cleaning"]) == "1 trade and 2 services"
    assert work_words.heading(["fencing", "pressure_washing"]) == "Trades and services"
    assert work_words.count(["fencing", "custom"]) == "1 trade" and work_words.count([]) == "0 trades" and work_words.heading([]) == "Trades"
    st = runner.project_status(db, CTX, quoted["eid"])
    assert "across 1 service," in st["summary"] and st["trades"][0]["category"] == "service"
    assert [(w["id"], w["category"], w["priced"]) for w in engine.work_on(db, CTX, quoted["eid"])] == [("pressure_washing", "service", True)]


# ---- 4. more than one
def test_one_more_service_on_an_approved_quote(db, quoted):
    eid = quoted["eid"]
    old = priced(db, eid)
    both = ["pressure_washing", "window_cleaning"]
    with pytest.raises(ConfirmationRequired, match="Add Window Cleaning.*back to draft"):
        engine.change_work(db, CTX, eid, both)
    assert priced(db, eid) == old
    r = engine.change_work(db, CTX, eid, both, confirm=True)
    assert r["added"] == ["window_cleaning"] and r["removed"] == [] and r["job"]["lane"] == "project" and r["job"]["stage"] == "build"
    assert priced(db, eid) == ("draft", old[1], old[2])                                                  # what was priced stays
    assert [(w["id"], w["priced"]) for w in engine.work_on(db, CTX, eid)] == [("pressure_washing", True), ("window_cleaning", False)]
    assert r["next_step"]["trades_wanted"] == both and r["next_step"]["kinds"]["window_cleaning"] == "service"
    assert "Services in this quote" in str(r["next_step"])
    est = service.get_estimate(db, CTX, eid)
    quick.answer(db, CTX, eid, "window_cleaning", {"windows": 20}, est["rev"])
    est = service.get_estimate(db, CTX, eid)
    assert len(est["sections"]) == 2 and est["totals"]["total_cents"] > old[2]
    assert "across 2 services" in runner.project_status(db, CTX, eid)["summary"]
    r = engine.next_step(db, CTX, quoted["job"], ready=True)
    r = engine.next_step(db, CTX, quoted["job"], approve=True, confirm_sample_prices=True, skip_audit=True)
    assert bids.latest_for_estimate(db, CTX, eid)["total_cents"] == est["totals"]["total_cents"]


def test_a_trade_beside_a_service_and_taking_one_off(db):
    r = engine.start(db, CTX, "Pressure wash the driveway", answers={"driveway_sqft": 1000})
    eid = r["job"]["estimate_id"]
    r = engine.change_work(db, CTX, eid, ["pressure_washing", "fencing"])                                # a draft, and nothing goes: no question
    assert r["added"] == ["fencing"] and r["job"]["lane"] == "project"
    with pytest.raises(ConfirmationRequired, match=r"Take off Pressure Washing \(\$"):
        engine.change_work(db, CTX, eid, ["fencing"])
    r = engine.change_work(db, CTX, eid, ["fencing"], confirm=True)
    assert r["removed"] == ["pressure_washing"] and [w["id"] for w in engine.work_on(db, CTX, eid)] == ["fencing"]
    assert service.get_estimate(db, CTX, eid)["totals"]["total_cents"] == 0
    assert engine.change_work(db, CTX, eid, ["fencing"])["added"] == []                                  # nothing to do


def test_what_cant_be_changed(db, quoted):
    eid = quoted["eid"]
    for bad in ([], ["nonsense"], ["custom"]):
        with pytest.raises(InvalidInput):
            engine.change_work(db, CTX, eid, bad)
    with pytest.raises(PermissionDenied):
        engine.change_work(db, RequestContext(company_id=CTX.company_id, user_id="v", role="viewer"), eid, ["fencing"])
    db.execute("UPDATE estimates SET status = 'won' WHERE id = ?", (eid,))
    with pytest.raises(NotEditable, match="change order"):
        engine.change_work(db, CTX, eid, ["pressure_washing", "fencing"], confirm=True)
