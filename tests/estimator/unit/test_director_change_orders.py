"""2026-12-06 (David: the Director must fully support the Change Order Flow): making a change order
through the Director, pricing it through the normal lanes, and adding it to the job on acceptance.

The change-order maths itself is covered by test_web_reopen.py (the REST flow); these tests cover only
the Director pieces: the change_order step, the guide naming the change order, the convert ask, and the
follow-up offer once the job is made.
"""
from pathlib import Path

import pytest

from estimator.bids import service as bids
from estimator.context import personal_context
from estimator.director import engine
from estimator.errors import ConfirmationRequired, InvalidInput, NotEditable
from estimator.estimating import service
from estimator.modules.registry import ModuleRegistry

CTX = personal_context()
REG = ModuleRegistry().load()
CUSTOMER = {"name": "Pat Smith", "email": "pat@example.com", "address": "1 Main St"}


def _won(db, fake_host):
    """A quick-quote Director job driven to done: sent, won, converted to a job."""
    r = engine.start(db, CTX, "pressure wash", registry=REG, answers={"driveway_sqft": 1000}, customer=CUSTOMER)
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, send=True,
                         confirm=True, registry=REG)
    r = engine.next_step(db, CTX, r["job"]["id"], outcome="won", registry=REG)
    r = engine.next_step(db, CTX, r["job"]["id"], convert=True, confirm=True, registry=REG)
    assert r["job"]["state"] == "done" and r["estimate"]["status"] == "won"
    return r


def _change_order_won(db, fake_host, summary="extend the patio 10 ft"):
    """A change order made through the Director, priced, approved, sent and won — at follow_up.

    Returns (result, {"job_id", "co_id", "co_job", "parent_total_cents"}). The extra work is one
    $500 hand line: at the $500 review limit, so the review auto-passes.
    """
    r = _won(db, fake_host)
    parent_total = r["estimate"]["total_cents"]
    out = engine.next_step(db, CTX, r["job"]["id"], change_order=True, change_summary=summary,
                           confirm=True, registry=REG)
    co_id, co_job = out["estimate"]["id"], out["job"]["id"]
    service.add_line_item(db, CTX, co_id, out["estimate"]["rev"], kind="material",
                          description="Extra 10 ft of patio", quantity="1", unit="ea", unit_cost_cents=50000)
    r = engine.next_step(db, CTX, co_job, ready=True, registry=REG)
    assert r["job"]["stage"] == "approve" and r["estimate"]["total_cents"] == 50000
    r = engine.next_step(db, CTX, co_job, approve=True, registry=REG)
    assert r["estimate"]["status"] == "approved" and r["job"]["stage"] == "write_bid"
    r = engine.next_step(db, CTX, co_job, send=True, confirm=True, registry=REG)
    assert r["job"]["stage"] == "follow_up"
    r = engine.next_step(db, CTX, co_job, outcome="won", registry=REG)
    assert r["job"]["state"] == "waiting_on_user" and "Add it to job" in r["next_step"]["say"]
    return r, {"job_id": out["change_order"]["job_id"], "co_id": co_id, "co_job": co_job,
               "parent_total_cents": parent_total}


def test_director_asks_first_before_making_a_change_order(db, fake_host):
    r = _won(db, fake_host)
    with pytest.raises(ConfirmationRequired, match="Make change order 1"):
        engine.next_step(db, CTX, r["job"]["id"], change_order=True,
                         change_summary="extend the patio 10 ft", registry=REG)
    assert db.execute("SELECT COUNT(*) FROM estimates WHERE change_order_of = ?",
                      (r["job"]["estimate_id"],)).fetchone()[0] == 0   # nothing yet


def test_director_makes_the_change_order_and_hands_over_its_own_job(db, fake_host):
    r = _won(db, fake_host)
    out = engine.next_step(db, CTX, r["job"]["id"], change_order=True,
                           change_summary="extend the patio 10 ft", confirm=True, registry=REG)
    co = out["change_order"]
    assert co["n"] == 1 and co["of_estimate_id"] == r["job"]["estimate_id"] and co["job_id"]
    assert out["estimate"]["id"] != r["job"]["estimate_id"] and out["estimate"]["status"] == "draft"
    title = db.execute("SELECT title FROM estimates WHERE id = ?", (out["estimate"]["id"],)).fetchone()[0]
    assert title.endswith("Change order 1")
    assert out["job"]["lane"] == "project" and out["job"]["id"] != r["job"]["id"]
    assert out["job"]["stage"] == "build" and out["job"]["state"] == "waiting_on_user"
    assert out["next_step"]["say"].startswith("Change order 1 for job ")
    assert "extend the patio 10 ft" in out["next_step"]["say"]
    assert out["next_step"]["change_order"]["of_number"]          # the accepted quote it adds to
    assert "Change order 1 made" in out["notes"][0]
    # The customer came over from the won quote, so the guide stops asking for them on the next call.
    assert engine.project_job_for(db, CTX, out["estimate"]["id"])["customer"]["email"] == "pat@example.com"
    assert engine.adopt(db, CTX, out["estimate"]["id"], registry=REG)["next_step"]["needs_customer"] is False
    assert engine.status(db, CTX, r["job"]["id"])["job"]["state"] == "done"   # the parent stays done
    again = engine.next_step(db, CTX, r["job"]["id"], change_order=True,
                             change_summary="add the back steps", confirm=True, registry=REG)
    assert again["change_order"]["n"] == 2


def test_change_order_needs_to_say_what_is_added(db, fake_host):
    r = _won(db, fake_host)
    with pytest.raises(InvalidInput, match="say what the customer wants"):
        engine.next_step(db, CTX, r["job"]["id"], change_order=True, registry=REG)


def test_no_change_order_before_the_customer_accepts(db, fake_host):
    r = engine.start(db, CTX, "pressure wash", registry=REG, answers={"driveway_sqft": 1000}, customer=CUSTOMER)
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, send=True,
                         confirm=True, registry=REG)
    assert r["job"]["stage"] == "follow_up"
    with pytest.raises(NotEditable, match="reopen it for changes"):
        engine.next_step(db, CTX, r["job"]["id"], change_order=True,
                         change_summary="add blinds", confirm=True, registry=REG)


def test_convert_ask_for_a_change_order_names_the_job_not_a_new_one(db, fake_host):
    r, co = _change_order_won(db, fake_host)
    with pytest.raises(ConfirmationRequired) as exc:
        engine.next_step(db, CTX, r["job"]["id"], convert=True, registry=REG)
    assert f"sets job {co['job_id']} to" in str(exc.value) and "adds an approved quote" in str(exc.value)
    assert "Turn the" not in str(exc.value) and "into a job" not in str(exc.value)


def test_accepted_change_order_adds_to_the_job_through_the_director(db, fake_host):
    r, co = _change_order_won(db, fake_host)
    jobs_before = len(fake_host.named("create_job"))
    out = engine.next_step(db, CTX, r["job"]["id"], convert=True, confirm=True, registry=REG)
    assert out["job"]["state"] == "done" and out["estimate"]["status"] == "won"
    assert len(fake_host.named("create_job")) == jobs_before           # no second job
    upd = fake_host.named("update_job_spreadsheet")[-1]
    assert upd["job_identifier"] == co["job_id"] and upd["id_column"] == "JobID"
    assert upd["updates"]["Quote Amount ($)"] == bids.dollars(co["parent_total_cents"] + 50000)
    assert any("quote_id" in n for n in out["notes"])                  # Created in AI-Prowler: quote_id ...


def test_job_made_outside_the_director_still_offers_a_change_order(db, fake_host):
    r = engine.start(db, CTX, "pressure wash", registry=REG, answers={"driveway_sqft": 1000}, customer=CUSTOMER)
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, send=True,
                         confirm=True, registry=REG)
    assert r["job"]["stage"] == "follow_up"
    bid = bids.latest_for_estimate(db, CTX, r["job"]["estimate_id"])
    done = bids.convert_to_job(db, CTX, bid["id"], confirm=True, customer=CUSTOMER)
    assert done["job_id"]
    out = engine.next_step(db, CTX, r["job"]["id"], outcome="won", registry=REG)
    assert out["job"]["state"] == "done"
    assert any("change order" in n for n in out["notes"])
    assert any("change_order=true" in n for n in out["notes"])


def test_director_playbook_names_the_change_order_call():
    text = (Path(__file__).resolve().parents[3] / "estimator" / "agents" / "prompts" / "director.md"
            ).read_text(encoding="utf-8")
    assert "change_order=true" in text and "Never revise a won quote" in text
