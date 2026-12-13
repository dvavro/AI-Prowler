"""Edit-conflict check (2026-12-08, David): two people editing the same
customer, request or deal. The second save is refused instead of silently
overwriting the first; saves that send no version (Claude's tools) still work."""
import json

import pytest

import crm_db
import crm_pwa_api as api
import crm_sales
import crm_service as svc


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def test_profile_second_save_is_refused(db_path):
    crm_db.update_profile(db_path, "CUST-0001", notes="first")
    v = crm_db.get_profile(db_path, "CUST-0001")["crm"]["version"]
    # Ana and Sam both open the edit form at version v. Ana saves first.
    assert call("profile_update", customer_id="CUST-0001", notes="Ana's note", version=v)["ok"]
    out = call("profile_update", customer_id="CUST-0001", notes="Sam's note", version=v)
    assert not out["ok"] and out["conflict"] is True and "Someone else changed this" in out["error"]
    assert crm_db.get_profile(db_path, "CUST-0001")["crm"]["notes"] == "Ana's note"   # Ana's save kept


def test_profile_save_with_current_version_works(db_path):
    crm_db.update_profile(db_path, "CUST-0001", notes="x")
    v = crm_db.get_profile(db_path, "CUST-0001")["crm"]["version"]
    assert call("profile_update", customer_id="CUST-0001", notes="y", version=v)["ok"]
    v2 = crm_db.get_profile(db_path, "CUST-0001")["crm"]["version"]
    assert v2 == v + 1
    assert call("profile_update", customer_id="CUST-0001", notes="z", version=v2)["ok"]


def test_no_version_means_no_check(db_path):
    """Claude's crm_ tools and older app pages send no version: they still save."""
    crm_db.update_profile(db_path, "CUST-0001", notes="a")
    crm_db.update_profile(db_path, "CUST-0001", notes="b")
    assert call("profile_update", customer_id="CUST-0001", notes="c")["ok"]
    crm_db.update_profile(db_path, "CUST-0001", notes="d", expected_version=None)
    assert crm_db.get_profile(db_path, "CUST-0001")["crm"]["notes"] == "d"


def test_background_updates_do_not_cause_false_conflicts(db_path):
    """Messages arriving and health scoring touch the profile but are not edits."""
    import crm_insights
    crm_db.update_profile(db_path, "CUST-0001", notes="x")
    v = crm_db.get_profile(db_path, "CUST-0001")["crm"]["version"]
    crm_db.add_interaction(db_path, "CUST-0001", "sms", "Customer texted", direction="in")
    crm_insights.refresh_health(db_path)
    assert call("profile_update", customer_id="CUST-0001", notes="still fine", version=v)["ok"]


def test_request_second_save_is_refused(db_path):
    r = svc.create_request(db_path, "CUST-0001", "Streaks")
    v = svc.get_request(db_path, r["request_id"])["version"]
    assert call("request_update", request_id=r["request_id"], assigned_to="Ana", version=v)["ok"]
    out = call("request_update", request_id=r["request_id"], assigned_to="Sam", version=v)
    assert out["conflict"] and not out["ok"]
    assert svc.get_request(db_path, r["request_id"])["assigned_to"] == "Ana"
    with pytest.raises(crm_db.CRMConflict):
        svc.update_request(db_path, r["request_id"], status="Closed", expected_version=v)


def test_deal_second_save_is_refused(db_path):
    d = crm_sales.add_deal(db_path, "Cafe windows", customer_id="CUST-0001", value=240)
    card = call("deal", deal_id=d["deal_id"])["data"]["deal"]
    v = card["version"]
    assert v
    assert call("deal_update", deal_id=d["deal_id"], next_step="Call Tuesday", next_step_at="tomorrow", version=v)["ok"]
    out = call("deal_update", deal_id=d["deal_id"], stage="Won", version=v)
    assert out["conflict"]
    assert crm_sales.get_deal(db_path, d["deal_id"])["status"] == "open"


def test_conflict_is_a_crm_error(db_path):
    """Anything that already catches CRMError (Claude's tools) keeps working."""
    assert issubclass(crm_db.CRMConflict, crm_db.CRMError)
