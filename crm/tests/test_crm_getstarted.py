import json

import pytest

import crm_getstarted as gs
import crm_lead_drafts as ld
import crm_marketing as mk
import crm_pwa_api as api
import crm_sales
from crm_db import CRMError


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


# -- Get started guide --------------------------------------------------------------------------

def test_guide_steps_and_save(db_path):
    s = gs.status(db_path)
    keys = [x["key"] for x in s["steps"]]
    assert keys == ["business", "customers", "review"]
    # The test database already has customers from the Jobs app, so step 2 is done.
    assert not s["steps"][0]["done"] and s["steps"][1]["done"] and not s["steps"][2]["done"]
    assert s["show"] and s["done_count"] == 1
    msg = gs.save(db_path, business_name="AI Prowler", business_type="software",
                  review_link="https://g.page/r/abc")
    assert "business name" in msg and "type of business" in msg and "review link" in msg
    s = gs.status(db_path)
    assert s["done_count"] == 3 and not s["show"]          # all done: the guide goes away
    assert crm_sales.get_setup(db_path) == "software"


def test_guide_checks_and_hide(db_path):
    with pytest.raises(CRMError):
        gs.save(db_path, business_type="spaceships")
    with pytest.raises(CRMError):
        gs.save(db_path, review_link="g.page/no-https")
    assert gs.save(db_path) == "Nothing to save yet."
    gs.hide(db_path)
    assert not gs.status(db_path)["show"]
    gs.hide(db_path, False)
    assert gs.status(db_path)["show"]


def test_guide_through_the_app(db_path):
    assert call("getstarted")["data"]["steps"]
    out = call("getstarted_save", role="staff", business_name="X")
    assert not out["ok"]                                    # owners and managers only
    out = call("getstarted_save", role="manager", business_name="Sunny Windows", business_type="home_services")
    assert out["ok"] and out["data"]["status"]["steps"][0]["done"]
    assert call("getstarted_hide", role="staff")["ok"]


# -- ready-made messages ------------------------------------------------------------------------

def test_ai_prowler_templates_are_listed(db_path):
    names = [t["name"] for t in ld.templates(db_path)]
    for n in mk.SOFTWARE_TEMPLATES:
        assert n in names
    crm_sales.apply_setup(db_path, "software")
    names = [t["name"] for t in ld.templates(db_path)]
    assert names[:len(mk.SOFTWARE_TEMPLATES)] == list(mk.SOFTWARE_TEMPLATES)   # AI Prowler messages first
    assert "trial_welcome" in [t["name"] for t in call("settings")["data"]["templates"]]


def test_lead_draft(db_path):
    import crm_messages
    crm_messages.set_business_name(db_path, "AI Prowler")
    lead = crm_sales.add_lead(db_path, name="Sam Patel", email="sam@x.com", phone="602-555-1234", source="trial")
    d = ld.draft(db_path, lead["lead_id"], template="trial_welcome")["draft"]
    assert d["channel"] == "email" and d["to"] == "sam@x.com" and d["can_send"]
    assert d["body"].startswith("Hi Sam, welcome to AI Prowler") and "STOP" in d["body"]
    assert d["subject"] == "Welcome to your AI Prowler free trial"
    t = ld.draft(db_path, lead["lead_id"], template="trial_ending", channel="sms")["draft"]
    assert t["channel"] == "sms" and t["to"] == "602-555-1234" and t["subject"] == "" and "Reply STOP" in t["body"]
    own = ld.draft(db_path, lead["lead_id"], text="Hi {first_name}, quick question.")["draft"]
    assert own["body"].startswith("Hi Sam, quick question.")
    with pytest.raises(CRMError):
        ld.draft(db_path, lead["lead_id"])
    with pytest.raises(CRMError):
        ld.draft(db_path, lead["lead_id"], template="nope")
    phone_only = crm_sales.add_lead(db_path, name="Ana", phone="602-555-9999")
    p = ld.draft(db_path, phone_only["lead_id"], template="trial_welcome")["draft"]
    assert p["channel"] == "sms" and p["can_send"]
    out = call("lead_draft", lead_id=lead["lead_id"], template="we_miss_you")
    assert out["ok"] and out["data"]["draft"]["can_send"]


def test_mailto_url():
    u = ld.mailto_url("sam@x.com", "Hi there", "Line 1\nLine 2 & more")
    assert u.startswith("mailto:sam@x.com?subject=Hi%20there&body=Line%201%0ALine%202%20%26%20more")
