import datetime
import sqlite3

import pytest

import crm_db
import crm_marketing as mk
import crm_sales
from crm_db import CRMError


def run(db_path, sql, *args):
    conn = sqlite3.connect(db_path)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def days_ago(n):
    return (datetime.date.today() - datetime.timedelta(days=n)).isoformat()


def test_lists_filter_and_refresh(db_path):
    run(db_path, "INSERT INTO jobs VALUES ('JOB-0003','CUST-0002',?,'Pressure washing','Completed',400)", days_ago(500))
    win = mk.save_list(db_path, "Win back", "customers", {"min_months_since_job": 12, "min_jobs": 1})
    assert [m["customer_id"] for m in win["members"]] == ["CUST-0002"]
    pw = mk.save_list(db_path, "Pressure washing", filters={"service_type": "pressure"})
    assert pw["count"] == 1
    mesa = mk.preview_members(db_path, filters={"city": "mesa"})
    assert [m["customer_id"] for m in mesa] == ["CUST-0002"]
    # Inactive customers are left out unless asked for by status.
    assert "CUST-0003" not in [m["customer_id"] for m in mk.preview_members(db_path)]
    assert [m["customer_id"] for m in mk.preview_members(db_path, filters={"status": "Inactive"})] == ["CUST-0003"]
    crm_db.update_profile(db_path, "CUST-0001", tags="vip")
    vip = mk.save_list(db_path, "VIP", filters={"tags": "vip"})
    assert [m["customer_id"] for m in vip["members"]] == ["CUST-0001"]
    crm_db.update_profile(db_path, "CUST-0002", tags="vip")      # lists refresh themselves
    assert mk.get_list(db_path, vip["list_id"])["count"] == 2
    with pytest.raises(CRMError):
        mk.save_list(db_path, "Bad", filters={"shoe_size": 9})
    mk.save_list(db_path, "", list_id=vip["list_id"], active=False)
    assert vip["list_id"] not in [l["list_id"] for l in mk.list_lists(db_path)]


def test_campaign_drafts_respect_opt_outs(db_path):
    crm_db.update_profile(db_path, "CUST-0002", crm_status="Do not contact")
    lst = mk.save_list(db_path, "Everyone", filters={"status": ""})
    camp = mk.save_campaign(db_path, "Spring", list_id=lst["list_id"], template="win_back", send_on="2026-03-01")
    assert camp["status"] == "draft" and camp["send_on"] == "2026-03-01"
    # Do not contact is left out of lists by default, so ask for everyone active + DNC explicitly.
    dnc = mk.save_list(db_path, "DNC check", filters={"status": "Do not contact"})
    camp2 = mk.save_campaign(db_path, "DNC", list_id=dnc["list_id"], text="Hi {first_name}", channel="email")
    out = mk.build_drafts(db_path, camp2["campaign_id"])
    assert out["added_blocked"] == 1 and out["added_ready"] == 0
    out = mk.build_drafts(db_path, camp["campaign_id"])
    assert out["added_ready"] == 1          # Maria (Active); Mike is DNC, Old Client inactive
    drafts = mk.list_drafts(db_path, camp["campaign_id"])
    d = drafts[0]
    assert d["who"] == "Maria Torres" and "Maria" in d["body"] and "STOP" in d["body"]
    assert mk.build_drafts(db_path, camp["campaign_id"])["added_ready"] == 0   # no duplicates
    with pytest.raises(CRMError):
        mk.save_campaign(db_path, campaign_id=camp["campaign_id"], text="new text")
    mk.mark_draft(db_path, d["draft_id"], "sent", actor="jamie")
    assert mk.get_campaign(db_path, camp["campaign_id"])["status"] == "done"
    tl = crm_db.get_profile(db_path, "CUST-0001")
    assert tl["customer_id"] == "CUST-0001"
    blocked = mk.list_drafts(db_path, camp2["campaign_id"])[0]
    with pytest.raises(CRMError):
        mk.mark_draft(db_path, blocked["draft_id"], "sent")
    assert mk.mark_draft(db_path, blocked["draft_id"], "skipped")["status"] == "skipped"


def test_lead_campaign_and_email_footer(db_path):
    lead = crm_sales.add_lead(db_path, "Sam Patel", email="sam@example.com", interest="AI Prowler trial")
    crm_sales.add_lead(db_path, "Quiet Lead", phone="4805550000", extra={"do_not_contact": True})
    lst = mk.preset_list(db_path, "open_leads")
    assert mk.preset_list(db_path, "open_leads")["list_id"] == lst["list_id"]
    camp = mk.save_campaign(db_path, "Trial", list_id=lst["list_id"], template="trial_check_in")
    out = mk.build_drafts(db_path, camp["campaign_id"])
    assert out["added_ready"] == 1 and out["added_blocked"] == 1
    ready = mk.list_drafts(db_path, camp["campaign_id"], status="ready")[0]
    assert ready["channel"] == "email" and ready["subject"] and "Reply STOP" in ready["body"]
    mk.mark_draft(db_path, ready["draft_id"], "sent")
    assert crm_sales.get_lead(db_path, lead["lead_id"])["last_contact_at"]
    assert mk.preset_list(db_path, "trial_leads")["filters"]["interest"] == "trial"


def test_review_requests_and_referrals(db_path):
    run(db_path, "UPDATE jobs SET service_date = ? WHERE job_id = 'JOB-0001'", days_ago(3))
    cands = mk.review_candidates(db_path)
    assert [c["customer_id"] for c in cands] == ["CUST-0001"]
    with pytest.raises(CRMError):
        mk.draft_review_request(db_path, "CUST-0001")           # no link yet
    with pytest.raises(CRMError):
        mk.set_review_link(db_path, "not a link")
    mk.set_review_link(db_path, "https://g.page/r/example/review")
    d = mk.draft_review_request(db_path, "CUST-0001", ref=cands[0]["ref"])
    assert d["can_send"] and "https://g.page/r/example/review" in d["body"]
    assert mk.review_candidates(db_path) == []                    # not asked twice
    mk.mark_review_request(db_path, d["review_request_id"], "sent")

    lead = crm_sales.add_lead(db_path, "Neighbor Ned", phone="6025559999")
    r = mk.add_referral(db_path, "CUST-0001", referred_lead_id=lead["lead_id"], note="Next door")
    assert "Neighbor Ned" in r["thank_you"]["body"] and r["thank_you"]["can_send"]
    assert crm_sales.get_lead(db_path, lead["lead_id"])["source"] == "referral"
    assert mk.list_referrals(db_path, "CUST-0001")[0]["referred"] == "Neighbor Ned"
    with pytest.raises(CRMError):
        mk.add_referral(db_path, "CUST-0001", referred_customer_id="CUST-0001")


def test_plan_from_template_calendar_today_and_results(db_path):
    run(db_path, "INSERT INTO jobs VALUES ('JOB-0003','CUST-0002',?,'Pressure washing','Completed',400)", days_ago(500))
    start = days_ago(1)
    plan = mk.create_plan(db_path, template="win_back", start=start, budget=200)
    assert plan["status"] == "draft" and plan["goal_metric"] == "jobs" and len(plan["steps"]) == 3
    camp_id = plan["steps"][0]["campaign_id"]
    assert camp_id and mk.get_campaign(db_path, camp_id)["plan_id"] == plan["plan_id"]
    assert mk.marketing_today(db_path)["steps_due"] == []          # not approved yet
    assert any(i["type"] == "step" for i in mk.calendar(db_path))
    mk.update_plan(db_path, plan["plan_id"], status="approved", actor="jamie")
    today = mk.marketing_today(db_path)
    assert [s["title"] for s in today["steps_due"]] == ["We'd love to help again"]
    assert [c["campaign_id"] for c in today["campaigns_due"]] == [camp_id]
    mk.build_drafts(db_path, camp_id)
    d = mk.list_drafts(db_path, camp_id, status="ready")[0]
    assert d["customer_id"] == "CUST-0002"
    mk.mark_draft(db_path, d["draft_id"], "sent")
    run(db_path, "INSERT INTO jobs VALUES ('JOB-0004','CUST-0002',?,'Pressure washing','Scheduled',450)",
        (datetime.date.today() + datetime.timedelta(days=10)).isoformat())
    step = mk.update_step(db_path, plan["steps"][0]["step_id"], status="done", cost=25)
    assert step["status"] == "done" and step["done_at"]
    res = mk.plan_results(db_path, plan["plan_id"])
    assert res["actual"] == 1 and res["spent"] == 25 and res["steps_done"] == 1
    assert res["campaigns"][0]["revenue"] == 450
    with pytest.raises(CRMError):
        mk.create_plan(db_path, template="nope")
    with pytest.raises(CRMError):
        mk.create_plan(db_path, "Backwards", start="2026-05-01", end="2026-04-01")
    facts = mk.plan_builder_facts(db_path)
    assert facts["top_services"] and "win_back" in facts["templates"]
    assert facts["winback_customers"] >= 0


def test_trial_plan_counts_won_deals(db_path):
    plan = mk.create_plan(db_path, template="trial_to_paid", start=days_ago(5))
    crm_sales.apply_setup(db_path, "software")
    deal = crm_sales.add_deal(db_path, "AI Prowler for Lee", customer_id="CUST-0002", value=99)
    crm_sales.update_deal(db_path, deal["deal_id"], stage="Won")
    assert mk.plan_results(db_path, plan["plan_id"])["actual"] == 1
    assert mk.source_results(db_path) == []
