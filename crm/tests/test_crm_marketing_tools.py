import datetime
import sqlite3

import crm_marketing_tools as mt
import crm_mcp_tools


def tool(name):
    return {fn.__name__: fn for fn in mt.TOOLS}[name]


def test_marketing_tools_registered_once():
    names = [fn.__name__ for fn in crm_mcp_tools.TOOLS]
    assert len(names) == len(set(names)) == 45
    for fn in mt.TOOLS:
        assert fn.__name__ in names


def test_staff_cannot_start_campaigns_but_can_review(db_path):
    staff = crm_mcp_tools._role_guard(tool("crm_campaign"), lambda ctx: {"role": "staff"}, None)
    assert staff() == crm_mcp_tools.MANAGERS_ONLY_MSG
    manager = crm_mcp_tools._role_guard(tool("crm_campaign"), lambda ctx: {"role": "manager"}, None)
    assert "No campaigns yet" in manager()
    reviews = crm_mcp_tools._role_guard(tool("crm_review_requests"), lambda ctx: {"role": "staff"}, None)
    assert "review" in reviews().lower()
    crew = crm_mcp_tools._role_guard(tool("crm_review_requests"), lambda ctx: {"role": "field"}, None)
    assert crew() == crm_mcp_tools.NO_ACCESS


def test_campaign_flow_through_tools(db_path):
    out = tool("crm_marketing_lists")(city="Phoenix")
    assert "1 customers match" in out and "Maria Torres" in out
    saved = tool("crm_marketing_lists")(name="Phoenix", city="Phoenix", save=True)
    assert "Saved list #1" in saved
    assert "Bad" not in tool("crm_marketing_lists")()
    out = tool("crm_campaign")(name="Fall check", list_id=1, template="check_in", make_drafts=True)
    assert "Made 1 draft(s)" in out and "Nothing was sent" in out
    drafts = tool("crm_campaign_drafts")(1)
    assert "Draft #1 to Maria Torres" in drafts and "STOP" in drafts
    assert "marked sent" in tool("crm_campaign_drafts")(1, draft_id=1, mark="sent")
    assert "Could not do that" in tool("crm_campaign")(campaign_id=1, text="changed")
    res = tool("crm_marketing_results")("campaigns")
    assert "Fall check | done | 1 | 1" in res


def test_plans_reviews_referrals_today(db_path):
    out = tool("crm_marketing_plan")(template="ask_for_reviews")
    assert "Created." in out and "draft" in out
    assert "approved" in tool("crm_marketing_plan")(plan_id=1, status="approved")
    assert "Step #4" in tool("crm_plan_step")(plan_id=1, due="tomorrow", title="Print cards", kind="flyer", cost=40)
    assert "done" in tool("crm_plan_step")(step_id=4, status="done")
    today = tool("crm_marketing_today")(calendar_days=40)
    assert "Review requests for recent jobs" in today and "Calendar" in today
    assert "Spent $40.00" in tool("crm_marketing_results")("plan", plan_id=1)
    assert "Add your review link" in tool("crm_review_requests")()
    assert "saved" in tool("crm_review_requests")(review_link="https://g.page/r/x/review")
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE jobs SET service_date = ? WHERE job_id = 'JOB-0001'",
                 ((datetime.date.today() - datetime.timedelta(days=2)).isoformat(),))
    conn.commit()
    conn.close()
    assert "CUST-0001 Maria Torres" in tool("crm_review_requests")()
    assert "Review request #1" in tool("crm_review_requests")(customer_id="CUST-0001")
    out = tool("crm_referral")(referrer_id="CUST-0001", referred_customer_id="CUST-0002")
    assert "Maria Torres referred Mike Lee" in out and "Thank-you draft" in out
    assert "slowest_months" in tool("crm_marketing_results")("facts")
