import datetime
import json
import sqlite3

import crm_mcp_tools
import crm_pwa_api as api
import crm_sales_tools


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def test_sales_screens_flow(db_path, monkeypatch):
    home = call("sales_home")
    assert home["ok"], home
    assert home["data"]["setup"] in ("", "home_services")
    assert home["data"]["stages"][0]["name"] == "New lead"
    r = call("lead_create", name="Sam Patel", phone="623-555-0404", source="event", referrer_id="CUST-0001")
    assert r["ok"] and "Thank-you for Maria Torres" in r["data"]["message"]
    lid = r["data"]["lead_id"]
    assert call("sales_home")["data"]["counts"]["new_leads"] == 1
    assert call("lead_update", lead_id=lid, log_channel="call", log_note="Wants a quote")["ok"]
    d = call("deal_create", title="Cafe windows", lead_id=lid, value="240", next_step="Send quote",
             next_step_at="tomorrow")
    assert d["ok"], d
    did = d["data"]["deal_id"]
    assert call("deal", deal_id=did)["data"]["deal"]["value"] == 240
    assert "Now in Quote sent" in call("deal_update", deal_id=did, stage="Quote sent")["data"]["message"]

    def fake_create(fields):
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT INTO customers (customer_id, first_name, last_name, phone, status) "
                     "VALUES ('CUST-0009', ?, ?, ?, 'Active')", (fields["First Name"], fields["Last Name"], fields["Phone"]))
        conn.commit()
        conn.close()
        return "Added CUST-0009"

    monkeypatch.setattr(crm_sales_tools, "CREATE_CUSTOMER", fake_create)
    assert call("lead_convert", lead_id=lid)["data"]["customer_id"] == "CUST-0009"
    assert "Nice work" in call("deal_update", deal_id=did, stage="Won")["data"]["message"]
    assert call("sales_home")["data"]["counts"]["won_month"] == 240
    assert call("leads", status="converted")["data"]["leads"][0]["name"] == "Sam Patel"


def test_marketing_screens_flow(db_path):
    home = call("marketing_home")
    assert home["ok"], home
    assert home["data"]["everyone"] == 2 and "win_back" in home["data"]["plan_templates"]
    r = call("campaign_create", name="Holiday thanks", preset="everyone", template="thank_you", make_drafts=True)
    assert r["ok"] and "ready to send" in r["data"]["message"] and "Nothing has been sent" in r["data"]["message"]
    c = call("campaign", campaign_id=r["data"]["campaign_id"])["data"]
    assert c["campaign"]["total"] == 2 and all("STOP" in d["body"] for d in c["drafts"])
    first = c["drafts"][0]
    assert call("draft_mark", draft_id=first["draft_id"], status="sent")["data"]["message"] == "Marked sent."
    assert call("marketing_home")["data"]["campaigns"][0]["sent"] == 1
    # Reviews and referrals
    assert not call("review_draft", customer_id="CUST-0001")["ok"]          # no link yet
    assert call("review_link", link="https://g.page/r/x/review")["ok"]
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE jobs SET service_date = ? WHERE job_id = 'JOB-0001'",
                 ((datetime.date.today() - datetime.timedelta(days=1)).isoformat(),))
    conn.commit()
    conn.close()
    assert call("marketing_home")["data"]["reviews"][0]["customer_id"] == "CUST-0001"
    rv = call("review_draft", customer_id="CUST-0001")["data"]["draft"]
    assert rv["can_send"] and call("review_mark", review_request_id=rv["review_request_id"])["ok"]
    ref = call("referral_add", referrer_id="CUST-0001", referred_customer_id="CUST-0002")
    assert "Maria Torres sent you Mike Lee" in ref["data"]["message"]
    # Plans
    p = call("plan_create", template="ask_for_reviews", budget="50")
    assert p["ok"], p
    pid = p["data"]["plan_id"]
    assert call("plan", plan_id=pid)["data"]["plan"]["status"] == "draft"
    assert "approved" in call("plan_update", plan_id=pid, status="approved")["data"]["message"]
    step = call("plan", plan_id=pid)["data"]["steps"][0]
    assert call("step_update", step_id=step["step_id"], status="done", cost="20")["ok"]
    assert call("plan", plan_id=pid)["data"]["plan"]["spent"] == 20
    assert call("campaign_archive", campaign_id=r["data"]["campaign_id"])["ok"]


def test_staff_limits_on_phone(db_path):
    out = call("campaign_create", role="staff", name="X", preset="everyone", text="Hi")
    assert not out["ok"] and out["error"] == crm_mcp_tools.MANAGERS_ONLY_MSG
    assert call("marketing_home", role="staff")["ok"]
    assert call("lead_create", role="staff", name="Kim", email="kim@example.com")["ok"]
    assert not call("plan_create", role="staff", template="win_back")["ok"]


def test_role_comes_from_login_not_phone(db_path):
    staff = crm_mcp_tools._role_guard(api.crm_app, lambda ctx: {"role": "staff"}, None)
    out = json.loads(staff("plan_create", {"template": "win_back"}, user="x", role="owner"))
    assert not out["ok"] and "Only owner and manager" in out["error"]
    owner = crm_mcp_tools._role_guard(api.crm_app, lambda ctx: {"role": "owner"}, None)
    assert json.loads(owner("plan_create", {"template": "win_back"}, user="x"))["ok"]
