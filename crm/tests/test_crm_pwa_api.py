import json

import crm_mcp_tools
import crm_pwa_api as api


def call(action, user="jamie", **params):
    out = json.loads(api.crm_app(action, params, user=user))
    return out


def test_dashboard_and_today_shapes(db_path):
    r = call("request_create", customer_id="CUST-0002", title="Gate is broken", priority="Urgent")
    assert r["ok"], r
    call("followup", customer_id="CUST-0001", due="today", note="Call about quote")
    d = call("dashboard")
    assert d["ok"], d
    assert d["data"]["counts"]["open_requests"] == 1
    assert d["data"]["counts"]["today"] >= 2
    items = call("today")["data"]["items"]
    kinds = {i["type"] for i in items}
    assert kinds == {"followup", "request"}
    assert any(i["name"] == "Maria Torres" for i in items)


def test_customers_and_customer(db_path):
    rows = call("customers", search="torres")["data"]["customers"]
    assert [r["customer_id"] for r in rows] == ["CUST-0001"]
    assert call("log", customer_id="CUST-0001", channel="call", summary="Confirmed Friday",
                direction="out")["ok"]
    c = call("customer", customer_id="CUST-0001")["data"]
    assert c["profile"]["display_name"] == "Maria Torres"
    assert any("Confirmed Friday" in (e.get("title") or "") + (e.get("detail") or "") for e in c["events"])
    assert c["summary"]["open_balance"] == 50.0


def test_request_flow_and_draft_never_sends(db_path):
    rid = call("request_create", customer_id="CUST-0001", title="Streaks on windows")["data"]["request_id"]
    up = call("request_update", request_id=rid, status="Resolved", responded=True)
    assert up["ok"] and up["data"]["request"]["status"] == "Resolved"
    d = call("satisfaction", request_id=rid)["data"]["draft"]
    assert "1" in d["body"] and "5" in d["body"]
    d2 = call("draft", customer_id="CUST-0001", text="Hi {first_name}, see you Friday")["data"]["draft"]
    assert d2["body"].startswith("Hi Maria")
    assert set(d2) >= {"channel", "to", "body", "can_send"}


def test_followup_done_and_move(db_path):
    fid = call("followup", customer_id="CUST-0002", due="tomorrow")["data"]["followup_id"]
    assert call("followup_update", followup_id=fid, new_due="in 3 days")["ok"]
    assert call("followup_update", followup_id=fid, status="done")["ok"]
    assert not call("followup_update", followup_id=fid)["ok"]


def test_settings_and_profile(db_path):
    s = call("settings")["data"]
    assert "Urgent" in s["response_targets"] and s["rules"] and s["templates"]
    assert call("profile_update", customer_id="CUST-0001", status="At risk", add_tags="vip")["ok"]
    assert "vip" in call("customer", customer_id="CUST-0001")["data"]["profile"]["crm"]["tags"]


def test_errors_are_friendly(db_path):
    assert call("nope")["error"].startswith("Unknown CRM action")
    assert call("customer", customer_id="CUST-9999")["error"].startswith("Could not do that")
    assert call("customers", bogus=1)["ok"]          # extra fields are ignored
    assert json.loads(api.crm_app("customers", '{"search": "lee"}'))["data"]["customers"]


def test_role_guard_blocks_field_crew(db_path):
    guarded = crm_mcp_tools._role_guard(api.crm_app, lambda ctx: ctx, None)
    assert guarded("dashboard", ctx={"role": "field_crew"}) == crm_mcp_tools.NO_ACCESS
    assert json.loads(guarded("dashboard", ctx={"role": "staff"}))["ok"]
    assert json.loads(guarded("dashboard", ctx=None))["ok"]   # personal mode
