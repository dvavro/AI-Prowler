import json

import crm_inbox
import crm_insights
import crm_marketing
import crm_messages
import crm_pwa_api
import crm_signup


def _call(action, params=None, role="manager"):
    return json.loads(crm_pwa_api.crm_app(action, params or {}, role=role))


def test_manager_changes_settings_from_the_app(db_path):
    out = _call("settings_save", {"business_name": "Sunny Windows", "review_link": "https://g.page/r/abc",
                                  "targets": {"Urgent": "2"}, "health": {"no_contact_days": "45"}})
    assert out["ok"], out
    assert crm_messages.get_business_name(db_path) == "Sunny Windows"
    assert crm_marketing.get_review_link(db_path) == "https://g.page/r/abc"
    assert crm_insights.get_settings(db_path)["no_contact_days"] == 45
    s = _call("settings", role="staff")["data"]
    assert s["review_link"] == "https://g.page/r/abc" and s["response_targets"]["Urgent"] == 2
    assert s["signup_on"] is False and s["business_name"] == "Sunny Windows"


def test_bad_values_are_refused(db_path):
    for p in ({"review_link": "g.page/x"}, {"targets": {"Urgent": "soon"}}, {"health": {"no_contact_days": "0"}},
              {"business_name": "  "}, {}):
        assert not _call("settings_save", p)["ok"], p


def test_rules_and_signup_switch(db_path):
    rule = crm_insights.list_rules(db_path)[0]
    assert _call("rule_set", {"rule_id": rule["rule_id"], "enabled": not rule["enabled"], "delay_days": "9"})["ok"]
    after = [r for r in crm_insights.list_rules(db_path) if r["rule_id"] == rule["rule_id"]][0]
    assert after["delay_days"] == 9 and bool(after["enabled"]) != bool(rule["enabled"])
    assert _call("signup_set", {"on": True})["data"]["on"] is True and crm_signup.is_on(db_path)
    assert _call("signup_set", {"on": False})["data"]["on"] is False


def test_staff_can_look_but_not_change(db_path):
    for action, p in (("settings_save", {"business_name": "X"}), ("rule_set", {"rule_id": 1, "enabled": False}),
                      ("signup_set", {"on": True})):
        assert not _call(action, p, role="staff")["ok"]


def test_connection_tiles_carry_setup_steps(db_path):
    tiles = {t["key"]: t for t in crm_inbox.connections(db_path)["tiles"]}
    for key in ("email", "sms", "whatsapp", "phone", "portal", "signup", "reviews"):
        assert tiles[key]["steps"], key
    assert tiles["reviews"]["fix"] == "review" and tiles["signup"]["fix"] == "signup" and tiles["email"]["fix"] == ""
    assert not any("password" in s.lower() and "type it here" in s.lower() for s in tiles["email"]["steps"])
