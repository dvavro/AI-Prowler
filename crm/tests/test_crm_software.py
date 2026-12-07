import datetime
import json
import sqlite3

import pytest

import crm_pwa_api as api
import crm_sales
import crm_seasonal
import crm_software as sw
from crm_db import CRMError

TODAY = datetime.date.today()


def run(db_path, sql, *args):
    conn = sqlite3.connect(db_path)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def software_deal(db_path, title="Desert Bloom Cafe - AI Prowler"):
    crm_sales.apply_setup(db_path, "software")
    lead = crm_sales.add_lead(db_path, "Sam Patel", company="Desert Bloom Cafe", phone="623-555-0404")
    return crm_sales.add_deal(db_path, title, lead_id=lead["lead_id"], value=99)["deal_id"]


def test_dates_make_follow_ups(db_path):
    did = software_deal(db_path)
    acc = sw.save_account(db_path, did, actor="jamie", demo_date=day(-3), trial_start=day(-1), plan="Pro")
    assert acc["trial_end"] == day(-1 + sw.TRIAL_DAYS) and acc["plan"] == "Pro"
    kinds = {t["kind"]: t for t in acc["follow_ups"]}
    assert kinds["after_demo"]["due_date"] == day(-1)
    assert kinds["trial_ending"]["due_date"] == day(-1 + sw.TRIAL_DAYS - 3)
    due = sw.follow_ups_due(db_path)
    assert [t["kind"] for t in due] == ["after_demo"] and due[0]["deal_title"].startswith("Desert Bloom")
    sw.finish_follow_up(db_path, due[0]["task_id"], actor="jamie")
    assert sw.follow_ups_due(db_path) == []
    assert sw.follow_ups_due(db_path, days_ahead=30)[0]["kind"] == "trial_ending"
    # Moving the trial end moves its reminder; clearing a date skips its reminder (never deleted).
    acc = sw.save_account(db_path, did, trial_end=day(5))
    assert {t["kind"]: t["due_date"] for t in acc["follow_ups"]}["trial_ending"] == day(2)
    acc = sw.save_account(db_path, did, trial_end="", trial_start="")
    assert {t["kind"]: t["status"] for t in acc["follow_ups"]}["trial_ending"] == "skipped"
    with pytest.raises(CRMError):
        sw.save_account(db_path, did, trial_start=day(5), trial_end=day(1))
    with pytest.raises(CRMError):
        sw.save_account(db_path, did, colour="blue")


def test_winning_starts_onboarding_and_renewal(db_path):
    did = software_deal(db_path)
    d = crm_sales.update_deal(db_path, did, actor="jamie", stage="Won")
    assert d["status"] == "won"
    acc = sw.get_account(db_path, did)
    assert [i["title"] for i in acc["onboarding"]] == list(sw.ONBOARDING_ITEMS)
    assert acc["live_date"] == TODAY.isoformat() and acc["renewal_date"] == day(365)
    assert {t["kind"] for t in acc["follow_ups"]} == {"after_live", "renewal"}
    assert sw.onboarding_open(db_path)[0]["total"] == 5
    for i in acc["onboarding"]:
        sw.mark_onboarding_item(db_path, i["item_id"], "done", actor="jamie")
    assert sw.onboarding_open(db_path) == []
    items = sw.add_onboarding_item(db_path, did, "Set up text messages")
    assert items[-1]["status"] == "open"
    with pytest.raises(CRMError):
        sw.add_onboarding_item(db_path, did, "Set up text messages")


def test_home_services_win_has_no_onboarding(db_path):
    crm_sales.apply_setup(db_path, "home_services")
    did = crm_sales.add_deal(db_path, "Windows", customer_id="CUST-0001", value=200)["deal_id"]
    crm_sales.update_deal(db_path, did, stage="Won")
    assert sw.get_account(db_path, did)["onboarding"] == []


def test_phone_actions_for_software(db_path):
    did = software_deal(db_path)
    r = call("account_save", deal_id=did, demo_date=day(-2))
    assert r["ok"] and "1 reminder set" in r["data"]["message"], r
    home = call("sales_home")["data"]
    assert home["software"] and home["todo"][0]["why"].startswith("Check in after the demo")
    task = home["todo"][0]["task_id"]
    assert call("deal", deal_id=did)["data"]["deal"]["account"]["demo_date"] == day(-2)
    assert call("follow_up_done", deal_id=did, task_id=task)["ok"]
    assert not any(t.get("task_id") for t in call("sales_home")["data"]["todo"])
    call("deal_update", deal_id=did, stage="Won")
    items = call("deal", deal_id=did)["data"]["deal"]["account"]["onboarding"]
    r = call("onboarding_mark", item_id=items[0]["item_id"], role="staff")
    assert r["ok"] and "4 steps left" in r["data"]["message"]


def test_seasonal_reminder(db_path):
    run(db_path, "INSERT INTO jobs VALUES ('JOB-0103','CUST-0002',?,'Pressure washing','Completed',400)", day(-300))
    with pytest.raises(CRMError):
        crm_seasonal.save_seasonal(db_path, service_type="", month=3)
    with pytest.raises(CRMError):
        crm_seasonal.save_seasonal(db_path, service_type="pressure washing", month="Febuary")
    r = crm_seasonal.save_seasonal(db_path, service_type="Pressure washing", month=TODAY.month, day=1, actor="jamie")
    assert r["ready"] and r["name"].endswith("Pressure washing") and r["when"].startswith("Every ")
    assert [p["customer_id"] for p in crm_seasonal.who_gets_it(db_path, r["season_id"])] == ["CUST-0002"]
    assert [s["season_id"] for s in crm_seasonal.seasonal_due(db_path)] == [r["season_id"]]
    camp = crm_seasonal.make_seasonal(db_path, r["season_id"], actor="jamie")
    assert "pressure washing" in camp["body"] and "{service_type}" not in camp["body"]
    assert camp["status"] == "draft" and camp["send_on"] == TODAY.isoformat()
    assert crm_seasonal.seasonal_due(db_path) == []
    with pytest.raises(CRMError):
        crm_seasonal.make_seasonal(db_path, r["season_id"])
    nxt = crm_seasonal.get_seasonal(db_path, r["season_id"])["next_date"]
    assert nxt.startswith(str(TODAY.year + 1))
    # Next year it's ready again, and the same customer list is reused.
    later = datetime.date(TODAY.year + 1, TODAY.month, 2)
    assert [s["season_id"] for s in crm_seasonal.seasonal_due(db_path, today=later)] == [r["season_id"]]
    crm_seasonal.save_seasonal(db_path, season_id=r["season_id"], active=False)
    assert crm_seasonal.list_seasonal(db_path) == []
    assert len(crm_seasonal.list_seasonal(db_path, include_inactive=True)) == 1


def test_seasonal_on_phone_and_staff_limits(db_path):
    r = call("seasonal_save", service_type="Window cleaning", month="March", day="15", role="staff")
    assert not r["ok"]
    r = call("seasonal_save", service_type="Window cleaning", month="March", day="15")
    assert r["ok"] and "Every March 15" in r["data"]["message"], r
    assert call("marketing_home")["data"]["seasonal"][0]["service_type"] == "Window cleaning"
    assert call("seasonal_who", season_id=r["data"]["season"]["season_id"])["ok"]


def test_products_on_phone(db_path):
    assert not call("product_save", name="AI Prowler Pro", price="99", billing="monthly", role="staff")["ok"]
    r = call("product_save", name="AI Prowler Pro", price="$1,099", billing="yearly")
    assert r["ok"] and "$1,099.00 yearly" in r["data"]["message"], r
    pid = r["data"]["product"]["product_id"]
    assert call("product_save", product_id=pid, price="", billing="monthly")["data"]["product"]["price"] == 1099
    assert call("products")["data"]["products"][0]["billing"] == "monthly"
    assert "turned off" in call("product_save", product_id=pid, active="0")["data"]["message"]
    assert call("sales_home")["data"]["products"] == []
