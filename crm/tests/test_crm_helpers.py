import datetime
import json

import crm_db
import crm_helpers as hp
import crm_pwa_api
import crm_sales


def _ago(minutes):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat()


def test_morning_all_clear_then_lines(db_path):
    m = hp.morning(db_path)
    assert m["all_clear"] and "All caught up" in m["text"]
    crm_db.add_interaction(db_path, "CUST-0001", "sms", "Can you come Friday?", direction="in", occurred_at=_ago(5))
    crm_sales.add_lead(db_path, name="New Person", phone="555-0199")
    m = hp.morning(db_path)
    gos = {l["go"]: l["text"] for l in m["lines"]}
    assert "waiting for a reply" in gos["messages"] and "not contacted" in gos["sales"]
    assert not m["all_clear"] and m["text"].startswith("Your CRM for")


def test_import_leads_flexible_columns_and_no_doubles(db_path):
    crm_sales.add_lead(db_path, name="Already Here", email="here@example.com")
    csv_text = ("First Name,Last Name,E-mail,Cell,Business,How did you hear,Notes\n"
                "Ana,Ruiz,ana@example.com,,Ruiz Bakery,Trade show,Wants a quote\n"
                "Al,Here,HERE@example.com,,,,\n"
                "No,Contact,,,,,\n"
                ",,,602-555-0123,,,\n")
    out = hp.import_leads(db_path, text=csv_text, source="spring list")
    assert out["added"] == 2 and out["already"] == 1 and len(out["problems"]) == 1
    leads = {l["email"] or l["phone"]: l for l in crm_sales.list_leads(db_path, status="")}
    assert leads["ana@example.com"]["name"] == "Ana Ruiz" and leads["ana@example.com"]["source"].lower() == "trade show"
    assert leads["602-555-0123"]["source"] == "spring list"


def test_import_needs_email_or_phone_column(db_path):
    try:
        hp.import_leads(db_path, text="Name,City\nBob,Mesa\n")
    except crm_db.CRMError as e:
        assert "Email or a Phone" in str(e)
    else:
        raise AssertionError("should refuse")


def test_demo_on_and_off_archives_never_deletes(db_path):
    crm_sales.add_lead(db_path, name="Real Lead", email="real@example.com")
    on = hp.demo_on(db_path)
    assert on["on"] and on["leads"] == 5 and on["deals"] == 4
    assert hp.demo_on(db_path)["message"].startswith("Sample data is already")
    open_names = [l["name"] for l in crm_sales.list_leads(db_path, status="open")]
    assert sum(n.endswith("(sample)") for n in open_names) == 5
    assert hp.income(db_path)["won_this_month_count"] == 1
    off = hp.demo_off(db_path)
    assert not off["on"]
    assert [l["name"] for l in crm_sales.list_leads(db_path, status="open")] == ["Real Lead"]
    assert len(crm_sales.list_leads(db_path, status="archived")) >= 4      # kept, just put away
    assert crm_sales.list_deals(db_path, status="open") == []


def test_income_monthly_yearly_and_renewals(db_path):
    crm_sales.apply_setup(db_path, "software")
    mon = crm_sales.save_product(db_path, "Pro monthly", price=50, billing="monthly")
    yr = crm_sales.save_product(db_path, "Pro yearly", price=1200, billing="yearly")
    won = [s for s in crm_sales.list_stages(db_path) if s["kind"] == "won"][0]["stage_id"]
    a = crm_sales.add_lead(db_path, name="A Co", email="a@example.com")
    b = crm_sales.add_lead(db_path, name="B Co", email="b@example.com")
    d1 = crm_sales.add_deal(db_path, "A monthly", lead_id=a["lead_id"], product_id=mon["product_id"])
    d2 = crm_sales.add_deal(db_path, "B yearly", lead_id=b["lead_id"], product_id=yr["product_id"])
    for d in (d1, d2):
        crm_sales.update_deal(db_path, d["deal_id"], stage=won)
    import crm_software
    soon = (datetime.date.today() + datetime.timedelta(days=20)).isoformat()
    crm_software.save_account(db_path, d2["deal_id"], renewal_date=soon, plan="Pro yearly")
    inc = hp.income(db_path)
    assert inc["monthly"] == 150 and inc["paying"] == 2 and inc["yearly"] == 1800
    assert [r["renewal_date"] for r in inc["renewals"]] == [soon] and inc["renewals"][0]["who"] == "B Co"


def test_phone_actions_and_staff_limits(db_path):
    ok = json.loads(crm_pwa_api.crm_app("morning", {}, role="staff"))
    assert ok["ok"] and "lines" in ok["data"]
    assert json.loads(crm_pwa_api.crm_app("demo", {}, role="staff"))["data"]["on"] is False
    for action, params in (("demo_set", {"on": True}), ("lead_import", {"text": "Email\nx@example.com\n"})):
        out = json.loads(crm_pwa_api.crm_app(action, params, role="staff"))
        assert not out["ok"]
    out = json.loads(crm_pwa_api.crm_app("lead_import", {"text": "Email\nx@example.com\n"}, role="manager"))
    assert out["ok"] and out["data"]["added"] == 1
    assert json.loads(crm_pwa_api.crm_app("income", {}))["ok"]
