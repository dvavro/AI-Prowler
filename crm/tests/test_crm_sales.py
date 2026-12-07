import datetime
import sqlite3

import pytest

import crm_db
import crm_sales as sales
from crm_db import CRMError

UTC = datetime.timezone.utc


def run(db_path, sql, *args):
    conn = sqlite3.connect(db_path)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def test_setup_seeds_once_and_software_stages(db_path):
    out = sales.apply_setup(db_path, "software")
    names = [s["name"] for s in out["stages"]]
    assert names == ["New lead", "Demo booked", "Trial", "Proposal", "Won", "Lost"]
    assert sales.get_setup(db_path) == "software"
    sales.apply_setup(db_path, "home_services")          # never overwrites existing stages
    assert [s["name"] for s in sales.list_stages(db_path)] == names
    with pytest.raises(CRMError):
        sales.apply_setup(db_path, "nope")


def test_lead_flow_and_convert(db_path):
    lead = sales.add_lead(db_path, "Sam Patel", company="Desert Bloom Cafe", phone="(623) 555-0404",
                          source="Event", interest="Window cleaning", extra={"team_size": 4}, actor="jamie")
    assert lead["source"] == "event" and lead["extra"] == {"team_size": 4}
    assert [l["lead_id"] for l in sales.list_leads(db_path, search="5550404")] == [lead["lead_id"]]
    assert sales.list_leads(db_path, search="bloom")[0]["name"] == "Sam Patel"
    with pytest.raises(CRMError):
        sales.add_lead(db_path, "No Contact")
    sales.log_lead_contact(db_path, lead["lead_id"], "call", "Wants a quote for 12 windows")
    assert sales.get_lead(db_path, lead["lead_id"])["last_contact_at"]
    deal = sales.add_deal(db_path, "Cafe windows", lead_id=lead["lead_id"], value=240)

    made = {}

    def fake_create(fields):
        made.update(fields)
        run(db_path, "INSERT INTO customers (customer_id, first_name, last_name, company_name, phone, status) "
                     "VALUES ('CUST-0009', ?, ?, ?, ?, 'Active')", fields["First Name"], fields["Last Name"],
            fields["Company Name"], fields["Phone"])
        return "✅ Added customer CUST-0009"

    out = sales.convert_lead(db_path, lead["lead_id"], create_customer=fake_create, actor="jamie")
    assert out["customer_id"] == "CUST-0009" and made["Company Name"] == "Desert Bloom Cafe"
    assert sales.get_deal(db_path, deal["deal_id"])["customer_id"] == "CUST-0009"
    assert "source:event" in crm_db.get_profile(db_path, "CUST-0009")["crm"]["tags"]
    with pytest.raises(CRMError):
        sales.convert_lead(db_path, lead["lead_id"], create_customer=fake_create)


def test_convert_needs_creator_or_id(db_path):
    lead = sales.add_lead(db_path, "Kim", email="kim@example.com")
    with pytest.raises(CRMError):
        sales.convert_lead(db_path, lead["lead_id"])
    with pytest.raises(CRMError):
        sales.convert_lead(db_path, lead["lead_id"], create_customer=lambda f: "Error: no sheet")
    assert sales.convert_lead(db_path, lead["lead_id"], customer_id="CUST-0002")["customer_id"] == "CUST-0002"


def test_deal_stages_win_lose_and_events(db_path):
    d = sales.add_deal(db_path, "Pressure washing", customer_id="CUST-0001", value="300", stage="contacted",
                       expected_close="2026-12-20", next_step="Send photos", next_step_at="tomorrow")
    assert d["stage"] == "Contacted" and d["status"] == "open" and d["value"] == 300
    d = sales.update_deal(db_path, d["deal_id"], stage="Quote sent", value=350)
    assert d["stage"] == "Quote sent" and d["value"] == 350
    d = sales.update_deal(db_path, d["deal_id"], stage="Lost", lost_reason="Too expensive")
    assert d["status"] == "lost" and d["lost_reason"] == "Too expensive" and d["lost_at"]
    kinds = [e["kind"] for e in d["events"]]
    assert "lost" in kinds and "created" in kinds
    with pytest.raises(CRMError):
        sales.update_deal(db_path, d["deal_id"], stage="Nope")
    with pytest.raises(CRMError):
        sales.update_deal(db_path, d["deal_id"], status="won")
    with pytest.raises(CRMError):
        sales.add_deal(db_path, "Both", customer_id="CUST-0001", lead_id=1)


def test_products_price_fills_value(db_path):
    p = sales.save_product(db_path, "Server plan", 99, "monthly")
    d = sales.add_deal(db_path, "Server for Lee", customer_id="CUST-0002", product_id=p["product_id"])
    assert d["value"] == 99 and d["product"] == "Server plan"
    sales.save_product(db_path, "", "", "monthly", product_id=p["product_id"], active=False)
    assert sales.list_products(db_path) == []
    with pytest.raises(CRMError):
        sales.save_product(db_path, "X", 1, "weekly")


def test_stage_editing_protects_open_deals(db_path):
    sales.apply_setup(db_path, "home_services")
    st = sales.save_stage(db_path, "Follow-up call", probability=35)
    d = sales.add_deal(db_path, "Gutters", customer_id="CUST-0001", stage=st["stage_id"])
    with pytest.raises(CRMError):
        sales.save_stage(db_path, "", stage_id=st["stage_id"], active=False)
    sales.update_deal(db_path, d["deal_id"], stage="Site visit")
    assert sales.save_stage(db_path, "", stage_id=st["stage_id"], active=False)["is_active"] == 0


def test_quote_sync_wins_and_loses(db_path):
    run(db_path, "INSERT INTO quotes VALUES ('QTE-0002','CUST-0002','2026-11-20','Windows',200,'Approved')")
    run(db_path, "UPDATE quotes SET status = 'Declined' WHERE quote_id = 'QTE-0001'")
    a = sales.add_deal(db_path, "Lee windows", customer_id="CUST-0002", quote_id="QTE-0002", value=200)
    b = sales.add_deal(db_path, "Torres washing", customer_id="CUST-0001", quote_id="QTE-0001", value=300)
    assert sales.sync_quotes(db_path) == 2
    assert sales.get_deal(db_path, a["deal_id"])["status"] == "won"
    lost = sales.get_deal(db_path, b["deal_id"])
    assert lost["status"] == "lost" and lost["lost_reason"] == "Quote declined"
    assert sales.sync_quotes(db_path) == 0


def test_today_pipeline_and_reports(db_path):
    now = datetime.datetime.now(UTC)
    old = (now - datetime.timedelta(days=10)).isoformat()
    sales.add_lead(db_path, "New Person", phone="4805550000", source="website")
    quiet = sales.add_lead(db_path, "Quiet Person", phone="4805550001", source="referral")
    run(db_path, "UPDATE crm_leads SET last_contact_at = ? WHERE lead_id = ?", old, quiet["lead_id"])
    due = sales.add_deal(db_path, "Due step", customer_id="CUST-0001", value=100, next_step="Call",
                         next_step_at=(now - datetime.timedelta(hours=1)).isoformat())
    stale = sales.add_deal(db_path, "Gone quiet", customer_id="CUST-0002", value=500, expected_close="2026-12-31")
    run(db_path, "UPDATE crm_deals SET last_activity_at = ?, created_at = ? WHERE deal_id = ?", old, old, stale["deal_id"])
    t = sales.sales_today(db_path)
    assert [d["deal_id"] for d in t["next_steps_due"]] == [due["deal_id"]]
    assert [d["deal_id"] for d in t["deals_quiet"]] == [stale["deal_id"]]
    assert [l["name"] for l in t["leads_new"]] == ["New Person"]
    assert [l["name"] for l in t["leads_quiet"]] == ["Quiet Person"]
    p = sales.pipeline(db_path)
    assert p[0]["name"] == "New lead" and p[0]["total"] == 600 and p[0]["weighted"] == 60
    assert sales.sales_report(db_path, "pipeline")["rows"][0][1] == 2
    assert sales.sales_report(db_path, "forecast")["rows"]
    sales.update_deal(db_path, due["deal_id"], stage="Won")
    r = sales.sales_report(db_path, "win_rate")
    assert r["rows"][0][:2] == ["Won", 1] and "100%" in r["note"]
    assert sales.sales_report(db_path, "sources")["rows"]
    with pytest.raises(CRMError):
        sales.sales_report(db_path, "nope")
