import sqlite3

import crm_mcp_tools
import crm_sales_tools as st


def tool(name):
    return {fn.__name__: fn for fn in st.TOOLS}[name]


def test_sales_tools_are_registered_with_the_crm():
    names = [fn.__name__ for fn in crm_mcp_tools.TOOLS]
    for fn in st.TOOLS:
        assert fn.__name__ in names
    assert len(names) == len(set(names))


def test_lead_to_customer_through_tools(db_path, monkeypatch):
    out = tool("crm_add_lead")("Sam Patel", phone="623-555-0404", company="Desert Bloom Cafe", source="event")
    assert "Added lead #1" in out
    assert "Could not do that" in tool("crm_add_lead")("Nobody")
    assert "Sam Patel" in tool("crm_leads")(search="bloom")
    assert "Contact logged" in tool("crm_update_lead")(1, log_channel="call", log_note="Wants 12 windows")
    assert "Opened deal #1" in tool("crm_add_deal")("Cafe windows", lead_id=1, value=240, next_step="Send quote",
                                                      next_step_at="tomorrow")
    monkeypatch.setattr(st, "CREATE_CUSTOMER", None)
    assert "Could not do that" in tool("crm_update_lead")(1, make_customer=True)

    def fake_create(fields):
        conn = sqlite3.connect(db_path)
        conn.execute("INSERT INTO customers (customer_id, first_name, last_name, company_name, phone, status) "
                     "VALUES ('CUST-0009', ?, ?, ?, ?, 'Active')",
                     (fields["First Name"], fields["Last Name"], fields["Company Name"], fields["Phone"]))
        conn.commit()
        conn.close()
        return "Added CUST-0009"

    monkeypatch.setattr(st, "CREATE_CUSTOMER", fake_create)
    assert "now customer CUST-0009" in tool("crm_update_lead")(1, make_customer=True)
    detail = tool("crm_leads")(lead_id=1)
    assert "CUST-0009" in detail and "Wants 12 windows" in detail


def test_deals_pipeline_and_reports(db_path):
    tool("crm_sales_settings")(setup="software")
    out = tool("crm_sales_settings")(product_name="Server plan", product_price=99, product_billing="monthly")
    assert "Server plan $99.00 monthly" in out
    tool("crm_add_deal")("AI Prowler for Lee", customer_id="CUST-0002", product_id=1, stage="Demo booked")
    pipe = tool("crm_deals")()
    assert "Demo booked (1, $99.00" in pipe
    assert "now Trial" in tool("crm_update_deal")(1, stage="Trial", log_note="Started trial", log_channel="call")
    assert "Started trial" in tool("crm_deals")(deal_id=1)
    assert "(lost)" in tool("crm_update_deal")(1, stage="Lost", lost_reason="Went with a spreadsheet")
    assert "1 deal(s)" in tool("crm_deals")(status="lost")
    assert "Lost | 1 |" in tool("crm_sales_report")("win_rate")
    assert "Could not do that" in tool("crm_sales_report")("nope")
    # A stage's kind and chance stay when only its name changes.
    out = tool("crm_sales_settings")(stage_id=5, stage_name="Closed won")
    assert "#5 Closed won (won, 100%)" in out


def test_sales_today_moves_quote_deals(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE quotes SET status = 'Approved' WHERE quote_id = 'QTE-0001'")
    conn.commit()
    conn.close()
    tool("crm_add_deal")("Torres washing", customer_id="CUST-0001", quote_id="QTE-0001", value=300)
    tool("crm_add_lead")("New Person", phone="4805550000")
    out = tool("crm_sales_today")()
    assert "1 deal(s) moved" in out and "New Person" in out
