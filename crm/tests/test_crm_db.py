import pytest

import crm_db


def test_profile_defaults_without_crm_row(db_path):
    p = crm_db.get_profile(db_path, "CUST-0001")
    assert p["display_name"] == "Maria Torres"
    assert p["crm"]["crm_status"] == "Active"
    assert p["contacts"] == []


def test_inactive_customer_defaults_inactive(db_path):
    assert crm_db.get_profile(db_path, "CUST-0003")["crm"]["crm_status"] == "Inactive"


def test_update_profile_and_tags(db_path):
    crm_db.update_profile(db_path, "CUST-0001", crm_status="At risk", tags="VIP, Residential ,vip",
                          preferred_contact="sms", actor="jamie")
    p = crm_db.get_profile(db_path, "CUST-0001")
    assert p["crm"]["crm_status"] == "At risk"
    assert p["crm"]["tags"] == ["vip", "residential"]
    assert p["crm"]["last_edited_by"] == "jamie"
    assert crm_db.add_tags(db_path, "CUST-0001", ["slow payer"]) == ["vip", "residential", "slow payer"]


def test_update_profile_rejects_bad_input(db_path):
    with pytest.raises(crm_db.CRMError):
        crm_db.update_profile(db_path, "CUST-0001", crm_status="Happy")
    with pytest.raises(crm_db.CRMError):
        crm_db.update_profile(db_path, "CUST-0001", phone="123")
    with pytest.raises(crm_db.CRMError):
        crm_db.update_profile(db_path, "CUST-9999", notes="x")


def test_never_writes_customers_table(db_path):
    import sqlite3
    conn = sqlite3.connect(db_path)
    before = conn.execute("SELECT * FROM customers ORDER BY customer_id").fetchall()
    conn.close()
    crm_db.update_profile(db_path, "CUST-0001", notes="Gate code 1234")
    crm_db.add_contact(db_path, "CUST-0001", "Tenant Bob")
    crm_db.add_interaction(db_path, "CUST-0001", "call", "Called about gate")
    conn = sqlite3.connect(db_path)
    after = conn.execute("SELECT * FROM customers ORDER BY customer_id").fetchall()
    conn.close()
    assert before == after


def test_list_customers_search_and_filters(db_path):
    names = [c["customer_id"] for c in crm_db.list_customers(db_path)]
    assert names and "CUST-0003" not in names
    assert [c["customer_id"] for c in crm_db.list_customers(db_path, search="maria torres")] == ["CUST-0001"]
    assert [c["customer_id"] for c in crm_db.list_customers(db_path, search="Lee Property")] == ["CUST-0002"]
    assert "CUST-0003" in [c["customer_id"] for c in crm_db.list_customers(db_path, include_inactive=True)]
    crm_db.update_profile(db_path, "CUST-0002", tags="vip")
    assert [c["customer_id"] for c in crm_db.list_customers(db_path, tag="VIP")] == ["CUST-0002"]


def test_list_orders_by_last_contact(db_path):
    crm_db.add_interaction(db_path, "CUST-0002", "sms", "Asked about price", direction="in",
                           occurred_at="2026-12-01T10:00:00+00:00")
    crm_db.add_interaction(db_path, "CUST-0001", "call", "Booked", direction="out",
                           occurred_at="2026-11-01T10:00:00+00:00")
    assert [c["customer_id"] for c in crm_db.list_customers(db_path)][:2] == ["CUST-0002", "CUST-0001"]


def test_contacts_primary_and_retire(db_path):
    a = crm_db.add_contact(db_path, "CUST-0002", "Ann", role="Tenant", is_primary=True)
    b = crm_db.add_contact(db_path, "CUST-0002", "Bo", role="Owner", is_primary=True)
    contacts = crm_db.get_profile(db_path, "CUST-0002")["contacts"]
    assert [c["name"] for c in contacts] == ["Bo", "Ann"]
    assert contacts[0]["is_primary"] == 1 and contacts[1]["is_primary"] == 0
    crm_db.retire_contact(db_path, a["contact_id"])
    assert [c["name"] for c in crm_db.get_profile(db_path, "CUST-0002")["contacts"]] == ["Bo"]
    with pytest.raises(crm_db.CRMError):
        crm_db.add_contact(db_path, "CUST-0002", "  ")
    assert b["contact_id"] != a["contact_id"]


def test_find_customer_by_contact(db_path):
    assert crm_db.find_customer_by_contact(db_path, phone="+1 602 555 0101") == [
        {"customer_id": "CUST-0001", "matched_on": "customer phone"}]
    assert crm_db.find_customer_by_contact(db_path, email="MIKE@example.com")[0]["customer_id"] == "CUST-0002"
    crm_db.add_contact(db_path, "CUST-0002", "Tenant", phone="480-555-7777")
    assert crm_db.find_customer_by_contact(db_path, phone="4805557777") == [
        {"customer_id": "CUST-0002", "matched_on": "contact phone"}]
    assert crm_db.find_customer_by_contact(db_path, phone="000") == []


def test_interactions_validate_dedupe_and_last_contact(db_path):
    with pytest.raises(crm_db.CRMError):
        crm_db.add_interaction(db_path, "CUST-0001", "fax", "x")
    with pytest.raises(crm_db.CRMError):
        crm_db.add_interaction(db_path, "CUST-0001", "sms", "x", direction="sideways")
    with pytest.raises(crm_db.CRMError):
        crm_db.add_interaction(db_path, "CUST-0001", "sms", "  ")
    r1 = crm_db.add_interaction(db_path, "CUST-0001", "sms", "Running late?", direction="in",
                                source_ref="sms:42", occurred_at="2026-12-01T09:00:00+00:00")
    r2 = crm_db.add_interaction(db_path, "CUST-0001", "sms", "Running late?", direction="in",
                                source_ref="sms:42")
    assert r1["interaction_id"] == r2["interaction_id"]
    crm_db.add_interaction(db_path, "CUST-0001", "note", "Internal note",
                           occurred_at="2026-12-05T09:00:00+00:00")
    assert crm_db.get_profile(db_path, "CUST-0001")["crm"]["last_contact_at"] == "2026-12-01T09:00:00+00:00"


def test_interaction_contact_must_belong_to_customer(db_path):
    c = crm_db.add_contact(db_path, "CUST-0002", "Ann")
    with pytest.raises(crm_db.CRMError):
        crm_db.add_interaction(db_path, "CUST-0001", "call", "x", contact_id=c["contact_id"])
