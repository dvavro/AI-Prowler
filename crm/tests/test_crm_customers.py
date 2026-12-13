"""Adding and editing customers from the CRM (2026-12-08, David).

There is one customer list (the Jobs app's). The CRM adds through AI Prowler's
create_customer and edits through the Jobs app's Customers update; here both
are stand-ins that write the same customers table, so the tests check what
the CRM sends them, the duplicate check, and the CRM extras."""
import json
import sqlite3

import pytest

import crm_customers as cc
import crm_db
import crm_pwa_api as api
import crm_sales


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


class FakeJobs:
    """Stands in for create_customer and the Customers update, writing the same table."""
    COLS = {"First Name": "first_name", "Last Name": "last_name", "Company Name": "company_name", "Phone": "phone",
            "Email": "email", "City": "city", "State": "state", "Street Address": "street_address", "ZIP": "zip",
            "Status Active/Inactive": "status"}

    def __init__(self, db_path, next_id="CUST-0010"):
        self.db, self.next_id, self.created, self.updates = db_path, next_id, [], []

    def create(self, updates):
        self.created.append(dict(updates))
        cols = {self.COLS[k]: v for k, v in updates.items() if k in self.COLS}
        cols["customer_id"] = self.next_id
        conn = sqlite3.connect(self.db)
        conn.execute(f"INSERT INTO customers ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", list(cols.values()))
        conn.commit()
        conn.close()
        return f"✅ Customers row added: {self.next_id}\n   Fields: {len(cols)}"

    def update(self, cid, updates, version):
        self.updates.append((cid, dict(updates), version))
        conn = sqlite3.connect(self.db)
        cur = conn.execute("SELECT version FROM customers WHERE customer_id = ?", (cid,)).fetchone()[0]
        if version is not None and cur != version:
            conn.close()
            return f"❌ Conflict: {cid} was updated by Ana at 2026-12-08 (now at version {cur}, you loaded version {version})"
        sets = {self.COLS[k]: v for k, v in updates.items() if k in self.COLS}
        conn.execute(f"UPDATE customers SET {', '.join(c + ' = ?' for c in sets)}, version = version + 1 "
                     "WHERE customer_id = ?", (*sets.values(), cid))
        conn.commit()
        conn.close()
        return f"✅ customers updated: {cid}\nNEW_VERSION={cur + 1}"


@pytest.fixture
def jobs(db_path, monkeypatch):
    f = FakeJobs(db_path)
    monkeypatch.setattr(cc, "CREATE", f.create)
    monkeypatch.setattr(cc, "UPDATE", f.update)
    return f


def test_add_customer_goes_into_the_jobs_list(db_path, jobs):
    out = call("customer_new", first_name="Ana", last_name="Diaz", phone="(386) 555-0199", email="ana@example.com",
               city="New Smyrna Beach", state="fl", customer_type="residential", tags="vip, monthly",
               source="referral", preferred_contact="sms", notes="Dog in the yard")
    assert out["ok"], out
    d = out["data"]
    assert d["added"] and d["customer_id"] == "CUST-0010" and "Jobs app" in d["message"]
    sent = jobs.created[0]
    assert sent["First Name"] == "Ana" and sent["Phone"] == "(386) 555-0199" and sent["State"] == "FL"
    assert sent["Customer Type Comm/Res"] == "Residential" and sent["Status Active/Inactive"] == "Active"
    crm = crm_db.get_profile(db_path, "CUST-0010")["crm"]
    assert crm["tags"] == ["vip", "monthly", "source:referral"]
    assert crm["preferred_contact"] == "sms" and crm["notes"] == "Dog in the yard"
    # and the CRM's own customer list shows them
    assert "CUST-0010" in {r["customer_id"] for r in call("customers", search="Diaz")["data"]["customers"]}


@pytest.mark.parametrize("fields,why", [
    ({"first_name": "M", "last_name": "T", "phone": "602.555.0101"}, "Same phone number"),       # Maria's phone
    ({"first_name": "X", "email": "MIKE@example.com"}, "Same email"),                           # Mike's email
    ({"first_name": "maria", "last_name": "TORRES"}, "Same name"),
    ({"company_name": "Lee Property Mgmt."}, "Same company name"),
])
def test_duplicates_are_shown_first(db_path, jobs, fields, why):
    out = call("customer_new", **fields)["data"]
    assert out["added"] is False and out["duplicates"][0]["why"] == why
    assert jobs.created == []                                   # nothing added
    forced = call("customer_new", force=True, **fields)["data"]
    assert forced["added"] and len(jobs.created) == 1


def test_extra_contact_phone_counts_as_a_duplicate(db_path, jobs):
    crm_db.add_contact(db_path, "CUST-0002", "Tenant Tom", phone="386-555-7777")
    dups = cc.find_duplicates(db_path, first_name="Tom", phone="3865557777")
    assert dups and dups[0]["customer_id"] == "CUST-0002" and "extra contact" in dups[0]["why"]


def test_short_names_do_not_match_everyone(db_path):
    assert cc.find_duplicates(db_path, first_name="Al") == []


@pytest.mark.parametrize("fields,msg", [
    ({}, "Add a name"),
    ({"first_name": "A", "phone": "555-01"}, "10 digits"),
    ({"first_name": "A", "email": "not-an-email"}, "email address"),
    ({"first_name": "A", "customer_type": "boat"}, "Residential or Commercial"),
])
def test_form_checks(db_path, jobs, fields, msg):
    out = call("customer_new", **fields)
    assert not out["ok"] and msg in out["error"] and jobs.created == []


def test_not_available_without_ai_prowler(db_path, monkeypatch):
    monkeypatch.setattr(cc, "CREATE", None)
    out = call("customer_new", first_name="Solo", last_name="Person")
    assert not out["ok"] and "Jobs app" in out["error"]


def test_jobs_app_refusal_is_reported(db_path, monkeypatch):
    monkeypatch.setattr(cc, "CREATE", lambda u: "❌ No Customers sheet found")
    out = call("customer_new", first_name="Ana", last_name="Quinn")
    assert not out["ok"] and "didn't add" in out["error"]


def test_long_customer_ids_are_read_whole():
    """Older imports use IDs like CUST-2026-25; a lead turned customer must link to that, not CUST-2026."""
    assert cc.parse_customer_id("✅ Customers row added: CUST-2026-25") == "CUST-2026-25"
    assert crm_sales._parse_customer_id("✅ Customers row added: CUST-2026-25") == "CUST-2026-25"
    assert cc.parse_customer_id("added CUST-0042.") == "CUST-0042"


def test_edit_contact_goes_through_the_jobs_update(db_path, jobs):
    v = crm_db.get_profile(db_path, "CUST-0001")["version"]
    out = call("customer_edit", customer_id="CUST-0001", phone="602-555-0111", city="Mesa", version=v)
    assert out["ok"] and out["data"]["changed"], out
    cid, sent, ver = jobs.updates[0]
    assert cid == "CUST-0001" and sent == {"Phone": "602-555-0111", "City": "Mesa"} and ver == v
    p = crm_db.get_profile(db_path, "CUST-0001")
    assert p["phone"] == "602-555-0111" and p["city"] == "Mesa"


def test_edit_contact_conflict(db_path, jobs):
    v = crm_db.get_profile(db_path, "CUST-0001")["version"]
    assert call("customer_edit", customer_id="CUST-0001", city="Mesa", version=v)["ok"]
    out = call("customer_edit", customer_id="CUST-0001", city="Tempe", version=v)       # opened before the first save
    assert out["conflict"] and "Someone else changed this" in out["error"]
    assert crm_db.get_profile(db_path, "CUST-0001")["city"] == "Mesa"


def test_edit_contact_only_sends_changes_and_checks_new_phone(db_path, jobs):
    assert call("customer_edit", customer_id="CUST-0001", first_name="Maria")["data"]["changed"] is False
    out = call("customer_edit", customer_id="CUST-0001", phone="602-555-0202")["data"]      # Mike's number
    assert out["changed"] is False and out["duplicates"][0]["customer_id"] == "CUST-0002"
    assert jobs.updates == []
    assert call("customer_edit", customer_id="CUST-0001", phone="602-555-0202", force=True)["data"]["changed"]


def test_odd_old_value_does_not_block_an_edit(db_path, jobs):
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE customers SET customer_type = 'Comm/Res' WHERE customer_id = 'CUST-0001'")
    conn.commit()
    conn.close()
    assert call("customer_edit", customer_id="CUST-0001", city="Mesa")["ok"]


def test_staff_can_add_customers(db_path, jobs):
    assert call("customer_new", role="staff", first_name="Kim", last_name="Nguyen")["data"]["added"]


def test_register_hands_in_create_and_update(monkeypatch):
    import crm_mcp_tools
    import crm_sales_tools
    monkeypatch.setattr(cc, "CREATE", None)
    monkeypatch.setattr(cc, "UPDATE", None)
    monkeypatch.setattr(crm_sales_tools, "CREATE_CUSTOMER", crm_sales_tools.CREATE_CUSTOMER)

    class M:
        def tool(self):
            return lambda f: f
    crm_mcp_tools.register(M(), create_customer=lambda u: "ok", update_customer=lambda c, u, v: "ok")
    assert cc.CREATE is not None and cc.UPDATE is not None
