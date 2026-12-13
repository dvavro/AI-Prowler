import datetime
import os
import sqlite3

import pytest

import crm_db
import crm_insights as ins
import crm_mcp_tools as tools
import crm_service as svc

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 7, 19, 0, tzinfo=UTC)


def run(db_path, sql, *args):
    conn = sqlite3.connect(db_path)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def add_customer(db_path, cid, first, phone="6025559999"):
    run(db_path, "INSERT INTO customers (customer_id, first_name, last_name, phone, status) VALUES (?,?,?,?, 'Active')",
        cid, first, "Test", phone)


def add_job(db_path, jid, cid, date, status="Completed"):
    run(db_path, "INSERT INTO jobs VALUES (?,?,?,?,?,100)", jid, cid, date, "Window cleaning", status)


def add_invoice(db_path, iid, cid, due, total, paid, status="Unpaid"):
    run(db_path, "INSERT INTO invoices (invoice_id, customer_id, invoice_date, due_date, total_due, amount_paid, "
        "payment_status) VALUES (?,?,?,?,?,?,?)", iid, cid, due, due, total, paid, status)


def health_of(db_path, cid):
    p = crm_db.get_profile(db_path, cid)["crm"]
    return p["health_score"], p["health_reason"]


def test_health_scores(db_path):
    add_invoice(db_path, "INV-0002", "CUST-0001", "2026-12-02", 50, 0)               # 5 days past due
    svc.create_request(db_path, "CUST-0002", "Flooded yard", priority="Urgent",
                       now=NOW - datetime.timedelta(hours=5))                        # past 1h target
    add_customer(db_path, "CUST-0004", "Quiet")
    add_job(db_path, "JOB-0100", "CUST-0004", "2026-01-15")                         # ~11 months ago
    add_customer(db_path, "CUST-0005", "Owes")
    add_invoice(db_path, "INV-0003", "CUST-0005", "2026-10-01", 400, 0)              # 67 days overdue
    counts = ins.refresh_health(db_path, now=NOW)
    assert health_of(db_path, "CUST-0001")[0] == "Watch" and "$50.00 past due" in health_of(db_path, "CUST-0001")[1]
    assert health_of(db_path, "CUST-0002")[0] == "At risk" and "past the response target" in health_of(db_path, "CUST-0002")[1]
    assert health_of(db_path, "CUST-0004")[0] == "Watch" and "no contact or job" in health_of(db_path, "CUST-0004")[1]
    assert health_of(db_path, "CUST-0005")[0] == "At risk" and "67 days" in health_of(db_path, "CUST-0005")[1]
    assert counts["At risk"] == 2


def test_low_rating_is_at_risk(db_path):
    r = svc.create_request(db_path, "CUST-0002", "Missed spots")
    svc.update_request(db_path, r["request_id"], status="Resolved")
    svc.set_satisfaction(db_path, r["request_id"], 1)
    ins.refresh_health(db_path)
    assert health_of(db_path, "CUST-0002")[0] == "At risk"


def test_old_low_rating_stays_old_after_a_later_edit(db_path):
    """2026-12-08: the rating's own date counts, not the request's last edit.
    A 1-star rating from 200 days ago must not put the customer back At risk
    just because someone re-assigned the old request today."""
    r = svc.create_request(db_path, "CUST-0002", "Missed spots")
    svc.update_request(db_path, r["request_id"], status="Resolved")
    svc.set_satisfaction(db_path, r["request_id"], 1)
    long_ago = (datetime.datetime.now(UTC) - datetime.timedelta(days=200)).isoformat(timespec="milliseconds")
    run(db_path, "UPDATE crm_service_requests SET satisfaction_at = ?, resolved_at = ?, created_at = ? "
        "WHERE request_id = ?", long_ago, long_ago, long_ago, r["request_id"])
    svc.update_request(db_path, r["request_id"], assigned_to="Sam")        # today's edit
    ins.refresh_health(db_path)
    score, reason = health_of(db_path, "CUST-0002")
    assert "rated us 1 or 2" not in (reason or "")
    assert score != "At risk"


def test_set_satisfaction_stamps_rating_time(db_path):
    r = svc.create_request(db_path, "CUST-0001", "x")
    assert svc.get_request(db_path, r["request_id"])["satisfaction_at"] is None
    got = svc.set_satisfaction(db_path, r["request_id"], 5)
    assert got["satisfaction_at"] and got["satisfaction_at"] == got["last_edited_at"]


def test_needs_attention_order_and_exclusions(db_path):
    svc.create_request(db_path, "CUST-0002", "Late", priority="Urgent", now=NOW - datetime.timedelta(hours=3))
    add_invoice(db_path, "INV-0002", "CUST-0001", "2026-12-02", 50, 0)
    rows = ins.needs_attention(db_path, now=NOW)
    assert [r["customer_id"] for r in rows] == ["CUST-0002", "CUST-0001"]
    crm_db.update_profile(db_path, "CUST-0002", crm_status="Do not contact")
    assert [r["customer_id"] for r in ins.needs_attention(db_path, now=NOW)] == ["CUST-0001"]


def test_winback(db_path):
    add_customer(db_path, "CUST-0004", "Gone")
    add_job(db_path, "JOB-0100", "CUST-0004", "2025-06-01")
    add_invoice(db_path, "INV-0100", "CUST-0004", "2025-06-15", 500, 500, "Paid")
    add_customer(db_path, "CUST-0006", "Small")
    add_job(db_path, "JOB-0101", "CUST-0006", "2025-03-01")
    add_customer(db_path, "CUST-0007", "Cancelled only")
    add_job(db_path, "JOB-0102", "CUST-0007", "2024-01-01", status="Cancelled")
    rows = ins.winback_list(db_path, now=NOW)
    assert [r["customer_id"] for r in rows] == ["CUST-0004", "CUST-0006"]       # most paid first
    assert rows[0]["paid"] == 500 and rows[0]["jobs_done"] == 1
    assert ins.winback_list(db_path, months=24, now=NOW) == []
    crm_db.update_profile(db_path, "CUST-0004", crm_status="Do not contact")
    assert [r["customer_id"] for r in ins.winback_list(db_path, now=NOW)] == ["CUST-0006"]


def test_rules(db_path):
    add_job(db_path, "JOB-0200", "CUST-0002", "2026-12-02")                        # due 12-05: create
    add_job(db_path, "JOB-0201", "CUST-0002", "2026-12-06")                        # due 12-09: not yet
    add_job(db_path, "JOB-0202", "CUST-0002", "2026-09-01")                        # too old: skip
    rules = ins.list_rules(db_path)
    assert [r["trigger"] for r in rules] == ["job_completed", "quote_open"]
    made = ins.run_rules(db_path, now=NOW)
    assert made == 2                                                                # JOB-0200 + QTE-0001
    assert ins.run_rules(db_path, now=NOW) == 0                                     # never twice
    later = NOW + datetime.timedelta(days=3)
    assert ins.run_rules(db_path, now=later) == 1                                   # JOB-0201 now due
    ins.update_rule(db_path, rules[0]["rule_id"], enabled=False)
    add_job(db_path, "JOB-0203", "CUST-0001", "2026-12-03")
    assert ins.run_rules(db_path, now=NOW) == 0
    with pytest.raises(crm_db.CRMError):
        ins.update_rule(db_path, 999, enabled=True)
    with pytest.raises(crm_db.CRMError):
        ins.update_rule(db_path, rules[1]["rule_id"], delay_days=-2)


def test_settings(db_path):
    assert ins.get_settings(db_path)["winback_months"] == 12
    assert ins.set_settings(db_path, winback_months=6)["winback_months"] == 6
    with pytest.raises(crm_db.CRMError):
        ins.set_settings(db_path, winback_months=0)
    with pytest.raises(crm_db.CRMError):
        ins.set_settings(db_path, mood=3)


def test_reports(db_path):
    t0 = NOW - datetime.timedelta(days=2)
    r = svc.create_request(db_path, "CUST-0001", "Streaks", now=t0)
    svc.record_response(db_path, r["request_id"], now=t0 + datetime.timedelta(hours=2))
    svc.update_request(db_path, r["request_id"], status="Resolved", now=t0 + datetime.timedelta(hours=10))
    svc.set_satisfaction(db_path, r["request_id"], 2, "Took too long")
    svc.create_request(db_path, "CUST-0002", "Question", priority="High", assigned_to="ana", now=t0)
    rep = ins.report(db_path, "requests", now=NOW)
    assert rep["rows"] == [["New", "High", "ana", 1]]
    rep = ins.report(db_path, "response_times", now=NOW)
    assert rep["rows"][0][1] == 2 and rep["rows"][0][2] == 2.0 and rep["rows"][0][3] == 10.0
    rep = ins.report(db_path, "satisfaction", now=NOW)
    assert "average 2.0" in rep["note"] and rep["rows"][0][3] == 2
    rep = ins.report(db_path, "customers", start="2026-11-01", end="2026-12-07", now=NOW)
    assert rep["rows"] == [["2026-11", 1, 1]]
    path = ins.export_csv(rep, "customers")
    assert os.path.exists(path) and open(path, encoding="utf-8-sig").read().startswith("month,")
    with pytest.raises(crm_db.CRMError):
        ins.report(db_path, "weather")
    with pytest.raises(crm_db.CRMError):
        ins.report(db_path, "requests", start="2026-12-10", end="2026-12-01")


def test_phase4_tools(db_path):
    svc.create_request(db_path, "CUST-0002", "Late crew", priority="Urgent",
                       now=datetime.datetime.now(UTC) - datetime.timedelta(hours=3))
    assert "At risk: Mike Lee" in tools.crm_needs_attention()
    assert "1 customer(s) are At risk" in tools.crm_today()
    assert "Nobody is on the win-back list" in tools.crm_winback_list()
    out = tools.crm_followup_rules()
    assert "#1 Check in after a completed job: 3 day(s), on" in out
    assert "off" in tools.crm_followup_rules(rule_id=1, enabled="no")
    assert "Created" in tools.crm_followup_rules(run_now=True)
    assert "Open service requests (1)" in tools.crm_report("requests", save_csv=True)
    assert "Saved:" in tools.crm_report("customers", save_csv=True)
    assert "winback_months 9" in tools.crm_health_settings(winback_months=9)
    assert tools.crm_report("weather").startswith("Could not do that")
