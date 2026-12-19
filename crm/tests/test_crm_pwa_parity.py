"""PWA parity for the controls that used to be desktop-CRM-tab only.

The desktop tab is gone: CRM users work in the browser/phone PWA, while the
Small Business/Business tab keeps the CRM URLs and configuration section.
"""
import json
import os
import sqlite3

import crm_pwa_api as api

HERE = os.path.dirname(os.path.abspath(__file__))
CRM = os.path.dirname(HERE)
APP = os.path.dirname(CRM)


def call(action, user="jamie", **params):
    return json.loads(api.crm_app(action, params, user=user))


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def test_all_nine_reports_with_dates(db_path):
    expected = [
        ("requests", "Open requests"),
        ("response_times", "Response times by week"),
        ("satisfaction", "Satisfaction"),
        ("customers", "New and active customers"),
        ("growth:pipeline", "Sales: open deals by step"),
        ("growth:forecast", "Sales: forecast by month"),
        ("growth:win_rate", "Sales: won and lost"),
        ("growth:sources", "Sales: results by lead source"),
        ("growth:campaigns", "Marketing: what each group message brought in"),
    ]
    assert list(api.REPORT_KINDS) == expected
    for kind, label in expected:
        out = call("report", kind=kind, start="2026-01-01", end="2026-12-31")
        assert out["ok"], out
        data = out["data"]
        assert data["kind"] == kind and data["label"] == label
        assert [(k["key"], k["label"]) for k in data["kinds"]] == expected
        rep = data["report"]
        assert rep["title"] and rep["columns"] and isinstance(rep["rows"], list)
        assert "note" in rep
    assert not call("report", kind="nope")["ok"]


def test_customer_edit_contact_tag_and_do_not_contact_filters(db_path):
    out = call(
        "profile_update", customer_id="CUST-0001", status="Do not contact",
        tags="vip, window-cleaning", preferred_contact="email",
        best_time="weekday mornings", notes="Gate code is in Jobs.",
    )
    assert out["ok"], out
    profile = out["data"]["profile"]
    assert profile["crm"]["crm_status"] == "Do not contact"
    assert profile["crm"]["tags"] == ["vip", "window-cleaning"]
    assert profile["crm"]["preferred_contact"] == "email"
    assert profile["crm"]["best_time"] == "weekday mornings"
    assert profile["crm"]["notes"] == "Gate code is in Jobs."

    rows = call("customers", status="Do not contact", tag="vip")["data"]["customers"]
    assert [r["customer_id"] for r in rows] == ["CUST-0001"]
    all_rows = call("customers", include_inactive=True)["data"]["customers"]
    assert "CUST-0003" in {r["customer_id"] for r in all_rows}

    added = call(
        "contact_add", customer_id="CUST-0001", name="Pat Torres",
        role="tenant", phone="602-555-0199", email="pat@example.com",
    )
    assert added["ok"], added
    customer = call("customer", customer_id="CUST-0001")["data"]
    assert customer["profile"]["email"] == "maria@example.com"
    assert customer["profile"]["contacts"][0]["name"] == "Pat Torres"
    assert customer["profile"]["contacts"][0]["role"] == "tenant"

    cleared = call(
        "profile_update", customer_id="CUST-0001", tags="",
        preferred_contact="", best_time="", notes="",
    )
    assert cleared["ok"], cleared
    crm = cleared["data"]["profile"]["crm"]
    assert crm["tags"] == [] and crm["preferred_contact"] is None
    assert crm["best_time"] is None and crm["notes"] is None


def test_followup_request_assignment_and_draft_channel(db_path):
    fid = call(
        "followup", customer_id="CUST-0001", due="tomorrow",
        note="Call about the quote", assigned_to="Alex",
    )["data"]["followup_id"]
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute(
            "SELECT assigned_to FROM crm_followups WHERE followup_id = ?", (fid,)
        ).fetchone()[0] == "Alex"
    finally:
        conn.close()

    rid = call(
        "request_create", customer_id="CUST-0001", title="Streaks on windows",
        priority="High", request_type="complaint", assigned_to="Alex",
    )["data"]["request_id"]
    rows = call("requests", assigned_to="Alex")["data"]
    assert [r["request_id"] for r in rows["requests"]] == [rid]
    assert rows["requests"][0]["request_type"] == "complaint"
    assert rows["people"] == ["Alex"]

    updated = call(
        "request_update", request_id=rid, priority="Urgent", assigned_to="Sam"
    )
    assert updated["ok"], updated
    assert updated["data"]["request"]["priority"] == "Urgent"
    assert updated["data"]["request"]["assigned_to"] == "Sam"
    cleared = call("request_update", request_id=rid, assigned_to="")
    assert cleared["data"]["request"]["assigned_to"] is None

    draft = call(
        "draft", customer_id="CUST-0001", text="Hi {first_name}",
        channel="email",
    )["data"]["draft"]
    assert draft["channel"] == "email" and draft["can_send"]

    assert call(
        "profile_update", customer_id="CUST-0001", status="Do not contact"
    )["ok"]
    blocked = call(
        "draft", customer_id="CUST-0001", text="Hi {first_name}",
        channel="email",
    )["data"]["draft"]
    assert not blocked["can_send"]
    assert "Do not contact" in blocked["blocked_reason"]


def test_pwa_has_parity_controls(db_path):
    jobs = read(CRM, "crm_screens.html")      # the CRM's own source (2026-12-18)
    generated = read(CRM, "index.html")
    for needle in (
        "['reports', 'Reports']",
        'data-testid="crm-report-kind"',
        'data-testid="crm-report-run"',
        'data-testid="crm-report-csv"',
        "crmReportCsv",
        'data-testid="crm-edit-customer"',
        'data-testid="crm-add-contact"',
        "crmTagInput",
        "'Do not contact'",
        "crmReqPerson",
        'data-testid="crm-req-priority"',
        'data-testid="crm-req-assign"',
        'id="crmFAssigned"',
        'id="crmFType"',
        'id="crmFChannel"',
        "Customer details",
        "health_reason",
        "last_contact_at",
    ):
        assert needle in jobs, needle
        assert needle in generated, needle
    assert "changed on the desktop CRM tab" not in jobs
    assert "changed on the desktop CRM tab" not in generated


def test_desktop_tab_removed_business_section_retained(db_path):
    rag = read(APP, "rag_gui.py")
    assert "build_crm_tab" not in rag
    assert "_TAB_INDEX_CRM" not in rag
    assert "from crm_gui import" not in rag
    assert "import crm_gui_links as _crml" in rag
    assert "_crml.build_section(self, banner)" in rag

    for rel in (
        "crm_gui.py", "crm_gui_growth.py", "crm_gui_extras.py",
        "check_crm_tab.py", "make_crm_screenshots.py",
        os.path.join("tests", "test_crm_gui.py"),
        os.path.join("tests", "test_crm_gui_growth.py"),
        os.path.join("tests", "test_crm_gui_extras.py"),
    ):
        assert not os.path.exists(os.path.join(CRM, rel)), rel

    installer = read(APP, "AI-Prowler-Setup.iss")
    release = read(APP, "scripts", "release.py")
    for dead in ("crm_gui.py", "crm_gui_growth.py", "crm_gui_extras.py"):
        assert dead not in installer
        assert dead not in release
    assert "crm_gui_links.py" in installer and "crm_gui_links.py" in release
    assert "crm\\index.html" in installer and "crm/index.html" in release

    links = read(CRM, "crm_gui_links.py")
    for label in (
        "CRM app", "Website sign-up form", "Website code", "Page words",
        "Open the page", "Form is on", "Business name", "Type of business",
        "Review link", "Free-trial sign-ups folder", "Reply within (hours)",
        "Customer health", "Automatic follow-ups", "Open CRM app",
        "📋 Copy", "📧 Email", "📱 QR", "Scout bid email setup", "Sub-folder for bid alerts",
    ):
        assert label in links, label
