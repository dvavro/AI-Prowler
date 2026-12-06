import datetime

import pytest

import crm_db
import crm_mcp_tools as tools
import crm_service as svc
import crm_timeline

UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 12, 7, 15, 0, tzinfo=UTC)


def hours(h):
    return T0 + datetime.timedelta(hours=h)


def test_create_request_validates(db_path):
    with pytest.raises(crm_db.CRMError):
        svc.create_request(db_path, "CUST-0001", "  ")
    with pytest.raises(crm_db.CRMError):
        svc.create_request(db_path, "CUST-0001", "x", priority="Whenever")
    with pytest.raises(crm_db.CRMError):
        svc.create_request(db_path, "CUST-9999", "x")
    r = svc.create_request(db_path, "CUST-0001", "Streaks on windows", priority="high", now=T0)
    assert r["priority"] == "High" and r["status"] == "New" and r["merged"] is False


def test_response_target_states(db_path):
    r = svc.create_request(db_path, "CUST-0001", "Streaks", priority="High", now=T0)  # 4h target
    rid = r["request_id"]
    assert svc.get_request(db_path, rid, now=hours(1))["state"] == "ok"
    assert svc.get_request(db_path, rid, now=hours(3.5))["state"] == "due_soon"
    assert svc.get_request(db_path, rid, now=hours(5))["state"] == "overdue"
    svc.record_response(db_path, rid, now=hours(5))
    got = svc.get_request(db_path, rid, now=hours(6))
    assert got["state"] == "responded" and got["status"] == "In progress"


def test_custom_targets(db_path):
    assert svc.get_response_targets(db_path)["Urgent"] == 1
    svc.set_response_targets(db_path, Urgent=2, Low=96)
    t = svc.get_response_targets(db_path)
    assert t["Urgent"] == 2 and t["Low"] == 96 and t["Normal"] == 24
    with pytest.raises(crm_db.CRMError):
        svc.set_response_targets(db_path, Urgent=-1)
    with pytest.raises(crm_db.CRMError):
        svc.set_response_targets(db_path, Someday=5)


def test_merge_recent(db_path):
    a = svc.create_request(db_path, "CUST-0001", "Late crew", now=T0)
    b = svc.create_request(db_path, "CUST-0001", "Another text", merge_recent=True, now=hours(24))
    assert b["merged"] and b["request_id"] == a["request_id"]
    c = svc.create_request(db_path, "CUST-0001", "Weeks later", merge_recent=True, now=hours(24 * 10))
    assert not c["merged"]


def test_resolve_stamps_and_schedules_check_in(db_path):
    r = svc.create_request(db_path, "CUST-0001", "Broken screen", now=T0)
    done = svc.update_request(db_path, r["request_id"], status="Resolved", now=hours(2))
    assert done["resolved_at"] and done["first_response_at"] and done["state"] == "closed"
    t = svc.today(db_path, now=hours(24 * 3 + 1))
    fups = t["followups_due_today"] + t["overdue_followups"]
    assert len(fups) == 1 and fups[0]["kind"] == "check_in" and fups[0]["request_id"] == r["request_id"]
    reopened = svc.update_request(db_path, r["request_id"], status="In progress", now=hours(30))
    assert reopened["resolved_at"] is None


def test_update_request_validates(db_path):
    r = svc.create_request(db_path, "CUST-0001", "x", now=T0)
    with pytest.raises(crm_db.CRMError):
        svc.update_request(db_path, r["request_id"], status="Done-ish")
    with pytest.raises(crm_db.CRMError):
        svc.update_request(db_path, r["request_id"], color="red")
    with pytest.raises(crm_db.CRMError):
        svc.update_request(db_path, 999, status="Closed")


def test_satisfaction(db_path):
    r = svc.create_request(db_path, "CUST-0001", "x", now=T0)
    assert svc.set_satisfaction(db_path, r["request_id"], 4, "Good job")["satisfaction_score"] == 4
    with pytest.raises(crm_db.CRMError):
        svc.set_satisfaction(db_path, r["request_id"], 9)


def test_list_requests_sorted_most_urgent_first(db_path):
    low = svc.create_request(db_path, "CUST-0001", "Low thing", priority="Low", now=T0)
    urgent = svc.create_request(db_path, "CUST-0002", "Flood", priority="Urgent", now=T0)
    normal = svc.create_request(db_path, "CUST-0002", "Question", priority="Normal", now=T0)
    ids = [r["request_id"] for r in svc.list_requests(db_path, now=hours(2))]
    assert ids == [urgent["request_id"], normal["request_id"], low["request_id"]]
    svc.update_request(db_path, low["request_id"], status="Closed", now=hours(2))
    assert low["request_id"] not in [r["request_id"] for r in svc.list_requests(db_path, now=hours(2))]
    assert [r["request_id"] for r in svc.list_requests(db_path, customer_id="CUST-0001", open_only=False)] == [low["request_id"]]


def test_followups_and_today(db_path):
    local_today = datetime.datetime.now().astimezone().date()
    yesterday = (local_today - datetime.timedelta(days=1)).isoformat()
    tomorrow = (local_today + datetime.timedelta(days=1)).isoformat()
    a = svc.schedule_followup(db_path, "CUST-0001", yesterday, kind="call back", note="About quote")
    b = svc.schedule_followup(db_path, "CUST-0002", local_today.isoformat(), kind="send_quote")
    svc.schedule_followup(db_path, "CUST-0002", tomorrow)
    t = svc.today(db_path)
    assert [f["followup_id"] for f in t["overdue_followups"]] == [a["followup_id"]]
    assert [f["followup_id"] for f in t["followups_due_today"]] == [b["followup_id"]]
    assert a["kind"] == "call_back"
    svc.set_followup_status(db_path, a["followup_id"], "done")
    svc.reschedule_followup(db_path, b["followup_id"], tomorrow)
    t = svc.today(db_path)
    assert t["counts"]["overdue_followups"] == 0 and t["counts"]["followups_due_today"] == 0
    with pytest.raises(crm_db.CRMError):
        svc.set_followup_status(db_path, a["followup_id"], "maybe")
    with pytest.raises(crm_db.CRMError):
        svc.schedule_followup(db_path, "CUST-0001", "next tuesday")


def test_followup_request_must_match_customer(db_path):
    r = svc.create_request(db_path, "CUST-0001", "x")
    with pytest.raises(crm_db.CRMError):
        svc.schedule_followup(db_path, "CUST-0002", "2026-12-20", request_id=r["request_id"])


def test_today_by_person(db_path):
    svc.create_request(db_path, "CUST-0001", "For Jake", assigned_to="jake", now=T0)
    svc.create_request(db_path, "CUST-0001", "For Ana", assigned_to="ana", now=T0)
    svc.create_request(db_path, "CUST-0002", "Nobody yet", now=T0)
    titles = {r["title"] for k in ("requests_past_target", "requests_due_soon", "requests_unanswered")
              for r in svc.today(db_path, assigned_to="jake", now=hours(1))[k]}
    assert titles == {"For Jake", "Nobody yet"}


def test_requests_on_timeline(db_path):
    svc.create_request(db_path, "CUST-0001", "Gate left open", now=T0)
    t = crm_timeline.get_timeline(db_path, "CUST-0001", kinds=["request"])
    assert len(t["events"]) == 1 and "Gate left open" in t["events"][0]["title"]


def test_phase2_tools(db_path):
    out = tools.crm_create_service_request("CUST-0002", "Crew was late", priority="urgent")
    assert out.startswith("Opened service request #1 (Urgent)")
    assert "already has open request #1" in tools.crm_create_service_request(
        "CUST-0002", "Follow-up text", join_open_request=True)
    assert "Crew was late" in tools.crm_list_service_requests()
    assert "Crew was late" in tools.crm_today()
    assert "answered" in tools.crm_update_service_request(1, responded=True)
    assert "Resolved" in tools.crm_update_service_request(1, status="Resolved", satisfaction_score=5)
    assert "Scheduled follow-up" in tools.crm_schedule_followup("CUST-0001", "2026-12-01", note="Call about quote")
    assert "OVERDUE" in tools.crm_today()
    assert "updated" in tools.crm_update_followup(2, status="done")
    assert "Urgent 1h" in tools.crm_set_response_targets()
    assert "Urgent 2h" in tools.crm_set_response_targets(urgent_hours=2)
    assert tools.crm_update_service_request(99, status="Closed").startswith("Could not do that")
    assert tools.crm_schedule_followup("CUST-0001", "soon").startswith("Could not do that")


def test_parse_when_accepts_words():
    import datetime as _dt
    today = _dt.date.today()
    for words, days in (("today", 0), ("Tomorrow", 1), ("in 3 days", 3), ("in 2 weeks", 14)):
        local = svc.parse_when(words).astimezone().date()
        assert local == today + _dt.timedelta(days=days), words
    with pytest.raises(crm_db.CRMError):
        svc.parse_when("someday")
