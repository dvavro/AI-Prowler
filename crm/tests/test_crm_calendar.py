import datetime
import json

import crm_calendar as cal
import crm_pwa_api
import crm_sales


def _names(year):
    return {n: d.isoformat() for d, n, _f in cal.holidays(year)}


def test_holidays_fixed_and_moving_days():
    h = _names(2026)
    assert h["Thanksgiving"] == "2026-11-26"
    assert h["Memorial Day"] == "2026-05-25"
    assert h["Easter"] == "2026-04-05"
    assert h["Christmas Day"] == "2026-12-25"
    assert _names(2027)["Thanksgiving"] == "2027-11-25"
    up = cal.upcoming_holidays(datetime.date(2026, 12, 6), count=3)
    assert len(up) == 3 and up[0]["date"] >= "2026-12-06"
    assert all(a["date"] <= b["date"] for a, b in zip(up, up[1:]))


def test_meetings_show_on_calendar_with_holidays(db_path):
    day = (datetime.date.today() + datetime.timedelta(days=2)).isoformat()
    cal.add_meeting(db_path, day, customer_id="CUST-0001", note="Walk the roof", time="9:30")
    crm_sales.apply_setup(db_path, "home_services")
    lead = crm_sales.add_lead(db_path, name="Pat Lee", email="pat@example.com")
    deal = crm_sales.add_deal(db_path, "Pat window job", lead_id=lead["lead_id"])
    cal.add_meeting(db_path, day, deal_id=deal["deal_id"], note="Call Pat")
    out = cal.events(db_path, datetime.date.today().isoformat(), 7)
    assert len(out["days"]) == 7 and out["upcoming_holidays"]
    items = [i for d in out["days"] if d["date"] == day for i in d["items"]]
    titles = {i["title"] for i in items}
    assert "Walk the roof" in titles and "Call Pat" in titles
    timed = [i for i in items if i["title"] == "Walk the roof"][0]
    assert timed["time"] == "09:30" and timed["open"] == {"type": "customer", "id": "CUST-0001"}
    xmas = cal.events(db_path, "2026-12-20", 10)
    assert [d["holidays"] for d in xmas["days"] if d["date"] == "2026-12-25"] == [["Christmas Day"]]


def test_meeting_needs_someone_and_good_time(db_path):
    for kw in ({}, {"customer_id": "CUST-0001", "time": "noonish"}):
        try:
            cal.add_meeting(db_path, "2026-12-10", **kw)
        except Exception as e:
            assert "Pick a customer" in str(e) or "14:30" in str(e)
        else:
            raise AssertionError("should refuse")


def test_board_columns_and_drag_to_won_and_lost(db_path):
    crm_sales.apply_setup(db_path, "home_services")
    lead = crm_sales.add_lead(db_path, name="Sam Ortiz", email="sam@example.com")
    d1 = crm_sales.add_deal(db_path, "Gutter clean", lead_id=lead["lead_id"], value=300)
    d2 = crm_sales.add_deal(db_path, "Window wash", lead_id=lead["lead_id"], value=200)
    b = cal.board(db_path)
    opens = [c for c in b["columns"] if c["kind"] == "open"]
    assert len(opens) >= 2 and b["columns"][-1]["kind"] == "won" and b["lost_stage_id"]
    assert opens[0]["count"] == 2 and opens[0]["total"] == 500
    moved = cal.move(db_path, d1["deal_id"], opens[1]["stage_id"])
    assert moved["status"] == "open" and moved["stage"] == opens[1]["name"]
    assert cal.move(db_path, d1["deal_id"], opens[1]["stage_id"])["message"] == "No change."
    won = cal.move(db_path, d1["deal_id"], b["columns"][-1]["stage_id"])
    assert won["status"] == "won"
    lost = cal.move(db_path, d2["deal_id"], b["lost_stage_id"], lost_reason="Too pricey")
    assert lost["status"] == "lost"
    b = cal.board(db_path)
    assert b["columns"][-1]["count"] == 1 and all(c["count"] == 0 for c in b["columns"] if c["kind"] == "open")


def test_reminders_on_calendar_done_and_put_away(db_path):
    import crm_reminders as rm
    today = datetime.date.today()
    soon = (today + datetime.timedelta(days=1)).isoformat()
    late = (today - datetime.timedelta(days=3)).isoformat()
    a = rm.add(db_path, soon, "Order flyers", time="8:15")
    b = rm.add(db_path, late, "Call the bank", customer_id="CUST-0001")
    out = cal.events(db_path, today.isoformat(), 7)
    items = [i for d in out["days"] for i in d["items"] if i["kind"] == "reminder"]
    assert [(i["title"], i["time"], i["label"]) for i in items] == [("Order flyers", "08:15", "Reminder")]
    assert [i["title"] for i in out["overdue"]] == ["Call the bank"]
    lst = rm.list_reminders(db_path)
    assert lst["past_due"] == 1 and [r["note"] for r in lst["reminders"]] == ["Call the bank", "Order flyers"]
    assert lst["reminders"][0]["who"]
    rm.set_status(db_path, b["reminder_id"], "done")
    rm.set_status(db_path, a["reminder_id"], "archived")
    assert rm.list_reminders(db_path)["reminders"] == []
    assert [r["note"] for r in rm.list_reminders(db_path, "done")["reminders"]] == ["Call the bank"]
    assert cal.events(db_path, today.isoformat(), 7)["overdue"] == []
    for bad in (("", "x"), (soon, "  "), ("2026-13-40", "x")):
        try:
            rm.add(db_path, *bad)
        except Exception:
            pass
        else:
            raise AssertionError(bad)
    out = json.loads(crm_pwa_api.crm_app("reminder_add", {"when": soon, "note": "Staff note"}, role="staff"))
    assert out["ok"], out
    assert json.loads(crm_pwa_api.crm_app("reminders", {}, role="staff"))["data"]["reminders"][0]["note"] == "Staff note"


def test_phone_actions_for_staff(db_path):
    crm_sales.apply_setup(db_path, "home_services")
    for action, params in (("calendar", {"days": 31}), ("board", {})):
        out = json.loads(crm_pwa_api.crm_app(action, params, role="staff"))
        assert out["ok"], out
    out = json.loads(crm_pwa_api.crm_app("meeting_add", {"when": "2026-12-15", "customer_id": "CUST-0001",
                                                          "note": "Quote visit"}, role="staff"))
    assert out["ok"] and out["data"]["message"] == "Meeting saved."
