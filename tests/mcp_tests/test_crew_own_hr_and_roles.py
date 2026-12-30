"""Field crew without Claude chat (2026-12-27, the owner: "Lexi can replace that for field crew"): the hr_my_ tools give each person their own
time off, hours and papers and nobody else's; and on a server the HR tools look at who is calling. Throwaway data, ZTEST names."""
import datetime
import json
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SAM = {"id": "ztest-sam", "name": "ZTEST Sam", "role": "field_crew"}
VAL = {"id": "ztest-val", "name": "ZTEST Val", "role": "field_crew"}
MINE = ("hr_my_time_off", "hr_my_time_off_request", "hr_my_hours", "hr_my_clock", "hr_my_info", "hr_my_message")
SECRETS = ("Val", "31.75", "Knee surgery", "val-secret.pdf", "EMP-00002", "12.5")


def ctx(user):
    return NS(request_context=NS(request=NS(state=NS(user=user))))


def emp(n, first, **kw):
    return dict({"id": f"EMP-0000{n}", "first_name": "ZTEST", "last_name": first, "status": "Active", "title": "Technician",
                 "aiprowler_user_id": f"ztest-{first.lower()}", "start_date": "2024-01-08"}, **kw)


@pytest.fixture
def ap(tmp_path, monkeypatch):
    import ai_prowler_mcp as m
    live = tmp_path / "hr"
    live.mkdir()
    monkeypatch.setattr(m, "_HR_DB_PATH", str(live / "hr_db.json"))
    monkeypatch.setattr(m, "_IS_SERVER_MODE", True)
    monkeypatch.setattr(m, "_hr_apps_turned_off", lambda *a, **k: False)
    monkeypatch.setattr(m, "_load_users", lambda: {"users": {"t1": dict(SAM, status="active"), "t2": dict(VAL, status="active")}})
    year = datetime.date.today().year
    m._hr_save_db({
        "config": {"company_name": "ZTEST Co", "setup_complete": True, "doc_root": str(tmp_path / "docs")},
        "employees": [emp(1, "Sam", pay_rate=22.25, pay_frequency="Every two weeks",
                          work_schedule={"mon": {"start": "08:00", "end": "16:30"}}), emp(2, "Val", pay_rate=31.75)],
        "tasks": [{"id": "TASK-1", "employee_id": "EMP-00001", "name": "Sign the handbook", "status": "Not Started", "assigned_to_role": "Employee"},
                  {"id": "TASK-2", "employee_id": "EMP-00001", "name": "HR checks the I-9", "status": "Not Started", "assigned_to_role": "HR"},
                  {"id": "TASK-3", "employee_id": "EMP-00002", "name": "Val's own task", "status": "Not Started", "assigned_to_role": "Employee"}],
        "training": [{"id": "TRN-1", "employee_id": "EMP-00001", "title": "Ladder safety", "status": "assigned", "due_date": f"{year}-12-31"}],
        "documents": [{"id": "D1", "employee_id": "EMP-00001", "name": "offer-letter.pdf"}, {"id": "D2", "employee_id": "EMP-00002", "name": "val-secret.pdf"}],
        "pto_requests": [{"id": "PTO-9", "employee_id": "EMP-00002", "employee_name": "ZTEST Val", "type": "Sick Day", "start_date": f"{year}-03-02",
                          "end_date": f"{year}-03-06", "status": "approved", "notes": "Knee surgery"}],
        "audit_log": []})
    return m


def db(ap):
    return ap._hr_load_db()


def of_val(ap):
    d = db(ap)
    return json.dumps([[x for x in d.get(k, []) if "EMP-00002" in json.dumps(x)] for k in ("employees", "tasks", "documents", "pto_requests", "time_entries")],
                      sort_keys=True)


# ---- one's own
def test_a_day_with_hr_by_voice(ap):
    """Everything a crew member did in the HR Portal or asked Claude for, in the order a person would."""
    before = of_val(ap)
    out = ap.hr_my_time_off(ctx=ctx(SAM))
    assert "Vacation (PTO)" in out and "Sick" in out and "No requests yet" in out
    day = (datetime.date.today() + datetime.timedelta(days=40)).isoformat()
    sent = ap.hr_my_time_off_request(day, kind="vacation", note="family", ctx=ctx(SAM))
    assert sent.startswith("✅ Sent to HR") and "approve or decline" in sent
    (req,) = [r for r in db(ap)["pto_requests"] if r["employee_id"] == "EMP-00001"]
    assert (req["start_date"], req["end_date"], req["status"], req["type"]) == (day, day, "pending", "PTO (Vacation)")
    assert "waiting for HR" in ap.hr_my_time_off(ctx=ctx(SAM))
    assert ap.hr_my_clock("in", ctx=ctx(SAM)).startswith("✅ You're clocked in")
    assert "clocked in already" in ap.hr_my_clock("in", ctx=ctx(SAM))
    assert "You're clocked in since" in ap.hr_my_hours(ctx=ctx(SAM))
    assert ap.hr_my_clock("out", ctx=ctx(SAM)).startswith("✅ You're clocked out")
    assert "aren't clocked in" in ap.hr_my_clock("out", ctx=ctx(SAM))
    assert {t["employee_id"] for t in db(ap)["time_entries"]} == {"EMP-00001"}
    assert ap.hr_my_message("When is the holiday schedule out?", ctx=ctx(SAM)).startswith("✅ Sent to HR")
    assert "holiday schedule" in json.dumps(db(ap)) and of_val(ap) == before


def test_my_record_in_short(ap):
    out = ap.hr_my_info(ctx=ctx(SAM))
    for part in ("ZTEST Sam, Technician", "Every two weeks", "Mon 08:00-16:30", "For you to do for HR: 1", "Sign the handbook", "Ladder safety", "offer-letter.pdf"):
        assert part in out, (part, out)
    assert "HR checks the I-9" not in out                                   # that one is HR's to do
    assert "22.25" not in out and "HR Portal" in out                        # how much is never told here


@pytest.mark.parametrize("tool,args", [("hr_my_time_off", {}), ("hr_my_hours", {}), ("hr_my_info", {})])
def test_never_anything_of_somebody_else(ap, tool, args):
    ap.hr_my_clock("in", ctx=ctx(VAL))
    out = getattr(ap, tool)(ctx=ctx(SAM), **args)
    assert not [s for s in SECRETS if s in out], out


def test_no_tool_takes_a_name_or_a_number_of_somebody(ap):
    import inspect
    for n in MINE:
        p = set(inspect.signature(getattr(ap, n)).parameters)
        assert not p & {"employee_id", "id", "id_or_name", "name", "employee", "user"}, n


@pytest.mark.parametrize("args,why", [
    (dict(start_date="next friday"), "YYYY-MM-DD"), (dict(start_date=""), "YYYY-MM-DD"), (dict(start_date="2030-05-09", end_date="2030-05-01"), "before"),
    (dict(start_date="2030-05-01", end_date="2032-05-01"), "more than a year"), (dict(start_date="2030-05-01", kind="party"), "vacation, sick"),
    (dict(start_date="2030-05-01", half_day="noon"), "AM or PM"), (dict(start_date="2030-05-01", end_date="2030-05-02", half_day="AM"), "one day only")])
def test_a_request_that_makes_no_sense_isnt_sent(ap, args, why):
    out = ap.hr_my_time_off_request(ctx=ctx(SAM), **args)
    assert why in out and "Nothing was sent" in out and len(db(ap)["pto_requests"]) == 1


def test_the_same_days_arent_asked_for_twice(ap):
    assert "✅" in ap.hr_my_time_off_request("2030-05-06", "2030-05-10", ctx=ctx(SAM))
    assert "already asked" in ap.hr_my_time_off_request("2030-05-10", ctx=ctx(SAM))
    half = ap.hr_my_time_off_request("2030-06-03", half_day="pm", kind="sick", ctx=ctx(SAM))
    assert "PM, half day" in half and "Sick Day" in half


def test_who_gets_none_of_it(ap, monkeypatch):
    for n, a in (("hr_my_time_off", {}), ("hr_my_clock", {"way": "in"}), ("hr_my_message", {"message": "hi"})):
        assert "sign in" in getattr(ap, n)(ctx=None, **a) and "sign in" in getattr(ap, n)(ctx=ctx(None), **a)
    d = db(ap)
    d["employees"][0]["status"] = "Terminated"
    ap._hr_save_db(d)
    assert "record is closed" in ap.hr_my_time_off(ctx=ctx(SAM)) and "record is closed" in ap.hr_my_clock("in", ctx=ctx(SAM))
    d = db(ap)
    d["non_employee_users"] = [{"user_id": "ztest-val", "name": "ZTEST Val"}]
    ap._hr_save_db(d)
    assert "for employees" in ap.hr_my_info(ctx=ctx(VAL))
    monkeypatch.setattr(ap, "_hr_apps_turned_off", lambda *a, **k: True)
    assert ap.hr_my_hours(ctx=ctx(SAM)) == "❌ " + ap._HR_APPS_OFF_MESSAGE
    monkeypatch.setattr(ap, "_IS_SERVER_MODE", False)
    assert "server" in ap.hr_my_hours(ctx=ctx(SAM))


def test_no_time_clock_for_who_doesnt_clock_in(ap):
    d = db(ap)
    d["settings"] = {"time_clock_mode": "nobody"}
    ap._hr_save_db(d)
    assert "aren't asked to clock" in ap.hr_my_clock("in", ctx=ctx(SAM)) and "aren't asked to clock" in ap.hr_my_hours(ctx=ctx(SAM))


# ---- everybody else's: owner and managers
def test_every_hr_tool_is_one_or_the_other(ap):
    assert set(MINE) == ap._HR_TOOLS - ap._HR_ADMIN_TOOLS and len(ap._HR_ADMIN_TOOLS) == 21


@pytest.mark.parametrize("role,may", [("field_crew", False), ("staff", False), ("manager", True), ("owner", True), ("", False), ("boss", False)])
def test_hr_records_go_by_the_role(ap, role, may):
    for n in sorted(ap._HR_ADMIN_TOOLS):
        no = ap._server_refusal(n, {"ctx": ctx({"id": "x", "role": role})})
        assert (no == "") is may, (n, role)
    for n in MINE:
        assert ap._server_refusal(n, {"ctx": ctx({"id": "x", "role": role})}) == ""


def test_a_caller_nobody_knows_is_refused_and_the_server_itself_is_not(ap):
    assert ap._server_refusal("hr_get_employee", {"ctx": ctx(None)})
    assert ap._server_refusal("hr_get_employee", {}) == ""                 # its own window and timers: no request behind it


def test_lexis_calls_count_as_the_person(ap):
    token = ap._CALLER.set(dict(SAM))
    try:
        assert ap._server_refusal("hr_list_employees", {})
        assert ap._caller_now() == (SAM, True)
    finally:
        ap._CALLER.reset(token)


def test_consent_lists_are_for_the_office(ap):
    for n in ("list_sms_consents", "delete_sms_consent"):
        assert "office" in ap._server_refusal(n, {"ctx": ctx(SAM)}) and ap._server_refusal(n, {"ctx": ctx(dict(SAM, role="staff"))}) == ""


def test_a_personal_install_is_unchanged(ap, monkeypatch):
    monkeypatch.setattr(ap, "_IS_SERVER_MODE", False)
    for n in ("hr_get_employee", "delete_sms_consent"):
        assert ap._server_refusal(n, {"ctx": ctx(None)}) == ""
