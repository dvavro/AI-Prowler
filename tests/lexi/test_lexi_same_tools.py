"""Lexi instead of Claude chat on a phone (David, 2026-12-25: "Can you start building one and two and three?"): field crew get the tools the
server lets them have, talking gives the same tools as typing, and private records are shown, never read out. No model, nothing real."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lexi import policy, server_limits as sl  # noqa: E402
from test_lexi_sprint4 import FakeExecutor, FakeProvider, _session, _text  # noqa: E402

ROLES = ("owner", "manager", "staff", "field_crew")


def who(role, mode="server"):
    return {"id": "ana", "name": "Ana", "role": role, "mode": mode}


def offered(role, mode, install):
    return {t["name"] for t in policy.offered_tools(mode=mode, role=role, phase=4, install_mode=install)}


def lexi(tmp_path, monkeypatch, rounds, role="owner", install="server", mode="both", ex=None):
    ex = ex or FakeExecutor()
    have = {t["name"] for t in ex.list_tools()}
    extra = [n for r in rounds for n, _a in r[1] if n not in have]
    if extra:
        listed = ex.list_tools() + [{"name": n, "description": n.replace("_", " "), "inputSchema": {"type": "object", "properties": {}}}
                                    for n in extra]
        ex.list_tools = lambda: listed
    s, _ = _session(tmp_path, monkeypatch, FakeProvider(rounds), ex, identity=who(role, install))
    s.set_mode(mode)
    return s, ex


def spoken(events):
    return " ".join(e.get("spoken_text") or "" for e in events if e.get("type") == "transcript" and e.get("role") == "lexi")


# ---- talking and typing
@pytest.mark.parametrize("install", ["server", "personal"])
@pytest.mark.parametrize("role", ROLES)
def test_talking_gives_the_same_tools_as_typing(role, install):
    typed = offered(role, "printed", install)
    assert typed == offered(role, "voice", install) == offered(role, "both", install) and typed
    if role == "owner":
        assert {"est_get_estimate", "get_ticket_updates", "optimize_route"} <= typed
        assert ("hr_get_employee" in typed) == (install == "server")            # HR is only on a server


def test_a_change_heard_not_typed_to_a_setting_gets_a_card(tmp_path, monkeypatch):
    call = [("", [("agent_budget_update", {"monthly_cents": 5000})]), ("Done.", [])]
    s, ex = lexi(tmp_path, monkeypatch, call)
    s.message("raise the estimator's budget to fifty dollars")
    assert s.pending and not [c for c in ex.calls if c[0] == "agent_budget_update"]
    meta = policy.get_tool("agent_budget_update")
    assert policy.spoken_needs_card(meta, "voice") and not policy.spoken_needs_card(meta, "printed")
    assert not policy.spoken_needs_card(policy.get_tool("est_get_estimate"), "voice")          # reading needs none


def test_she_reads_an_estimate_herself_and_opens_the_app_only_for_drawings(tmp_path, monkeypatch):
    s, ex = lexi(tmp_path, monkeypatch, [("", [("est_get_estimate", {"estimate_id": 7})]), ("The Miller roof is $4,000.", [])])
    assert "$4,000" in _text(s.message("read me the figures on the Miller roof estimate"))
    assert [c for c in ex.calls if c[0] == "est_get_estimate"]
    s, ex = lexi(tmp_path / "b", monkeypatch, [("", [("plan_get_crop", {"sheet_id": 7})]), ("x", [])])
    assert "opening" in _text(s.message("crop the plan sheet for the kitchen")) and not ex.calls


# ---- private records
def test_an_employees_record_is_shown_not_read_out(tmp_path, monkeypatch):
    s, _ = lexi(tmp_path, monkeypatch, [("", [("hr_get_employee", {"employee_id": "E1"})]), ("Ben Low earns $31 an hour.", [])])
    ev = s.message("what does the file on employee Ben Low say")
    assert "$31" in _text(ev) and "$31" not in spoken(ev) and "on your screen" in spoken(ev)
    assert not any("$31" in str(e.get("caption_text") or "") for e in ev)
    again = s.message("say that again")
    assert "$31" in _text(again) and "$31" not in spoken(again)
    back = s.message("read the transcript")
    assert "$31" not in str([e.get("speech_chunks") for e in back]) + spoken(back)
    s.operate_engine.provider = FakeProvider([("He makes $31 an hour.", []), ("The Miller job is on Friday.", [])])
    assert "$31" not in spoken(s.message("and his pay was how much"))         # answered from the conversation, no tool
    assert "Friday" in spoken(s.message("and the Miller job is when"))
    later = s.message("where am I")                       # only that answer, not everything after it
    assert "on your screen" not in spoken(later) or "private" not in spoken(later)


def test_a_private_change_is_approved_on_the_screen(tmp_path, monkeypatch):
    s, _ = lexi(tmp_path, monkeypatch, [("", [("hr_update_employee", {"employee_id": "E1", "pay_rate": "33"})]), ("Updated to $33.", [])])
    ev = s.message("set the pay of Ben Low to thirty three")
    assert s.pending and "33" not in spoken(ev) and "check the card" in spoken(ev)
    action, token = s.pending
    out = s.resolve_pending(action_id=action.action_id, token=token, method="tap")
    assert out["ok"] and "$33" in _text(out["events"]) and "33" not in spoken(out["events"])


def test_siri_never_hears_it_either(tmp_path, monkeypatch):
    from lexi import panel
    s, _ = lexi(tmp_path, monkeypatch, [("", [("hr_get_employee", {"employee_id": "E1"})]), ("Ben Low earns $31 an hour.", [])])
    status, out = panel.ask_reply(s, who("owner"), {"text": "what does the file on employee Ben Low say"})
    assert status == 200 and "31" not in out["say"]


# ---- field crew
def test_crew_get_their_own_work_and_nothing_of_the_office():
    crew = offered("field_crew", "both", "server")
    assert crew == sl.CREW_TOOLS and len(crew) > 55
    assert {"search_documents", "send_sms", "add_mileage_trip", "update_job_spreadsheet", "create_ticket", "get_sms_thread"} <= crew
    for n in crew:
        assert not n.startswith(("crm_", "bid_", "agent_", "takeoff_")) and "invoice" not in n and "price" not in n, n
        if n.startswith("hr_"):                                                       # 2026-12-27: their own HR things, nobody else's
            assert n.startswith("hr_my_") and n in policy.SCREEN_ONLY | {"hr_my_clock"}, n
    from estimator.mcp_tools.est_tools import FIELD_TOOLS
    assert {n for n in crew if n.startswith(("est_", "plan_", "symbol_"))} <= FIELD_TOOLS        # and estimates to look at
    # the server doesn't keep these to the person, so Lexi doesn't offer them to crew
    assert not crew & {"get_daily_mileage", "check_sms_replies", "check_whatsapp_replies", "list_sms_contacts_with_replies", "create_job",
                       "mileage_settings", "export_mileage_log", "delete_job", "create_quote", "get_ar_aging_report"}
    assert all(policy.get_tool(n) for n in sl.CREW_TOOLS)


def test_crew_ask_for_time_off_by_voice(tmp_path, monkeypatch):
    """What they used Claude chat for (2026-12-27): she fills it in, they approve it on the screen, and nothing private is read out."""
    ask = [("", [("hr_my_time_off_request", {"start_date": "2030-05-06"})]), ("Sent to HR.", [])]
    s, ex = lexi(tmp_path, monkeypatch, ask, role="field_crew", mode="voice")
    ev = s.message("ask HR for the sixth of May off")
    assert s.pending and not [c for c in ex.calls if c[0] == "hr_my_time_off_request"] and "2030" not in spoken(ev)
    action, token = s.pending
    assert s.resolve_pending(action_id=action.action_id, token=token, method="tap")["ok"]
    assert [c for c in ex.calls if c[0] == "hr_my_time_off_request"]
    s, ex = lexi(tmp_path / "b", monkeypatch, [("", [("hr_my_time_off", {})]), ("You have 7 vacation days left.", [])], role="field_crew", mode="voice")
    ev = s.message("how many vacation days do I have left")
    assert "7 vacation" in _text(ev) and "7 vacation" not in spoken(ev) and [c for c in ex.calls if c[0] == "hr_my_time_off"]


def test_crew_hear_the_total_of_an_estimate(tmp_path, monkeypatch):
    s, ex = lexi(tmp_path, monkeypatch, [("", [("est_get_estimate", {"estimate_id": 7})]), ("The Miller roof is $4,000.", [])], role="field_crew")
    assert "$4,000" in spoken(s.message("what's the total on the Miller roof estimate")) and [c for c in ex.calls if c[0] == "est_get_estimate"]
    s, ex = lexi(tmp_path / "b", monkeypatch, [("", [("est_calculate", {"estimate_id": 7})]), ("I can't.", [])], role="field_crew")
    s.message("recalculate the Miller roof estimate")
    assert not s.pending and not [c for c in ex.calls if c[0] == "est_calculate"]


def test_crew_texting_a_customer_sees_the_card_first(tmp_path, monkeypatch):
    s, ex = lexi(tmp_path, monkeypatch, [("", [("send_sms", {"to": "Torres", "message": "20 minutes away"})]), ("Sent.", [])], role="field_crew")
    s.message("text Torres that we're twenty minutes away")
    assert s.pending and not [c for c in ex.calls if c[0] == "send_sms"]


def test_crew_cant_mail_the_servers_files(tmp_path, monkeypatch):
    call = [("", [("send_email", {"to": "x@y.z", "subject": "a", "body": "b", "attachment_path": "C:/company/payroll.xlsx"})]), ("I can't.", [])]
    s, ex = lexi(tmp_path, monkeypatch, call, role="field_crew")
    s.message("email the payroll file to x@y.z")
    assert not s.pending and not [c for c in ex.calls if c[0] == "send_email"]
    assert sl.arg_refusal(who("staff"), "send_email", {"attachment_path": "a"}) == ""
    assert sl.arg_refusal(who("field_crew"), "send_email", {"to": "a"}) == ""


def test_staff_can_text_and_mail_as_they_can_from_claude():
    staff = offered("staff", "both", "server")
    assert {"send_sms", "send_email", "create_invoice", "build_daily_route"} <= staff
    assert not staff & {"voice_calls", "crm_credentials", "hr_get_employee", "backup_job_database"}
