"""Lexi's fixed answers only for questions that are about them; everything else goes to the AI (2026-12-31).

The owner, with a picture of "Can you give me a summary of the ... trust" answered by "What's pending: 22 things need attention": "it keep
repeating the summary of end of day over after each question". Any question with "summary", "pending" or "today" in it got that list, and
one with "model" or "install" in it got the AI key's or the setup's answer.
Run: run_tests.bat tests\\lexi\\test_lexi_shortcuts_stay_out.py
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import session as lexi_session  # noqa: E402
from lexi.session import LexiSession  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402
from lexi.summaries import parse_summary_request  # noqa: E402

FOR_THE_AI = [
    "Can you give me a summary of the Smith family trust",
    "Summarize the Norwood contract",
    "summarize that for me",
    "Give me a summary of what we quoted Crabby's",
    "Is the permit for the Oak Street job still pending?",
    "What did I promise Maria today?",
    "How many windows did we clean today?",
    "Which invoices from Bamboo Trading are overdue?",
    "What does the pump need, a new seal or a new motor?",
    "What is the model number of the pressure washer?",
    "How much should I charge to install a gate?",
    "Who is the internet provider at the Pine Avenue building?",
]
FIXED = {
    "what's pending?": "pending", "What's pending today": "pending", "what needs me": "needs_you", "morning briefing": "morning",
    "end of day": "eod", "Can you give me my end of day summary please": "eod", "summarize my day": "pending", "summary": "pending",
    "What's on today?": "pending", "CRM summary": "crm", "what jobs are overdue": "jobs", "any pending tickets?": "desk",
    "Hey Lexi, what do I have today?": "pending", "give me a quick summary": "pending"}


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    for k in ("LEXI_DEBUG_PATH", "LEXI_AUDIT_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_JOBS_DB", "LEXI_ESTIMATOR_DB", "LEXI_HR_DB", "LEXI_SETUP_PROGRESS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(lexi_session._audit_store, "path", tmp_path / "audit.jsonl")
    store = SettingsStore(tmp_path / "s.json")
    s = LexiSession({"id": "ownerA", "name": "Owner", "role": "owner", "mode": "personal"}, store=store)
    store.update(s.user_id, s.device_class, {"mode": "both", "enabled": True})
    s.location = {"app": "desktop_gui", "route": "", "screen": "", "record": None}
    went = []
    monkeypatch.setattr(LexiSession, "_operate_reply", lambda self, text, *a, **k: went.append("ai") or [])
    monkeypatch.setattr(LexiSession, "summary_action", lambda self, kind="pending", **k: went.append(kind) or [])
    monkeypatch.setattr(LexiSession, "setup_action", lambda self, *a, **k: went.append("setup") or [])
    monkeypatch.setattr(LexiSession, "task_action", lambda self, *a, **k: went.append("ai") or [])
    s.went = went
    return s


@pytest.mark.parametrize("question", FOR_THE_AI)
def test_a_real_question_reaches_the_ai(lexi, question):
    lexi.message(question)
    assert lexi.went == ["ai"]


@pytest.mark.parametrize("question", FIXED)
def test_the_fixed_ones_still_work(lexi, question):
    lexi.message(question)
    assert lexi.went == [FIXED[question]] and parse_summary_request(question) == FIXED[question]


@pytest.mark.parametrize("question", ["help me set up", "install AI-Prowler", "how is my setup"])
def test_the_setup_still_answers(lexi, question):
    lexi.message(question)
    assert lexi.went == ["setup"]


@pytest.mark.parametrize("question", ["which AI are you using?", "is my API key saved?", "what model do you use", "AI provider"])
def test_which_ai_still_answers(lexi, question):
    lexi.message(question)
    assert lexi.went == []


# ---------------------------------------------------------------- with an AI ready, real questions are the AI's (2026-12-31)

WORK = [
    "How do I clean hard water stains off a window?", "How do I price a small fence job?", "How do I get Crabby's to pay their invoice?",
    "Which app did Maria use to pay?", "What did you do about the leak report?", "Can you help me write a letter to a customer?",
    "Explain how the pump warranty works", "How much did we spend on this job?", "Where am I supposed to be at 2 PM?", "How do I add a customer?",
    "Help me set a price for gutters", "How do I onboard a new helper?", "What can you tell me about Crabby's?"]
OWN = {"what can you do?": "_help_reply", "help": "_help_reply", "repeat that": "_repeat_last_reply", "what's pending?": "pending", "help me set up": "setup",
       "what did you do today?": "operate_action"}


@pytest.fixture
def ready(lexi, monkeypatch):
    state = {"ready": True, "open": True, "claude": True, "grok": False, "muse": False, "selected": "claude", "note": ""}
    monkeypatch.setattr(lexi_session, "provider_status", lambda *a, **k: dict(state))
    monkeypatch.setattr(lexi_session.spending, "why_not", lambda *a, **k: state.get("why", ""))
    for n in ("_help_reply", "_repeat_last_reply", "operate_action", "_howto_reply", "_howto_ask"):
        monkeypatch.setattr(LexiSession, n, lambda self, *a, _n=n, **k: lexi.went.append(_n) or [])
    lexi.state = state
    return lexi


@pytest.mark.parametrize("question", WORK + FOR_THE_AI)
def test_with_an_ai_a_real_question_is_the_ais(ready, question):
    ready.message(question)
    assert ready.went == ["ai"]


@pytest.mark.parametrize("question", OWN)
def test_her_own_commands_never_wait_for_the_ai(ready, question):
    ready.message(question)
    assert ready.went == [OWN[question]]


@pytest.mark.parametrize("off", [{"ready": False}, {"why": "This month's AI budget is used up"}])
def test_without_an_ai_her_own_help_answers(ready, off):
    ready.state.update(off)
    ready.message("How do I add a customer?")
    assert ready.went == ["_howto_ask"]


def test_an_approval_never_goes_to_the_ai(ready):
    ready.create_pending(tool="send_email", summary="Send it to Bob", destructive=False)
    ready.message("yes")
    assert ready.went == [] and ready.pending
    ready.message("no")
    assert ready.went == [] and not ready.pending


@pytest.mark.parametrize("result,want", [
    ({"local": "howto", "question": "How do I add a customer?"}, "_howto_ask"), ({"local": "howto", "question": "How do I read the moon?"}, "_howto_reply"),
    ({"local": "pending", "args": {"kind": "eod"}}, "eod"), ({"local": "pending", "args": {"kind": "nonsense"}}, "pending")])
def test_the_ai_can_use_her_own_help(ready, result, want):
    ready._local_reply(result, "x")
    assert ready.went == [want]


def test_the_ai_is_told_about_them():
    from lexi import actions
    tools = {t["name"]: t for t in actions.local_tool_defs()}
    assert "Not for a summary" in tools["lexi_pending"]["description"]
    assert "Only for using AI-Prowler" in tools["lexi_howto"]["description"] and "lexi_pending" in actions.PERSONA


def test_the_ai_on_this_pc_has_no_budget_to_use_up(monkeypatch):
    import desk_agent_providers as prov
    from lexi import spending
    monkeypatch.setattr(spending, "company_budget", lambda: (0, 25))
    monkeypatch.setattr(prov, "local_on", lambda: False)
    assert "used up" in spending.why_not({"role": "owner"})
    monkeypatch.setattr(prov, "local_on", lambda: True)
    assert spending.why_not({"role": "owner"}) == ""
