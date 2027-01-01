"""What Lexi costs: counted in the monthly budget, a limit for each question, and for each person (David, 2026-12-25:
"Yes, add those"). No real key, budget, or record is touched."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lexi import spending  # noqa: E402
from test_lexi_sprint4 import FakeExecutor, FakeProvider, _session, _text  # noqa: E402

OWNER = {"id": "dee", "name": "Dee", "role": "owner", "mode": "server"}
MANAGER = {"id": "mo", "name": "Mo", "role": "manager", "mode": "server"}
CREW = {"id": "sam", "name": "Sam", "role": "field_crew", "mode": "server"}
MODEL = "claude-sonnet-5-5"


@pytest.fixture(autouse=True)
def _prices(monkeypatch):
    try:
        import task_queue_automation  # noqa: F401
    except ImportError:                                         # a copy without the agents: the same price
        import types
        monkeypatch.setitem(sys.modules, "task_queue_automation", types.SimpleNamespace(
            run_cost=lambda model, u: (u.get("input", 0) * 2 + u.get("output", 0) * 10) / 1e6))


def priced(rounds, usage=None):
    """A provider whose every call costs about 11 cents."""
    base = FakeProvider(rounds, usage=usage or {"input": 50_000, "output": 1_000})

    def call(system, messages, tools):
        call.calls += 1
        r = base(system, messages, tools)
        r["model"] = MODEL
        return r
    call.calls, call.ready, call.provider = 0, base.ready, "claude_api"
    return call


def lexi(tmp_path, monkeypatch, provider, who=OWNER, budget=0.5, ex=None):
    sess, _ = _session(tmp_path, monkeypatch, FakeProvider([]), ex or FakeExecutor(), identity=who, budget=budget)
    sess.operate_engine.provider = provider
    return sess


def test_the_limit_is_for_one_question_not_for_the_whole_day(tmp_path, monkeypatch):
    p = priced([("Sunny.", [])] * 12)
    sess = lexi(tmp_path, monkeypatch, p, budget=0.15)
    for i in range(12):
        assert "budget" not in _text(sess.message(f"weather in town number {i}"))
    assert p.calls == 12
    row = spending.people()[0]
    assert (row["name"], row["questions"]) == ("Dee", 12) and row["cost"] == pytest.approx(12 * 0.11, rel=0.05)


def test_a_question_with_two_calls_counts_once(tmp_path, monkeypatch):
    sess = lexi(tmp_path, monkeypatch, priced([("", [("get_weather", {})]), ("Sunny.", [])]))
    sess.message("weather?")
    row = spending.people()[0]
    assert row["questions"] == 1 and row["cost"] == pytest.approx(0.22, rel=0.05)


def test_the_used_up_company_budget_stops_the_ai_but_not_the_free_help(tmp_path, monkeypatch):
    monkeypatch.setattr(spending, "company_budget", lambda: (0.0, 20.0))
    p = priced([("Sunny.", [])])
    sess = lexi(tmp_path, monkeypatch, p, who=CREW)
    said = _text(sess.message("weather in town"))
    assert "$20" in said and "owner can raise it" in said and p.calls == 0
    assert "used up" not in _text(sess.message("what can you do"))
    boss = lexi(tmp_path / "b", monkeypatch, p)
    assert "Small Business tab" in _text(boss.message("weather in town"))


def test_no_company_budget_set_still_answers(monkeypatch):
    monkeypatch.setattr(spending, "company_budget", lambda: (0.0, 0.0))
    assert spending.why_not(CREW) == ""


def test_a_person_who_reached_their_limit_waits_and_others_dont(tmp_path, monkeypatch):
    spending.set_limit("0.10")
    p = priced([("Sunny.", [])] * 5)
    sam = lexi(tmp_path, monkeypatch, p, who=CREW)
    assert "Sunny" in _text(sam.message("weather in town"))
    said = _text(sam.message("weather in the city"))
    assert "allowance" in said and "$0.10" in said and p.calls == 1
    mo = lexi(tmp_path / "b", monkeypatch, p, who=MANAGER)
    assert "Sunny" in _text(mo.message("weather in town"))


def test_the_limit_is_the_same_for_everyone():
    """David, 2026-12-25: no limit for one person; one per person "always the same for everyone"."""
    import inspect
    spending.set_limit(1)
    for who in (OWNER, CREW, MANAGER):
        assert spending.why_not(who) == ""
        spending.record(who, "claude_api", MODEL, {"input": 1}, 2.0)
        assert "$1.00" in spending.why_not(who)
    assert "Lexi by person" in spending.why_not(OWNER) and "owner can raise it" in spending.why_not(CREW)
    spending.set_limit("$5")
    assert not any(spending.why_not(w) for w in (OWNER, CREW, MANAGER))
    spending.set_limit("")
    assert spending.limit() is None
    assert list(inspect.signature(spending.set_limit).parameters) == ["value"]      # nobody can be singled out


def test_on_a_personal_install_there_is_no_limit_per_person():
    """David, 2026-12-25: not needed in personal mode. One set before the button went away must not stop her."""
    me = {"id": "david", "name": "David", "role": "owner", "mode": "personal"}
    spending.set_limit(1)
    spending.record(me, "claude_api", MODEL, {}, 2.0)
    spending.record({"id": "owner"}, "claude_api", MODEL, {}, 1.0)
    assert spending.why_not(me) == ""
    said = spending.words(me)
    assert "$3.00 for 2 questions" in said and "David:" not in said


@pytest.mark.parametrize("bad", ["abc", "-1", "nan", "10001", "1.2.3"])
def test_a_bad_limit_is_refused(bad):
    with pytest.raises(ValueError):
        spending.set_limit(bad)
    assert spending.limit() is None


def test_a_new_month_starts_at_zero():
    nov = datetime(2026, 11, 30, 23).astimezone()                  # the month is this PC's (2026-12-31)
    spending.set_limit(1)
    spending.record(CREW, "claude_api", MODEL, {}, 3.0, now=nov)
    assert spending.why_not(CREW, now=nov)
    dec = datetime(2026, 12, 1, 1).astimezone()
    assert spending.why_not(CREW, now=dec) == ""
    assert spending.people(dec) == [] and spending.limit() == 1


def test_guide_answers_are_paid_for_too_and_fall_back_to_the_guides_own_words(tmp_path, monkeypatch):
    import test_lexi_manual_debug as md
    p = priced([("1. Open Estimator. 2. Review the lines.", [])] * 3)
    ex = md.SlowExecutor()
    sess = md._session(tmp_path, ex, provider=p)
    try:
        answer = sess.manual_engine.answer(sess, "How does the estimator app work?", lang="en")
        assert "Review the lines" in answer["text"] and p.calls == 1
        assert spending.people()[0]["cost"] == pytest.approx(0.11, rel=0.05)
        monkeypatch.setattr(spending, "company_budget", lambda: (0.0, 20.0))
        free = sess.manual_engine.answer(sess, "How does the estimator app work?", lang="en")
        assert "stimator" in free["text"] and "Review the lines" not in free["text"] and p.calls == 1
    finally:
        ex.release.set()


def test_what_was_approved_is_told_when_the_money_runs_out_right_after(tmp_path, monkeypatch):
    ex = FakeExecutor()
    p = priced([("", [("send_email", {"to": "a@b.c", "subject": "Hi", "body": "Hello"})]), ("Sent.", [])])
    sess = lexi(tmp_path, monkeypatch, p, ex=ex)
    sess.message("email a@b.c hello")
    assert sess._operate_continuation
    monkeypatch.setattr(spending, "company_budget", lambda: (0.0, 20.0))
    res = sess.operate_engine.resume(sess, True)
    assert "Done: send email" in res["text"] and "used up" in res["text"] and p.calls == 1
    assert "Nothing was changed" not in res["text"]


def test_an_approved_request_isnt_paid_for_twice_in_its_task(tmp_path, monkeypatch):
    p = priced([("", [("send_email", {"to": "a@b.c", "subject": "Hi", "body": "Hello"})]), ("Sent.", [])])
    sess = lexi(tmp_path, monkeypatch, p)
    sess.message("email a@b.c hello")
    res = sess.operate_engine.resume(sess, True)
    assert res["cost_usd"] == pytest.approx(0.11, rel=0.05)
    assert spending.people()[0]["cost"] == pytest.approx(0.22, rel=0.05)


def test_fifty_people_at_once_are_all_written_down():
    def ask(i):
        for _ in range(4):
            spending.record({"id": f"p{i}", "name": f"P {i}"}, "claude_api", MODEL, {"input": 10, "output": 5}, 0.01)
    with ThreadPoolExecutor(50) as pool:
        list(pool.map(ask, range(50)))
    rows = spending.people()
    assert len(rows) == 50 and all(r["questions"] == 4 and r["cost"] == pytest.approx(0.04) for r in rows)


def test_a_record_that_cant_be_written_never_loses_the_answer(tmp_path, monkeypatch):
    (tmp_path / "file").write_text("x")
    monkeypatch.setattr(spending, "db_path", lambda: tmp_path / "file" / "lexi.db")
    sess = lexi(tmp_path, monkeypatch, priced([("Sunny.", [])]))
    assert "Sunny" in _text(sess.message("weather in town"))


@pytest.mark.parametrize("said,yes", [
    ("how much have you cost this month?", True), ("Lexi, how much did you cost", True), ("who used you the most", True),
    ("what's my allowance", True), ("your costs", True), ("how much did we spend on Lexi", True), ("how much did the team cost", False),
    ("how much does a roof cost", False), ("how much did the Smith job cost", False), ("what did I spend on lumber", False),
    ("how much have I spent", False), ("my usage of materials", False)])
def test_what_counts_as_asking_her_cost(said, yes):
    assert spending.asked(said) is yes


def test_she_says_what_she_cost_to_those_who_may_know(tmp_path, monkeypatch):
    spending.record(OWNER, "claude_api", MODEL, {}, 1.0)
    spending.record(CREW, "claude_api", MODEL, {}, 0.5)
    p = priced([])
    text = _text(lexi(tmp_path, monkeypatch, p, who=MANAGER).message("how much have you cost this month?"))
    assert "$1.50 for 2 questions" in text and "Sam: $0.50" in text and "$20 budget" in text and p.calls == 0
    mine = _text(lexi(tmp_path / "b", monkeypatch, p, who=CREW).message("how much have you cost this month?"))
    assert "$0.50" in mine and "Dee" not in mine and "1.50" not in mine


def test_the_owner_sees_the_whole_team(tmp_path, monkeypatch):
    import types
    (tmp_path / "users.json").write_text(json.dumps({"users": {
        "tok-1": {"name": "Dee", "role": "owner"}, "tok-2": {"name": "Sam  & Hill", "role": "field_crew", "id": 7},
        "tok-3": {"name": "Gone", "role": "staff", "status": "suspended"}}}))
    monkeypatch.setitem(sys.modules, "task_queue_automation", types.SimpleNamespace(AI_PROWLER_HOME=tmp_path))
    assert spending.team() == [("dee", "Dee", "owner"), ("sam-hill", "Sam  & Hill", "field_crew")]
    spending.record(OWNER, "claude_api", MODEL, {}, 1.0)
    from lexi import gui_costs
    rows = dict(gui_costs.rows())
    assert rows["dee"] == ("Dee", "owner", 1, "$1.00")
    assert rows["sam-hill"] == ("Sam  & Hill", "field crew", 0, "$0.00")
    assert "tok-" not in str(rows)


def test_both_files_are_shipped():
    for rel in ("AI-Prowler-Setup.iss", "scripts/release.py"):
        if not (ROOT / rel).exists():
            pytest.skip("not in this copy")
        text = (ROOT / rel).read_text(encoding="utf-8", errors="replace").replace("\\", "/")
        assert "lexi/spending.py" in text and "lexi/gui_costs.py" in text
