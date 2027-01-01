"""Three problems seen in a real AI Log (2026-12-31), each reproduced here before it was fixed (AQ-..). No real AI calls.

1. The Reviewer's notes were thrown away because they held correct sums ("quantity x unit cost", "these lines make up
   $4,587.19"): 19 of 20 answers were refused, 5 of 6 reviews were lost.
2. The Reviewer was never told that a line's total holds waste, overhead, profit and tax, so 18 of 20 answers warned that
   the totals "don't equal quantity x unit cost".
3. The background check and a person making the quote ran the same task at the same time: 21 answers were paid for twice.
"""
import json
import re
import threading
import time
from decimal import Decimal

import pytest

from estimator.agents import providers, queue, roles
from estimator.context import personal_context
from estimator.database import open_database
from estimator.director import watch
from estimator.estimating import quick, service

CTX = personal_context()
GARAGE = {"area_sqft": 850, "material": "coating_poly", "coat_prep": "grind", "coat_chips": "full", "coat_topcoat": True,
          "coat_crack_lf": 10}                                                    # the real job's answers


class Fake:
    """Stands in for the AI. answer(role facts) makes the reply; slow = how long it thinks."""

    def __init__(self):
        self.calls, self.slow = [], 0.0
        self.answer = lambda pack: [{"action": "no_action"}]

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        pack = json.loads(user)
        self.calls.append({"system": system, "pack": pack})
        time.sleep(self.slow)
        got = self.answer(pack)
        if isinstance(got, Exception):
            raise got
        return json.dumps({"actions": got, "summary": "ok"}), {"input": 2000, "output": 500}

    def cost(self, model, usage):
        return 0.009


@pytest.fixture
def ai(db):
    f = Fake()
    providers.set_provider(f)
    service.save_markups(db, CTX, overhead_pct="0.10", profit_pct="0.10")        # as on the real job
    for role in ("reviewer", "bid_writer"):
        roles.update_role(db, CTX, role, {"provider": "claude_api"}, confirm=True)
    yield f
    providers.set_provider(None)


def test_the_free_ai_on_this_pc_isnt_stopped_by_the_budget(db, ai, monkeypatch):  # AQ-Q1 (2026-12-31)
    monkeypatch.setattr(roles, "spent", lambda *a, **k: {"today": {"micros": 10**9}, "this_month": {"micros": 10**9}})
    monkeypatch.setattr(roles, "limits_off", lambda: False)
    assert roles.budget_left(db, CTX.company_id)[0] is False
    assert roles.budget_left(db, CTX.company_id, provider="claude_api")[0] is False
    assert roles.budget_left(db, CTX.company_id, provider="open_api") == (True, "")
    task_for(db, "reviewer")
    assert queue.run(db, CTX)["paused"] and not ai.calls
    monkeypatch.setattr(providers, "in_use", lambda p, pictures=False: "open_api" if p in providers.API_PROVIDERS and not pictures else p)
    assert not queue.run(db, CTX)["paused"] and ai.calls


def test_the_bid_writer_is_told_the_customer_reads_it():  # AQ-Q2 (Qwen4 wrote "$0.15/sq ft" and "estimate line" to the customer)
    said = queue.prompt("bid_writer")
    assert "never mention unit prices" in said and "estimate line" in said


def cents(text):
    return int(Decimal(re.sub(r"[$,]", "", text)) * 100)


def usd(c):
    return f"${c / 100:,.2f}"


def task_for(db, role):
    e = service.create_estimate(db, CTX, "Garage floor")
    e = service.add_trade(db, CTX, e["id"], "flooring", e["rev"])
    quick.answer(db, CTX, e["id"], "flooring", GARAGE, e["rev"])
    rev = service.get_estimate(db, CTX, e["id"])["rev"]
    key = f"{'bid' if role == 'bid_writer' else 'review'}:{e['id']}:{rev}"       # as enqueue_due names them
    db.execute("INSERT INTO agent_tasks (company_id, role, dedupe_key, estimate_id, state, created_at, updated_at)"
               " VALUES (?,?,?,?,'queued',?,?)", (CTX.company_id, role, key, e["id"], queue._now(), queue._now()))
    return e["id"]


def lines_of(pack):
    return [ln for s in pack["estimate"]["sections"] for ln in s["lines"]]


def real_review(pack):
    """The review that was refused 4 times on the real job, with this estimate's own numbers."""
    lines, total = lines_of(pack), cents(pack["estimate"]["total"])
    grind, rest = lines[0], lines[1:]
    base = int(Decimal(grind["quantity"].replace(",", "")) * cents(grind["unit_cost"]))
    return [{"action": "flag", "severity": "warning", "message": f"{len(rest)} of {len(lines)} lines use sample prices. They make up "
             f"{usd(sum(cents(x['total']) for x in rest))} of the {usd(total)} total."},
            {"action": "review_note", "body": f"Grind: {grind['quantity']} x {grind['unit_cost']} = {usd(base)}."},
            {"action": "review_note", "body": "Crack fill is only 10 lf on an 850 sqft slab. Measure the joints."},
            {"action": "review_note", "body": f"The total is {usd(round(total / 850))} per sqft over 850 sqft."}]


def notes(db):
    return " | ".join(n["message"] for n in watch.inbox(db, CTX)["notices"])


# ---------------------------------------------------------------- 1. correct sums

def test_a_review_with_correct_sums_is_kept(db, ai):  # AQ-01
    task_for(db, "reviewer")
    ai.answer = real_review
    ran = queue.run(db, CTX)["ran"][0]
    assert ran["state"] == "done", f"the whole review was refused: {ran['error']}"
    said = notes(db)
    for part in ("They make up", "Grind: 850", "Measure the joints", "per sqft"):
        assert part in said


def test_one_made_up_number_drops_only_that_note(db, ai):  # AQ-02
    task_for(db, "reviewer")
    ai.answer = lambda pack: [{"action": "review_note", "body": "Measure the joints."},
                              {"action": "review_note", "body": "This should cost $9,999."}]
    ran = queue.run(db, CTX)["ran"][0]
    assert ran["state"] == "done", f"the good note was lost too: {ran['error']}"
    assert "Measure the joints" in notes(db) and "9,999" not in notes(db)


def test_a_review_of_made_up_numbers_only_is_still_refused(db, ai):  # AQ-03 (true before and after)
    task_for(db, "reviewer")
    ai.answer = lambda pack: [{"action": "review_note", "body": "This should cost $9,999."}]
    ran = queue.run(db, CTX)["ran"][0]
    assert ran["state"] == "queued" and "$9,999" in ran["error"]


def test_what_a_customer_reads_keeps_the_strict_rule(db, ai):  # AQ-04 (true before and after)
    task_for(db, "bid_writer")
    ai.answer = lambda pack: [{"action": "draft_bid", "scope_text": "Coat the floor. " + real_review(pack)[0]["message"]}]
    ran = queue.run(db, CTX)["ran"][0]
    assert ran["state"] == "queued" and "never invent" in ran["error"]


# ---------------------------------------------------------------- 2. what a line's total holds

def test_the_reviewer_can_see_what_a_line_total_holds(db, ai):  # AQ-05
    task_for(db, "reviewer")
    queue.run(db, CTX)
    call = ai.calls[0]
    for ln in lines_of(call["pack"]):
        base = int(Decimal(ln["quantity"].replace(",", "")) * cents(ln["unit_cost"]))
        assert base != cents(ln["total"])                       # so to a reader the line looks wrong...
        parts = ln.get("total_is_made_of")
        assert parts, f"nothing tells the AI why {ln['description']}: {usd(base)} shows as {ln['total']}"
        assert sum(cents(v) for v in parts.values()) == cents(ln["total"]) and cents(parts["quantity x unit cost"]) == base
    assert "overhead" in call["system"] and "total_is_made_of" in call["system"]


def test_the_bid_writer_isnt_given_the_markups(db, ai):  # AQ-06 (true before and after)
    task_for(db, "bid_writer")
    queue.run(db, CTX)
    assert "total_is_made_of" not in json.dumps(ai.calls[0]["pack"]) and "profit" not in json.dumps(ai.calls[0]["pack"])


# ---------------------------------------------------------------- 3. the same task twice

def at_once(*jobs):
    """Run each job in its own thread with its own database connection, like two programs do."""
    out, problems = [None] * len(jobs), []

    def go(i, job):
        conn = open_database()
        try:
            out[i] = job(conn)
        except Exception as exc:  # noqa: BLE001
            problems.append(exc)
        finally:
            conn.close()
    threads = [threading.Thread(target=go, args=(i, j)) for i, j in enumerate(jobs)]
    for t in threads:
        t.start()
        time.sleep(0.3)                                         # the second starts while the first is thinking
    for t in threads:
        t.join(30)
    assert not problems, problems
    return out


@pytest.mark.parametrize("role", ["reviewer", "bid_writer"])
def test_two_checks_at_once_pay_once(db, ai, role):  # AQ-07
    task_for(db, role)
    ai.slow = 1.5
    ai.answer = lambda pack: ([{"action": "draft_bid", "scope_text": "Coat the floor."}] if role == "bid_writer"
                              else [{"action": "review_note", "body": "Measure the joints."}])
    at_once(lambda c: queue.run(c, CTX), lambda c: queue.run(c, CTX))
    paid = len(ai.calls)
    assert paid == 1, f"the same task was sent to the AI {paid} times"
    task = queue.list_tasks(db, CTX)["tasks"][0]
    assert task["state"] == "done" and task["attempts"] == 1


def test_making_the_quote_waits_for_the_draft_being_written(db, ai):  # AQ-08
    eid = task_for(db, "bid_writer")
    ai.slow = 1.5
    ai.answer = lambda pack: [{"action": "draft_bid", "scope_text": "Coat the floor.", "exclusions": "Moving cars"}]
    _, got = at_once(lambda c: queue.run(c, CTX), lambda c: queue.draft_now(c, CTX, eid))
    assert got["draft"]["exclusions"] == "Moving cars"          # the quote still gets its scope
    paid = len(ai.calls)
    assert paid == 1, f"the same draft was paid for {paid} times"


# ---------------------------------------------------------------- the fix itself (written after it)

def test_a_task_left_by_a_closed_program_is_run_again(db, ai):  # AQ-09
    task_for(db, "reviewer")
    db.execute("UPDATE agent_tasks SET claimed_at = ?", (queue._now(),))
    assert queue.run(db, CTX)["ran"] == [] and ai.calls == [] and queue.next_task(db, CTX)["task"] is None
    with pytest.raises(queue.InvalidInput, match="right now"):
        queue.submit(db, CTX, 1, [{"action": "no_action"}])
    db.execute("UPDATE agent_tasks SET claimed_at = '2026-01-01T00:00:00+00:00'")       # closed in the middle, long ago
    assert queue.run(db, CTX)["ran"][0]["state"] == "done" and len(ai.calls) == 1


def test_a_failed_call_lets_go_of_the_task(db, ai):  # AQ-10
    task_for(db, "reviewer")
    ai.answer = lambda pack: providers.ProviderError("HTTP 529: overloaded")
    states = [queue.run(db, CTX)["ran"][0]["state"] for _ in range(3)]
    assert states == ["queued", "queued", "failed"]
    assert db.execute("SELECT claimed_at FROM agent_tasks").fetchone()[0] is None


def test_the_quote_doesnt_wait_for_ever(db, ai, monkeypatch):  # AQ-11
    eid = task_for(db, "bid_writer")
    monkeypatch.setattr(queue, "DRAFT_WAIT_SEC", 0)
    db.execute("UPDATE agent_tasks SET claimed_at = ?", (queue._now(),))
    assert "still being written" in queue.draft_now(db, CTX, eid)["waiting"] and ai.calls == []


@pytest.mark.parametrize("wrong", ["$9,999", "$4,734.15", "$462.84", "$1,234.56 for the grind"])
def test_wrong_sums_are_still_caught(db, ai, wrong):  # AQ-12: one cent off a real sum is wrong too
    task_for(db, "reviewer")
    ai.answer = lambda pack: [{"action": "review_note", "body": f"These lines make up {wrong}."}]
    assert queue.run(db, CTX)["ran"][0]["state"] == "queued"


def test_a_dropped_note_is_on_record(db, ai):  # AQ-13
    task_for(db, "reviewer")
    ai.answer = lambda pack: [{"action": "review_note", "body": "Measure the joints."}, {"action": "review_note", "body": "Add $9,999."}]
    got = queue.run(db, CTX)["ran"][0]["result"]
    assert len(got["actions"]) == 1 and "$9,999" in got["left_out"][0]


def test_round_made_up_amounts_rarely_pass():  # AQ-14: a small job with round prices (the real 400 sq ft floor)
    def line(cost, total):
        return {"description": "x", "quantity": "400", "unit": "sqft", "unit_cost": cost, "total": total}
    pack = {"estimate": {"total": "$3,102.00", "sections": [{"subtotal": "$3,102.00", "answers": {"area_sqft": 400}, "lines": [
        line("$2.00", "$968.00"), line("$1.25", "$704.00"), line("$0.50", "$281.60"), line("$0.75", "$422.40"), line("$1.50", "$726.00")]}]}}
    worked = queue._works_out(pack)
    passed = [d for d in range(100, 3101, 100) if queue._follows(d * 100, worked)]
    assert passed == [200, 300, 500, 600, 800, 2400]            # each line's quantity x unit cost, and all of them together


def test_the_day_and_the_month_are_this_pcs(db):  # AQ-Q3 (2026-12-31: the day's limit started over at 7 or 8 in the evening)
    from datetime import datetime, timezone
    for local in ((2026, 12, 31, 0, 5), (2026, 12, 31, 23, 30), (2027, 1, 1, 0, 30), (2026, 12, 1, 0, 5)):
        at = datetime(*local).astimezone().astimezone(timezone.utc).isoformat(timespec="seconds")
        db.execute("INSERT INTO agent_usage (company_id, role, provider, model, input_tokens, output_tokens, cost_micros, ok, at)"
                   " VALUES (?, 'reviewer', 'claude_api', 'm', 1, 1, 1000, 1, ?)", (CTX.company_id, at))
    calls = lambda *local: tuple(roles.spent(db, CTX.company_id, datetime(*local).astimezone(timezone.utc))[k]["calls"] for k in ("today", "this_month"))  # noqa: E731
    assert calls(2026, 12, 31, 22, 0) == (2, 3) and calls(2027, 1, 1, 9, 0) == (1, 1) and calls(2026, 12, 1, 9, 0) == (1, 3)
