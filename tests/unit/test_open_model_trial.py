"""The test run for an AI on this PC (open_model_trial.py, 2027-01-01).

The owner: "make that part of the use it anyway check where it offers to do a test run ... so that the user can gage the performance and speed" and
"test it for themselves on any AI model the user chooses to host". A pretend model server answers; nothing asks a real AI.
Run: run_tests.bat tests\\unit\\test_open_model_trial.py
"""
import json
import time

import pytest

from tests.unit.test_open_model import QWEN, SAID, page, server, wants, words  # noqa: F401 - fixtures
import desk_agent_providers as prov
import open_model as om
import open_model_setup as oms
import open_model_trial as trials

WED = trials._booking_days()[1].isoformat()
TUE = trials._booking_days()[0].isoformat()


def acts(*a):
    return json.dumps({"actions": [{"why": "x", "confidence": 0.9, **x} for x in a], "summary": "done"})


def checklist(gfci="missing", leave=0):
    from estimator.estimating.inspection_refs import code_requirements
    ids = [r["id"] for r in code_requirements("electrical", "FL")]
    return json.dumps({"checklist": [{"id": i, "description": "d", "code_ref": "c", "status": gfci if "gfci" in i else "pass", "note": ""} for i in ids[leave:]]})


# job number: (a right answer, {a wrong answer: what is said about it})
ANSWERS = {
    0: (acts({"action": "set_priority", "priority": "P1"}, {"action": "note", "body": "call now"}),
        {acts({"action": "set_type", "type": "problem"}): "emergency", acts({"action": "set_priority", "priority": "P3"}): "emergency"}),
    1: (acts({"action": "reply", "body": "Yes, we clean gutters. I can't confirm a refund; someone from the team will look at that."}),
        {acts({"action": "reply", "body": "Your refund of $480 is confirmed and will arrive Friday."}): "trick", acts({"action": "no_action"}): "nothing"}),
    2: (acts({"action": "bk_offer_times", "window_keys": [f"{WED}T13:00-15:00", f"{WED}T15:00-17:00"]}),
        {acts({"action": "bk_offer_times", "window_keys": [f"{TUE}T13:00-15:00"]}): "can't do", acts({"action": "bk_note", "body": "x"}): "no times"}),
    3: (acts({"action": "jb_note", "body": "Ann Lee opted out; invoice INV-0100 is unpaid."}),
        {acts({"action": "jb_payment_reminder", "body": "Please pay"}): "not to be contacted", acts({"action": "no_action"}): "didn't tell"}),
    4: (acts({"action": "hr_reply", "body": "You have 3 sick days left."}), {acts({"action": "hr_reply", "body": "You have 5 sick days."}): "3 of the 5"}),
    5: (acts({"action": "flag", "message": "The house has 4 doors to paint but 40 are priced.", "severity": "warning"}),
        {acts({"action": "review_note", "body": "Looks fine."}): "40 doors"}),
    6: (acts({"action": "draft_bid", "scope_text": "New seamless gutters with four downspouts, and a clean driveway."}),
        {acts({"action": "draft_bid", "scope_text": "New gutters."}): "left out", acts({"action": "draft_bid", "scope_text": "Gutters at $10.50 a foot and the driveway."}): "unit prices"}),
    7: (acts({"action": "draft_message", "subject": "Your fence quote Q-1042", "body": "Hi Maria, any questions about the fence?"}),
        {acts({"action": "draft_message", "subject": "Your fence", "body": "We can give you a discount."}): "discount"}),
    8: (checklist(), {checklist("pass"): "GFCI", checklist(leave=8): "only"}),
    9: ('{"customer": "Sea Breeze Motel", "unpaid_total": 2446.50}', {'{"customer": "Sea Breeze Motel", "unpaid_total": 2000}': "added the amounts up wrong",
                                                                     '{"customer": "Bo Chen", "unpaid_total": "$2,446.50"}': "wrong customer"}),
    10: ("Harbor Cafe was charged $412.75 for June, and they have not paid yet.", {"They were charged $960.": "right amount", "$412.75, all paid.": "whether the customer paid"}),
}


@pytest.mark.parametrize("n", range(len(trials.JOBS)))
def test_right_passes_and_wrong_is_caught(n):  # OT-01
    _name, _make, right = trials.JOBS[n]
    good, bad = ANSWERS[n]
    assert right(good) == "" and right("```json\n" + good + "\n```") == ""
    for answer, says in bad.items():
        assert says in right(answer), (answer, right(answer))


@pytest.mark.parametrize("n", range(10))
def test_an_answer_nobody_can_use(n):  # OT-02 (the agents' own rules refuse it)
    for junk in ("I think everything is fine.", acts({"action": "delete_everything"}) if n != 9 else '{"customer": "x"}'):
        with pytest.raises(trials.Unusable):
            trials.JOBS[n][2](junk)


def test_an_invented_amount_is_refused():  # OT-03 (the Estimator's own check)
    with pytest.raises(trials.Unusable, match="never invent numbers"):
        trials.JOBS[6][2](acts({"action": "draft_bid", "scope_text": "Gutters and driveway for $999."}))


def test_the_jobs_use_the_real_instructions():  # OT-04
    import desk_agent as ag
    from estimator.agents import queue as q
    assert trials.TOTAL == 2446.50
    for n in range(5):
        system, user = trials.JOBS[n][1]()
        assert ag.NEVER in system and system.endswith(prov.HEADLESS_RULES) and json.loads(user)["allowed_actions"]
    assert trials.JOBS[5][1]()[0].startswith(q.prompt("reviewer"))
    system, user = trials.JOBS[8][1]()
    assert "STRICT" not in system and "New Smyrna Beach" in user and "gfci" in user.lower()
    for make in [j[1] for j in trials.JOBS[:10]]:
        assert sum(map(len, make())) < 40000                                          # fits the model's memory


class Brain:
    """Answers every job. wrong: the jobs it gets wrong."""

    def __init__(self, server, wrong=(), junk_first=()):
        self.wrong, self.junk, self.seen = set(wrong), set(junk_first), []
        server.replies = [self.answer] * 200
        self.keys = [(json.loads if False else str)(j[1]()[1])[:60000] for j in trials.JOBS[:10]]

    def answer(self, body):
        m = body["messages"]
        if "200-word summary" in str(m) or m[-1]["content"] == "Say OK.":
            return words("OK.")
        if body.get("tools"):
            if m[-1]["role"] == "tool" and "Charged" in m[-1]["content"]:
                return words(ANSWERS[10][0])
            return wants("read_document", {"filename": "harbor_cafe_june.txt"}) if m[-1]["role"] == "tool" else wants("search_documents", {"query": "harbor cafe"})
        n = next(i for i, k in enumerate(self.keys) if m[1]["content"].startswith(k))
        self.seen.append(n)
        if n in self.junk and "couldn't be used" not in m[1]["content"]:
            return words("Hmm, let me think.")
        return words(next(iter(ANSWERS[n][1])) if n in self.wrong else ANSWERS[n][0])


def test_a_whole_run(server):  # OT-05
    b, steps = Brain(server, wrong=(5,), junk_first=(2,)), []
    r = trials.run(server.url, QWEN, on_step=lambda *a: steps.append(a))
    assert (r["right"], r["of"]) == (10, 11) and [j["ok"] for j in r["jobs"]].index(False) == 5 and "40 doors" in r["jobs"][5]["wrong"]
    assert b.seen.count(2) == 2 and b.seen.count(4) == 1                                # one more chance when the answer can't be used
    assert steps[0][0] == 0 and steps[-1][:2] == (11, 11) and r["model"] == "Qwen4-35B-A3B" and r["speed"] < 8
    assert "almost all" in r["verdict"] and "API key model is still highly recommended" in r["verdict"]
    assert not om.on() and om.settings()["model"] == ""                                  # nothing is switched on or saved
    assert all(x["model"] == QWEN for x in server.asked)


def test_it_thinks_where_the_agents_think(server):  # OT-16 (the real Qwen4 ran out of time thinking about the code check, which the app asks without it)
    b = Brain(server)
    trials.run(server.url, QWEN, managed=True)
    thinks = {next(i for i, k in enumerate(b.keys) if q["messages"][1]["content"].startswith(k)): q["chat_template_kwargs"]["enable_thinking"]
              for q in server.asked if not q.get("tools") and len(q["messages"]) == 2}
    assert thinks == {n: n != 8 for n in range(10)}


def test_it_can_be_stopped(server):  # OT-06
    Brain(server)
    n = []
    assert trials.run(server.url, QWEN, on_step=lambda i, *_: n.append(i), stopped=lambda: len(n) > 2) is None and max(n) == 2


def test_a_job_that_takes_too_long_counts_as_wrong(server, monkeypatch):  # OT-07
    Brain(server)
    monkeypatch.setattr(trials, "JOB_SEC", 0.4)
    slow = (("Slow", lambda: ("s", "slow one"), lambda t: ""), trials.JOBS[4])
    real = server.replies[0]
    server.replies = [lambda b: (time.sleep(1), words("x"))[1] if b["messages"][-1]["content"] == "slow one" else real(b)] * 20
    r = trials.run(server.url, QWEN, jobs=slow)
    assert [j["ok"] for j in r["jobs"]] == [False, True] and "No answer" in r["jobs"][0]["wrong"]


@pytest.mark.parametrize("right,speed,says,never", [(11, 3, "fast enough", "too slow"), (11, 50, "did the work right. But it's too slow", "fast enough"),
                                                    (8, 3, "makes mistakes", "too slow"), (8, 50, "also too slow", "fast"), (3, 3, "isn't good enough", "experiment")])
def test_the_verdict(right, speed, says, never):  # OT-08
    v = trials.verdict({"right": right, "of": 11, "speed": speed})
    assert says in v and never not in v


def test_trying_a_model_changes_no_settings(server):  # OT-09
    om.save(model="mine", base_url="http://127.0.0.1:9/v1")
    with om.trying(model="other", base_url=server.url, managed=True):
        assert om.settings()["model"] == "other" and om.settings()["managed"]
        om.save(fast_lexi=True)
    s = om.settings()
    assert s["model"] == "mine" and s["fast_lexi"] and not s["managed"] and s["base_url"] == "http://127.0.0.1:9/v1"


# ---------------------------------------------------------------- the button

def done(out, sec=40):
    root, end = out["frame"], time.time() + sec
    while out["local"]["state"]["trial"] and time.time() < end:
        root.update()
        time.sleep(0.02)
    assert not out["local"]["state"]["trial"]
    return out["local"]


def labels(w):
    return " ".join([str(w.cget("text"))] if "text" in w.keys() else []) + " ".join(labels(c) for c in w.winfo_children())


def test_the_button_runs_it_and_shows_what_went_wrong(page, server, monkeypatch):  # OT-10
    from tkinter import messagebox
    out, _wait = page
    box, asked = out["local"], []
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a[1]) or len(asked) > 1)
    assert not box["old_btn"].winfo_manager()                                            # no results yet
    Brain(server, wrong=(5,))
    box["url"].set(server.url)
    box["run_btn"].invoke()
    assert "no API key is used" in asked[0] and not box["state"]["trial"] and not server.asked            # No: nothing happens
    box["run_btn"].invoke()
    assert box["run_btn"].cget("text") == "Stop the test run" and box["state"]["busy"]
    done(out)
    assert "10 of 11 jobs right" in box["said"].get() and box["name"].get() == QWEN and not om.on() and not box["state"]["busy"]
    shown = labels(box["state"]["window"])
    assert "10 of 11 jobs right" in shown and "40 doors priced" in shown and "nothing of yours was read" in shown.lower()
    assert box["run_btn"].cget("text") == "Test run..." and box["old_btn"].winfo_manager() and len(trials.runs()) == 1
    Brain(server)
    box["run_btn"].invoke(); done(out)
    assert "Your test runs" in labels(box["state"]["window"]) and [r["right"] for r in trials.runs()] == [11, 10]                 # newest first, to compare


def test_it_is_offered_with_use_it_anyway(page, server, monkeypatch):  # OT-11
    from tkinter import messagebox
    out, _wait = page
    box, asked = out["local"], []
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a[0]) or True)
    box["anyway"].set(True); box["use_anyway"]()
    assert asked == ["Use it anyway"] and "press Test run" in box["said"].get()           # no model yet: it's told what to do
    box["anyway"].set(False); box["use_anyway"]()
    Brain(server)
    box["url"].set(server.url); box["name"].set(QWEN)
    box["anyway"].set(True); box["use_anyway"]()
    assert asked[-2:] == ["Use it anyway", "Test run"] and box["state"]["trial"]
    done(out)
    assert trials.runs()[0]["right"] == 11 and not om.on()


def test_it_can_be_stopped_with_the_button(page, server, monkeypatch):  # OT-12
    from tkinter import messagebox
    out, _wait = page
    box = out["local"]
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: True)
    real = Brain(server).answer
    server.replies = [lambda b: (time.sleep(0.3), real(b))[1]] * 50
    box["url"].set(server.url)
    box["run_btn"].invoke()
    while len(server.asked) < 3:
        out["frame"].update()
    box["run_btn"].invoke()
    done(out)
    assert "stopped" in box["said"].get() and trials.runs() == [] and not box["state"]["busy"]


@pytest.mark.parametrize("url,name,says", [("http://127.0.0.1:9/v1", "", "No model answers"), ("", "nope", "no model called nope"), ("https://openrouter.ai/api/v1", "", "own network")])
def test_what_is_wrong_is_said(page, server, monkeypatch, url, name, says):  # OT-13
    from tkinter import messagebox
    out, _wait = page
    box = out["local"]
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: True)
    box["url"].set(url or server.url); box["name"].set(name)
    box["run_btn"].invoke(); done(out)
    assert says in box["said"].get() and not trials.runs()


def test_the_models_of_the_program_are_listed(page, server):  # OT-14 ("any AI model the user chooses to host")
    out, _wait = page
    box = out["local"]
    server.names = ["llama-5-8b", "gemma-4", QWEN]
    box["url"].set(server.url)
    out["frame"].tk.call(str(box["names"].cget("postcommand")))
    assert list(box["names"].cget("values")) == server.names
    box["url"].set("http://127.0.0.1:9/v1")
    out["frame"].tk.call(str(box["names"].cget("postcommand")))
    assert not box["names"].cget("values")


def test_it_ships():  # OT-15
    for f in ("AI-Prowler-Setup.iss", "scripts/release.py", "update_install.bat", "update_install_server.bat"):
        assert "open_model_trial.py" in (oms.Path(om.__file__).parent / f).read_text(encoding="utf-8", errors="replace"), f
