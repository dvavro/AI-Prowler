"""\"What do I do next?\" on the open page (lexi/page_help.py, 2026-12-23). The Estimator's answer is faked here; how it is worked out is
tested in tests/estimator/webapp/test_page_guide.py. Nothing here may reach an AI or David's own Estimator."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, page_help, summaries  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.session import LexiSession  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "ownerN", "name": "Owner", "role": "owner", "mode": "personal"}
STEP = {"key": "scale", "text": "Set the scale on 3 sheet(s)", "how": "Press 📏 Read the scales.", "why": "nothing measures without one", "here": True, "where": "",
        "link": "#/projects/22/plans", "target": "scales-start"}
LATER = {**STEP, "key": "measure", "text": "Measure the plans: on Measure, use the 📏 Length tool", "here": False, "where": "Measure", "link": "#/takeoffs/22",
         "target": "bp-tools"}


def guide(**kw):
    g = {"page": "project_plans", "label": "Plans & drawings", "about": "Every sheet is here.", "project": {"id": 22, "title": "School drainage"},
         "here": [STEP], "steps": [STEP, LATER], "notes": [], "state": "working"}
    return {**g, **kw}


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    for k in ("LEXI_DEBUG_PATH", "LEXI_AUDIT_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_JOBS_DB", "LEXI_ESTIMATOR_DB", "LEXI_HR_DB", "LEXI_SETUP_PROGRESS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(lexi_session._audit_store, "path", tmp_path / "audit.jsonl")
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: pytest.fail("no AI for this"))
    store = SettingsStore(tmp_path / "s.json")
    seen = {}

    def make(app="estimator", route="/estimator/#/projects/22/plans", g=None, who=OWNER):
        s = LexiSession(who, store=store)
        store.update(s.user_id, s.device_class, {"mode": "both", "enabled": True})
        s.location = {"app": app, "route": route, "screen": "", "record": None}

        def fake(identity, r):
            seen["route"] = r
            return g or guide()
        monkeypatch.setattr(page_help, "_guide", fake)
        s.seen = seen
        return s
    return make


def said(s, text):
    s.message(text)
    return s.turns[-1]


@pytest.mark.parametrize("text", [
    "What do I do next?", "what's next", "What are the next steps?", "next steps", "Lexi, what should I do now", "what do I need to do on this page",
    "I'm confused", "I'm stuck on this page", "I am confused about what the next steps are", "Can you explain this page?", "what is this page for", "what now?",
    "Review the director and explain the next steps", "what does the director say", "what's left to do on this page", "where do I go from here",
    "I don't know what to do next", "What do I do next on this page?", "tell me what I need to do next", "what are the next steps required on the open page",
    "how do I finish this estimate", "help me with this page", "What are the required next steps on this page", "is there anything else I need to do here"])
def test_heard_as_the_question(text):
    assert page_help.parse_next_request(text)


@pytest.mark.parametrize("text", [
    "next", "what's next on my schedule tomorrow", "what's the next job", "next steps for the Smith invoice", "what do I do if a customer won't pay", "help",
    "what can you do", "how do I create a job", "create an estimate", "where am I", "what's pending", "read this page aloud to Bob", "I'm lost my keys", "",
    "what did you do", "open the next estimate", "what is this customer", "explain the tax on this quote"])
def test_other_questions_are_left_alone(text):
    assert not page_help.parse_next_request(text)


def test_on_a_page_she_says_the_step_how_and_what_follows(lexi):
    s = lexi()
    t = said(s, "What do I do next?")
    assert s.seen["route"] == "/estimator/#/projects/22/plans"
    assert t["text"].startswith("You're on Plans & drawings for School drainage. There's one thing to do on this page.")
    for bit in ("Set the scale on 3 sheet(s). Press 📏 Read the scales.", "After that, on the Measure page:", "Why: nothing measures without one."):
        assert bit in t["text"]
    assert "Read the scales" in t["spoken_text"] and "📏" not in t["spoken_text"] and "Measure page" in t["spoken_text"]
    c = page_help.words(guide())["card"]
    assert c["type"] == "next_steps" and [x["route"] for x in c["steps"]] == ["/estimator/#/projects/22/plans", "/estimator/#/takeoffs/22"]
    assert c["steps"][0]["here"] and c["steps"][0]["target"] == "scales-start" and c["steps"][1]["where"] == "Measure"


def test_what_must_come_first_is_said_first(lexi):
    scale, here = {**STEP, "here": False, "where": "Plans & drawings", "comes_first": True}, {**LATER, "here": True, "where": ""}
    t = said(lexi(g=guide(label="Measure", here=[here], steps=[scale, here])), "what now")
    assert "First, on Plans & drawings: Set the scale" in t["text"] and "Then, here:" in t["text"] and "After that" not in t["text"]
    assert t["spoken_text"].index("Set the scale") < t["spoken_text"].index("Measure the plans")


def test_nothing_left_here_points_to_the_right_page(lexi):
    t = said(lexi(g=guide(here=[], steps=[LATER])), "I'm confused")
    assert "nothing you still have to do on this page" in t["text"] and "The next step is on the Measure page" in t["text"]


@pytest.mark.parametrize("state,bit", [("look_only", "changes are made by the office"), ("not_allowed", "role doesn't include"), ("finished", "no steps left")])
def test_people_and_projects_with_nothing_to_do(lexi, state, bit):
    assert bit in said(lexi(g=guide(state=state, steps=[], here=[])), "what's next")["text"]


def test_a_page_with_no_project_offers_the_open_ones(lexi):
    g = guide(label="the Dashboard", project=None, state="no_project", here=[], steps=[], projects=[{"id": 22, "title": "School drainage", "link": "#/projects/22"}])
    t = said(lexi(g=g), "what do i do next")
    assert t["text"].startswith("You're on the Dashboard.") and "School drainage" in t["text"]
    assert page_help.words(g)["card"]["projects"][0]["route"] == "/estimator/#/projects/22"


def test_other_apps_say_what_is_waiting(lexi, monkeypatch):
    asked = []
    monkeypatch.setattr(LexiSession, "summary_action", lambda self, kind="pending", **k: asked.append(kind) or [])
    for app in ("jobs", "crm", "desk", "hr_admin", ""):       # which page isn't known; a known one: test_lexi_every_page.py
        lexi(app=app, route="/x").message("what do I do next?")
    assert asked == ["jobs", "crm", "desk", "hr", "pending"] and callable(summaries.parse_summary_request)


def test_trouble_reading_it_is_said_plainly(lexi, monkeypatch):
    s = lexi()
    monkeypatch.setattr(page_help, "_guide", lambda *a: 1 / 0)
    assert "couldn't read this project's steps" in said(s, "what now")["text"]
    monkeypatch.setattr(page_help, "_guide", lambda *a: None)
    assert "isn't part of your role" in said(s, "what now")["text"]


def test_the_ai_can_ask_for_it_too(lexi):
    assert actions.LOCAL_TOOLS["lexi_next_steps"][0] == "next_steps"
    s = lexi()
    s._local_reply({"local": "next_steps"}, "um the thing after this")
    assert "Set the scale" in s.turns[-1]["text"]


def test_a_setup_in_progress_keeps_its_steps(lexi, monkeypatch):
    s = lexi(app="", route="")
    monkeypatch.setattr(s.setup_engine, "flow", lambda uid: {"active": True})
    monkeypatch.setattr(s.setup_engine, "running", lambda uid: True)      # not this PC's own setup, which may be finished (2026-12-31)
    monkeypatch.setattr(page_help, "answer", lambda *a, **k: pytest.fail("setup is running"))
    asked = []
    monkeypatch.setattr(LexiSession, "setup_action", lambda self, action, **k: asked.append(action) or [])
    s.message("what now")
    assert asked == ["repeat"]                         # its open step once more, no AI needed (2026-12-27)


class _Setup:
    def __init__(self, finished):
        self.finished = finished

    def all_finished(self):
        return self.finished


def _in_setup(s, tmp_path, finished, **flow):
    from lexi.setup_engine import SetupEngine
    s.setup_engine = SetupEngine(progress_loader=lambda: _Setup(finished), flow_path=tmp_path / "flow.json")
    s.setup_engine._save_flow(s.user_id, {"active": True, "current_id": "agent_key", **flow})


@pytest.fixture
def went(monkeypatch):
    out = []
    monkeypatch.setattr(LexiSession, "setup_action", lambda self, action, **k: out.append("setup") or [])
    monkeypatch.setattr(LexiSession, "next_steps", lambda self, **k: out.append("page") or [])
    return out


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "hr", "hr_admin", "lexi_panel", "desktop_gui", ""])
@pytest.mark.parametrize("text", ["What do I do next on this page?", "what do I do next?"])
def test_a_finished_setup_never_answers_for_a_page(lexi, tmp_path, went, app, text):
    """The owner, 2026-12-29, on his server: everything was done, but her setup was still at the AI key, and in the Jobs app the button "What do I
    do next?" gave the setup summary every time."""
    s = lexi(app=app, route="/x")
    _in_setup(s, tmp_path, finished=True)
    s.message(text)
    assert went == ["page"] and s.setup_engine.running(s.user_id) is False


@pytest.mark.parametrize("app,text,to", [
    ("jobs", "What do I do next on this page?", "page"), ("crm", "what is this page for", "page"), ("jobs", "what do I do next?", "page"),
    ("desktop_gui", "What do I do next on this page?", "setup"), ("lexi_panel", "What do I do next on this page?", "page"), ("estimator", "what now", "page")])
def test_in_the_middle_of_the_setup(lexi, tmp_path, went, app, text, to):
    s = lexi(app=app, route="/x")
    _in_setup(s, tmp_path, finished=False)
    s.message(text)
    assert went == [to] and s.setup_engine.flow(s.user_id)["active"] is True


def test_looking_the_setup_over_again_ends_by_itself(lexi, tmp_path, went):
    s = lexi(app="desktop_gui", route="/x")
    _in_setup(s, tmp_path, finished=True, review=True)
    s.message("what now")
    assert went == ["setup"]
    s.setup_engine._now = lambda: __import__("time").time() + 3700
    s.message("what now")
    assert went == ["setup", "page"]


def test_both_lexi_windows_draw_the_card():
    web = Path(page_help.__file__).parent / "web"
    for f in ("widget.js", "index.html"):
        assert 'card.type === "next_steps"' in (web / f).read_text(encoding="utf-8")
