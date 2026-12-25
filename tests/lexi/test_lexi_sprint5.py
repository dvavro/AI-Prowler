"""Lexi Sprint 5: Phase 4 smart Lexi. Mocked provider + fixture executor
only -- no paid API calls, no live tools, no destructive actions."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import PHASE_CAPABILITY, __version__  # noqa: E402
from lexi import answers, navigation, panel as web  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.actions import OperateEngine  # noqa: E402
from lexi.audit import AuditStore  # noqa: E402
from lexi.settings import SettingsStore, validate  # noqa: E402
from lexi.tasks import TaskPlan, is_task_request, split_goal  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


def _tool(name):
    return {"name": name, "description": name,
            "inputSchema": {"type": "object", "properties": {}}}


class FakeExecutor:
    def __init__(self, results=None):
        self.calls = []
        self.results = results or {}

    def list_tools(self):
        return [_tool(n) for n in (
            "get_weather", "search_documents", "create_job", "delete_job",
            "send_email", "send_sms", "run_script")]

    def call_tool(self, name, args):
        self.calls.append((name, dict(args or {})))
        out = self.results.get(name, f"{name} ok id: 42")
        if isinstance(out, Exception):
            raise out
        return out

    def close(self):
        pass


class FakeProvider:
    def __init__(self, rounds, ready=True, usage=None):
        self.rounds = list(rounds)
        self._ready = ready
        self.usage = usage or {"input": 10, "output": 5}
        self.seen_tools = []
        self.provider = "mock"
        self.model = "mock-1"

    def ready(self):
        return self._ready, "" if self._ready else "no mock key saved"

    def __call__(self, system, messages, tools):
        self.seen_tools = [t["name"] for t in tools]
        text, calls = self.rounds.pop(0) if self.rounds else ("Done.", [])
        return {"text": text,
                "tool_calls": [{"id": f"c{i}", "name": n, "args": a}
                               for i, (n, a) in enumerate(calls)],
                "assistant": {"role": "assistant", "content": text},
                "usage": self.usage, "provider": "mock",
                "model": "mock-1", "format": "openai"}


def _session(tmp_path, monkeypatch, provider, executor, mode="both"):
    monkeypatch.setenv("LEXI_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    lexi_session.reset_sessions_for_tests()
    store = SettingsStore(tmp_path / "settings.json")
    sess = lexi_session.get_or_create_session(OWNER, "browser", store)
    sess.set_mode(mode)
    sess.operate_engine = OperateEngine(
        provider=provider, executor=executor,
        audit=AuditStore(tmp_path / "audit.jsonl"), budget_usd=0.50)
    return sess, store


def _text(events):
    return " ".join(e.get("text", "") for e in events)


def _cards(events):
    return [e["card"] for e in events if e.get("card")]


def test_navigation_exact_landing_all_apps_and_fallback():
    assert navigation.validate_navigation() == []
    for app, types in navigation.RECORD_TYPES.items():
        for rt in types:
            land = navigation.landing(app, rt, "123")
            assert land["exact"] and f"lexi_open={rt}:123" in land["route"]
            assert land["highlight"] is True
    remote = navigation.landing("remote", "job", "1")
    assert remote["exact"] is False and "does not support" in remote["fallback"]
    assert navigation.landing("jobs", "job", "")["exact"] is False
    assert navigation.parse_open_command("open job 42") == {
        "app": "jobs", "record_type": "job", "record_id": "42"}
    assert navigation.parse_open_command("open CRM")["app"] == "crm"
    assert navigation.parse_open_command("hello there") is None


def test_open_record_command_mints_intent(tmp_path, monkeypatch):
    sess, _ = _session(tmp_path, monkeypatch, FakeProvider([]),
                       FakeExecutor())
    events = sess.message("open estimate 18")
    card = _cards(events)[-1]
    assert card["type"] == "navigation" and card["exact"] is True
    assert "lexi_open=estimate:18" in card["route"]
    assert sess.claim_intent(card["intent"]["intent_id"]) is not None
    events = sess.message("open remote")
    assert _cards(events)[-1]["exact"] is False


def test_task_plan_split_and_detection():
    assert split_goal("check jobs, then create a job, then email Ana") == [
        "check jobs", "create a job", "email Ana"]
    assert is_task_request("get tomorrow ready")
    assert is_task_request("task: do things")
    assert not is_task_request("hi")


def test_multi_step_task_per_step_confirmation(tmp_path, monkeypatch):
    prov = FakeProvider([
        ("", [("get_weather", {"city": "X"})]), ("Sunny.", []),
        ("", [("create_job", {"customer": "Alvarez", "amount": 250})]),
        ("Created.", []),
    ])
    ex = FakeExecutor()
    sess, _ = _session(tmp_path, monkeypatch, prov, ex)
    events = sess.message(
        "check the weather, then create a job for Alvarez for 250")
    # Step 1 done read-only; step 2 paused at exact confirmation card.
    assert ("get_weather", {"city": "X"}) in ex.calls
    assert not any(c[0] == "create_job" for c in ex.calls)
    assert sess.pending is not None
    assert sess.task_plan.steps[0]["status"] == "done"
    assert sess.task_plan.steps[1]["status"] == "held"
    # Bare yes never executes, even inside a task.
    sess.message("yes")
    assert not any(c[0] == "create_job" for c in ex.calls)
    card = sess.pending_card()
    out = sess.resolve_pending(action_id=card["action_id"],
                               token=card["approval_token"], method="tap")
    assert out["ok"]
    assert [c[0] for c in ex.calls].count("create_job") == 1
    assert sess.task_plan.status == "done"
    assert all(s["status"] == "done" for s in sess.task_plan.steps)
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "task_start" in audit and "task_step_done" in audit


def test_task_pause_resume_cancel_and_decline(tmp_path, monkeypatch):
    prov = FakeProvider([
        ("", [("create_job", {"customer": "Alvarez"})]), ("Created.", []),
        ("", [("get_weather", {})]), ("Sunny.", []),
    ])
    ex = FakeExecutor()
    sess, _ = _session(tmp_path, monkeypatch, prov, ex)
    sess.message("create a job for Alvarez, then check the weather")
    assert sess.pending is not None
    card = sess.pending_card()
    out = sess.resolve_pending(action_id=card["action_id"],
                               token=card["approval_token"],
                               method="decline")
    assert out["ok"] and not ex.calls
    assert sess.task_plan.status == "paused"
    assert "held" in _text(out["events"]).lower()
    events = sess.message("cancel task")
    assert sess.task_plan.status == "cancelled"
    assert "Nothing else will run" in _text(events)
    # Pause/resume on a fresh task.
    prov2 = FakeProvider([("", [("get_weather", {})]), ("Sunny.", [])])
    sess.operate_engine.provider = prov2
    sess.task_engine = None
    sess.message("task: check the weather")
    assert sess.task_plan.status == "done"
    events = sess.message("task status")
    assert _cards(events)[-1]["type"] == "task_plan"


def test_task_budget_pauses(tmp_path, monkeypatch):
    prov = FakeProvider([("", [("get_weather", {})]), ("Sunny.", []),
                         ("", [("get_weather", {})]), ("Sunny.", [])])
    sess, store = _session(tmp_path, monkeypatch, prov, FakeExecutor())
    store.update("owner", "browser", {"task_budget_usd": 0.0})
    events = sess.message("check weather, then check weather again")
    assert sess.task_plan.status == "paused"
    assert "task budget" in _text(events)
    assert validate({"task_budget_usd": 2.5})["task_budget_usd"] == 2.5
    try:
        validate({"task_budget_usd": 99})
        raise AssertionError("over-budget setting accepted")
    except ValueError:
        pass


def test_grounded_answer_cites_sources(tmp_path, monkeypatch):
    prov = FakeProvider([
        ("", [("search_documents", {"query": "warranty"})]),
        ("The warranty is 2 years.", []),
    ])
    ex = FakeExecutor({"search_documents": "Warranty doc id: 7 says 2 years"})
    sess, _ = _session(tmp_path, monkeypatch, prov, ex)
    events = sess.message("What does the warranty say?")
    card = _cards(events)[-1]
    assert card["type"] == "answer" and card["grounded"] is True
    assert card["sources"][0]["tool"] == "search_documents"
    assert "Checked:" in _text(events)


def test_ungrounded_answer_admits_no_source(tmp_path, monkeypatch):
    prov = FakeProvider([("It is probably fine.", [])])
    sess, _ = _session(tmp_path, monkeypatch, prov, FakeExecutor())
    events = sess.message("Is the roof warranty still valid?")
    card = _cards(events)[-1]
    assert card["type"] == "answer" and card["grounded"] is False
    assert "don't have a checked source" in _text(events)
    assert answers.is_question("How many jobs tomorrow?")
    assert not answers.is_question("create a job")


def test_context_continuity_across_surfaces(tmp_path, monkeypatch):
    prov = FakeProvider([
        ("", [("create_job", {"customer": "Alvarez"})]), ("Created.", []),
    ])
    sess, _ = _session(tmp_path, monkeypatch, prov, FakeExecutor())
    a = sess.register_surface(kind="panel", app="lexi_panel",
                              client_surface_id="a")
    b = sess.register_surface(kind="widget", app="crm",
                              client_surface_id="b", focused=True)
    sess.message("create a job for Alvarez, then check the weather",
                 surface_id=a["surface_id"])
    snap = sess.snapshot(b["surface_id"])
    assert snap["task_plan"]["goal"].startswith("create a job")
    assert snap["pending_card"] is not None
    assert snap["task_plan"]["steps"][0]["status"] == "held"
    # Identical pending card on the other surface.
    assert snap["pending_card"]["action_id"] == \
        sess.pending_card()["action_id"]


def test_summary_open_exact_route(tmp_path, monkeypatch):
    sess, _ = _session(tmp_path, monkeypatch, FakeProvider([]),
                       FakeExecutor())
    sess.last_summary = {"items": [{
        "title": "Overdue job", "source_app": "jobs", "kind": "overdue",
        "record_id": "42", "record_type": "job", "route": "/jobs/",
        "target_id": "app.jobs", "anchor": "Alvarez"}]}
    events = sess.open_summary_item(0)
    item = _cards(events)[-1]["item"]
    assert item["intent"]["exact"] is True
    assert "lexi_open=job:42" in item["intent"]["route"]


def test_api_task_endpoint_and_auth(tmp_path, monkeypatch):
    sess, store = _session(tmp_path, monkeypatch, FakeProvider([]),
                           FakeExecutor())
    status, obj = web.api_response(
        "/lexi-api/task", "POST",
        json.dumps({"action": "status"}).encode(), OWNER, store)
    assert status == 200 and obj["ok"]
    status, _obj = web.api_response(
        "/lexi-api/task", "POST",
        json.dumps({"action": "status"}).encode(), None, store)
    assert status == 401
    status, _obj = web.api_response(
        "/lexi-api/task", "POST",
        json.dumps({"action": "explode"}).encode(), OWNER, store)
    assert status == 400


def test_phase_capability_and_web_coverage():
    assert PHASE_CAPABILITY == 4 and __version__ == "0.6.0"
    widget = (REPO / "lexi" / "web" / "widget.js").read_text(
        encoding="utf-8", errors="ignore")
    for needle in ("lexi_open", "landOnRecord", "task_plan", "answer",
                   "navigation", "/lexi-api/task", "lexi-open-record"):
        assert needle in widget, needle
    index = (REPO / "lexi" / "web" / "index.html").read_text(
        encoding="utf-8", errors="ignore")
    for needle in ("task_plan", "answer", "navigation", "taskAction"):
        assert needle in index, needle
    for rel in ("lexi/navigation.py", "lexi/answers.py", "lexi/tasks.py"):
        assert (REPO / rel).exists(), rel
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(
        encoding="utf-8", errors="ignore")
    release = (REPO / "scripts" / "release.py").read_text(
        encoding="utf-8", errors="ignore")
    for name in ("navigation.py", "answers.py", "tasks.py"):
        assert name in iss and name in release, name
