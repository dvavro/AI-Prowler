"""Lexi operate catalog cache (2026-12-19 timeout fix).

Regression: operate built its tool list with a live HTTP self-call
(initialize + tools/list) from inside the server's own request handler,
deadlocking against the blocked event loop until the 60s initialize
timeout. These tests prove, with mocked hanging/failing list_tools and a
mocked provider, that an operate turn is bounded and served from the
cached in-process catalog, and that the direct executor runs registered
tools in-process (ctx user, async, unknown-tool refusal).

No paid API calls, no live tools, no destructive actions.
"""
import sys
import threading
import time
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions  # noqa: E402
from lexi.actions import DirectExecutor, OperateEngine  # noqa: E402
from lexi.audit import AuditStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


@pytest.fixture(autouse=True)
def _fresh_catalog():
    actions._catalog_cache.clear()
    yield
    actions._catalog_cache.clear()


class StubSession:
    private_reply = False
    files = __import__("lexi.files", fromlist=["Tray"]).Tray()

    def __init__(self, identity=None):
        self.identity = identity or dict(OWNER)
        self.user_id = self.identity["id"]
        self.session_id = "test-session"
        self.device_class = "browser"
        self.location = {}
        self.turns = []
        self.pending = None
        self.avatar_state = "idle"
        self.active_surface_id = None

    def places(self, surface_id=None):
        return "any app"

    def settings(self):
        return {"mode": "printed", "confirmation_tap_above_usd": 500}

    def pending_card(self):
        return {}


class ScriptedProvider:
    provider = "mock"
    model = "mock-1"

    def __init__(self, rounds):
        self.rounds = list(rounds)
        self.seen_tools = []

    def ready(self):
        return True, ""

    def __call__(self, system, messages, tools):
        self.seen_tools = [t["name"] for t in tools]
        text, calls = self.rounds.pop(0) if self.rounds else ("Done.", [])
        return {"text": text,
                "tool_calls": [{"id": f"c{i}", "name": n, "args": a}
                               for i, (n, a) in enumerate(calls)],
                "assistant": {"role": "assistant", "content": text},
                "usage": {"input": 10, "output": 5},
                "provider": "mock", "model": "mock-1", "format": "openai"}


class HangingListExecutor:
    """list_tools hangs (the old self-deadlock); call_tool still works."""

    def __init__(self, hang_sec=30):
        self.hang_sec = hang_sec
        self.calls = []

    def list_tools(self):
        time.sleep(self.hang_sec)
        return []

    def call_tool(self, name, args):
        self.calls.append((name, dict(args or {})))
        return "sunny, 72F"

    def close(self):
        pass


def _engine(tmp_path, provider, executor):
    return OperateEngine(provider=provider, executor=executor,
                         audit=AuditStore(tmp_path / "audit.jsonl"))


def test_hanging_list_tools_operate_is_bounded_and_uses_cache(tmp_path):
    prov = ScriptedProvider([("", [("get_weather", {"city": "X"})]),
                             ("It is sunny.", [])])
    ex = HangingListExecutor()
    eng = _engine(tmp_path, prov, ex)
    started = time.perf_counter()
    result = eng.run(StubSession(), "what is the weather?")
    elapsed = time.perf_counter() - started
    # Bounded by LIST_TOOLS_TIMEOUT_SEC, nowhere near the old 62s.
    assert elapsed < actions.LIST_TOOLS_TIMEOUT_SEC + 5
    assert result["text"] == "It is sunny."
    assert ex.calls == [("get_weather", {"city": "X"})]
    assert "get_weather" in prov.seen_tools
    assert eng.last_catalog["source"].startswith("cache-fallback")
    assert "timed out" in eng.last_catalog["source"]
    assert eng.last_catalog["build_ms"] is not None


def test_failing_list_tools_falls_back_to_cache(tmp_path):
    class Broken:
        def list_tools(self):
            raise RuntimeError("connection refused")

        def call_tool(self, name, args):
            return "sunny"

        def close(self):
            pass

    prov = ScriptedProvider([("", [("get_weather", {})]), ("Sunny.", [])])
    eng = _engine(tmp_path, prov, Broken())
    result = eng.run(StubSession(), "weather?")
    assert result["text"] == "Sunny."
    assert eng.last_catalog["source"].startswith("cache-fallback")


def test_catalog_is_cached_and_measured():
    first = actions.cached_catalog("personal")
    second = actions.cached_catalog("personal")
    assert first is second  # built once, not per request
    stats = actions.catalog_stats("personal")
    assert stats["tools"] > 100
    assert stats["source"] in ("registry", "static-catalog")
    assert stats["build_ms"] is not None and stats["build_ms"] < 5000
    # Public tool dicts never leak callables/private fields.
    for tool in actions._public_tools(first)[:5]:
        assert set(tool) == {"name", "description", "inputSchema"}


def _fake_registry_module(monkeypatch, tools):
    manager = types.SimpleNamespace(list_tools=lambda: list(tools))
    module = types.SimpleNamespace(
        mcp=types.SimpleNamespace(_tool_manager=manager))
    monkeypatch.setitem(sys.modules, "ai_prowler_mcp", module)
    actions._catalog_cache.clear()
    return module


def test_registry_found_when_server_runs_as_main(monkeypatch):
    """2026-12-20 live Lexi test: the installed server is started as
    `python ai_prowler_mcp.py`, so it is "__main__", not "ai_prowler_mcp".
    Lexi must still find the in-process registry and run tools directly,
    never the HTTP self-call that deadlocks (the 25 s manual-search hang)."""
    manager = types.SimpleNamespace(list_tools=lambda: [
        _fake_tool("search_documents", lambda query="", n_results=8: "hit")])
    main = types.SimpleNamespace(
        __file__=r"C:\Program Files\AI-Prowler\ai_prowler_mcp.py",
        mcp=types.SimpleNamespace(_tool_manager=manager))
    monkeypatch.delitem(sys.modules, "ai_prowler_mcp", raising=False)
    monkeypatch.setitem(sys.modules, "__main__", main)
    actions._catalog_cache.clear()
    try:
        assert actions._server_module() is main
        assert "search_documents" in (actions._registry_entries() or {})
        engine = OperateEngine.__new__(OperateEngine)
        engine.executor = None
        ex = engine._executor_for(dict(OWNER))
        assert isinstance(ex, DirectExecutor)          # never HttpMCPExecutor
        assert ex.call_tool("search_documents", {"query": "job"}) == "hit"
        # some other script as __main__ (tests, tools) is not the server
        monkeypatch.setitem(sys.modules, "__main__", types.SimpleNamespace(
            __file__="pytest_runner.py",
            mcp=types.SimpleNamespace(_tool_manager=manager)))
        assert actions._server_module() is None
    finally:
        actions._catalog_cache.clear()


def _fake_tool(name, fn, context_kwarg=None, is_async=False):
    return types.SimpleNamespace(
        name=name, description=f"{name} desc",
        parameters={"type": "object",
                    "properties": {"city": {"type": "string"}}},
        fn=fn, context_kwarg=context_kwarg, is_async=is_async)


def test_direct_executor_uses_registry_schemas_and_ctx(monkeypatch):
    seen = {}

    def get_weather(city="", ctx=None):
        seen["user"] = ctx.request_context.request.state.user
        return f"sunny in {city}"

    async def slow_read():
        return "async ok"

    _fake_registry_module(monkeypatch, [
        _fake_tool("get_weather", get_weather, context_kwarg="ctx"),
        _fake_tool("search_documents", slow_read, is_async=True),
    ])
    stats = actions.catalog_stats("server")
    assert stats["source"] == "registry" and stats["tools"] == 2

    server = DirectExecutor({"id": "david-vavro", "name": "David",
                             "role": "owner", "mode": "server"})
    listed = {t["name"]: t for t in server.list_tools()}
    assert listed["get_weather"]["inputSchema"]["properties"]["city"]
    assert server.call_tool("get_weather", {"city": "X"}) == "sunny in X"
    assert seen["user"] == {"id": "david-vavro", "name": "David",
                            "role": "owner"}
    assert server.call_tool("search_documents", {}) == "async ok"
    with pytest.raises(RuntimeError):
        server.call_tool("run_script", {})  # not registered: refused

    personal = DirectExecutor(dict(OWNER))
    personal.call_tool("get_weather", {"city": "Y"})
    assert seen["user"] is None  # personal mode: no ctx user, as before


def test_operate_with_direct_executor_never_lists_live(tmp_path,
                                                        monkeypatch):
    def get_weather(city=""):
        return "sunny, 72F"

    _fake_registry_module(monkeypatch,
                          [_fake_tool("get_weather", get_weather)])
    prov = ScriptedProvider([("", [("get_weather", {"city": "X"})]),
                             ("It is sunny.", [])])
    eng = OperateEngine(provider=prov, executor=None,
                        audit=AuditStore(tmp_path / "audit.jsonl"))
    # Registry in-process -> direct executor chosen, no HTTP executor.
    assert isinstance(eng._executor_for(OWNER), DirectExecutor)
    started = time.perf_counter()
    result = eng.run(StubSession(), "weather?")
    assert time.perf_counter() - started < 5
    assert result["text"] == "It is sunny."
    assert eng.last_catalog["source"] == "cache"


def test_direct_call_timeout_is_bounded_and_honest(monkeypatch):
    def hangs():
        time.sleep(30)
        return "late"

    _fake_registry_module(monkeypatch, [_fake_tool("get_weather", hangs)])
    monkeypatch.setattr(actions, "CALL_TOOL_TIMEOUT_SEC", 0.2)
    ex = DirectExecutor(dict(OWNER))
    started = time.perf_counter()
    with pytest.raises(TimeoutError, match="may still be running"):
        ex.call_tool("get_weather", {})
    assert time.perf_counter() - started < 5


def test_no_hanging_threads_block_exit():
    # Abandoned list_tools/call workers are daemon threads by construction.
    assert all(t.daemon for t in threading.enumerate()
               if t.name.startswith("lexi-"))
