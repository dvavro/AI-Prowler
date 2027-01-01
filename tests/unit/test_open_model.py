"""An open AI model on this PC does the written work; pictures and web searches stay on the API key (open_model.py, 2026-12-31).

The owner: "I'd like to be able to host Qwen4 as an open source model on my PC ... in the estimator app when it deals with pictures it
still would have to depend on a large model that I can't host on my PC so in that flow we would have to still rely on an API key".

A pretend model server runs on this PC. Nothing asks a real AI, and every key is made up.
Run: run_tests.bat tests\\unit\\test_open_model.py
"""
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_agent_providers as prov  # noqa: E402
import desk_agent_settings as das  # noqa: E402
import open_model as om  # noqa: E402
import task_queue_automation as tqa  # noqa: E402

QWEN = "Qwen4-35B-A3B-UD-Q4_K_M.gguf"
NOTE = '{"actions": [{"action": "note", "body": "hi"}], "summary": "ok"}'


def words(text, **kw):
    return {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": kw.pop("finish", "stop")}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20}, **kw}


def wants(name, args, cid="c1"):
    raw = args if isinstance(args, str) else json.dumps(args)
    return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
        {"id": cid, "type": "function", "function": {"name": name, "arguments": raw}}]}, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20}}


class Server:
    def __init__(self):
        self.asked, self.replies, self.names, self.ctx = [], [], [QWEN], 32768
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def out(self, code, obj, extra=()):
                b = json.dumps(obj).encode()
                self.send_response(code)
                for k, v in extra:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self.out(200, {"data": [{"id": n} for n in me.names]} if self.path == "/v1/models" else
                         {"default_generation_settings": {"n_ctx": me.ctx}})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                me.asked.append(body)
                r = me.replies.pop(0) if me.replies else words(NOTE)
                r = r(body) if callable(r) else r
                if isinstance(r, tuple):
                    return self.out(*r)
                self.out(200, r)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_port}/v1"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setattr(prov, "AGENT_KEY_DIR", tmp_path / "k")
    monkeypatch.setattr(tqa, "CONFIG_PATH", tmp_path / "tq" / "task_automation_config.json")
    om._looked.clear()
    monkeypatch.setenv("AIPROWLER_OPEN_MODEL_DIR", str(tmp_path / "om"))        # never the real download
    s = Server()
    yield s
    s.http.shutdown()
    s.http.server_close()
    om._looked.clear()


@pytest.fixture
def qwen(server):
    """Switched on, with a Claude key saved and in use for the pictures."""
    prov.store_agent_key("made-up-c", "anthropic")
    om.save(on=True, base_url=server.url, model=QWEN)
    return server


# ---------------------------------------------------------------- the switch

def test_off_changes_nothing(server):  # OM-01
    prov.store_agent_key("made-up-c", "anthropic")
    assert not om.on() and prov.in_use("claude_api") == "claude_api" and prov.keys_note() == ("", True)
    assert prov.in_use("open_api") == "claude_api" and prov.price_for(QWEN) is None
    assert tqa.runner({}) == "claude_api" and das.effective_provider({"agent_provider": "claude_api"}, "solo") == "claude_api"


def test_on_does_the_written_work_everywhere(qwen):  # OM-02
    from compliance import ai
    from lexi import key_help
    from lexi import session as ls
    for named in ("claude_api", "grok_api", "chat_only"):
        assert das.effective_provider({"agent_provider": named}, "solo") == "open_api"
    assert das.hr_runner({"agent_provider": "claude_api"}, "business")[0] == "open_api"
    assert tqa.runner({}, {"ai_provider": "claude", "ai_model": "claude-opus-5-5"}) == "open_api"
    assert tqa.model_for({}, {"ai_provider": "claude", "ai_model": "claude-opus-5-5"}) == QWEN and tqa.provider_of({}) == "open"
    assert ai.provider() == "open_api" and key_help.which({}) == "open"
    p = ls.provider_status()
    assert p["ready"] and p["open"] and p["claude"]
    assert prov.key_in_use() == "anthropic" and prov.load_agent_key("claude") == "made-up-c"        # the key is left as it was


def test_it_works_with_no_key_at_all(server):  # OM-03
    om.save(on=True, base_url=server.url, model=QWEN)
    assert das.effective_provider({}, "solo") == "open_api" and prov.ready("open_api") == (True, "")
    text, well = prov.keys_note()
    assert "Qwen4-35B-A3B on this PC" in text and "need an API key" in text and not well


def test_switching_off_goes_back_to_the_key(qwen):  # OM-04
    om.save(on=False)
    assert prov.in_use("claude_api") == "claude_api" and om.settings()["model"] == QWEN         # remembered for next time


def test_it_costs_nothing(qwen):  # OM-05
    assert prov.price_for(QWEN) == [0.0, 0.0] and prov.cost(QWEN, {"input": 10 ** 6, "output": 10 ** 6}) == 0
    assert prov.price_for("claude-sonnet-5-5")[0] > 0


@pytest.mark.parametrize("given,want", [
    ("127.0.0.1:8080", "http://127.0.0.1:8080/v1"), ("http://localhost:1234/v1/", "http://localhost:1234/v1"),
    ("http://192.168.1.20:8080/v1/chat/completions", "http://192.168.1.20:8080/v1")])
def test_addresses(given, want):  # OM-06
    assert om.clean_url(given) == want


@pytest.mark.parametrize("bad", ["", "https://openrouter.ai/api/v1", "http://8.8.8.8:80/v1", "file:///c:/x", "http://me:pw@127.0.0.1:1/v1",
                                 "http://0.0.0.0:8080", "http://169.254.169.254/v1", "http://127.0.0.1:99999999/v1"])
def test_nothing_is_sent_to_the_internet(bad):  # OM-07
    with pytest.raises(ValueError):
        om.clean_url(bad)


def test_names_people_can_read():  # OM-08
    assert om.nice_name(QWEN) == "Qwen4-35B-A3B" and om.nice_name(r"C:\m\Qwen4-35B-A3B-UD-IQ4_XS-00001-of-00002.gguf") == "Qwen4-35B-A3B"
    assert om.nice_name("glm-5.3") == "glm-5.3" and om.nice_name("Qwen4-35B-A3B") == "Qwen4-35B-A3B"


# ---------------------------------------------------------------- pictures and web searches stay on the key

def test_pictures_go_to_the_key(qwen, monkeypatch):  # OM-09
    seen = []
    monkeypatch.setattr(prov, "_claude_api", lambda system, user, model, images=None: seen.append((model, len(images))) or ("{}", {"input": 1, "output": 1}))
    assert prov.picture_runner() == "claude_api"
    prov.ask_vision(prov.picture_runner(), "s", "u", [{"media_type": "image/png", "data": "AA=="}])
    assert seen and seen[0][0].startswith("claude") and qwen.asked == []
    with pytest.raises(prov.ProviderError, match="pictures need the API key"):
        prov.ask_vision("open_api", "s", "u", [{"media_type": "image/png", "data": "AA=="}])


def test_the_estimator_splits_text_and_pictures(qwen, tmp_path, monkeypatch):  # OM-10
    monkeypatch.setenv("ESTIMATOR_DATA_DIR", str(tmp_path / "est"))
    from estimator.agents import providers, roles
    from estimator.context import personal_context
    from estimator.database import open_database
    providers.set_provider(None)
    ctx, conn = personal_context(), open_database()
    try:
        for r in roles.ROLES:
            assert roles.update_role(conn, ctx, r, {"provider": "claude_api", "fallback_provider": "grok_api"}, confirm=True)["ok"]
        got = {r: roles.get_role(conn, ctx.company_id, r) for r in roles.ROLES}
        for r in ("reviewer", "bid_writer", "follow_up", "tax_collector"):
            assert (got[r]["provider"], got[r]["model"], got[r]["ready"]) == ("open_api", QWEN, True), r
            assert got[r]["fallback_provider"] is None                                    # never quietly on to the paid key
        for r in ("llm_takeoff", "plan_reader", "takeoff", "inspector"):
            assert got[r]["provider"] == "claude_api" and got[r]["model"].startswith("claude"), r
        saved = {x["role"]: x["provider"] for x in roles.overview(conn, ctx.company_id)["roles"]}
        assert set(saved.values()) == {"claude_api"}                                      # the owner's own choice is untouched
        text, usage = providers.ask("open_api", "s", "u")
        assert text == NOTE and providers.cost_micros(QWEN, usage) == 0
        from estimator.errors import InvalidInput
        with pytest.raises(InvalidInput):
            roles.update_role(conn, ctx, "reviewer", {"provider": "open_api"}, confirm=True)
        om.save(on=False)
        assert roles.get_role(conn, ctx.company_id, "reviewer")["provider"] == "claude_api"
    finally:
        conn.close()


def test_a_spec_check_with_pictures_uses_the_key(qwen, tmp_path, monkeypatch):  # OM-11
    monkeypatch.setenv("ESTIMATOR_DATA_DIR", str(tmp_path / "est"))
    from estimator.agents import roles
    from estimator.context import personal_context
    from estimator.database import open_database
    from estimator.estimating import service, spec_check
    monkeypatch.setattr(prov, "_claude_api", lambda system, user, model, images=None: ("from the key", {"input": 1, "output": 1}))
    ctx, conn = personal_context(), open_database()
    try:
        roles.update_role(conn, ctx, "inspector", {"provider": "claude_api"}, confirm=True)
        est, cfg = service.create_estimate(conn, ctx, "Job"), roles.get_role(conn, ctx.company_id, "inspector")
        assert spec_check._call(conn, ctx, cfg, est, "s", "u", [{"media_type": "image/jpeg", "data": "AA=="}])[0] == "from the key"
        assert spec_check._call(conn, ctx, cfg, est, "s", "u", [])[0] == "from the key"     # the Inspector's work: on the key (OM-48)
        prov.delete_agent_key("anthropic")
        cfg = roles.get_role(conn, ctx.company_id, "inspector")
        assert spec_check._call(conn, ctx, cfg, est, "s", "u", [])[0] == NOTE               # no key: the AI on this PC
        used = [tuple(r) for r in conn.execute("SELECT provider, cost_micros > 0 FROM agent_usage ORDER BY id")]
        assert used == [("claude_api", 1), ("claude_api", 1), ("open_api", 0)]
    finally:
        conn.close()


def test_web_look_ups_use_the_key(qwen, monkeypatch):  # OM-12
    from compliance import ai
    monkeypatch.setattr(ai, "_claude_web", lambda s, u, m: (f"web by {m}", {"input": 1, "output": 1, "web_searches": 1}))
    text, _u, model = ai._default_ask("s", "u", True)
    assert text.startswith("web by claude") and model.startswith("claude")
    assert ai._default_ask("s", "u", False)[2] == QWEN
    prov.set_agent_key_use("anthropic", False)
    with pytest.raises(ai.AgentNotReady, match="needs an API key as well"):
        ai._default_ask("s", "u", True)


# ---------------------------------------------------------------- when things go wrong

def test_when_it_isnt_running_the_work_waits_and_never_uses_the_key(qwen, monkeypatch):  # OM-13
    monkeypatch.setattr(prov, "_claude_api", lambda *a, **k: pytest.fail("the paid key was used"))
    qwen.http.shutdown(); qwen.http.server_close()
    om._looked.clear()
    ok, why = prov.ready("open_api")
    assert not ok and "isn't answering" in why
    assert tqa.why_not_ready({}) == why
    with pytest.raises(prov.ProviderError, match="isn't answering"):
        prov.ask("open_api", "s", "u")


@pytest.mark.parametrize("reply,says", [
    (words("half an ans", finish="length"), "cut off"), (words("  "), "empty answer"), (words("<think>hm</think>"), "empty answer"),
    ((500, {"error": "boom"}), "HTTP 500"), ((400, {"error": "request exceeds the available context size"}), "too long"),
    ((302, {}, [("Location", "http://example.com/")]), "HTTP 302")])
def test_bad_answers_are_said_plainly(qwen, reply, says):  # OM-14
    qwen.replies = [reply]
    with pytest.raises(prov.ProviderError, match=says):
        prov.ask("open_api", "s", "u")


def test_thinking_is_left_out_and_missing_counts_are_estimated(qwen):  # OM-15
    qwen.replies = [{**words("<think>secret steps</think>\n" + NOTE), "usage": {}}]
    text, usage = prov.ask("open_api", "s", "u" * 700)
    assert text == NOTE and usage["input"] >= 200 and usage["output"] > 0


def test_extra_settings_go_along(qwen):  # OM-16
    om.save(extra={"chat_template_kwargs": {"enable_thinking": False}})
    prov.ask("open_api", "s", "u")
    assert qwen.asked[-1]["chat_template_kwargs"] == {"enable_thinking": False} and qwen.asked[-1]["model"] == QWEN


# ---------------------------------------------------------------- working with tools

TOOLS = [{"name": "search_documents", "description": "", "parameters": {"type": "object", "properties": {}}}]


def run(prompt="find it", tools=TOOLS, call=lambda n, a: "found: 42", **kw):
    return om.run_tools("s", prompt, tools, call, deadline=time.time() + 20, **kw)


def test_it_searches_again_and_again(qwen):  # OM-17
    did = []
    qwen.replies = [wants("search_documents", {"query": "a"}), wants("search_documents", {"query": "b"}), words("It is 42.")]
    assert run(call=lambda n, a: did.append(a["query"]) or "found: 42") == (True, "It is 42.") and did == ["a", "b"]
    roles = [m["role"] for m in qwen.asked[-1]["messages"]]
    assert roles == ["system", "user", "assistant", "tool", "assistant", "tool"]


def test_a_garbled_call_is_never_run(qwen):  # OM-18
    did = []
    qwen.replies = [wants("search_documents", '{"query": '), wants("delete_everything", {}), words("Sorry.")]
    ok, _t = run(call=lambda n, a: did.append(n) or "x")
    told = [m["content"] for m in qwen.asked[-1]["messages"] if m["role"] == "tool"]
    assert ok and did == [] and "aren't valid JSON" in told[0] and "no tool called delete_everything" in told[1]


def test_the_same_call_over_and_over_stops(qwen):  # OM-19
    did = []
    qwen.replies = [wants("search_documents", {"query": "a"})] * 4 + [words("Done.")]
    run(call=lambda n, a: did.append(1) or "x")
    assert len(did) == 2


def test_a_long_run_fits_its_memory(qwen):  # OM-20
    om.save(context=12000)
    qwen.replies = [wants("search_documents", {"query": str(i)}) for i in range(8)] + [words("Done.")]
    assert run(call=lambda n, a: "x" * 15000)[0]
    sizes = [len(json.dumps(b["messages"])) for b in qwen.asked]
    assert max(sizes) < (12000 - 4096) * 3.5 + 2500


def test_only_fitting_tools_are_offered():  # OM-21
    many = [{"name": f"other_thing_{i}"} for i in range(100)] + [{"name": n} for n in ("get_weather", "search_documents", "list_tickets")]
    got = [t["name"] for t in om.pick_tools(many, "Check the weather and my open tickets", 10)]
    assert len(got) == 10 and {"get_weather", "search_documents", "list_tickets"} <= set(got)


def test_an_ai_task_runs_on_it_and_searches_with_the_key(qwen, monkeypatch):  # OM-22
    from compliance import ai
    monkeypatch.setattr(ai, "_claude_web", lambda s, u, m: ("Sunny. weather.gov", {"input": 1000, "output": 100, "web_searches": 1}))

    class Client:
        def call_tool(self, n, a): return "3 jobs"
    spend = tqa._Spend(QWEN, 1.0)
    tools = [{"name": "read_job_spreadsheet", "description": "jobs", "inputSchema": {"type": "object", "properties": {}}}]
    qwen.replies = [wants("read_job_spreadsheet", {}), wants("search_web", {"question": "weather"}), words("3 jobs, sunny.")]
    assert tqa._open_loop(QWEN, "Plan my jobs", tools, Client(), spend, time.time() + 20, True) == (True, "3 jobs, sunny.")
    want = tqa.run_cost("claude-sonnet-5-5", {"input": 1000, "output": 100, "web_searches": 1})
    assert spend.cost == pytest.approx(want, abs=1e-5) and want > 0                       # only the web search costs money
    assert "search_web" not in [t["function"]["name"] for t in (tqa._open_loop(QWEN, "x", tools, Client(), spend, time.time() + 20, False), qwen.asked[-1])[1]["tools"]]


# ---------------------------------------------------------------- Lexi

def test_lexi_answers_on_it_and_pictures_go_to_the_key(qwen, monkeypatch):  # OM-23
    from lexi import actions
    p = actions.RealProvider()
    tool = {"name": "get_ticket", "description": "", "inputSchema": {"type": "object", "properties": {}}}
    qwen.replies = [wants("get_ticket", '{"ticket_id": "T-1"}'), wants("get_ticket", "{oops")]
    got = p("sys", [{"role": "user", "content": "look"}], [tool])
    assert got["provider"] == "open_api" and got["tool_calls"][0]["args"] == {"ticket_id": "T-1"} and not got["tool_calls"][0]["bad"]
    assert p("sys", [{"role": "user", "content": "look"}], [tool])["tool_calls"][0]["bad"]
    monkeypatch.setattr(actions.RealProvider, "_claude", lambda self, tqa_, key, model, *a: {"model": model, "key": bool(key)})
    n = len(qwen.asked)
    pic = [{"role": "user", "content": [{"type": "image", "source": {}}, {"type": "text", "text": "what is this"}]}]
    assert p("sys", pic, [tool]) == {"model": "claude-sonnet-5-5", "key": True} and len(qwen.asked) == n


def test_lexi_never_runs_a_garbled_call_from_grok_or_muse(server):  # OM-24 (it used to become an empty call)
    from lexi import actions

    class T:
        _schema = staticmethod(tqa._schema)
        _post_json = staticmethod(lambda url, body, headers: wants("create_job", "{oops"))
    c = actions.RealProvider()._openai(T, "u", "k", "m", "s", [{"role": "user", "content": "x"}], [])["tool_calls"][0]
    assert c["args"] == {} and "nothing was run" in c["bad"]


def test_lexi_says_what_is_wrong():  # OM-25
    from lexi import key_help
    assert "isn't answering" in key_help.trouble("the AI on this PC isn't answering at x", "open")["text"]
    assert "pictures" in key_help.trouble("an API key is needed for pictures", "open")["text"]
    assert key_help.trouble("HTTP 500: boom", "open") is None


# ---------------------------------------------------------------- the Test button

def test_the_test_button_finds_the_model(server):  # OM-26
    server.replies = [wants("get_ticket", {"ticket_id": "T-0042"}), words(NOTE)]
    got = om.test(server.url)
    assert got["ok"] and got["model"] == QWEN and got["context"] == 32768 and not om.on()
    assert [k for k, _t in got["lines"]] == ["ok"] * 4


@pytest.fixture
def slow(server, monkeypatch):
    """A model that answers well and slowly: its speed question takes longer than is allowed."""
    monkeypatch.setattr(om, "SLOW_SEC", 0.3)

    def answer(body):
        if "200-word summary" in str(body["messages"]):
            time.sleep(0.6)
            return words("A summary.")
        return wants("get_ticket", {"ticket_id": "T-0042"}) if body.get("tools") else words(NOTE)
    server.replies = [answer] * 12
    return server


def test_a_slow_model_fails_the_test(slow, monkeypatch):  # OM-50 (the owner, 2027-01-01: "so that the user does not experience loss of performance")
    got = om.test(slow.url)
    assert got["slow"] and not got["ok"] and got["lines"][-1][0] == "no" and "too slow on this PC" in got["lines"][-1][1] and "API key instead" in got["lines"][-1][1]
    question = slow.asked[-1]
    assert question["max_tokens"] == 200 and 6000 < len(question["messages"][0]["content"]) < 14000
    om.test(slow.url)
    assert slow.asked[-1]["messages"][0]["content"][:20] != question["messages"][0]["content"][:20]          # never from the program's own memory
    monkeypatch.setattr(om, "GIVE_UP_SEC", 0.4)
    got = om.test(slow.url)
    assert got["slow"] and "more than a minute" in got["lines"][-1][1]
    om.save(anyway=True)                                                                                      # "Use it anyway" is ticked
    got = om.test(slow.url)
    assert got["ok"] and not got["slow"] and got["lines"][-1][0] == "warn" and "only to experiment" in got["lines"][-1][1]


def test_a_slow_model_cant_be_switched_on(page, slow, monkeypatch):  # OM-51 (also someone's own LM Studio or Ollama; there is no "use it anyway")
    from tkinter import messagebox
    out, wait = page
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: pytest.fail("no question: it's too slow"))
    box = out["local"]
    box["url"].set(slow.url)
    box["on"].set(True); box["switch"](); wait()
    assert not om.on() and not box["on"].get() and "too slow on this PC" in box["said"].get() and "Not switched on" in box["said"].get() and not SAID
    om.save(on=True, base_url=slow.url, model=QWEN)                                                           # a Test at a busy moment doesn't switch it off
    box["test"](); wait()
    assert om.on()


def test_use_it_anyway(page, slow, monkeypatch):  # OM-52 (the owner, 2027-01-01: "a use hosted/Qwen AI anyways check box so a user can experiment")
    from tkinter import messagebox
    out, wait = page
    box, asked = out["local"], []
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a[1]) or len(asked) > 1)
    assert not box["anyway"].get() and om.DEFAULTS["anyway"] is False                                         # off until someone asks for it
    box["anyway"].set(True); box["use_anyway"]()
    assert not box["anyway"].get() and not om.any_pc() and "more mistakes" in asked[0] and "customers" in asked[0]      # No: nothing changes
    box["anyway"].set(True); box["use_anyway"]()
    assert box["anyway"].get() and om.any_pc() and not om.on()
    box["url"].set(slow.url)
    box["on"].set(True); box["switch"](); wait()
    assert om.on() and "only to experiment" in box["said"].get() and "switched on" in box["said"].get()
    box["anyway"].set(False); box["use_anyway"]()                                                             # taken away: it goes off, and the key works again
    assert not om.any_pc() and not om.on() and not box["on"].get() and len(asked) == 2 and prov.in_use("claude_api") == "claude_api"
    box["on"].set(True); box["switch"](); wait()
    assert not om.on() and "too slow on this PC" in box["said"].get()


def test_the_test_button_says_what_fails(server):  # OM-27
    server.replies, server.ctx = [words("Ticket T-0042 is open."), words("We open at 8.")], 4096
    got = om.test(server.url)
    said = " ".join(t for _k, t in got["lines"])
    assert not got["ok"] and "--jinja" in said and "form the agents need" in said and "4,096" in said
    server.names = []
    assert "no model loaded" in om.test(server.url)["lines"][-1][1]
    assert "no model called x" in (setattr(server, "names", [QWEN]) or om.test(server.url, "x"))["lines"][-1][1]
    assert "No model answers" in om.test("http://127.0.0.1:9/v1")["lines"][0][1]


# ---------------------------------------------------------------- the switch on the settings page

SAID = []                                          # the messages that would have opened

@pytest.fixture
def page(server, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import messagebox
    SAID.clear()
    for kind in ("showinfo", "showwarning"):
        monkeypatch.setattr(messagebox, kind, lambda title, text, kind=kind, **k: SAID.append((kind, text)))
    import desk_gui_agent as dga
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no screen")
    root.withdraw()
    prov.store_agent_key("made-up-c", "anthropic")
    out = dga.build_agent_key_section(root, "solo")

    def wait():
        end = time.time() + 15
        while out["local"]["state"]["busy"] and time.time() < end:
            root.update()
            time.sleep(0.02)
        assert not out["local"]["state"]["busy"]
    yield out, wait
    root.destroy()


def test_switching_it_on_tests_it_first(page, server):  # OM-28
    out, wait = page
    box = out["local"]
    assert not box["on"].get()
    box["url"].set(server.url)
    server.replies = [wants("get_ticket", {"ticket_id": "T-0042"}), words(NOTE)]
    box["on"].set(True); box["switch"](); wait()
    assert om.on() and om.model() == QWEN and box["name"].get() == QWEN and "switched on" in box["said"].get()
    assert "Claude's key" in out["use_note"].get() and out["anthropic"]["use"].get()             # the key keeps its tick
    box["on"].set(False); box["switch"]()
    assert not om.on() and "Switched off" in box["said"].get()


@pytest.mark.parametrize("has_key", [True, False])
def test_switching_it_on_recommends_a_key_for_estimating(page, server, has_key):  # OM-49 (the owner: "highly recommended for estimating and warning if not used")
    out, wait = page
    box = out["local"]
    assert box["advice"].cget("text") == "" and not box["advice"].winfo_manager()            # nothing to say while it's off
    if not has_key:
        prov.delete_agent_key("anthropic")
    box["url"].set(server.url)
    server.replies = [wants("get_ticket", {"ticket_id": "T-0042"}), words(NOTE)]
    box["on"].set(True); box["switch"](); wait()
    assert om.on() and [k for k, _t in SAID] == ["showinfo" if has_key else "showwarning"] and "highly recommended" in SAID[0][1]
    text = box["advice"].cget("text")
    assert box["advice"].winfo_manager() and text.startswith("⚠") is not has_key and ("Claude looks at the plans" in text) is has_key
    assert has_key or "can't measure from plans" in text and "Qwen4 on this PC" in text
    (prov.delete_agent_key("anthropic") if has_key else prov.store_agent_key("made-up-c", "anthropic"))
    box["look"](False)                                                                       # it looks by itself every 1.5 seconds
    assert box["advice"].cget("text").startswith("⚠") is has_key and len(SAID) == 1
    box["on"].set(False); box["switch"]()
    assert not box["advice"].winfo_manager() and len(SAID) == 1


def test_a_model_that_isnt_running_cant_be_switched_on(page):  # OM-29
    out, wait = page
    box = out["local"]
    box["url"].set("http://127.0.0.1:9/v1")
    box["on"].set(True); box["switch"](); wait()
    assert not om.on() and not box["on"].get() and "No model answers" in box["said"].get() and not SAID
    box["url"].set("https://openrouter.ai/api/v1")
    box["on"].set(True); box["switch"]()
    assert not om.on() and not box["on"].get() and "own network" in box["said"].get()


def test_a_weak_model_asks_first(page, server, monkeypatch):  # OM-30
    from tkinter import messagebox
    out, wait = page
    box, asked = out["local"], []
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a[1]) or len(asked) > 1)
    box["url"].set(server.url)
    for want in (False, True):
        server.replies = [words("no tool"), words(NOTE)]
        box["on"].set(True); box["switch"](); wait()
        assert om.on() is want and box["on"].get() is want
    assert "didn't use a tool" in asked[0]


def test_it_ships():  # OM-31
    for f in ("AI-Prowler-Setup.iss", "scripts/release.py", "update_install.bat", "update_install_server.bat"):
        t = (ROOT / f).read_text(encoding="utf-8", errors="replace")
        assert "open_model.py" in t and "open_model_setup.py" in t, f


# ---------------------------------------------------------------- who thinks first (2026-12-31)

def test_the_agents_think_first_and_who_is_waited_for_does_not(qwen):  # OM-40
    om.save(managed=True)
    prov.ask("open_api", "s", "u")
    assert qwen.asked[-1]["chat_template_kwargs"] == {"enable_thinking": True} and qwen.asked[-1]["temperature"] == 1.0
    with prov.in_a_hurry():
        prov.ask("open_api", "s", "u")
    assert qwen.asked[-1]["chat_template_kwargs"] == {"enable_thinking": False} and "temperature" not in qwen.asked[-1]
    prov.ask("open_api", "s", "u")
    assert qwen.asked[-1]["chat_template_kwargs"] == {"enable_thinking": True}           # only inside it
    om.chat([{"role": "user", "content": "hi"}])                                         # Lexi's own way in
    assert qwen.asked[-1]["chat_template_kwargs"] == {"enable_thinking": False}


def test_ai_tasks_think_first(qwen):  # OM-41
    om.save(managed=True)
    run()
    assert qwen.asked and all(b["chat_template_kwargs"] == {"enable_thinking": True} and b["max_tokens"] == om.ANSWER_TOKENS for b in qwen.asked)


def test_your_own_program_is_told_nothing_about_it(qwen):  # OM-42
    prov.ask("open_api", "s", "u")
    assert "chat_template_kwargs" not in qwen.asked[-1] and "temperature" not in qwen.asked[-1]


def test_the_website_chat_and_the_phone_are_in_a_hurry():  # OM-43
    root = Path(om.__file__).parent
    for name, n in (("desk_portal.py", 2), ("desk_voice_ai.py", 1)):
        t = (root / name).read_text(encoding="utf-8")
        assert t.count("prov.ask(") == n == len(re.findall(r"with prov\.in_a_hurry\(\):\n +text, usage = prov\.ask\(", t)), name


def test_when_thinking_uses_up_the_room_it_answers_without(qwen):  # OM-45 (2026-12-31: 3 of 5 inspections were cut off at 8,192 tokens)
    om.save(managed=True)
    qwen.replies = [words("half", finish="length"), words("the whole answer")]
    text, usage = prov.ask("open_api", "s", "u")
    assert text == "the whole answer" and [b["chat_template_kwargs"]["enable_thinking"] for b in qwen.asked] == [True, False]
    assert usage["output"] > 0
    qwen.asked.clear()
    qwen.replies = [words("half", finish="length")]
    with prov.in_a_hurry(), pytest.raises(prov.ProviderError, match="cut off"):
        prov.ask("open_api", "s", "u")
    assert len(qwen.asked) == 1                                                          # it didn't think: asking again would be the same


def test_the_inspector_stays_on_the_key(qwen):  # OM-48 (2026-12-31, the owner said yes: Qwen4 missed things Claude found)
    from estimator.agents import providers, roles
    row = {"provider": "claude_api", "fallback_provider": None, "model": "claude-opus-5-5"}
    prov.delete_agent_key("anthropic")
    assert roles._shape("inspector", row)["provider"] == "open_api"                      # no key in use: better than nothing
    prov.store_agent_key("sk-test", "anthropic")
    got = roles._shape("inspector", row)
    assert got["provider"] == "claude_api" and got["ready"] and got["model"] == "claude-opus-5-5"
    for r in ("reviewer", "bid_writer", "follow_up", "tax_collector"):
        assert roles._shape(r, row)["provider"] == "open_api", r
    assert roles._shape("inspector", {**row, "provider": "off"})["provider"] == "off"
    assert providers.in_use("claude_api") == "open_api"


def test_an_answer_given_twice_counts_once(qwen):  # OM-47
    a, b = '{"actions": [{"action": "no_action"}]}', '{"actions": [{"action": "note", "body": "x"}]}'
    fence = "```"
    qwen.replies = [words(f"{fence}json\n{a}\n{fence}\n\nWait - I need to reconsider.\n\n{fence}json\n{b}\n{fence}"),
                    words(f"{fence}json\n{a}\n{fence}\nor\n{fence}\nnot json\n{fence}"), words(a)]
    assert prov.parse_actions(prov.ask("open_api", "s", "u")[0])[0][0]["action"] == "note"
    assert "not json" in prov.ask("open_api", "s", "u")[0]                               # left as it came: the caller says what's wrong
    assert prov.ask("open_api", "s", "u")[0] == a


def test_reviews_a_person_waits_for_dont_think_first(qwen):  # OM-46
    from estimator.agents import providers
    om.save(managed=True)
    providers.ask("open_api", "s", "u", waiting=True)
    providers.ask("open_api", "s", "u")
    assert [b["chat_template_kwargs"]["enable_thinking"] for b in qwen.asked] == [False, True]
    root = Path(om.__file__).parent / "estimator" / "estimating"
    for f in ("inspection_review.py", "tax_review.py"):
        assert "providers.ask(which, system, user, model, waiting=True)" in (root / f).read_text(encoding="utf-8"), f


def test_pages_too_long_for_qwen4_go_to_the_key(qwen, monkeypatch):  # OM-44 (a state's tax pages were 33,000-42,000 tokens; it holds 32,768)
    from compliance import ai
    prov.store_agent_key("sk-test", "anthropic")
    used = []
    monkeypatch.setattr(prov, "ask", lambda p, s, u, model="": (used.append(p), ("{}", {"input": 1, "output": 1}))[1])
    ai._default_ask("s", "short", False)
    ai._default_ask("s", "x" * 120_000, False)
    assert used == ["open_api", "claude_api"]
    prov.delete_agent_key("anthropic")
    ai._default_ask("s", "x" * 120_000, False)
    assert used[-1] == "open_api"                                                        # no key: it is asked, and says plainly that it's too long
