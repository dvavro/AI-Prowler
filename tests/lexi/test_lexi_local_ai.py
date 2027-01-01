"""Lexi with the AI on this PC, quick enough to talk to (2026-12-31, the owner: "Since we added Qwen4 Lexi is very slow and slower on the iphone").

Measured on his PC: 17 to 29 seconds a question, 15 to 27 of them for reading 8,000 tokens again that hadn't changed; her voice failed because the
card was full. Now what is in front of the question is always the same (it is read once), and Qwen4, her voice and her face share the card by rule.
No real AI, voice or card here."""
import copy
import time
import types

import pytest

from lexi import actions, face_pack, howto, key_help, local_ai, room, server_limits, voice_pack
from lexi import session as ls
from lexi.settings import SettingsStore

open_model = pytest.importorskip("open_model")
oms = pytest.importorskip("open_model_setup")
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CORE = actions.CORE_TOOLS


def fn(name, needs=(), **props):
    return {"name": name, "description": f"Does {name}.\n\nArgs:\n  many words", "parameters": {"type": "object", "properties": props, "required": list(needs)}}


LOCAL = [fn("lexi_howto"), fn("lexi_find_tools"), fn("search_documents", query={"type": "string"})]
JOB = fn("create_job", ["customer"], customer={"type": "string"}, hours={"anyOf": [{"type": "number"}, {"type": "null"}]}, kind={"enum": ["once", "weekly"]})
BILL = fn("create_invoice", ["job_id"], job_id={"type": "string"})


def system(page):
    return "You are Lexi." + "\nToday is Thursday." + local_ai.WHERE + page + "\nFrom here you can take them to Jobs."


# ---- what is sent -------------------------------------------------------------------------------------------------------

def test_the_front_is_the_same_for_every_question():
    a = local_ai.pack(system("jobs; screen: route"), [{"role": "user", "content": "Add a job"}], [JOB, *LOCAL], CORE)
    b = local_ai.pack(system("crm; screen: leads"), [{"role": "user", "content": "Bill them"}], [*reversed(LOCAL), BILL], CORE)
    assert a[0][0] == b[0][0] == {"role": "system", "content": "You are Lexi.\nToday is Thursday."} and a[1] == b[1]
    assert [f["name"] for f in a[1]] == ["lexi_find_tools", "lexi_howto", "search_documents", "use_tool"]


def test_the_page_and_the_tools_come_after_the_question():
    m, _f = local_ai.pack(system("jobs; screen: route"), [{"role": "user", "content": "Add a job"}], [JOB, *LOCAL], CORE)
    said = m[-1]["content"]
    assert said.startswith("Add a job\n") and "jobs; screen: route" in said and "From here you can take them to Jobs." in said
    assert "- create_job(customer*: text, hours: number, kind: once|weekly) - Does create_job." in said and "many words" not in said


def test_nothing_that_was_given_is_changed():
    given = [{"role": "user", "content": "one"}, {"role": "assistant", "content": "two"}, {"role": "user", "content": "three"}]
    before = copy.deepcopy(given)
    m, _f = local_ai.pack(system("jobs"), given, [JOB, *LOCAL], CORE)
    assert given == before and [x["content"] for x in m[1:3]] == ["one", "two"]          # earlier turns as they were said


def test_tools_that_are_added_are_explained_where_they_were_added():
    turns = [{"role": "user", "content": "Bill them"}, {"role": "assistant", "content": "", "tool_calls": [{"id": "1", "function": {"name": "lexi_find_tools"}}]}]
    first = local_ai.pack(system("jobs"), turns[:1], [JOB, *LOCAL], CORE)
    then = local_ai.pack(system("jobs"), [*turns, {"role": "tool", "tool_call_id": "1", "content": "Added tools: create_invoice"}], [JOB, *LOCAL, BILL], CORE)
    assert then[1] == first[1] and then[0][:2] == first[0]                               # all that was sent before is still the same
    assert "create_invoice(job_id*: text)" in then[0][-1]["content"] and "create_invoice" not in then[0][1]["content"]


@pytest.mark.parametrize("turns", [[], [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]])
def test_without_words_of_the_person_it_still_goes(turns):
    m, _f = local_ai.pack(system("jobs"), turns, [JOB], CORE)
    assert m[-1]["role"] == "user" and "create_job" in m[-1]["content"]


def test_a_long_description_is_cut_at_a_sentence():
    long = {"name": "x", "description": "═══ DEV ═══ First sentence is about this and it is long enough to be kept here. " + "More words. " * 60, "parameters": {}}
    got = local_ai.line(long)
    assert len(got) < 300 and got.endswith(".") and "═" not in got


# ---- what comes back ----------------------------------------------------------------------------------------------------

def test_use_tool_becomes_the_tool_it_names():
    call = {"id": "7", "name": "use_tool", "bad": ""}
    good = {"id": "7", "name": "create_job", "args": {"customer": "Ann"}, "bad": ""}
    assert local_ai.unpack([{**call, "args": {"name": "create_job", "arguments": {"customer": "Ann"}}}]) == [good]
    assert local_ai.unpack([{**call, "args": {"name": "create_job", "arguments": '{"customer": "Ann"}'}}]) == [good]
    assert local_ai.unpack([{**call, "args": {"name": "create_job", "customer": "Ann"}}]) == [good]
    same = {"id": "1", "name": "lexi_howto", "args": {"question": "q"}, "bad": ""}
    assert local_ai.unpack([same]) == [same]


@pytest.mark.parametrize("args", [{}, {"arguments": {}}, {"name": "use_tool", "arguments": {}}, {"name": "create_job", "arguments": "{nonsense"}, {"name": "create_job", "arguments": [1]}])
def test_an_unclear_use_tool_runs_nothing(args):
    got = local_ai.unpack([{"id": "1", "name": "use_tool", "args": args, "bad": ""}])[0]
    assert "Nothing was run" in got["bad"] and got["args"] == {}


class Tools:
    def __init__(self, *a, **k):
        self.ran = []

    def list_tools(self):
        return [{"name": n, "description": n.replace("_", " "), "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}}
                for n in (*CORE, "list_tickets", "get_weather", "crm_leads")]

    def call_tool(self, name, args):
        self.ran.append((name, args))
        return "sunny"

    def close(self): pass


@pytest.fixture
def local(tmp_path, monkeypatch):
    """Lexi in the Jobs app with the AI on this PC switched on; what is sent to it is written down."""
    for k in ("LEXI_DEBUG_PATH", "LEXI_AUDIT_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_JOBS_DB", "LEXI_ESTIMATOR_DB", "LEXI_HR_DB", "LEXI_SETUP_PROGRESS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(ls._audit_store, "path", tmp_path / "audit.jsonl")
    monkeypatch.setattr(server_limits, "app_on", lambda app: True)
    monkeypatch.setattr(actions, "_warmed", {"at": float("-inf")})
    open_model.save(on=True, model="Qwen4", base_url="http://127.0.0.1:9/v1")
    monkeypatch.setattr(open_model, "ready", lambda: (True, ""))
    out = types.SimpleNamespace(sent=[], answers=[], tools=Tools())

    def chat(messages, tools=None, max_tokens=0, timeout=0):
        out.sent.append((copy.deepcopy(messages), copy.deepcopy(tools), max_tokens))
        text, calls = out.answers.pop(0) if out.answers else ("All done.", [])
        return {"text": text, "calls": calls, "usage": {"input": 9, "output": 9}, "cut": False,
                "assistant": {"role": "assistant", "content": text, "tool_calls": [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": "{}"}} for c in calls]}}
    monkeypatch.setattr(open_model, "chat", chat)
    store = SettingsStore(tmp_path / "s.json")
    for kind in ("phone", "browser", "desktop"):
        store.update("owner", kind, {"mode": "printed"})
    s = ls.LexiSession(OWNER, store=store)
    s.operate_engine = actions.OperateEngine(executor=out.tools)
    s.location = {"app": "jobs"}
    s.surfaces["t1"] = {"kind": "app_widget", "app": "jobs", "device_class": "phone"}
    s.greeted = True
    out.s = s
    yield out


def test_two_questions_share_all_that_is_in_front(local):
    local.s.message("what is the weather in Edgewater", surface_id="t1")
    local.s.location = {"app": "crm"}
    local.s.message("which leads need a call from me", surface_id="t1")
    (a, tools_a, _), (b, tools_b, _) = local.sent
    assert a[0] == b[0] and tools_a == tools_b and tools_a[-1]["name"] == "use_tool"
    assert "get_weather" in a[-1]["content"] and "crm_leads" in b[-1]["content"] and "crm" in b[-1]["content"].split("Where they are now")[1]


def test_a_tool_asked_for_with_use_tool_is_run_with_all_the_checks(local):
    local.answers = [("", [{"id": "1", "name": "use_tool", "args": {"name": "get_weather", "arguments": {"query": "Edgewater"}}, "bad": ""}]), ("It is sunny.", [])]
    local.s.message("what is the weather in Edgewater", surface_id="t1")
    assert local.tools.ran == [("get_weather", {"query": "Edgewater"})] and local.s.turns[-1]["text"].startswith("It is sunny.")
    local.answers = [("", [{"id": "2", "name": "use_tool", "args": {"name": "format_the_disk", "arguments": {}}, "bad": ""}]), ("I can't.", [])]
    local.s.message("format my disk please", surface_id="t1")
    assert len(local.tools.ran) == 1                                                     # one she isn't offered is refused, as from any AI


def test_a_notice_about_her_voice_isnt_part_of_the_conversation(local):
    local.s.message("what is the weather in Edgewater", surface_id="t1")
    local.s.notice("I'm using your device's voice for now.")
    local.s.message("which leads need a call from me", surface_id="t1")
    assert "device's voice" not in str(local.sent[-1][0]) and "weather" in str(local.sent[-1][0]) and any(t.get("notice") for t in local.s.turns)


# ---- "How do I ...?" needs no AI on this PC ------------------------------------------------------------------------------

def test_a_walk_through_answers_at_once(local, monkeypatch):
    local.s.message("How do I add a new customer?", surface_id="t1")
    assert local.sent == [] and local.s.turns[-1]["role"] == "lexi"
    monkeypatch.setattr(key_help, "which", lambda cfg=None: "claude")                    # an AI company's AI is quick: it decides, as before
    monkeypatch.setattr(ls, "provider_status", lambda: {"ready": True, "selected": "claude"})
    asked = []
    monkeypatch.setattr(actions.OperateEngine, "run", lambda self, s, text, *a, **k: asked.append(text) or {"text": "ok"})
    local.s.message("How do I add a new customer?", surface_id="t1")
    assert asked == ["How do I add a new customer?"]


def test_how_to_do_your_own_work_still_goes_to_the_ai(local):
    assert howto.match("how do I get red clay off a driveway", "jobs", False) is None
    local.s.message("how do I get red clay off a driveway", surface_id="t1")
    assert len(local.sent) == 1


# ---- it wakes up when she opens ------------------------------------------------------------------------------------------

def test_it_reads_who_she_is_while_she_opens(local):
    e = local.s.operate_engine
    assert e.warm(local.s) is True and e.warm(local.s) is False                          # not again and again
    (m, tools, most), = local.sent
    assert most == 1 and m[1]["content"].startswith("Hello") and local.s.turns == []     # nothing is said
    local.s.message("what is the weather in Edgewater", surface_id="t1")
    assert local.sent[1][0][0] == m[0] and local.sent[1][1] == tools                     # and that is just what the first question begins with


def test_it_waits_for_a_program_that_is_starting_and_gives_up(local, monkeypatch):
    seen = iter([(False, "starting"), (False, "starting"), (True, "")])
    monkeypatch.setattr(open_model, "ready", lambda: next(seen))
    monkeypatch.setattr(actions.time, "sleep", lambda s: None)
    assert local.s.operate_engine.warm(local.s) is True
    actions._warmed["at"] = float("-inf")
    monkeypatch.setattr(open_model, "ready", lambda: (False, "starting"))
    assert local.s.operate_engine.warm(local.s, wait=0) is False and len(local.sent) == 1


def test_opening_her_wakes_only_the_ai_on_this_pc(local, monkeypatch):
    woke = []
    monkeypatch.setattr(actions.OperateEngine, "warm", lambda self, s: woke.append(1))
    local.s.prewarm_manual()
    end = time.time() + 5
    while not woke and time.time() < end:
        time.sleep(0.01)
    monkeypatch.setattr(key_help, "which", lambda cfg=None: "claude")
    local.s.prewarm_manual()
    time.sleep(0.05)
    assert woke == [1]


# ---- who gets the card -------------------------------------------------------------------------------------------------

@pytest.fixture
def qwen_on(monkeypatch):
    size = {"mb": 12227}
    monkeypatch.setattr(oms, "card", lambda: dict(size))
    monkeypatch.setattr(oms, "_seen", {"mb": 0})
    open_model.save(on=True, model="Qwen4", managed=True)
    return size


def test_her_still_photo_while_qwen4_is_on(qwen_on, monkeypatch):
    p = face_pack.FacePack()
    monkeypatch.setattr(face_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(face_pack.subprocess, "Popen", lambda *a, **k: pytest.fail("no room for her face"))
    monkeypatch.setattr(p, "health", lambda fresh=False: {})
    assert p.ensure_started() is False and "still photo" in p.last_error and not voice_pack.no_room()
    qwen_on["mb"] = 24000
    assert not face_pack.no_room()                                                       # a larger card has room for all
    qwen_on["mb"] = 12227
    open_model.save(on=False)
    assert not face_pack.no_room()                                                       # and she moves again when Qwen4 is off


def test_a_small_card_keeps_the_devices_voice(qwen_on, monkeypatch):
    qwen_on["mb"] = 8188
    p = voice_pack.VoicePack()
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(p, "health", lambda fresh=False: {})
    assert p.ensure_started() is False and "device's voice" in p.last_error


def test_a_voice_that_found_the_card_full_waits_for_room(monkeypatch, tmp_path):
    p, started, now = voice_pack.VoicePack(), [], [1000.0]
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(voice_pack, "python_path", lambda cfg=None: tmp_path / "py")
    monkeypatch.setattr(voice_pack, "log_path", lambda: tmp_path / "logs" / "v.log")
    monkeypatch.setattr(voice_pack, "no_room", lambda: False)
    monkeypatch.setattr(voice_pack.time, "time", lambda: now[0])
    monkeypatch.setattr(p, "health", lambda fresh=False: {})
    monkeypatch.setattr(voice_pack.subprocess, "Popen", lambda *a, **k: started.append(1) or types.SimpleNamespace(poll=lambda: None))
    monkeypatch.setattr(voice_pack.atexit, "register", lambda *a: None)                    # its goodbye would go to this PC's own voice program
    p.proc = types.SimpleNamespace(poll=lambda: voice_pack.CARD_FULL)
    assert p.ensure_started() is False and started == []
    assert room.aside()["why"] == "card" and p.ensure_started() is False                 # and she says why (test_lexi_room.py)
    now[0] += room.STALE + 1
    assert p.ensure_started() is True and started == [1]                                 # a fresh one, which works again


def test_the_voice_program_knows_when_the_card_refused():
    from lexi.voice import voice_server as vs
    assert vs.CARD_FULL == voice_pack.CARD_FULL
    assert vs.card_trouble(RuntimeError("CUDA error: out of memory")) and vs.card_trouble(type("OutOfMemoryError", (Exception,), {})("x"))
    assert not vs.card_trouble(ValueError("empty text"))
    vs.give_back_ram()                                                                   # harmless to any program
