"""A new install has no Claude account and no AI key: Lexi still helps, says plainly what a key is for, and takes the owner through it
(lexi/key_help.py, 2026-12-27). Nothing here reads the owner's real keys and nothing calls an AI."""
import json

import pytest

from lexi import key_help, panel, setup_engine
from lexi import session as ls
from test_lexi_in_the_window import CREW, OWNER, _sandbox, call, said  # noqa: F401
from test_lexi_sprint2 import FakeProgress, _mod

prov = pytest.importorskip("desk_agent_providers")
tqa = pytest.importorskip("task_queue_automation")
sw = pytest.importorskip("setup_wizard")


@pytest.fixture(autouse=True)
def new_pc(tmp_path, monkeypatch):
    """An empty AI-Prowler: no key, the setup not begun."""
    from lexi import actions

    class Tools:
        def __init__(self, *a, **k): pass
        def list_tools(self, *a, **k): return [{"name": "get_weather", "description": "weather", "inputSchema": {"type": "object", "properties": {}}}]
        def call_tool(self, *a, **k): return "nothing"
        def close(self): pass
    (tmp_path / "keys").mkdir()
    monkeypatch.setattr(prov, "AGENT_KEY_DIR", tmp_path / "keys")
    monkeypatch.setattr(tqa, "CONFIG_PATH", tmp_path / "tqa.json")
    monkeypatch.setattr(actions, "HttpMCPExecutor", Tools)
    monkeypatch.setattr(panel, "sync_voice_pack", lambda *a, **k: None)              # no background work left for the next test
    monkeypatch.setattr(panel, "warm_face", lambda *a, **k: None)
    steps = [_mod("index", "Index your first folder", detect=lambda: False), _mod("learnings", "Teach AI-Prowler", detect=None)]
    monkeypatch.setattr(setup_engine, "_load_progress", lambda p=FakeProgress(steps, {"index": False}): p)
    return tmp_path


def me(who=OWNER, app="desktop_gui"):
    return call("surface", who, action="register", kind="widget", app=app, client_surface_id="w", visible=True, focused=True)[1]["surface_id"]


def ask(sid, text, who=OWNER):
    st, r = call("message", who, surface_id=sid, text=text)
    assert st == 200, r
    return said(r), next((e["card"] for e in reversed(r["events"]) if e.get("card")), {})


def labels(card):
    return [a["label"] for a in card.get("actions") or card.get("options") or []]


# ---- what is asked ----
@pytest.mark.parametrize("said_,kind", [
    ("How do I get an API key?", "get"), ("Set up my AI key", "get"), ("Set up my API key please", "get"), ("where do I put my api key", "show"),
    ("Lexi, how do I add an Agent API Key?", "get"), ("Turn on your brain", "get"), ("I have a Grok API key", "get"), ("What's an API key?", "what"),
    ("Do I need an API key?", "what"), ("Do I need a Claude account?", "account"), ("How do I set up a Claude account?", "account"), ("Connect Claude", "account"),
    ("How much does it cost to use you?", "cost"), ("How much do you cost?", "cost"), ("Is it free?", "cost"), ("What can you do without a key?", "without"),
    ("Why can't you answer me?", "why"), ("Why don\u2019t you understand me", "why"), ("What is AI-Prowler?", "about"), ("What does AI-Prowler do?", "about"),
    ("Show me where the key goes", "show"),
    ("How do I connect Claude?", ""), ("How much does it cost to paint a house?", ""), ("Add a customer named Keys", ""), ("Get the key from the Smith house", ""),
    ("Where is the key to the shop?", ""), ("Why can't you come on Sunday", ""), ("What is the price for Smith", ""), ("", "")])
def test_which_question_it_is(said_, kind):
    assert key_help.asks(said_) == kind


@pytest.mark.parametrize("q", ["How do I get an API key?", "What is an API key?", "Do I need a Claude account?", "How much do you cost?", "What can you do without a key?",
                               "Why can't you answer me?", "What is AI-Prowler?", "Add a customer named Bob Smith", "Write me a poem about gutters", "What is our best customer?"])
def test_never_a_dead_end(q):
    text, card = ask(me(), q)
    assert labels(card), text
    for word in ("reasoning provider", "eterministic", "by dialog", "MCP", "unverified", "checked source"):
        assert word not in text, text


def test_every_button_leads_on():
    sid = me()
    seen, todo = set(), ["Why can't you answer me?", "Do I need a Claude account?", "What is an API key?"]
    while todo:
        q = todo.pop()
        text, card = ask(sid, q)
        assert "no AI key is saved yet, so I can't do it" not in text or q.startswith("Why"), (q, text)
        for o in labels(card) if card.get("type") == "howto_choice" and card["id"] == "win_key" else []:
            if o not in seen:
                seen.add(o)
                todo.append(o)
    assert {key_help.GET, key_help.SHOW, key_help.SETUP, key_help.CONNECT} <= seen


def test_the_steps_say_where_and_never_ask_for_the_key():
    text, card = ask(me(), "Set up my AI key")
    assert "platform.claude.com" in text and "Small Business tab" in text and "Never tell me the key" in text
    assert card["links"] == [key_help.KEY_LINK] and card["links"][0]["url"].startswith("https://platform.claude.com/")


# ---- the first time she is opened, and the setup ----
def test_the_first_words_offer_the_key_first():
    sid = me()
    r = call("greet", surface_id=sid, open_id="1")[1]
    card = next(e["card"] for e in r["events"] if e.get("card"))
    assert "needs no account" in said(r) and labels(card) == ["Yes, my AI key first", "Skip it, start the setup", "Ask me later"]
    r = call("setup", surface_id=sid, action="start")[1]
    step = next(e["card"] for e in r["events"] if e.get("card"))["step"]
    assert step["id"] == "agent_key" and step["links"] == [key_help.KEY_LINK] and "platform.claude.com" in said(r)
    assert "platform.claude.com" in ask(sid, "What do I do next?")[0]                 # in the middle of the setup: its step, not "I need an AI"


def test_skipped_the_setup_goes_on_and_she_does_not_nag():
    sid = me()
    r = call("setup", surface_id=sid, action="skip", step_id="agent_key")[1]
    step = next(e["card"] for e in r["events"] if e.get("card"))["step"]
    assert step["id"] != "agent_key"
    call("setup", surface_id=sid, action="stop")
    assert "Shall we do that first" not in ask(sid, "hello")[0]
    assert "platform.claude.com" in ask(sid, "Set up my AI key")[0]                   # but asked for, it's there


def save(folder, provider="claude"):
    (folder / "keys" / prov.AGENT_KEY_FILES[{"claude": "anthropic"}.get(provider, provider)]).write_text("made-up", encoding="utf-8")


def news(sid):
    ls.get_or_create_session(OWNER).key_looked = 0
    seq = ls.get_or_create_session(OWNER).seq
    return said(call("events", surface_id=sid, since=seq)[1])


def test_she_notices_the_saved_key_and_goes_on(new_pc):
    sid = me()
    call("setup", surface_id=sid, action="start")
    assert news(sid) == ""
    save(new_pc)
    text = news(sid)
    assert "Your Claude key is saved" in text and "Step" in text and "made-up" not in text
    assert ls.get_or_create_session(OWNER).setup_engine.flow("owner")["current_id"] != "agent_key"
    assert news(sid) == ""                                                            # said once


def test_asked_outside_the_setup_she_notices_too(new_pc):
    sid = me()
    ask(sid, "How do I get an API key?")
    save(new_pc, "grok")
    assert "Your Grok key is saved" in news(sid)


def test_not_asked_nothing_is_said(new_pc):
    sid = me()
    save(new_pc)
    assert news(sid) == ""


# ---- which key ----
@pytest.mark.parametrize("have,chosen,used", [((), "claude", ""), (("claude",), "claude", "claude"), (("grok",), "claude", "grok"), (("muse",), "claude", "muse"),
                                              (("claude", "grok"), "grok", "grok"), (("claude",), "grok", "claude")])
def test_any_saved_key_will_do(new_pc, have, chosen, used):
    """Only the AI chosen for AI-Prowler was looked at: someone with a Grok key was told there is none."""
    from lexi.actions import RealProvider
    for name in have:
        save(new_pc, name)
    tqa.CONFIG_PATH.write_text(json.dumps({"provider": chosen}), encoding="utf-8")
    assert key_help.which() == used and ls.provider_status()["ready"] is bool(used)
    p = RealProvider()
    assert p.ready()[0] is bool(used)
    if used:
        assert p.provider == key_help.RUNNERS[used] and p.model == prov.model_for(p.provider)


def test_with_a_key_nothing_of_this_is_in_the_way(new_pc):
    save(new_pc)
    sid = me()
    assert "partly done" in ask(sid, "hello")[0] and "AI key" not in ask(sid, "Can you help me?")[0]


# ---- the AI company says no ----
@pytest.mark.parametrize("error,says", [
    ('HTTP 400: {"error":{"message":"Your credit balance is too low to access the Anthropic API."}}', "no credit left at Claude"),
    ('HTTP 401: {"error":{"type":"authentication_error","message":"invalid x-api-key"}}', "doesn't accept the saved key"),
    ("HTTP 403: permission_error", "isn't allowed"), ("HTTP 429: rate_limit_error", "in a minute"), ("HTTP 529: overloaded_error", "in a minute")])
def test_a_refusal_in_plain_words(new_pc, monkeypatch, error, says):
    save(new_pc)

    def no(url, body, headers):
        raise tqa.RunError(error)
    monkeypatch.setattr(tqa, "http_post", no)
    text, card = ask(me(), "Write me a poem about gutters")
    assert says in text and "HTTP" not in text and "made-up" not in text and "checked source" not in text, text
    if "minute" not in says:
        assert card["links"][0]["url"].startswith("https://platform.claude.com/settings/")


def test_out_of_reach_is_still_out_of_reach():
    assert key_help.trouble("request failed: timed out") is None and key_help.trouble("HTTP 500: oops") is None


# ---- in an app: nothing about the setup (2026-12-29, David: "it should never bring that up in an app") ----
APPS = ["jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal", "lexi_panel"]


def _setup_said(events):
    return [e["card"]["type"] for e in events if e.get("card") and str(e["card"].get("type", "")).startswith("setup")]


@pytest.mark.parametrize("app", APPS)
@pytest.mark.parametrize("key", [False, True])
def test_an_app_never_hears_of_the_setup(new_pc, app, key):
    if key:
        save(new_pc)
    sid = me(app=app)
    r = call("greet", surface_id=sid, open_id="1")[1]
    assert not _setup_said(r["events"]) and "partly done" not in said(r) and "through the setup" not in said(r)
    for q in ("hello", "What do I do next on this page?", "what's next", "what's pending", "what needs me", "what can you do", "how do I get an API key", "why can't you answer me",
              "what is AI-Prowler?", "which AI are you using"):
        st, r = call("message", surface_id=sid, text=q)
        words = said(r).lower()
        assert not _setup_said(r["events"]), (app, q)
        for bad in ("help me set up'", "through the setup", "setup step", "setup summary", "setup is", "guide setup", "check my setup"):
            assert bad not in words, (app, q, words)
        for e in r["events"]:
            c = e.get("card") or {}
            assert key_help.SETUP not in labels(c), (app, q)
            assert not [i for i in c.get("items") or [] if isinstance(i, dict) and i.get("source_app") == "setup"], (app, q)


@pytest.mark.parametrize("app", APPS)
def test_a_setup_begun_in_the_window_stays_there(new_pc, app):
    window = me()
    call("setup", surface_id=window, action="start")
    flow = ls.get_or_create_session(OWNER).setup_engine
    flow._save_flow("owner", flow.flow("owner"))
    flow._now = lambda: 1.0                                                            # a while ago
    flow._save_flow("owner", flow.flow("owner"))
    sid = me(app=app)
    for q in ("What do I do next on this page?", "what now"):
        assert not _setup_said(call("message", surface_id=sid, text=q)[1]["events"])
    assert not ls.get_or_create_session(OWNER)._in_setup()                             # "take me there" and "next" aren't the setup's here
    window = me()
    assert "platform.claude.com" in ask(window, "What do I do next?")[0]              # and there it goes on


def test_asked_for_in_an_app_she_helps(new_pc):
    sid = me(app="jobs")
    st, r = call("message", surface_id=sid, text="Help me set up")
    assert _setup_said(r["events"])
    assert _setup_said(call("message", surface_id=sid, text="skip")[1]["events"])      # at it there: its own words work


# ---- someone who can't set it up ----
def test_a_crew_member_is_sent_to_the_owner():
    sid = me(CREW)
    for q in ("Write me a poem about gutters", "How do I get an API key?"):
        text, card = ask(sid, q, CREW)
        assert "the owner hasn't saved an AI key" in text and "platform.claude.com" not in text and not labels(card)
    assert "tell the owner" in key_help.trouble("HTTP 401: x", owner=False)["text"]


# ---- the very first time: printed, voice or both? ----
@pytest.fixture
def first_time():
    from lexi.settings import SettingsStore
    SettingsStore().update("owner", "browser", {"mode": None})
    return me()


def test_the_very_first_hello_asks_and_shows_the_choice(first_time):
    r = call("greet", surface_id=first_time, open_id="1")[1]
    card = next(e["card"] for e in r["events"] if e.get("card"))
    assert "Hi, I'm Lexi" in said(r) and card["type"] == "mode_choice" and card["then"]
    again = call("greet", surface_id=first_time, open_id="2")[1]                       # opened again before choosing: the choice, not the words twice
    assert said(again) == "" and any(e.get("card", {}).get("type") == "mode_choice" for e in again["events"])
    call("settings", surface_id=first_time, patch={"mode": "printed", "enabled": True})
    r = call("message", surface_id=first_time, then=card["then"])[1]
    assert "Shall we do that first" in said(r)                                         # and on with the setup


def test_a_question_before_the_choice_is_answered_after_it(first_time):
    text, card = ask(first_time, "How do I get an API key?")
    assert "printed" in text.lower() and card["type"] == "mode_choice"
    call("settings", surface_id=first_time, patch={"mode": "both", "enabled": True})
    r = call("message", surface_id=first_time, then=card["then"])[1]
    assert "platform.claude.com" in said(r)


@pytest.mark.parametrize("words,mode", [("Both", "both"), ("text and voice please", "both"), ("Voice", "voice"), ("printed text", "printed"), ("Text only.", "printed")])
def test_typed_instead_of_tapped(first_time, words, mode):
    ask(first_time, "How do I get an API key?")
    _text, card = ask(first_time, words)
    assert card["chosen"] == mode
    call("settings", surface_id=first_time, patch={"mode": mode, "enabled": True})
    assert "platform.claude.com" in said(call("message", surface_id=first_time, then=card["then"])[1])
