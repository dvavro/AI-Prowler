"""The Use box beside each saved key, and what the cost analysis files under "Jobs app" (2026-12-27).

The owner: "make the API key setting have a use or don't use check box after the saved check box so the user can switch
to a different API key if needed", and "why it cost me so much for the jobs app and why so many runs?"

Nothing here asks an AI, and every key is made up. Run: run_tests.bat tests\\unit\\test_agent_key_use_box.py
"""
import datetime as dt
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_agent_budget as ab  # noqa: E402
import desk_agent_providers as prov  # noqa: E402
import desk_agent_settings as das  # noqa: E402
import desk_gui_agent as dga  # noqa: E402
import task_queue_automation as tqa  # noqa: E402

NOW = dt.datetime(2026, 12, 27, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def keys(tmp_path, monkeypatch):
    monkeypatch.setattr(prov, "AGENT_KEY_DIR", tmp_path / "k")
    monkeypatch.setattr(tqa, "CONFIG_PATH", tmp_path / "tq" / "task_automation_config.json")
    return tmp_path


def both():
    prov.store_agent_key("made-up-c", "anthropic")
    prov.store_agent_key("made-up-g", "grok")


# ── one key in use, or none ──

def test_only_one_key_is_ever_in_use(keys):
    both()
    assert prov.key_in_use() == "anthropic"                                  # the first one saved stays in use
    assert prov.has_saved_key("grok") and not prov.has_agent_key("grok") and prov._key("grok_api") == ""
    prov.set_agent_key_use("grok", True)
    assert prov.key_in_use() == "grok" and prov._key("grok_api") == "made-up-g"
    assert prov.has_saved_key("anthropic") and prov.load_agent_key("claude") == "" and prov._key("claude_api") == ""
    ok, why = prov.ready("claude_api")
    assert not ok and "not in use" in why and "made-up" not in why
    prov.store_agent_key("made-up-m", "muse")                                # saving another doesn't take over
    assert [n for n in prov.AGENT_KEY_FILES if prov.has_agent_key(n)] == ["grok"]
    prov.set_agent_key_use("anthropic", False)                               # unticking one that isn't ticked changes nothing
    assert prov.key_in_use() == "grok"
    prov.set_agent_key_use("grok", False)
    assert prov.key_in_use() == "" and not any(prov.has_agent_key(n) for n in prov.AGENT_KEY_FILES)


def test_everything_runs_on_the_key_in_use_whatever_a_setting_names(keys):
    from compliance import ai
    from lexi import key_help
    both()
    task = {"ai_provider": "claude", "ai_model": "claude-opus-5-5"}
    assert tqa.runner({"provider": "grok"}) == "claude_api" and tqa.model_for({}, task) == "claude-opus-5-5"
    prov.set_agent_key_use("grok", True)
    for edition in ("solo", "business"):
        for named in ("claude_api", "muse_api", "grok_api", "chat_only"):
            assert das.effective_provider({"agent_provider": named}, edition) == "grok_api"
        assert das.hr_runner({"agent_provider": "claude_api"}, edition)[0] == "grok_api"
    assert tqa.runner({"provider": "claude"}) == "grok_api" and tqa.has_key({"provider": "claude"})
    assert tqa.runner({}, task) == "grok_api" and tqa.model_for({}, task).startswith("grok")        # never a Claude model on Grok
    assert key_help.which({"provider": "claude"}) == "grok" and not key_help.switched_off()
    assert ai.provider() == "grok_api"
    prov.set_agent_key_use("anthropic", True)
    assert das.effective_provider({"agent_provider": "grok_api"}, "solo") == "claude_api" and tqa.runner({"provider": "grok"}) == "claude_api"


def test_no_key_in_use_stops_the_ai_and_says_why(keys):
    from compliance import ai
    from lexi import key_help
    both()
    prov.set_agent_key_use("anthropic", False)
    assert "tick Use" in prov.ready(das.effective_provider({"agent_provider": "claude_api"}, "solo"))[1]
    assert "Tick Use" in prov.ready("chat_only")[1]
    assert "tick Use" in tqa.why_not_ready({"provider": "claude"})
    ok, why = ai.ready()
    assert not ok and "Use" in why
    assert key_help.which({"provider": "claude"}) == "" and key_help.switched_off()
    said = key_help.needed()["text"]
    assert "Tick Use" in said and "no AI key is saved" not in said
    say, well = prov.keys_note()
    assert not well and say.startswith("No key is in use")


def test_saving_and_removing(keys):
    prov.store_agent_key("made-up-g", "grok")
    assert prov.key_in_use() == "grok" and prov.keys_note() == ("", True)    # the first one is ticked by itself
    prov.store_agent_key("made-up-c", "anthropic")
    prov.store_agent_key("made-up-c2", "anthropic")                          # a new key for the one not in use
    assert prov.key_in_use() == "grok"
    prov.delete_agent_key("grok")
    assert prov.key_in_use() == "" and prov.has_saved_key("anthropic")       # another AI never starts to cost money by itself
    prov.store_agent_key("made-up-g", "grok")
    assert prov.key_in_use() == "grok"                                       # none was in use: the one just pasted is
    prov.delete_agent_key("anthropic")
    assert prov.key_in_use() == "grok"
    prov.delete_agent_key("grok")
    assert prov.key_in_use() == "" and not (prov.AGENT_KEY_DIR / prov.USE_FILE).exists()


def test_keys_saved_before_this_choice_existed(keys):
    """After the update two saved keys become one in use: the default AI's."""
    both()
    f = prov.AGENT_KEY_DIR / prov.USE_FILE
    f.unlink()
    assert prov.key_in_use() == "anthropic"
    cfg = tqa.load_config()
    Path(tqa.CONFIG_PATH).parent.mkdir(parents=True, exist_ok=True)
    cfg["provider"] = "grok"
    tqa.save_config(cfg)
    assert prov.key_in_use() == "grok"
    f.write_text("{oops", encoding="utf-8")                                  # a damaged file reads as none
    assert prov.key_in_use() == "grok"


def test_the_estimator_follows(keys):
    from estimator.agents import providers, roles
    both()
    row = {"provider": "claude_api", "fallback_provider": "grok_api", "model": "claude-opus-5-5"}
    role = next(iter(roles.ROLES))
    providers.set_provider(None)
    first = roles._shape(role, row)
    assert first["provider"] == "claude_api" and first["fallback_provider"] is None                  # no second AI as a backup
    prov.set_agent_key_use("grok", True)
    now = roles._shape(role, row)
    assert now["provider"] == "grok_api" and now["ready"] and now["fallback_provider"] is None
    assert now["model"].startswith("grok") and providers.model_for_step("grok_api", role, None, now["model_pinned"]).startswith("grok")
    assert roles._shape(role, row, chosen=True)["ready"] and roles._shape(role, None)["provider"] == "off"
    assert [providers.key_state(p) for p in providers.KEY_PROVIDERS] == ["saved", "in use", "not saved"]


def _root():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    return tk, root


@pytest.mark.parametrize("another_window_first", [False, True])
def test_ticking_one_box_unticks_the_other(keys, monkeypatch, another_window_first):
    """With another window open first the boxes used to belong to that one, and a click changed nothing (full run, 2026-12-27)."""
    tk, other = _root()
    root = _root()[1] if another_window_first else other
    root.withdraw()
    from tkinter import messagebox
    for f in ("showinfo", "showwarning"):
        monkeypatch.setattr(messagebox, f, lambda *a, **k: None)
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: True)
    try:
        prov.store_agent_key("made-up-c", "anthropic")
        ui = dga.build_api_keys_panel(tk.Frame(root))
        c, g = ui["anthropic"], ui["grok"]

        def ticked():
            return [p for p in prov.AGENT_KEY_FILES if ui[p]["use"].get()]
        order = [w.winfo_class() for w in c["use_box"].master.pack_slaves()]
        assert order == ["TLabel", "TLabel", "TCheckbutton"] and c["use_box"].cget("text") == "Use"      # light, Saved, Use
        assert ticked() == ["anthropic"] and g["use_box"].instate(["disabled"])                          # nothing saved: nothing to tick
        g["var"].set("made-up-g")
        g["save"]()
        assert ticked() == ["anthropic"] and not g["use_box"].instate(["disabled"])
        g["use_box"].invoke()
        assert ticked() == ["grok"] and prov.key_in_use() == "grok" and c["status"].get() == "✅ Saved"
        assert str(c["light"].cget("foreground")) == dga.KEY_LIGHT_NONE and str(g["light"].cget("foreground")) == dga.KEY_LIGHT_SAVED
        assert ui["use_note"].get() == "Everything that uses AI runs on Grok, web searches included."
        g["use_box"].invoke()
        assert ticked() == [] and ui["use_note"].get().startswith("No key is in use")
        prov.set_agent_key_use("anthropic", True)               # switched somewhere else: the boxes follow
        ui["refresh_keys"]()
        assert ticked() == ["anthropic"]
        c["clear"]()
        assert ticked() == [] and c["use_box"].instate(["disabled"])
    finally:
        root.destroy()
        if another_window_first:
            other.destroy()


# ── web searches on the key in use ──

ANSWER = '{"zip": "32168", "rate": "0.065"}'


def _reply(kind, text=ANSWER, **over):
    usage = {"input_tokens": 50_000, "input_tokens_details": {"cached_tokens": 10_000}, "output_tokens": 2_000}
    if kind == "grok":
        usage["server_side_tool_usage_details"] = {"web_search_calls": 3}
    msg = {"type": "message", "content": [{"type": "output_text", "text": text, "annotations": []}]}
    return {"status": "completed", "output": [{"type": "reasoning"}, {"type": "web_search_call"}, {"type": "web_search_call"}, msg],
            "usage": usage, **over}


@pytest.mark.parametrize("name,runner,host,searches,per", [("grok", "grok_api", "api.x.ai", 3, 0.005), ("muse", "muse_api", "api.meta.ai", 2, 0.0025)])
def test_look_ups_search_the_web_on_grok_and_muse(keys, monkeypatch, tmp_path, name, runner, host, searches, per):
    from compliance import ai
    both()
    prov.store_agent_key("made-up-m", "muse")
    prov.set_agent_key_use(name, True)
    sent = []
    monkeypatch.setattr(prov, "_post", lambda url, body, headers: sent.append((url, body, headers)) or _reply(name))
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "runs.db"))
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    data, info = ai.ask_json("estimator_tax_guide", "SYS", "USER", web=True, summary="tax")
    (url, body, headers), = sent
    assert url == f"https://{host}/v1/responses" and body["tools"] == [{"type": "web_search"}]
    assert body["model"] == prov.model_for(runner) and headers["Authorization"] == "Bearer made-up-" + name[0]
    assert body["input"][0]["role"] == "system" and body["input"][1]["content"] == "USER" and body["store"] is False
    assert data["rate"] == "0.065" and ai.searched(info) and info["usage"]["web_searches"] == searches
    assert info["cost"] == pytest.approx(prov.cost(info["model"], info["usage"]) + searches * per, abs=1e-4) and info["cost"] > 0.05
    con = sqlite3.connect(tmp_path / "runs.db")
    assert con.execute("SELECT provider, input_tokens FROM agent_runs").fetchone() == (runner, 50_000)
    con.close()


def test_claudes_look_ups_still_use_claudes_search(keys, monkeypatch, tmp_path):
    from compliance import ai
    prov.store_agent_key("made-up-c", "anthropic")
    sent = []
    monkeypatch.setattr(prov, "_post", lambda url, body, headers: sent.append(url) or {
        "content": [{"type": "text", "text": ANSWER}], "usage": {"input_tokens": 10, "output_tokens": 5, "server_tool_use": {"web_search_requests": 2}}})
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "runs.db"))
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    _data, info = ai.ask_json("a", "s", "u", web=True)
    assert sent == [prov.CLAUDE_URL] and info["cost"] == pytest.approx(0.02, abs=1e-3)


def test_what_comes_back_is_read_carefully(keys):
    prov.store_agent_key("made-up-g", "grok")
    text = 'Looking. ' + '{"why": "Rule 12A-1.051 [[1]](https://floridarevenue.com/x) applies"}'
    got, _u = prov.ask_web("grok_api", "s", "u", post=lambda *a: _reply("grok", text))
    assert got == '{"why": "Rule 12A-1.051  applies"}' or '"Rule 12A-1.051  applies"' in got          # no source marks inside the answer
    for bad in ({"status": "incomplete"}, {"status": "failed", "error": {"message": "over capacity"}}):
        with pytest.raises(prov.ProviderError) as e:
            prov.ask_web("grok_api", "s", "u", post=lambda *a, bad=bad: _reply("grok", **bad))
        assert e.value.usage["input"] == 50_000                               # it was paid for: it's counted
    tries = []

    def fussy(url, body, headers):
        tries.append(body)
        if "store" in body:
            raise prov.ProviderError("HTTP 400: unknown field")
        return _reply("grok")
    assert prov.ask_web("grok_api", "s", "u", post=fussy)[0] == ANSWER and len(tries) == 2 and tries[1]["tools"]
    with pytest.raises(prov.ProviderError, match="401"):
        prov.ask_web("grok_api", "s", "u", post=lambda *a: (_ for _ in ()).throw(prov.ProviderError("HTTP 401: no")))
    with pytest.raises(prov.ProviderError, match="no Muse API key saved"):
        prov.ask_web("muse_api", "s", "u", post=fussy)


def test_the_streamed_answer_is_put_together():
    import json
    ev = [{"type": "response.created"}, {"type": "response.web_search_call.searching"}, {"type": "response.output_text.delta", "delta": "{"},
          {"type": "response.completed", "response": _reply("muse")}]
    data = prov._read_responses_stream("data: " + json.dumps(e) for e in ev)
    assert prov._read_response(data)[0] == ANSWER
    with pytest.raises(prov.ProviderError, match="dropped"):
        prov._read_responses_stream(["data: " + json.dumps(ev[0])])
    with pytest.raises(prov.ProviderError, match="too busy"):
        prov._read_responses_stream(['data: {"type": "error", "message": "too busy"}'])


@pytest.mark.parametrize("runner,loop", [("grok_api", tqa._grok_loop), ("muse_api", tqa._muse_loop)])
def test_an_ai_task_searches_on_the_same_key(keys, monkeypatch, runner, loop):
    name = {"grok_api": "grok", "muse_api": "muse"}[runner]
    prov.store_agent_key("made-up", name)
    sent = []

    def post(url, body, headers):
        sent.append((url, body))
        if url.endswith("/responses"):
            return _reply(name, "Diesel is $3.70 (eia.gov)")
        if len([u for u, _ in sent if u.endswith("completions")]) == 1:
            return {"choices": [{"message": {"tool_calls": [{"id": "1", "function": {"name": "search_web", "arguments": '{"question": "diesel price"}'}}]}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 10}}
        return {"choices": [{"message": {"content": "Done."}}], "usage": {"prompt_tokens": 100, "completion_tokens": 10}}
    monkeypatch.setattr(tqa, "http_post", post)

    class Client:
        def call_tool(self, *a):
            raise AssertionError("the search isn't one of AI-Prowler's tools")
    model = prov.model_for(runner)
    spend = tqa._Spend(model, 1.0)
    assert loop("k", model, "p", [], Client(), spend, 9e12, True) == (True, "Done.")
    told = next(m for m in sent[-1][1]["messages"] if m["role"] == "tool")
    assert "eia.gov" in told["content"] and spend.usage["web_searches"] > 0 and spend.cost > 0.05
    sent.clear()
    monkeypatch.setattr(tqa, "http_post", lambda u, b, h: sent.append(b) or {"choices": [{"message": {"content": "x"}}]})
    loop("k", model, "p", [], Client(), tqa._Spend(model, 1.0), 9e12, False)                          # the owner switched searches off
    assert "tools" not in sent[0]


# ── the cost analysis ──

def _db(path, runs, queued=0):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE agent_runs (run_id INTEGER PRIMARY KEY, provider TEXT, model TEXT, started_at TEXT, ended_at TEXT, "
                "items INT, ok INT, input_tokens INT, output_tokens INT, cost_usd REAL, summary TEXT)")
    con.execute("CREATE TABLE agent_queue (item_id INTEGER PRIMARY KEY, kind TEXT, ref TEXT, stage TEXT, reason TEXT, created_at TEXT)")
    con.executemany("INSERT INTO agent_runs (provider, model, started_at, items, input_tokens, output_tokens, cost_usd, summary) "
                    "VALUES ('claude_api', 'claude-sonnet-5-5', ?, ?, ?, ?, ?, ?)", runs)
    con.executemany("INSERT INTO agent_queue (kind, ref, stage, reason, created_at) VALUES ('job', 'J', 'repeat', '', ?)",
                    [("2026-12-13T12:00:00Z",)] * queued)
    con.commit()
    con.close()
    return str(path)


@pytest.fixture
def jobs(tmp_path, monkeypatch):
    import desk_agent_store
    db = _db(tmp_path / "agent.db",
             [("2026-12-14T16:00:00Z", 1, 1500, 300, 0.006, ""), ("2026-12-16T16:00:00Z", 1, 1500, 300, 0.006, "sorted the week"),
              ("2026-12-20T16:00:00Z", 0, 0, 0, 0.0, "")]                                            # woke up, asked nothing
             + [("2026-12-15T18:%02d:00Z" % i, 1, 1000, 400, 0.007, "[bid_scout] read bid alert email from X") for i in range(40)]
             + [("2026-12-16T14:14:12Z", 1, 135570, 8638, 0.4175, "[estimator_tax_guide] sales tax rules for 32168"),
                ("2026-12-25T05:29:14Z", 1, 59042, 2654, 0.1846, "[license_research] research 48 civil")], queued=14)
    monkeypatch.setattr(desk_agent_store, "path", lambda: db)
    return db


def test_only_the_jobs_agents_own_runs_are_shown_as_jobs_app(jobs):
    rows = {r["name"]: r for r in ab.per_agent([jobs], "2026-12")}
    assert rows["Jobs app"]["runs"] == 2 and rows["Jobs app"]["cost"] == pytest.approx(0.012)        # the empty run isn't one
    assert rows["CRM: finding and reading bids"]["runs"] == 40 and rows["CRM: finding and reading bids"]["busiest"].endswith("$0.28, 40 runs")
    assert rows["Estimator: sales tax look-ups"]["cost"] == pytest.approx(0.4175)
    assert rows["License and permit look-ups"]["runs"] == 1
    assert sum(r["cost"] for r in rows.values()) == pytest.approx(ab.month_totals([jobs], "2026-12")["cost"])   # nothing lost
    assert ab.lookup_name("[some_new] x") == "Some new" and ab.lookup_name(ab.TEST_TAG + " x") == "" and ab.lookup_name(None) == ""


def test_the_estimates_use_the_agents_own_items_and_the_total_has_everything(jobs, tmp_path, monkeypatch):
    lexi = _db(tmp_path / "lexi.db", [("2026-12-20T10:00:00Z", 1, 9000, 300, 0.02, "Lexi")] * 5)
    monkeypatch.setattr(prov, "_cfg", lambda: {})
    monkeypatch.setattr(ab, "current", lambda *a, **k: {"text": "x"})
    monkeypatch.setattr(ab, "scheduled_task_runs_per_month", lambda tasks=None: 0.0)
    a = ab.analysis("solo", NOW, paths=[jobs, lexi])
    assert a["call_tokens"] == (1500, 300)                       # was the look-ups' average: thousands
    assert a["calls_per_day"] == pytest.approx(1.0, abs=0.01)    # 14 queued in 14 days
    est = {e["model"]: e for e in a["estimates"]}
    look = 40 * 0.007 + 0.4175 + 0.1846
    assert est["lookups"]["per_month"] == pytest.approx(look, abs=0.01) and "42 runs" in est["lookups"]["label"]
    assert est["lexi"]["per_month"] == pytest.approx(0.10) and "5 questions" in est["lexi"]["label"]
    own = next(e for e in a["estimates"] if e.get("smart")) if any(e.get("smart") for e in a["estimates"]) else est["claude-sonnet-5-5"]
    assert est["total"]["per_month"] == pytest.approx(own["per_month"] + look + 0.10, abs=0.02)


@pytest.mark.parametrize("an_earlier_window_is_gone", [False, True])
def test_the_window_shows_whole_headings_and_the_total(jobs, monkeypatch, an_earlier_window_is_gone):
    """Its fonts and words are its own, not the first window's Python happened to open (2026-12-27)."""
    from tkinter import font as tkfont, ttk
    tk, root = _root()
    if an_earlier_window_is_gone:
        old = _root()[1]
        monkeypatch.setattr(tk, "_default_root", old)
        old.tk.eval("destroy .")
    monkeypatch.setattr(ab, "current", lambda *a, **k: {"text": "Spent this month: $0.90 of $20"})
    monkeypatch.setattr(ab, "agent_db_paths", lambda *a, **k: [jobs])
    monkeypatch.setattr(ab, "local_now", lambda now=None: now or NOW)        # the runs are December's (it failed from January 1 on)
    try:
        root.tk.call("tk", "scaling", 2.6)                       # large text, as on the owner's PC
        ui = dga.open_cost_analysis(root, "solo")
        ui["win"].update()
        t_agents, t_est, t_live = ui["tables"]
        body = tkfont.nametofont("TkDefaultFont", root=root)
        for tv in (t_agents, t_est):
            assert all(tv.column(c, "width") >= body.measure(c) + 20 for c in tv["columns"])
        assert ttk.Style(ui["win"]).lookup("Cost.Treeview", "rowheight") >= body.metrics("linespace")
        names = [str(t_agents.item(i)["values"][0]) for i in t_agents.get_children()]
        assert names[0] == "Estimator: sales tax look-ups" and names[-1] == "Total this month"          # dearest first
        assert any(str(t_est.item(i)["values"][0]).startswith("Expected total") for i in t_est.get_children())
        assert not t_live.part.winfo_ismapped()                  # no empty table before a live analysis
        ui["win"].destroy()
    finally:
        root.destroy()
