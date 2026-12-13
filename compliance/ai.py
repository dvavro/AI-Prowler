"""compliance/ai.py - how the compliance agents ask the AI (2026-12-09).

Uses the same agent API key, runner and monthly budget as every other AI-Prowler
agent (desk_agent_providers / Small Business tab -> Agent API Key). Each call is
recorded in the agents' run table so it counts against that one budget.

ask_json(system, user, web=True) asks for a JSON answer. With web=True and the
Claude runner, the AI may search the web (Anthropic's web search tool); with
Grok or Muse it answers from the page text the caller already put in `user`.

Tests set ASK = fake(system, user, web) -> (text, usage, model) - nothing is sent.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path

WEB_SEARCH_USD = 0.01          # Anthropic web search: $10 per 1,000 searches
WEB_SEARCH_MAX = 6


class AgentNotReady(RuntimeError):
    """No runner / key, or the budget is used up - nothing was asked."""


class AgentAnswerError(RuntimeError):
    """The AI answered, but not with usable JSON."""


ASK = None                     # tests: fn(system, user, web) -> (text, usage{input, output, web_searches}, model)
RUN_DB = None                  # tests: where run records go (default: the agents' shared agent.db)


def _settings() -> dict:
    try:
        import task_queue_automation as tqa
        return tqa._budget_settings() or {}
    except Exception:  # noqa: BLE001
        return {}


def provider() -> str:
    """The runner the agents use (Service Desk -> Agent), or the first saved agent key."""
    try:
        import desk_agent_settings as das
        p = das.effective_provider(_settings(), None)
        if p and p != "chat_only":
            return p
    except Exception:  # noqa: BLE001
        pass
    try:
        import desk_agent_providers as dp
        for p in ("claude_api", "grok_api", "muse_api"):
            if dp._key(p):
                return p
    except Exception:  # noqa: BLE001
        pass
    return "chat_only"


def ready() -> tuple[bool, str]:
    if ASK is not None:
        return True, ""
    p = provider()
    if p == "chat_only":
        return False, ("no agent API key is saved - save a Claude, Grok or Muse key in Agent API Key at the top of the "
                       "Small Business tab")
    try:
        import task_queue_automation as tqa
        left, budget = tqa.budget_left()
        if budget and left <= 0:
            return False, f"the agents' monthly AI budget (${budget:.2f}) is used up"
    except Exception:  # noqa: BLE001
        pass
    return True, ""


def _claude_web(system: str, user: str, model: str) -> tuple:
    import desk_agent_providers as dp
    key = dp._key("claude_api")
    if not key:
        raise AgentNotReady("no Claude API key saved")
    headers = {"Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"}
    body = {"model": model, "max_tokens": 16000, "system": system,
            "tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": WEB_SEARCH_MAX}],
            "messages": [{"role": "user", "content": user}]}
    data = dp._post(dp.CLAUDE_URL, body, headers)
    blocks = [b for b in data.get("content") or [] if b.get("type") == "text"]
    text = blocks[-1].get("text", "") if blocks else ""
    whole = "".join(b.get("text", "") for b in blocks)
    u = data.get("usage") or {}
    searches = int(((u.get("server_tool_use") or {}).get("web_search_requests")) or 0)
    usage = {"input": int(u.get("input_tokens", 0) or 0) + int(u.get("cache_read_input_tokens", 0) or 0)
             + int(u.get("cache_creation_input_tokens", 0) or 0),
             "cache_read": int(u.get("cache_read_input_tokens", 0) or 0),
             "cache_write": int(u.get("cache_creation_input_tokens", 0) or 0),
             "output": int(u.get("output_tokens", 0) or 0), "web_searches": searches}
    return (text if "{" in text else whole), usage


def _default_ask(system: str, user: str, web: bool) -> tuple:
    import desk_agent_providers as dp
    p = provider()
    if p == "chat_only":
        raise AgentNotReady("no agent API key saved")
    model = dp.model_for(p)
    if web and p == "claude_api":
        text, usage = _claude_web(system, user, model)
    else:
        text, usage = dp.ask(p, system, user, model=model)
    return text, usage, model


def _run_db() -> str:
    if RUN_DB:
        return str(RUN_DB)
    try:
        import desk_agent_store
        return desk_agent_store.path()
    except Exception:  # noqa: BLE001
        return str(Path.home() / ".ai-prowler" / "agent_database" / "agent.db")


def _cost(model: str, usage: dict) -> float:
    try:
        import desk_agent_providers as dp
        c = dp.cost(model, usage)
    except Exception:  # noqa: BLE001
        c = 0.0
    return round(c + WEB_SEARCH_USD * int(usage.get("web_searches", 0) or 0), 5)


def record_run(agent: str, model: str, started: str, ok: bool, usage: dict, cost: float, summary: str) -> None:
    """One row in the agents' run table (the one monthly budget counts these)."""
    path = Path(_run_db())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(path), timeout=15)
        try:
            con.execute("CREATE TABLE IF NOT EXISTS agent_runs (run_id INTEGER PRIMARY KEY, provider TEXT, model TEXT, "
                        "started_at TEXT, ended_at TEXT, items INTEGER, ok INTEGER, input_tokens INTEGER, "
                        "output_tokens INTEGER, cost_usd REAL, summary TEXT)")
            con.execute("INSERT INTO agent_runs (provider, model, started_at, ended_at, items, ok, input_tokens,"
                        " output_tokens, cost_usd, summary) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (provider() if ASK is None else "test", model, started, _now(), 1, 1 if ok else 0,
                         int(usage.get("input", 0) or 0), int(usage.get("output", 0) or 0), cost,
                         f"[{agent}] {summary}"[:500]))
            con.commit()
        finally:
            con.close()
    except sqlite3.Error:
        pass            # a run record must never stop the agent


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_json(text: str):
    """The JSON object in an answer (``` fences and words around it are ignored)."""
    if not text:
        raise AgentAnswerError("the AI gave no answer")
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    cand = m.group(1) if m else None
    if cand is None:
        start, end = text.find("{"), text.rfind("}")
        if start < 0 or end <= start:
            raise AgentAnswerError("the AI didn't answer with JSON")
        cand = text[start:end + 1]
    try:
        return json.loads(cand)
    except ValueError as e:
        raise AgentAnswerError(f"the AI's JSON could not be read ({e})") from None


def ask_json(agent: str, system: str, user: str, *, web: bool = False, summary: str = "") -> tuple[dict, dict]:
    """(answer, info{model, cost, usage}). Raises AgentNotReady / AgentAnswerError; the call is recorded either way."""
    ok, why = ready()
    if not ok:
        raise AgentNotReady(why)
    started = _now()
    fn = ASK or _default_ask
    try:
        text, usage, model = fn(system, user, web)
    except AgentNotReady:
        raise
    except Exception as e:  # noqa: BLE001 - provider errors carry the provider's own message
        u = getattr(e, "usage", None) or {}
        record_run(agent, "", started, False, u, 0.0, f"{summary}: {e}")
        raise AgentAnswerError(f"the AI call failed: {e}") from None
    cost = _cost(model, usage)
    try:
        data = parse_json(text)
    except AgentAnswerError as e:
        record_run(agent, model, started, False, usage, cost, f"{summary}: {e}")
        raise
    record_run(agent, model, started, True, usage, cost, summary)
    return data, {"model": model, "cost": cost, "usage": usage}
