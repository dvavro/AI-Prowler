"""
desk_voice_ai.py — how the phone assistant asks the agents' AI (2026-11-27).

It uses the same Agent API Key, provider, model, run log (agent_runs) and monthly budget as
the Service Desk Agent. The AI only ever returns JSON; AI-Prowler checks every field before
anything happens, so a bad or invented answer can't change data.

ask_json(db, settings, edition, system, user) -> (dict | None, why_not)
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import re

log = logging.getLogger("desk_voice_ai")

# Tests replace this: fn(system, user) -> (text, usage)
ask_fn = None


def provider(settings: dict, edition: str) -> str:
    import desk_agent_settings as das
    return das.effective_provider(settings, edition)


def ready(settings: dict, edition: str) -> tuple:
    if ask_fn is not None:
        return True, ""
    p = provider(settings, edition)
    if p == "chat_only":
        return False, "no Agent API Key is saved"
    import desk_agent_providers as prov
    return prov.ready(p, edition)


def over_budget(db: str, settings: dict) -> bool:
    budget = float(settings.get("agent_monthly_budget_usd") or 0)
    if budget <= 0 or not settings.get("agent_budget_on", True):
        return False
    try:
        import desk_agent_budget as dab
        month = dab.local_month()
        try:
            paths = dab.agent_db_paths()
        except Exception:  # noqa: BLE001
            paths = [db]
        spent = float(dab.month_totals(paths or [db], month).get("cost", 0))
    except Exception:  # noqa: BLE001
        return False
    return spent >= budget


def _record(db: str, prov_name: str, model: str, usage: dict, cost: float, summary: str) -> None:
    try:
        import desk_agent
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        conn = desk_agent._conn(db)
        try:
            conn.execute("INSERT INTO agent_runs (provider, model, started_at, ended_at, items, ok, "
                         "input_tokens, output_tokens, cost_usd, summary) VALUES (?, ?, ?, ?, 1, 1, ?, ?, ?, ?)",
                         (prov_name, model, now, now, int(usage.get("input", 0) or 0),
                          int(usage.get("output", 0) or 0), float(cost or 0), summary[:200]))
            conn.commit()
        finally:
            conn.close()
    except Exception as e:  # noqa: BLE001 — logging the cost must never break a call
        log.warning("phone assistant: couldn't record the AI run: %s", e)


def parse_json(text: str):
    """The first JSON object in the reply (tolerant of code fences and chatter)."""
    t = (text or "").strip()
    t = re.sub(r"^```[a-zA-Z]*\s*|\s*```$", "", t)
    try:
        v = json.loads(t)
        return v if isinstance(v, dict) else None
    except ValueError:
        pass
    m = re.search(r"\{.*\}", t, re.S)
    if not m:
        return None
    try:
        v = json.loads(m.group(0))
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


def ask_json(db: str, settings: dict, edition: str, system: str, user: str, *, what: str = "phone") -> tuple:
    """(reply dict or None, why_not). Never raises."""
    ok, why = ready(settings, edition)
    if not ok:
        return None, why
    if ask_fn is None and over_budget(db, settings):
        return None, "the agents' monthly AI budget is used up"
    try:
        if ask_fn is not None:
            text, usage = ask_fn(system, user)
            prov_name, model, cost = "test", "test", 0.0
        else:
            import desk_agent_providers as prov
            prov_name = provider(settings, edition)
            model = prov.model_for(prov_name)
            with prov.in_a_hurry():
                text, usage = prov.ask(prov_name, system, user)
            cost = prov.cost(model, usage)
        _record(db, prov_name, model, usage or {}, cost, f"{what}: {len(text or '')} chars")
    except Exception as e:  # noqa: BLE001
        log.warning("phone assistant: AI call failed: %s", e)
        # 2026-12-01 (David: every call failed with only "ProviderError" to go on): keep the provider's own message
        # (e.g. "HTTP 400: credit balance is too low") - it's shown with the call and on the ticket
        return None, f"the AI didn't answer ({type(e).__name__}: {str(e)[:200]})"
    reply = parse_json(text)
    if reply is None:
        return None, "the AI's answer wasn't usable"
    return reply, ""
