"""What Lexi's AI answers cost: in the shared monthly budget, and per person (2026-12-25, David: "is it possible to serve multiple people using
one API key ... Yes, add those").

Every call Lexi makes to the AI is written down with who asked, in a small database of her own with the same `agent_runs` table as the agents', so
the budget line, the forecast, the owner's budget alert and the cost analysis count her too (desk_agent_budget.agent_db_paths). Before a call she
checks two limits: the company's monthly budget (Small Business tab, Agent API Key) and, if the owner set one, the monthly limit per person. That
limit is one number, the same for everyone, the owner included (David, 2026-12-25: "always the same for everyone").
Questions and answers are never stored here, only the numbers. Her free answers (what do I do next, what's pending, set-up help) are never stopped.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("lexi.spending")
ALERT_EVERY_SEC = 60
_alerted = {"at": 0.0}


def db_path() -> Path:
    import task_queue_automation as tqa
    return Path(tqa.runs_db_path()).with_name("lexi.db")


def _open():
    p = db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p), timeout=15)
    con.execute("CREATE TABLE IF NOT EXISTS agent_runs (run_id INTEGER PRIMARY KEY, provider TEXT, model TEXT, started_at TEXT, ended_at TEXT, "
                "items INTEGER, ok INTEGER, input_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, summary TEXT, user_id TEXT, user_name TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS person_limit (one INTEGER PRIMARY KEY CHECK (one = 1), usd REAL NOT NULL)")
    return con


def _month(now=None) -> tuple:
    """This month on this PC's calendar, as the stored times are compared (desk_agent_budget.py, 2026-12-31)."""
    import desk_agent_budget as ab
    return ab.month_range(ab.local_month(now))


def who(identity) -> tuple:
    i = identity or {}
    return str(i.get("id") or i.get("name") or "owner"), str(i.get("name") or i.get("id") or "Owner")


def record(identity, provider: str, model: str, usage: dict, cost: float, first: bool = True, now=None) -> None:
    """One AI call. `first`: it starts a new question (a question can take several calls). Never raises."""
    u, (uid, name) = usage or {}, who(identity)
    n = lambda k: int(u.get(k) or 0)  # noqa: E731
    at = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        con = _open()
        try:
            con.execute("INSERT INTO agent_runs (provider, model, started_at, ended_at, items, ok, input_tokens, output_tokens, cost_usd, summary, "
                        "user_id, user_name) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 'Lexi', ?, ?)",
                        (provider or "", model or "", at, at, int(bool(first)), n("input") + n("cache_write") + n("cache_read"), n("output"),
                         round(float(cost or 0), 6), uid, name))
            con.commit()
        finally:
            con.close()
    except Exception as e:  # noqa: BLE001 - an answer is never lost over its record
        log.warning("Lexi's cost wasn't recorded: %s", e)


def people(now=None) -> list:
    """This month, per person, the most first: {id, name, questions, cost}."""
    con = _open()
    try:
        rows = con.execute("SELECT user_id, MAX(user_name), COALESCE(SUM(items), 0), COALESCE(SUM(cost_usd), 0) FROM agent_runs "
                           "WHERE started_at >= ? AND started_at < ? GROUP BY user_id", _month(now)).fetchall()
    finally:
        con.close()
    out = [{"id": u, "name": n or u, "questions": int(q), "cost": round(float(c), 4)} for u, n, q, c in rows]
    return sorted(out, key=lambda r: (-r["cost"], r["name"].lower()))


def team() -> list:
    """The people with a sign-in on this server, [(id, name, role)]; empty on a personal install. Their sign-in codes are not read out."""
    try:
        import task_queue_automation as tqa
        data = json.loads((Path(tqa.AI_PROWLER_HOME) / "users.json").read_text(encoding="utf-8-sig")) or {}
    except (OSError, ValueError):
        return []
    out = []
    for rec in (data.get("users") or {}).values():
        if isinstance(rec, dict) and rec.get("name") and str(rec.get("status", "active")).lower() == "active":
            name = str(rec["name"])
            uid = re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "", re.sub(r"[\s_]+", "-", name.strip().lower()))).strip("-")
            out.append((uid or "unknown-user", name, str(rec.get("role") or "")))   # the sign-in's own id (_make_user_id)
    return sorted(out, key=lambda r: r[1].lower())


def overview(now=None, members=None) -> list:
    """people(), plus everyone on the team who hasn't asked anything yet, and each one's role ('' when unknown)."""
    rows, members = people(now), team() if members is None else members
    roles = {i: r for i, _n, r in members}
    for i, n, _r in members:
        row = next((r for r in rows if r["id"] == i), None)
        if row is None:
            rows.append({"id": i, "name": n, "questions": 0, "cost": 0.0})
        elif row["name"] == i:
            row["name"] = n
    for r in rows:
        r["role"] = roles.get(r["id"], "")
    return rows


def spent(user_id: str, now=None) -> float:
    con = _open()
    try:
        return float(con.execute("SELECT COALESCE(SUM(cost_usd), 0) FROM agent_runs WHERE user_id = ? AND started_at >= ? AND started_at < ?",
                                 (str(user_id), *_month(now))).fetchone()[0])
    finally:
        con.close()


def limit():
    """The monthly limit per person in dollars, the same for everyone; None: no limit."""
    con = _open()
    try:
        row = con.execute("SELECT usd FROM person_limit").fetchone()
        return row[0] if row else None
    finally:
        con.close()


def set_limit(value) -> float | None:
    """'' or None takes the limit away. Dollars a month for each person, 0 to 10000 (0: no AI answers, her free help only)."""
    text = str("" if value is None else value).strip().lstrip("$").replace(",", "")
    usd = None
    if text:
        try:
            usd = round(float(text), 2)
        except ValueError:
            usd = -1.0
        if not 0 <= usd <= 10000:                                    # also refuses nan
            raise ValueError("Enter dollars a month, from 0 to 10000, or leave it empty for no limit.")
    con = _open()
    try:
        if usd is None:
            con.execute("DELETE FROM person_limit")
        else:
            con.execute("INSERT INTO person_limit (one, usd) VALUES (1, ?) ON CONFLICT (one) DO UPDATE SET usd = excluded.usd", (usd,))
        con.commit()
    finally:
        con.close()
    return usd


def company_budget() -> tuple:
    """(dollars left this month, the budget) for the agents and Lexi together."""
    import task_queue_automation as tqa
    return tqa.budget_left()


def why_not(identity, now=None) -> str:
    """'' when Lexi may ask the AI for this person now, else what to tell them. A company budget of $0 only switches off the agents that work on
    their own, as it does for the phone assistant: a person asking Lexi is still answered. What can't be read never stops her."""
    try:
        import desk_agent_providers as prov
        if prov.local_on():                         # the AI on this PC costs nothing: no budget to use up (2026-12-31)
            return ""
    except Exception:  # noqa: BLE001
        pass
    boss = str((identity or {}).get("role") or "owner") == "owner"
    free = " I can still show you what to do next and what's pending: those don't use the AI."
    try:
        left, budget = company_budget()
        if budget > 0 and left <= 0:
            return (f"This month's AI budget (${budget:g}) is used up, so I can't work that one out until next month. " + (
                "You can raise it: Small Business tab, Agent API Key, Monthly budget." if boss else "The owner can raise it.") + free)
    except Exception as e:  # noqa: BLE001
        log.warning("Lexi: the monthly budget couldn't be read: %s", e)
    if (identity or {}).get("mode") != "server":
        return ""                               # one person, no "Lexi by person": a limit left from before must not stop her either
    try:
        top = limit()
        if top is not None and spent(who(identity)[0], now) >= top:
            return (f"You've used your AI allowance with me for this month (${top:.2f}). " + (
                "You can change it: Small Business tab, Agent API Key, Lexi by person." if boss else "The owner can raise it.") + free)
    except Exception as e:  # noqa: BLE001
        log.warning("Lexi: the person's limit couldn't be read: %s", e)
    return ""


def alert_owner(identity) -> None:
    """The owner's 80% / 100% budget message also goes out when it's Lexi who gets there. Aside, at most once a minute."""
    if time.time() - _alerted["at"] < ALERT_EVERY_SEC:
        return
    _alerted["at"] = time.time()

    def go():
        try:
            import desk_agent_budget as ab
            import task_queue_automation as tqa
            ab.check_and_alert(tqa._budget_settings(), edition="business" if (identity or {}).get("mode") == "server" else "solo")
        except Exception as e:  # noqa: BLE001
            log.warning("Lexi: the budget alert check failed: %s", e)
    threading.Thread(target=go, daemon=True, name="lexi-budget-alert").start()


# ---- "how much have you cost?" ------------------------------------------------------------------------------------------
_ASKED = re.compile(r"^(?:(?:hey|hi|ok|please|lexi|can you|tell me|show me)[, ]+)*(?:"
                    r"(?:how much|what) (?:have|has|did|do|does) (?:you|lexi) (?:cost|costs)(?: (?:me|us|everyone|the team|the company))?"
                    r"|(?:how much|what) (?:have|has|did) (?:i|we|everyone|the team|my team) (?:spent|spend|used?) (?:on |of )?(?:you|lexi|your ai|the ai|ai)"
                    r"|(?:who|which people) (?:is |are |has |have )?(?:us(?:ing|ed|es)|spent)(?: on)? (?:you|lexi)(?: the)?(?: most)?"
                    r"|(?:lexi|your)(?:'?s)? (?:costs?|spending|usage)|(?:what'?s |what is )?my (?:ai )?(?:allowance|usage|limit)"
                    r"|how much (?:ai )?(?:allowance|budget) (?:do i have|have i got|is) left)(?: this month| so far)*$")


def asked(text: str) -> bool:
    return bool(_ASKED.match(re.sub(r"\s+", " ", str(text or "").lower()).strip(" .?!")))


def words(identity, now=None) -> str:
    """The owner and managers hear about everyone, others about themselves. No AI."""
    uid, _ = who(identity)
    rows = people(now)
    if str((identity or {}).get("role") or "owner") in ("owner", "manager"):
        if not rows:
            return "I haven't used the AI this month, so I've cost nothing yet."
        total, n = sum(r["cost"] for r in rows), sum(r["questions"] for r in rows)
        line = f"This month my AI answers cost ${total:.2f} for {n} question{'' if n == 1 else 's'}."
        if len(rows) > 1 and (identity or {}).get("mode") == "server":
            line += " " + "; ".join(f"{r['name']}: ${r['cost']:.2f} for {r['questions']}" for r in rows[:15]) + "."
        try:
            left, budget = company_budget()
            if 0 < budget < float("inf"):                   # inf: the monthly budget is switched off
                line += f" The agents and I share a ${budget:g} budget; ${max(left, 0):.2f} is left."
        except Exception:  # noqa: BLE001
            pass
        return line
    me = next((r for r in rows if r["id"] == uid), None)
    cost, n = (me["cost"], me["questions"]) if me else (0.0, 0)
    top = limit()
    return f"This month you've asked me {n} question{'' if n == 1 else 's'} that used the AI, for ${cost:.2f}" + (
        f" of your ${top:.2f} allowance." if top is not None else ".")
