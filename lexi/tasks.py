"""Phase 4 multi-step tasks (Sprint 5, spec 8.1).

A goal becomes a visible plan of steps. Each step runs through the
Sprint 4 operate loop, so every state-changing step is confirmation-
gated by the same server-owned exact card (bare "yes" never sends,
charges, or deletes; tap rules unchanged). The task can pause, resume,
and cancel; partial completion is reported step by step with links to
records touched; a task budget caps total reasoning spend across steps;
every step is audited. Suggestions are offered inside the task only and
never execute without the confirmation policy.
"""
from __future__ import annotations

import re
import secrets
import time

from .contracts import redact

MAX_STEPS = 8
DEFAULT_TASK_BUDGET_USD = 2.00


def split_goal(goal: str) -> list:
    """Deterministic plan split: 'A, then B, then C' / 'A; B' / one step.
    The plan is shown to the user before anything consequential runs."""
    text = re.sub(r"\s+", " ", str(goal or "").strip())
    text = re.sub(r"^(please\s+)?(get|help me|can you)\s+", "",
                  text, flags=re.I) if False else text
    parts = re.split(r"\s*(?:,?\s+then\s+|;\s*|\s+and then\s+)", text,
                     flags=re.I)
    steps = [p.strip(" .") for p in parts if p and p.strip(" .")]
    return (steps or [text])[:MAX_STEPS]


def is_task_request(text: str) -> bool:
    low = str(text or "").strip().lower()
    if low.startswith(("task:", "plan:", "get tomorrow ready",
                       "get today ready", "prepare tomorrow",
                       "prepare today")):
        return True
    return bool(re.search(r"\bthen\b", low)) and len(low.split()) >= 6


class TaskPlan:
    def __init__(self, goal: str, budget_usd: float = DEFAULT_TASK_BUDGET_USD):
        self.task_id = secrets.token_urlsafe(10)
        self.goal = redact(str(goal or ""))[:400]
        self.budget_usd = float(budget_usd)
        self.spent_usd = 0.0
        self.status = "running"   # running|paused|done|cancelled|failed
        self.created_at = time.time()
        self.steps = [{"index": i, "text": s, "status": "pending",
                       "result": "", "sources": [], "route": ""}
                      for i, s in enumerate(split_goal(goal))]
        self.current = 0
        self.suggestion = ""

    def card(self) -> dict:
        return {"type": "task_plan", "task_id": self.task_id,
                "goal": self.goal, "status": self.status,
                "current": self.current,
                "budget_usd": self.budget_usd,
                "spent_usd": round(self.spent_usd, 5),
                "steps": [dict(s) for s in self.steps],
                "suggestion": self.suggestion,
                "actions": (["pause_task", "cancel_task"]
                            if self.status == "running" else
                            ["resume_task", "cancel_task"]
                            if self.status == "paused" else [])}

    def summary_text(self) -> str:
        done = [s for s in self.steps if s["status"] == "done"]
        held = [s for s in self.steps if s["status"] in ("held", "paused")]
        failed = [s for s in self.steps if s["status"] == "failed"]
        pending = [s for s in self.steps if s["status"] == "pending"]
        bits = [f"Task {self.status}: {len(done)} of {len(self.steps)} "
                "steps done."]
        if held:
            bits.append("Held: " + "; ".join(s["text"] for s in held) + ".")
        if failed:
            bits.append("Failed: " + "; ".join(s["text"] for s in failed)
                        + ".")
        if pending:
            bits.append("Still pending: "
                        + "; ".join(s["text"] for s in pending) + ".")
        if self.suggestion:
            bits.append("Next suggestion (nothing runs without your "
                        f"confirmation): {self.suggestion}")
        return " ".join(bits)


class TaskEngine:
    """Runs a TaskPlan one operate-loop step at a time."""

    def __init__(self, operate_engine):
        self.operate = operate_engine

    def start(self, session, goal: str, surface_id=None) -> dict:
        budget = float(session.settings().get(
            "task_budget_usd", DEFAULT_TASK_BUDGET_USD))
        plan = TaskPlan(goal, budget_usd=budget)
        session.task_plan = plan
        session.task = {"kind": "task", "current": plan.task_id}
        self._audit(session, plan, "task_start", plan.goal)
        return self._advance(session, surface_id=surface_id,
                             intro=f"Here's my plan ({len(plan.steps)} "
                                   f"step{'s' if len(plan.steps) != 1 else ''}): "
                                   + "; ".join(s["text"]
                                               for s in plan.steps) + ". ")

    def _audit(self, session, plan, action, detail=""):
        try:
            self.operate._audit(session, action, plan.status,
                                detail=f"{plan.task_id} {detail}"[:500])
        except Exception:
            pass

    def _advance(self, session, surface_id=None, intro="") -> dict:
        plan = session.task_plan
        if plan is None:
            return {"text": "No task is running."}
        if plan.status == "paused":
            return {"text": "Task paused. " + plan.summary_text(),
                    "card": plan.card()}
        if plan.status in ("done", "cancelled", "failed"):
            return {"text": plan.summary_text(), "card": plan.card()}
        if plan.spent_usd >= plan.budget_usd:
            plan.status = "paused"
            self._audit(session, plan, "task_budget_pause")
            return {"text": (intro + f"I paused at the "
                             f"${plan.budget_usd:.2f} task budget. "
                             + plan.summary_text()),
                    "card": plan.card()}
        while plan.current < len(plan.steps):
            step = plan.steps[plan.current]
            step["status"] = "running"
            result = self.operate.run(session, step["text"],
                                      surface_id=surface_id)
            plan.spent_usd += float(result.get("cost_usd") or 0)
            if result.get("budget_stop"):            # this month's AI money is used up: this step waits
                step["status"] = "pending"
                plan.status = "paused"
                self._audit(session, plan, "task_budget_pause", step["text"])
                return {"text": intro + result["text"] + " " + plan.summary_text(), "card": plan.card()}
            if result.get("pending"):
                step["status"] = "held"
                self._audit(session, plan, "task_step_held", step["text"])
                return {"text": intro + result["text"],
                        "pending": result["pending"],
                        "card": plan.card()}
            step["result"] = redact(str(result.get("text") or ""))[:500]
            step["sources"] = result.get("sources") or []
            card = result.get("card") or {}
            step["route"] = card.get("route", "")
            failed = card.get("outcome") in ("failed", "partial")
            step["status"] = "failed" if failed else "done"
            self._audit(session, plan,
                        "task_step_failed" if failed else "task_step_done",
                        step["text"])
            plan.current += 1
            if failed:
                plan.status = "paused"
                plan.suggestion = ("Say 'resume task' to retry the rest, "
                                   "or 'cancel task' to stop here. "
                                   "Nothing else has run.")
                return {"text": intro + step["result"] + " "
                        + plan.summary_text(), "card": plan.card()}
            if plan.spent_usd >= plan.budget_usd and \
                    plan.current < len(plan.steps):
                plan.status = "paused"
                return {"text": intro + f"I paused at the "
                        f"${plan.budget_usd:.2f} task budget. "
                        + plan.summary_text(), "card": plan.card()}
        plan.status = "done"
        plan.suggestion = ("Say 'what's pending' for a fresh summary, "
                           "or open a record I touched from the card.")
        self._audit(session, plan, "task_done")
        last = plan.steps[-1]["result"] if plan.steps else ""
        return {"text": intro + (last + " " if last else "")
                + plan.summary_text(), "card": plan.card()}

    def resume_after_confirmation(self, session, result: dict,
                                  surface_id=None) -> dict:
        """Operate loop finished a held step; record it and continue."""
        plan = session.task_plan
        if plan is None or plan.status in ("done", "cancelled"):
            return result
        step = plan.steps[plan.current] if plan.current < len(plan.steps) \
            else None
        if step is not None and step["status"] in ("held", "running"):
            card = result.get("card") or {}
            held = card.get("outcome") == "held" or \
                "held" in str(result.get("text", "")).lower()[:20]
            step["result"] = redact(str(result.get("text") or ""))[:500]
            step["sources"] = result.get("sources") or []
            step["route"] = card.get("route", "")
            step["status"] = "held" if held else "done"
            plan.spent_usd += float(result.get("cost_usd") or 0)
            self._audit(session, plan,
                        "task_step_held" if held else "task_step_done",
                        step["text"])
            if held:
                plan.status = "paused"
                plan.suggestion = ("That step is held and nothing ran. "
                                   "Say 'resume task' to try it again "
                                   "or 'cancel task'.")
                return {"text": result["text"] + " " + plan.summary_text(),
                        "card": plan.card()}
            plan.current += 1
        if result.get("pending"):
            return result
        return self._advance(session, surface_id=surface_id)

    def action(self, session, action: str, surface_id=None) -> dict:
        plan = session.task_plan
        if plan is None:
            return {"text": "No task is running. Tell me a goal, for "
                            "example 'get tomorrow ready', and I'll "
                            "make a plan."}
        if action == "pause_task":
            if plan.status == "running":
                plan.status = "paused"
            self._audit(session, plan, "task_pause")
            return {"text": "Paused. " + plan.summary_text(),
                    "card": plan.card()}
        if action == "cancel_task":
            plan.status = "cancelled"
            for s in plan.steps:
                if s["status"] in ("pending", "running", "held"):
                    s["status"] = "held"
            self._audit(session, plan, "task_cancel")
            return {"text": "Cancelled. Nothing else will run. "
                    + plan.summary_text(), "card": plan.card()}
        if action == "resume_task":
            if plan.status == "paused":
                plan.status = "running"
                # A held step retries from its confirmation gate.
                if plan.current < len(plan.steps) and \
                        plan.steps[plan.current]["status"] == "held":
                    plan.steps[plan.current]["status"] = "pending"
            self._audit(session, plan, "task_resume")
            return self._advance(session, surface_id=surface_id)
        return {"text": plan.summary_text(), "card": plan.card()}
