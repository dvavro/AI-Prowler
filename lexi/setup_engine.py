"""Lexi Phase 1 guided setup engine (Sprint 2, spec section 5).

Deterministic, zero model spend. Setup Center (setup_wizard.Progress +
module detection) is the only truth for done/skipped; Lexi stores only
conversation position (current step, paused, awaiting-confirm) in her own
flow file, never a competing done flag (LEX-030..036).

Secret rule (LEX-034): Lexi never asks for a password/token/API key in
the transcript. Secret steps direct the user to the real setting box and
Lexi confirms presence only, by detection.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from . import key_help
from .settings import replace_file
from .targets import SETUP_TARGETS

SECRET_STEPS = frozenset(
    {"email", "payments", "links", "agent_key", "connect_ai", "remote",
     "users"})

# Plain instruction per step: what to do in the real setting place.
INSTRUCTIONS = {
    "index": "Open Index Docs, add your first folder (the User Guide is a "
             "good first document), and let indexing finish.",
    "connect_ai": "Open Settings and connect Claude, Grok, or Muse using "
                  "the Connect section. Sign in only in that app's own "
                  "window - never tell Lexi a password or token.",
    "auto_index": "Open Schedule and turn on the File Watchdog / nightly "
                  "catch-up so new and changed files are picked up.",
    "links": "Open Links & Analysis and pick a scheduled analysis. It "
             "runs on your Agent API Key, entered only in the Agent API "
             "Key box on the Small Business tab - never tell Lexi the key.",
    "learnings": "Open Learnings and add one fact your AI should always "
                 "remember, for example your business hours.",
    "email": "Open Settings, Email Configuration, and enter your email "
             "details there. Any app password goes only in that box - "
             "never tell Lexi the password.",
    "remote": "Open Settings, Remote Access, and turn it on. Any token "
              "shown there stays in that section - never tell Lexi a token.",
    "remote_pwa": "On your phone, open your Remote app link and Add to "
                  "Home Screen so AI-Prowler sits on the home screen.",
    "jobs": "Open Small Business, Jobs App: enter your business details "
            "and add or import your first customers.",
    "payments": "Open Small Business, Online Payment Links, and paste "
                "your Stripe or Square keys only into those boxes - "
                "never tell Lexi a key.",
    "routes": "Open Small Business, Route flow, and set where crew routes "
              "start and end.",
    "desk": "Open Small Business, Service Desk, and turn the Service "
            "Desk on so customers can request service.",
    "crm": "Open Small Business, CRM, and turn CRM on to keep customer "
           "history and follow-ups in one place.",
    "estimator": "Open the Estimator tab, Estimator setup, and enter "
                 "your company basics: name, sales tax, overhead, profit.",
    "agent_key": key_help.STEPS + " I notice by myself when it's saved.",
    "server_info": "Nothing to set up here - the server edition is "
                   "installed by the AI-Prowler IT team.",
}

# On an AI-Prowler Server (2026-12-23, David): its own words for its own steps.
SERVER_INSTRUCTIONS = {
    "index": "Open Index Docs, add your first company folder (the User Guide "
             "is a good first document), and let indexing finish.",
    "server_link": "Open Settings and check Server Connection Test. The "
                   "AI-Prowler IT team sets the address up; if it's missing, "
                   "contact them.",
    "users": "Open the Admin tab and use Add User for each person: name, role "
             "and seat. Give each person their own token yourself - never "
             "tell Lexi a token.",
    "connect_ai": "Copy the connector URL from Settings, Server Connection "
                  "Test, and add it in Claude, Grok or Muse as a custom "
                  "connector named AI-Prowler Server. Each person signs in "
                  "with their own token.",
    "learnings": "Open Learnings and add one fact your team's AI should "
                 "always remember, for example your business hours.",
    "email": "Open Settings, Email Configuration, and enter the company email "
             "details there. Any app password goes only in that box - never "
             "tell Lexi the password.",
    "routes": "Open Small Business, Route flow, and set where crew routes "
              "start and end. Mileage uses each person's home address from "
              "the Admin tab.",
    "hr": "On the Server tab press Start beside HR apps and turn them on, "
          "then restart AI-Prowler. The links are on the Small Business tab.",
}


def _on_server() -> bool:
    try:
        import setup_wizard as sw
        return bool(sw.on_server())
    except Exception:
        return False


# Web/PWA deep link per step where an app screen exists; desktop-only
# steps honestly say so and always show the manual fallback.
STEP_ROUTES = {
    "remote_pwa": "/remote/",
    "jobs": "/jobs/",
    "desk": "/desk/",
    "crm": "/crm/",
    "estimator": "/estimator/",
}

ACTIONS = [
    {"id": "take_me_there", "label": "Take me there"},
    {"id": "done", "label": "Done - check again"},
    {"id": "skip", "label": "Skip for now"},
    {"id": "back", "label": "Back"},
    {"id": "repeat", "label": "Repeat"},
    {"id": "stop", "label": "Ask me later"},
]

COMMANDS = {
    "next": "next", "continue": "next", "go on": "next",
    "skip": "skip", "skip for now": "skip", "skip this": "skip",
    "back": "back", "go back": "back", "previous": "back",
    "repeat": "repeat", "say that again": "repeat", "again": "repeat",
    "done": "done", "i did it": "done", "check again": "done",
    "i already did this": "done", "confirm": "done", "yes done": "done",
    "stop": "stop", "ask me later": "stop", "do it myself": "stop",
    "later": "stop", "pause": "stop",
    "fix that": "fix", "fix it": "fix", "it didn't work": "fix",
    "take me there": "take_me_there", "show me": "take_me_there",
    "guide me here": "repeat", "resume": "resume",
    "resume setup": "resume",
}

START_PHRASES = ("help me set up", "help me setup", "set up ai-prowler",
                 "setup help", "guide me through setup", "start setup",
                 "check my setup", "review setup", "setup status",
                 "finish setup", "continue setup")


def parse_command(text: str):
    low = " ".join((text or "").strip().lower().strip(".!").split())
    return COMMANDS.get(low)


def is_start_request(text: str) -> bool:
    low = (text or "").lower()
    return any(p in low for p in START_PHRASES)


def _default_flow_path() -> Path:
    env = os.environ.get("LEXI_SETUP_FLOW_PATH")
    if env:
        return Path(env)
    return Path.home() / ".ai-prowler" / "lexi_setup_flow.json"


def _load_progress():
    """Real Setup Center progress. LEXI_SETUP_PROGRESS_PATH points at a
    COPY of setup_progress.json for safe sandbox testing - the real
    config is never touched in that mode."""
    import setup_wizard as sw
    env = os.environ.get("LEXI_SETUP_PROGRESS_PATH")
    if env:
        return sw.Progress.load(Path(env))
    prog = sw.Progress.load()
    if sw.on_server():
        prog.sync_switches(save=False)     # the same list as the Server tab
    return prog


_flow_lock = threading.Lock()

class SetupEngine:
    def __init__(self, progress_loader=None, flow_path=None, now=None):
        self._loader = progress_loader or _load_progress
        self.flow_path = Path(flow_path) if flow_path else _default_flow_path()
        self._now = now or time.time

    # ---- flow position store (merge, never replace other users) ----
    def _flows(self) -> dict:
        try:
            d = json.loads(self.flow_path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def flow(self, user_id: str) -> dict:
        f = self._flows().get(str(user_id)) or {}
        return {"active": False, "paused": False, "review": False,
                "current_id": "", "awaiting_confirm": "",
                "skipped_extra": [], **f}

    def running(self, user_id: str) -> bool:
        """Is this person in the middle of the setup? 2026-12-29 (the owner asked "what do I do next on this page" in the Jobs app and got the
        setup summary): it stayed "active" on a step that is gone once everything is done. A finished setup ends itself here; looking it over
        again ("review setup") ends after an hour without a word about it."""
        flow = self.flow(user_id)
        if not flow["active"]:
            return False
        try:
            finished = bool(self._loader().all_finished())
        except Exception:  # noqa: BLE001 - can't be read just now: as it was
            return True
        if not finished or (flow.get("review") and self._now() - (flow.get("updated_at") or 0) < 3600):
            return True
        self._over(user_id, flow)
        return False

    def _over(self, user_id: str, flow: dict) -> None:
        flow.update(active=False, paused=False, review=False, current_id="", awaiting_confirm="")
        self._save_flow(user_id, flow)

    def _save_flow(self, user_id: str, flow: dict) -> None:
        with _flow_lock:                 # two people's steps saved at once: both are kept
            flows = self._flows()
            flows[str(user_id)] = {**flow, "updated_at": self._now()}
            self.flow_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.flow_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(flows, indent=2), encoding="utf-8")
            replace_file(tmp, self.flow_path)

    # ---- step list from Setup Center truth ----
    def _steps(self, progress, flow) -> list:
        import setup_wizard as sw
        plan = [m for m in progress.plan() if not m.info_only]
        steps = []
        # The AI key is a place, not a Setup Center step. Without one she can only guide, not answer, so it comes first (2026-12-27); she shows
        # it only while something of the setup is still open, so a complete setup is never nagged about it.
        key = self._agent_key_step(flow)
        if key["state"] != "done" and any(progress.state(m) not in (sw.DONE, sw.SKIPPED) for m in plan):
            steps.append(key)
        for m in plan:
            if m.id == "links" and key["state"] == "done" and progress.state(m) not in (sw.DONE, sw.SKIPPED):
                steps.append(key)
            steps.append(self._step(progress, m))
        return steps

    def _agent_key_step(self, flow) -> dict:
        ready = bool(key_help.which())
        state = "done" if ready else (
            "skipped" if "agent_key" in flow.get("skipped_extra", [])
            else "not_started")
        label, tab, section = SETUP_TARGETS["agent_key"]
        step = self._step_dict("agent_key", "Your AI key, so you can talk with Lexi", 5,
                               "With it you can ask me anything in your own words and I can do the work for you; the agents and scheduled "
                               "analyses run on it too. " + key_help.COST + " You can skip it: I'll still take you through everything else.",
                               tab, section, state, detectable=True)
        step["links"] = [key_help.KEY_LINK]
        return step

    def _step(self, progress, m) -> dict:
        label, tab, section = SETUP_TARGETS.get(
            m.id, (m.title, m.tab, ""))
        return self._step_dict(m.id, m.title, m.minutes, m.why, tab,
                               section, progress.state(m),
                               detectable=m.detect is not None and not
                               getattr(m, "confirmable", False),
                               confirmable=getattr(m, "confirmable", False),
                               light=progress.light(m))

    def _step_dict(self, mid, title, minutes, why, tab, section, state,
                   detectable, light="", confirmable=False) -> dict:
        server = _on_server()
        route = STEP_ROUTES.get(mid, "")
        pc = "On the server PC" if server else "On the desktop"
        return {
            "id": mid, "title": title, "minutes": minutes, "why": why,
            "state": state, "light": light, "tab": tab, "section": section,
            "target_id": f"setup.{mid}",
            "instruction": ((server and SERVER_INSTRUCTIONS.get(mid))
                            or INSTRUCTIONS.get(mid, why)),
            "confirmable": bool(confirmable), "server": server,
            "secret": mid in SECRET_STEPS,
            "detectable": bool(detectable),
            "route": route, "desktop_required": not route,
            "fallback": (f"{pc}, open the {tab} tab and find "
                         f"'{section}'." if tab else
                         "Open the Setup Center on the "
                         + ("Server" if server else "Home") + " tab."),
        }

    def status(self, user_id: str = "owner") -> dict:
        try:
            progress = self._loader()
        except Exception as e:
            return {"available": False, "complete": False, "done": 0,
                    "total": 0, "modules": [], "next": None,
                    "offer": False, "detail": str(e)}
        flow = self.flow(user_id)
        steps = self._steps(progress, flow)
        done, total = progress.counts()
        complete = progress.all_finished()
        nxt = next((s for s in steps
                    if s["state"] not in ("done", "skipped")), None)
        return {"available": True, "picked": progress.picked,
                "done": done, "total": total, "complete": complete,
                "overall_light": progress.overall_light(),
                "modules": steps, "next": nxt,
                "offer": bool(not complete and nxt),
                "flow": {k: flow[k] for k in
                         ("active", "paused", "current_id", "review")}}

    # ---- card / text builders ----
    def _step_result(self, user_id, steps, step, lead="") -> dict:
        remaining = [s for s in steps
                     if s["state"] not in ("done", "skipped")]
        pos = [s["id"] for s in steps].index(step["id"]) + 1
        lines = []
        if lead:
            lines.append(lead)
        lines.append(f"Step {pos} of {len(steps)}: {step['title']}. {step['why']}")
        lines.append(step["instruction"])
        where = f"Where: {step['tab']} tab"
        if step["section"]:
            where += f", '{step['section']}' section"
        lines.append(where + ". " + step["fallback"])
        if step["route"]:
            lines.append(f"You can also open the app screen: {step['route']}")
        elif step["desktop_required"]:
            lines.append("This step is done in the AI-Prowler window on the "
                         "server PC." if step.get("server") else
                         "This step needs the desktop AI-Prowler window.")
        if step["secret"]:
            lines.append("Secret rule: never speak or type a password, "
                         "token, or API key to Lexi. Enter it only in "
                         "the real setting box; I only check whether "
                         "one is present.")
        if step.get("confirmable"):
            lines.append("I check this one by myself: it's done as soon as "
                         "your AI has used AI-Prowler. If it's connected but "
                         "hasn't been used yet, say 'done' twice.")
        elif not step["detectable"]:
            lines.append("I can't detect this one automatically - when "
                         "you've done it, say 'done' and I'll ask you "
                         "to confirm what you see.")
        lines.append("Say or tap: Take me there, Done, Skip, Back, "
                     "Repeat, or Ask me later.")
        card = {"type": "setup_step", "step": step,
                "position": pos, "total_steps": len(steps),
                "remaining": len(remaining), "actions": ACTIONS}
        return {"text": "\n".join(lines), "card": card}

    def _summary_result(self, steps, lead="") -> dict:
        done = [s for s in steps if s["state"] == "done"]
        skipped = [s for s in steps if s["state"] == "skipped"]
        left = [s for s in steps if s["state"] not in ("done", "skipped")]
        lines = [lead] if lead else []
        lines.append(f"Setup summary: {len(done)} done, "
                     f"{len(skipped)} skipped, {len(left)} still to do.")
        for s in steps:
            mark = {"done": "done", "skipped": "skipped"}.get(
                s["state"], "still to do")
            lines.append(f"- {s['title']}: {mark}")
        if left:
            lines.append("Say 'help me set up' any time to continue "
                         "where you left off.")
        else:
            lines.append("Setup is complete. You can review any step "
                         "in the Setup Center on the "
                         + ("Server" if _on_server() else "Home")
                         + " tab, or say "
                         "'review setup' and I'll walk through it.")
        card = {"type": "setup_summary", "modules": steps,
                "done": len(done), "skipped": len(skipped),
                "remaining": len(left),
                "actions": ([{"id": "resume", "label": "Continue setup"}]
                            if left else
                            [{"id": "review", "label": "Review setup"}])}
        return {"text": "\n".join(lines), "card": card}

    def offer_result(self, user_id: str):
        """First-start offer, or None when setup is complete (no nag)."""
        st = self.status(user_id)
        if not st["available"] or not st["offer"]:
            return None
        nxt = st["next"]
        if nxt["id"] == "agent_key":
            text = ("I can walk you through the setup now: it's free and needs no account. To ask me anything in your own words, I also need an AI key: about "
                    "five minutes, and you pay the AI company only for what you use. Shall we do that first?")
            return {"text": text, "card": {"type": "setup_offer", "setup": st, "actions": [
                {"id": "start", "label": "Yes, my AI key first"}, {"id": "skip", "label": "Skip it, start the setup"}, {"id": "stop", "label": "Ask me later"}]}}
        text = (f"Setup is partly done: {st['done']} of {st['total']} "
                f"steps finished. Next is {nxt['title']}. Want me to "
                "walk you through what's left, one step at a time? "
                "Say 'help me set up', or tap Help me set up. "
                "Direct setup in the Setup Center works too.")
        return {"text": text,
                "card": {"type": "setup_offer", "setup": st,
                         "actions": [
                             {"id": "start", "label": "Help me set up"},
                             {"id": "stop", "label": "Ask me later"}]}}

    # ---- flow actions ----
    def start(self, user_id: str, review: bool = False) -> dict:
        progress = self._loader()
        flow = self.flow(user_id)
        steps = self._steps(progress, flow)
        unfinished = [s for s in steps
                      if s["state"] not in ("done", "skipped")]
        if not unfinished and not review:
            flow.update(active=False, paused=False, review=False,
                        current_id="", awaiting_confirm="")
            self._save_flow(user_id, flow)
            return self._summary_result(
                steps, "Setup is complete - nothing left to nag you about.")
        if review or not unfinished:
            current = steps[0] if steps else None
            flow.update(active=True, paused=False, review=True)
            lead = "Reviewing setup from the top. Nothing will be changed."
        else:
            current = next((s for s in unfinished
                            if s["id"] == flow["current_id"]), unfinished[0])
            flow.update(active=True, paused=False, review=False)
            done_n = len([s for s in steps if s["state"] == "done"])
            lead = (f"Let's finish setup. {done_n} step(s) already done; "
                    f"{len(unfinished)} to go. One step at a time - "
                    "everything is skippable.")
        if current is None:
            return self._summary_result(steps)
        flow["current_id"] = current["id"]
        flow["awaiting_confirm"] = ""
        self._save_flow(user_id, flow)
        return self._step_result(user_id, steps, current, lead)

    def action(self, user_id: str, action: str, step_id: str = "") -> dict:
        import setup_wizard as sw
        if action in ("start", "resume"):
            return self.start(user_id)
        if action == "review":
            return self.start(user_id, review=True)
        progress = self._loader()
        flow = self.flow(user_id)
        steps = self._steps(progress, flow)
        ids = [s["id"] for s in steps]
        current_id = step_id or flow["current_id"]
        if current_id not in ids:
            unfinished = [s for s in steps
                          if s["state"] not in ("done", "skipped")]
            if not unfinished:
                self._over(user_id, flow)
                return self._summary_result(steps)
            current_id = unfinished[0]["id"]
        idx = ids.index(current_id)
        step = steps[idx]
        flow["active"] = True
        flow["paused"] = False
        flow["current_id"] = current_id

        if action == "stop":
            flow.update(active=False, paused=True, awaiting_confirm="")
            self._save_flow(user_id, flow)
            return {"text": "Paused. Your place is saved - say 'help me "
                            "set up' or 'resume setup' and we'll pick up "
                            f"at {step['title']}. The Setup Center on "
                            f"the {'Server' if step.get('server') else 'Home'} "
                            "tab has the same checklist.",
                    "card": {"type": "setup_summary", "modules": steps,
                             "remaining": len([s for s in steps if s["state"]
                                                not in ("done", "skipped")]),
                             "actions": [{"id": "resume",
                                          "label": "Resume setup"}]}}
        if action == "repeat":
            self._save_flow(user_id, flow)
            return self._step_result(user_id, steps, step)
        if action == "fix":
            self._save_flow(user_id, flow)
            lead = ("Let's fix that. Check the setting is saved, then "
                    "say 'done' and I'll re-check by detection where I "
                    "can. If it still fails, the manual path is: "
                    + step["fallback"])
            return self._step_result(user_id, steps, step, lead)
        if action == "back":
            prev = steps[max(0, idx - 1)]
            flow["current_id"] = prev["id"]
            flow["awaiting_confirm"] = ""
            self._save_flow(user_id, flow)
            return self._step_result(user_id, steps, prev, "Back one step.")
        if action == "next":
            nxt = next((s for s in steps[idx + 1:]
                        if s["state"] not in ("done", "skipped")
                        or flow["review"]), None)
            if nxt is None:
                flow.update(active=False, current_id="")
                self._save_flow(user_id, flow)
                return self._summary_result(steps)
            flow["current_id"] = nxt["id"]
            flow["awaiting_confirm"] = ""
            self._save_flow(user_id, flow)
            return self._step_result(user_id, steps, nxt)
        if action == "skip":
            if current_id == "agent_key":
                if "agent_key" not in flow["skipped_extra"]:
                    flow["skipped_extra"].append("agent_key")
            else:
                progress.set_state(current_id, sw.SKIPPED)
            flow["awaiting_confirm"] = ""
            self._save_flow(user_id, flow)
            steps = self._steps(self._loader(), flow)
            return self._advance(user_id, flow, steps, idx,
                                 f"Skipped {step['title']} for now - it "
                                 "stays visible as pending setup, not a "
                                 "failure.")
        if action == "done":
            return self._done(user_id, flow, steps, idx, step)
        if action == "take_me_there":
            self._save_flow(user_id, flow)
            result = self._step_result(
                user_id, steps, step,
                "Taking you there. If the desktop window doesn't move, "
                "use the manual path below - it always works.")
            result["target"] = step
            return result
        if action == "check":
            st = self.status(user_id)
            if st["complete"]:                 # over: "take me there" and "fix that" mean something else again (2026-12-28)
                self._over(user_id, flow)
                return self._summary_result(steps)
            offer = self.offer_result(user_id)
            return offer or self._summary_result(steps)
        return self._step_result(user_id, steps, step)

    def _advance(self, user_id, flow, steps, idx, lead) -> dict:
        nxt = next((s for s in steps[idx + 1:]
                    if s["state"] not in ("done", "skipped")), None)
        if nxt is None:
            # Wrap: an earlier unfinished step may remain (back/skip).
            nxt = next((s for s in steps
                        if s["state"] not in ("done", "skipped")), None)
        if nxt is None:
            flow.update(active=False, paused=False, current_id="",
                        awaiting_confirm="")
            self._save_flow(user_id, flow)
            return self._summary_result(steps, lead)
        flow["current_id"] = nxt["id"]
        self._save_flow(user_id, flow)
        return self._step_result(user_id, steps, nxt, lead)

    def _done(self, user_id, flow, steps, idx, step) -> dict:
        import setup_wizard as sw
        # Re-detect from Setup Center truth, never from the claim alone.
        fresh = self._steps(self._loader(), flow)
        now_step = next(s for s in fresh if s["id"] == step["id"])
        if now_step["state"] == "done":
            flow["awaiting_confirm"] = ""
            self._save_flow(user_id, flow)
            return self._advance(
                user_id, flow, fresh, idx,
                f"Checked - {step['title']} is done. "
                + ("A key is present; I never saw it. "
                   if step["secret"] else ""))
        if not step["detectable"]:
            if flow.get("awaiting_confirm") == step["id"]:
                progress = self._loader()
                progress.set_state(step["id"], sw.DONE)
                flow["awaiting_confirm"] = ""
                self._save_flow(user_id, flow)
                fresh = self._steps(self._loader(), flow)
                return self._advance(
                    user_id, flow, fresh, idx,
                    f"Thanks for confirming - marked {step['title']} "
                    "done in the Setup Center.")
            flow["awaiting_confirm"] = step["id"]
            self._save_flow(user_id, flow)
            return {"text": ("I haven't seen your AI use AI-Prowler yet. "
                             "If you can see it working "
                             if step.get("confirmable") else
                             f"I can't detect {step['title']} "
                             "automatically. If you can see it working ") + (
                            "in AI-Prowler, say 'done' again to confirm "
                            "and I'll mark it in the Setup Center. "
                            "Or say 'fix that' and we'll redo it."),
                    "card": {"type": "setup_step", "step": step,
                             "awaiting_confirm": True,
                             "actions": ACTIONS}}
        self._save_flow(user_id, flow)
        return self._step_result(
            user_id, fresh, now_step,
            f"I checked, and {step['title']} doesn't look done yet - "
            "detection doesn't see it configured. Nothing is marked "
            "done on a claim alone. " +
            ("If you entered a secret, make sure you saved it in the "
             "real setting box; I only check presence. "
             if step["secret"] else "") +
            "Try again, say 'fix that', or skip for now.")
