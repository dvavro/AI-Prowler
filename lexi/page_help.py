"""\"What do I do next?\" on the page that's open (2026-12-23, David: "Is it possible that Lexi can review the director and explain what
the next steps are required on the opened page? ... if the user is confused on what the next steps are he can just ask Lexi").

In the Estimator the answer is the Director's own next step plus what is still open on that page (estimator/director/page_guide.py), read
from the project itself: no AI, no key, no credits. The other apps have no Director; there Lexi says what's waiting in that app.
session.py asks here before anything that could go to the AI.
"""
from __future__ import annotations

import logging
import re

log = logging.getLogger("lexi.page_help")

_HERE = (r"(?:\s+(?:next|now|here|first|then|please|exactly|again|from here|with (?:this|it)|"
         r"(?:on|in|for|with|of|about) (?:this|the|my)(?: (?:open|opened|current|whole))? (?:page|screen|window|project|estimate|quote|sheet)))*")
_LEAD = r"(?:(?:hey|hi|ok|okay|so|and|please|lexi|well|um|uh)\s+)*(?:(?:can|could|will|would) you (?:please )?)?(?:(?:tell|show|explain to) me\s+)?"
_NEXT = [re.compile("^" + _LEAD + p + _HERE + "$") for p in (
    r"what (?:do|should|must|can|am) i (?:(?:need|have|supposed|got) to )?(?:do|be doing)(?: next| now| here)",
    r"what (?:do|should|must|am) i (?:(?:need|have|supposed) to )?do (?:on|with|in|for) (?:this|the) (?:page|screen|project|estimate|quote|sheet)",
    r"what (?:i|you) (?:need|have|should|am supposed|want me)(?: to)? do(?: next| now| here)",
    r"(?:what|whats|what is|what are)(?: (?:the|my|our))?(?: required| remaining)? next(?: (?:steps?|things?|one))?(?: to do| i need to do| required| needed| are| is)?",
    r"what (?:the|my) next steps?(?: are| is)(?: required)?",
    r"(?:explain|review|show|give me|go over|walk me through|read)(?: (?:the|my))? (?:next steps?|steps?|director)(?: and (?:tell me|explain) (?:what )?(?:the |my )?next steps?)?",
    r"(?:the )?next steps?", r"what now", r"now what", r"what comes next", r"where do i (?:go|start)(?: from here| next| now)?",
    r"(?:what|whats|what is)(?: still)? (?:left|missing|not done|unfinished)(?: to do)?", r"what does the director (?:say|want)(?: me to do)?",
    r"(?:is there )?anything (?:else|left)(?: i need)?(?: to do)?",
    r"(?:i am|im|i m) (?:confused|lost|stuck|not sure what to do)(?: (?:what|where|about what) .{0,60})?",
    r"i (?:dont|do not) (?:know|understand) what (?:to do|i (?:should|need to|have to) do|(?:the )?next steps? (?:is|are))",
    r"(?:explain|help me with|walk me through|guide me through|help me on) (?:this|the)(?: open| opened| current)? (?:page|screen)",
    r"(?:guide me|walk me through this|help me finish this)", r"what is this (?:page|screen)(?: for| about)?", r"how does this (?:page|screen) work",
    r"what (?:is|does) this (?:page|screen) (?:for|do)", r"how do i (?:use|finish|complete) this (?:page|screen|project|estimate)",
)]
_KIND = {"jobs": "jobs", "crm": "crm", "desk": "desk", "hr": "hr"}
_SAY_WHERE = {"Measure": "on the Measure page", "Estimate": "on the Estimate page", "Quotes": "on the quote's page"}


def parse_next_request(text: str) -> bool:
    low = re.sub(r"[’'`]", "", (text or "").lower())
    low = re.sub(r"\s+", " ", re.sub(r"[^a-z ]", " ", low)).strip()
    return bool(low) and len(low) < 140 and any(p.match(low) for p in _NEXT)


def plain(text) -> str:
    """For speaking: without the button icons and arrows."""
    t = re.sub(r"\s*→\s*", ", then ", str(text or ""))
    t = re.sub(r"[^\w\s.,;:!?'\"()/&%$#+–—°-]", "", t)
    return re.sub(r"\s+([.,;:!?])", r"\1", re.sub(r"\s+", " ", t)).strip()


def _estimator_ctx(identity):
    """Who is asking, as the Estimator knows them, or None when they have no access to it."""
    from estimator.context import PERSONAL_COMPANY_ID, RequestContext, personal_context
    from lexi import server_limits
    if not server_limits.on_server(identity):
        return personal_context()
    from estimator.api.prowler_link import estimator_role
    role = estimator_role(identity.get("account") or {"role": server_limits.role_of(identity)})
    if not role or not identity.get("id"):
        return None
    return RequestContext(company_id=str(identity.get("company_id") or PERSONAL_COMPANY_ID), user_id=str(identity["id"]), role=role, mode="server")


def _guide(identity, route: str) -> dict | None:
    from estimator.database.connection import open_database
    from estimator.director import page_guide
    ctx = _estimator_ctx(identity)
    if ctx is None:
        return None
    conn = open_database()
    try:
        return page_guide.guide(conn, ctx, route)
    finally:
        conn.close()


def _sentence(t) -> str:
    t = str(t or "").strip()
    return t if not t or t[-1] in ".!?" else t + "."


def _where(step) -> str:
    w = step.get("where") or ""
    return _SAY_WHERE.get(w, f"on {w}" if w else "on another page")


def _step_text(s) -> str:
    return " ".join(x for x in (_sentence(s["text"]), _sentence(s.get("how"))) if x)


def _card(g: dict, headline: str, steps=(), projects=()) -> dict:
    return {"type": "next_steps", "headline": headline, "page": g["label"], "project": (g.get("project") or {}).get("title") or "", "notes": g.get("notes") or [],
            "steps": [{"text": s["text"], "how": s.get("how") or "", "why": s.get("why") or "", "here": bool(s.get("here")), "where": s.get("where") or "",
                       "route": "/estimator/" + s["link"] if str(s.get("link") or "").startswith("#/") else "", "target": s.get("target") or "",
                       "choices": s.get("choices") or []} for s in list(steps)[:8]],
            "projects": [{"title": p["title"], "route": "/estimator/" + p["link"]} for p in projects]}


def words(g: dict) -> dict:
    """{text, spoken, card} for what page_guide found."""
    at = f"You're on {g['label']}"
    if g.get("project"):
        at += f" for {g['project']['title']}"
    if g["state"] == "not_allowed":
        return {"text": f"{at}. Your role doesn't include this page, so there's nothing for you to do here."}
    if g["state"] == "look_only":
        return {"text": f"{at}. {g['about']} You can look at it, but the changes are made by the office, so there's nothing you need to do here."}
    if g["state"] == "finished":
        more = " ".join(_sentence(n) for n in g["notes"]) or "The Director has no steps left on this project."
        return {"text": f"{at}. {more}"}
    if g["state"] == "no_project":
        ps = g.get("projects") or []
        text = f"{at}. {g['about']}"
        if ps:
            text += f" Projects still being worked on: {', '.join(p['title'] for p in ps)}. Open one and ask me again, and I'll tell you its next step."
        return {"text": text, "card": _card(g, "Pick a project", projects=ps) if ps else None}
    steps, here = g["steps"], g["here"]
    first = here[0] if here else steps[0]
    must = [s for s in steps if s["key"] != "customer"]
    if here:
        n = len(here)
        earlier = next((s for s in steps[:steps.index(first)] if s.get("comes_first")), None)      # done on another page, but before this
        lead = f"First, {_where(earlier)}: {_step_text(earlier)}" if earlier else ""
        text = [f"{at}. {lead}\nThen, here:" if lead else f"{at}. " + ("There's one thing to do on this page." if n == 1 else f"There are {n} things to do on this page.")]
        text += [("" if n == 1 else f"{i}. ") + _step_text(s) for i, s in enumerate(here, 1)]
        spoken = f"{at}. {lead} Then here: {_sentence(first['text'])}" if lead else f"{at}. " + ("Next: " if n == 1 else f"There are {n} things to do here. First: ") + _step_text(first)
        after = next((s for s in must[must.index(first) + 1:] if not s["here"]), None) if first in must and not lead else None
        if after:
            text.append(f"After that, {_where(after)}: {_sentence(after['text'])}")
            if n == 1:
                spoken += f" After that, you go {_where(after).replace('on ', 'to ', 1)}."
        if n > 1 and not lead:
            spoken += " The rest are on the list."
    else:
        text = [f"{at}. There's nothing you still have to do on this page.", f"The next step is {_where(first)}: {_step_text(first)}"]
        spoken = " ".join(text)
    if first.get("choices"):
        text.append("You can choose: " + "; ".join(first["choices"]) + ".")
    if first.get("why"):
        text.append("Why: " + _sentence(first["why"]))
    text += [_sentence(n) for n in g.get("notes") or []]
    return {"text": "\n".join(text), "spoken": plain(spoken), "card": _card(g, "Next on this page" if here else "Your next step", steps)}


def answer(session, guide=None) -> dict:
    """What to say about the open page: {text, spoken?, card?} or {summary: kind} for an app with no Director."""
    loc = session.location or {}
    app = loc.get("app") or ""
    if app != "estimator":
        return {"summary": _KIND.get(app, "pending")}
    try:
        g = (guide or _guide)(session.identity, loc.get("route") or "")
    except Exception as e:  # noqa: BLE001 - say so plainly; the Director's own panel still works
        log.warning("Lexi: couldn't read the open page's next steps -- %s", e)
        return {"text": "I couldn't read this project's steps just now. The Director panel on Project home shows the next step too."}
    if g is None:
        return {"text": "The Estimator isn't part of your role on this server. Ask the owner if you need it."}
    return words(g)
