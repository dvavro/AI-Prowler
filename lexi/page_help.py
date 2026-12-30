"""\"What do I do next?\" on the page that's open (2026-12-23, David: "Is it possible that Lexi can review the director and explain what
the next steps are required on the opened page? ... if the user is confused on what the next steps are he can just ask Lexi").

In the Estimator the answer is the Director's own next step plus what is still open on that page (estimator/director/page_guide.py), read
from the project itself: no AI, no key, no credits. The other apps and the AI-Prowler window have no Director: there Lexi says what is
waiting on that page and what to do on it (app_pages.py, 2026-12-25). An app that hasn't said which page is open gets what's waiting.
session.py asks here before anything that could go to the AI.
"""
from __future__ import annotations

import logging
import re

from . import app_pages, server_limits

log = logging.getLogger("lexi.page_help")

_HERE = (r"(?:\s+(?:next|now|here|first|then|please|exactly|again|from here|with (?:this|it)|"
         r"(?:on|in|for|with|of|about) (?:this|the|my)(?: (?:open|opened|current|whole))? (?:page|screen|window|tab|app|project|estimate|quote|sheet)))*")
_LEAD = r"(?:(?:hey|hi|ok|okay|so|and|please|lexi|well|um|uh)\s+)*(?:(?:can|could|will|would) you (?:please )?)?(?:(?:tell|show|explain to) me\s+)?"
_NEXT = [re.compile("^" + _LEAD + p + _HERE + "$") for p in (
    r"what (?:do|should|must|can|am) i (?:(?:need|have|supposed|got) to )?(?:do|be doing)(?: next| now| here)",
    r"what (?:do|should|must|am) i (?:(?:need|have|supposed) to )?do (?:on|with|in|for) (?:this|the) (?:page|screen|tab|app|project|estimate|quote|sheet)",
    r"what (?:i|you) (?:need|have|should|am supposed|want me)(?: to)? do(?: next| now| here)",
    r"(?:what|whats|what is|what are)(?: (?:the|my|our))?(?: required| remaining)? next(?: (?:steps?|things?|one))?(?: to do| i need to do| required| needed| are| is)?",
    r"what (?:the|my) next steps?(?: are| is)(?: required)?",
    r"what to do(?: next| now| here)?",
    r"(?:explain|review|show|give me|go over|walk me through|read)(?: (?:the|my))? (?:next steps?|steps?|director)(?: and (?:tell me|explain) (?:what )?(?:the |my )?next steps?)?",
    r"(?:the )?next steps?", r"what now", r"now what", r"what comes next", r"where do i (?:go|start)(?: from here| next| now)?",
    r"(?:what|whats|what is)(?: still)? (?:left|missing|not done|unfinished)(?: to do)?", r"what does the director (?:say|want)(?: me to do)?",
    r"(?:is there )?anything (?:else|left)(?: i need)?(?: to do)?",
    r"(?:i am|im|i m) (?:confused|lost|stuck|not sure what to do)(?: (?:what|where|about what) .{0,60})?",
    r"i (?:dont|do not) (?:know|understand) what (?:to do|i (?:should|need to|have to) do|(?:the )?next steps? (?:is|are))",
    r"(?:explain|help me with|walk me through|guide me through|help me on) (?:this|the)(?: open| opened| current)? (?:page|screen|tab)",
    r"(?:guide me|walk me through this|help me finish this)", r"what is this (?:page|screen|tab)(?: for| about)?", r"how does this (?:page|screen|tab) work",
    r"what (?:is|does) this (?:page|screen|tab) (?:for|do)", r"how do i (?:use|finish|complete) this (?:page|screen|tab|project|estimate)",
)]
_KIND = {"jobs": "jobs", "crm": "crm", "desk": "desk", "hr": "hr", "hr_admin": "hr"}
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


def _waiting(session, app: str, p: dict) -> list:
    """What is waiting on this page right now, from the apps' own data. Nothing when it can't be read: the steps still help."""
    out = []
    if p["live"]:
        server = server_limits.on_server(session.identity)
        for kind in app_pages.SUMMARY.get(app, ()):
            if kind == "money" and not app_pages.allowed(server_limits.role_of(session.identity), "staff", server):
                continue
            if kind == "estimator" and not any(k.startswith("estimate_") for k in p["live"]):
                continue
            try:
                card = session.summary_engine.build(kind=kind, role=server_limits.role_of(session.identity), user_id=session.user_id,
                                                    **({"identity": session.identity} if server else {}))
            except Exception as e:  # noqa: BLE001
                log.warning("Lexi: couldn't read what's waiting in %s -- %s", kind, e)
                continue
            out += [i for i in card["items"] if i.get("kind") in p["live"]]
    order = {k: n for n, k in enumerate(p["live"])}
    seen, items = set(), []
    for i in sorted(out, key=lambda i: (order[i["kind"]], -(i.get("priority") or 0))):
        if (i["kind"], i["title"]) not in seen:
            seen.add((i["kind"], i["title"]))
            items.append(i)
    return items


def _setup_waiting(session, tab: str) -> list:
    """The AI-Prowler window: set-up steps still open that belong on this tab. The first tab leads to the next one, wherever it is."""
    if not server_limits.can_setup(session.identity):
        return []
    try:
        st = session.setup_engine.status(session.user_id)
    except Exception as e:  # noqa: BLE001
        log.warning("Lexi: couldn't read the set-up steps -- %s", e)
        return []
    left = [m for m in st.get("modules") or [] if m["state"] not in ("done", "skipped")]
    mine = left[:1] if tab in ("home", "server") else [m for m in left if app_pages.tab_key(m["tab"]) == tab]
    return [{"title": f"Set up: {m['title']}", "reason": "", "tab": m["tab"],
             "module": m["id"]} for m in mine]


def page_guide(session, app: str, key: str) -> dict | None:
    """{label, about, waiting, steps} for a page of an app, for this person; None when the app or page isn't known."""
    p = app_pages.page(app, key)
    if p is None:
        return None
    key = str(key).strip().lower()
    server, role = server_limits.on_server(session.identity), server_limits.role_of(session.identity)
    mine = app_pages.allowed(role, p["who"], server)
    return {"app": app, "key": key, "label": p["label"], "about": p["about"], "mine": mine,
            "waiting": ((_setup_waiting(session, key) if app == "desktop_gui" else _waiting(session, app, p)) if mine else []),
            "steps": app_pages.steps(app, key, role, server) if mine else []}


def page_words(g: dict) -> dict:
    """{text, spoken, card} for a page_guide."""
    at = f"You're on {g['label']}. {g['about']}"
    if not g["mine"]:
        return {"text": f"{at} This page is for the office, so there's nothing for you to do here."}
    wait, steps = g["waiting"], g["steps"]
    text, spoken = [at], [at]
    if wait:
        n = len(wait)
        text.append(f"Waiting for you here{f' ({n})' if n > 1 else ''}:")
        text += [f"• {_sentence(w['title'])}" for w in wait[:5]] + ([f"• And {n - 5} more."] if n > 5 else [])
        spoken.append(("One thing is waiting: " if n == 1 else f"{n} things are waiting. First: ") + _sentence(wait[0]["title"]))
    if steps:
        one = len(steps) == 1
        text.append("What to do here:")
        text += [("" if one else f"{i}. ") + _step_text(s) for i, s in enumerate(steps, 1)]
        spoken.append(("" if wait or one else "First: ") + ("" if wait else _step_text(steps[0])))
        if not one or wait:
            spoken.append("The steps are on the list.")
    card = {"type": "next_steps", "headline": "What to do here", "page": g["label"], "project": "", "projects": [],
            "notes": [w["title"] for w in wait[5:8]],
            "steps": [{"text": _sentence(w["title"]), "how": w.get("reason") or "", "why": "", "here": False, "where": "it",
                       "route": w.get("route") or "", "target": "", "choices": [],
                       **({"desk": {"tab": app_pages.tab_key(w["tab"]), "show": "@" + w["module"]}} if w.get("module") else {})} for w in wait[:5]]
            + [{"text": s["text"], "how": s["how"], "why": "", "here": True, "where": "", "route": "", "target": s["show"], "choices": [],
                **({"desk": {"tab": g["key"], "show": s["show"]}} if g["app"] == "desktop_gui" and s["show"] else {})}
               for s in steps]}
    return {"text": "\n".join(text), "spoken": plain(" ".join(x for x in spoken if x)), "card": card}


def answer(session, guide=None) -> dict:
    """What to say about the open page: {text, spoken?, card?} or {summary: kind} when the app hasn't said which page is open."""
    loc = session.location or {}
    app = loc.get("app") or ""
    if app != "estimator":
        blocked = server_limits.app_block(session.identity, app) if server_limits.on_server(session.identity) else ""
        if blocked:
            return {"text": blocked}
        g = page_guide(session, app, loc.get("screen") or "")
        return page_words(g) if g else {"summary": _KIND.get(app, "pending")}
    try:
        g = (guide or _guide)(session.identity, loc.get("route") or "")
    except Exception as e:  # noqa: BLE001 - say so plainly; the Director's own panel still works
        log.warning("Lexi: couldn't read the open page's next steps -- %s", e)
        return {"text": "I couldn't read this project's steps just now. The Director panel on Project home shows the next step too."}
    if g is None:
        return {"text": "The Estimator isn't part of your role on this server. Ask the owner if you need it."}
    return words(g)
