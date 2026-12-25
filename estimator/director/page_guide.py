"""What to do next on the page that's open (2026-12-23, David: "Is it possible that Lexi can review the director and explain what the next
steps are required on the opened page? This way if the user is confused on what the next steps are he can just ask Lexi").

guide(conn, ctx, route) takes the page's address ("/estimator/#/projects/22/plans") and answers from the project itself: what the
Director says is next (engine.adopt - the same words as its panel), what is still open on this very page, and how to do each, naming the
buttons. No AI, nothing guessed, and nothing on the project changes. It answers for the person asking: what their role can't open or do
isn't offered. Lexi reads it out (lexi/page_help.py).
"""
from __future__ import annotations

import re

from estimator.api import nav
from estimator.context import RequestContext
from estimator.errors import EstimatorError

# address -> (page, whose number it carries, the screen a role must be able to open)
_PAGES = (
    (r"projects/(\d+)/plans", "project_plans", "estimate", "plans"), (r"projects/(\d+)/symbols", "project_symbols", "estimate", "reviews"),
    (r"projects/(\d+)/quotes", "project_quotes", "estimate", "bids"), (r"projects/(\d+)", "project", "estimate", "projects"),
    (r"quick/(\d+)", "quick", "estimate", "quick"), (r"plan-estimate/(\d+)", "plan_estimate", "estimate", "takeoffs"),
    (r"takeoffs/(\d+)", "takeoff", "estimate", "takeoffs"), (r"quantities/(\d+)", "quantities", "estimate", "takeoffs"),
    (r"estimates/(\d+)", "estimate", "estimate", "estimates"), (r"plan-sets/(\d+)", "plan_set", "plan_set", "plans"),
    (r"sheets/(\d+)", "sheet", "sheet", "plans"), (r"reviews/(\d+)", "symbol_review", "plan_set", "reviews"),
    (r"bids/(\d+)", "bid", "bid", "bids"), (r"jobs/(\d+)", "job", "job", "jobs"), (r"revisions/(\d+)", "revision", "revision", "reports"),
)
# What each page is for, in one line.
ABOUT = {
    "project": ("Project home", "It shows where the project stands: the Director's next step, the plans, the trades and the price."),
    "project_plans": ("Plans & drawings", "Every sheet of the plans is here, by trade. Click one to look at it, or its name to change the name."),
    "plan_set": ("a plan set", "It lists this file's sheets and their scales."),
    "sheet": ("a sheet", "Here you look at one sheet and set the scale of the drawings on it."),
    "plan_estimate": ("Trade by trade", "Each trade has a card: pick its sheets, measure, approve, then price."),
    "takeoff": ("Measure", "Here you measure and count on the plans, and approve what was measured. Only approved measurements are priced."),
    "quantities": ("Plan quantities", "It shows what the plans say for each trade. There is nothing you must do here."),
    "project_symbols": ("Plan symbol check", "Here you approve the symbols the plan reader found. Only approved ones are counted."),
    "symbol_review": ("Plan symbol check", "Here you approve the symbols the plan reader found. Only approved ones are counted."),
    "estimate": ("Estimate", "It shows every trade's priced lines, the total and the checks."),
    "project_quotes": ("Quotes", "The quotes made from this project are here."), "bid": ("a quote", "This is the quote as the customer sees it."),
    "quick": ("Quick estimate", "Answer the trade's questions, then press Price it."),
    "job": ("the Director's job page", "It shows every step of this project, done and still to do."),
    "revision": ("a plan revision", "It shows what changed between two versions of the plans."), "reports": ("Reports", "Exports and comparisons. Nothing here is required."),
    "dashboard": ("the Dashboard", "It shows your projects and what needs attention."), "projects": ("All projects", "Open a project to work on it, or start a new one."),
    "jobs": ("the Jobs board", "Every project's next step is here, one card each."), "start": ("Start a quote or estimate", "Say what the job is, and the Director sets it up."),
    "takeoffs": ("Measure", "Pick a project to measure its plans."), "plans": ("Plans", "Pick a project to see its plans."), "estimates": ("Estimates", "Pick an estimate to open it."),
    "reviews": ("Plan symbol check", "Pick a plan set whose symbols need checking."), "bids": ("Quotes", "Open a quote to send it, or to mark the customer's answer."),
    "bid_packages": ("Public bids", "Bid packages for public work: documents, requirements and the checklist."),
    "price_book": ("the Price Book", "Your prices. Change the ones marked sample to your own before you quote with them."),
    "assemblies": ("Assemblies", "Your own sets of lines, to add to an estimate in one go."), "symbol_library": ("the Symbol Library", "The symbols AI-Prowler knows on plans."),
    "agents": ("Agents", "What the AI may do for each trade."), "ai_log": ("the AI Log", "Every AI call: what was sent and what came back."),
    "settings": ("Settings", "Your Estimator's settings."), "help": ("Help", "How-to guides for every screen."),
}
# How to do each of the Director's steps, naming the buttons; and the button Lexi can point at when it's on the open page.
HOW = {
    "trades": ("Under the Director, tick each trade you're quoting, then save the trades.", "director-trades-save"),
    "plans": ("Choose the files under Plans and documents, then press 📖 Upload and read. You can pick many files at once.", "plan-upload"),
    "names": ("Press 🏷 Name the sheets. Check the list, then press Rename. It reads each title block and uses no AI credits.", "names-start"),
    "same_no": ("Click the name of the wrong one, type the right number, and press Enter.", "same-number"),
    "scale": ("Press 📏 Read the scales. Look at any with a warning, then press Approve on its line, or approve all the ticked ones together. "
              "For one that can't be read, open the sheet and type its scale.", "scales-start"),
    "sheet_scale": ("In the table under the sheet, type the scale as it's printed and press Set. A profile has a second box for the up and down scale.", "viewports"),
    "symbols": ("Tick the ones that are right and approve them, and reject the wrong ones.", "symrev-actions"),
    "audit": ("Open 🧹 Audit & clean up, look at what it found, and apply the fixes.", "director-audit"),
    "customer": ("Under the Director, type the customer's name and email, then press Save the customer.", "director-customer"),
}
MEASURE_BY_HAND = ("Pick the 📏 Length tool, click along the pipe or line, and double-click to finish. Choose the trade and what it is, such as the pipe size, "
                   "then save it. Do the same for each one.")
# The Director's steps that are done on each page.
HERE = {"project_plans": ("names", "same_no", "scale", "read", "reading", "failed"), "plan_set": ("read", "reading", "names", "scale"), "sheet": ("sheet_scale",),
        "takeoff": ("measure", "audit"), "plan_estimate": ("measure", "price", "price_*"), "project_symbols": ("symbols",), "symbol_review": ("symbols",),
        "estimate": ("price", "ready", "approve", "tax"), "quick": ("price_*", "price"), "project_quotes": ("quote",), "bid": ("quote",)}
WHERE = {"project_plans": "Plans & drawings", "takeoffs": "Measure", "plan-estimate": "Trade by trade", "estimates": "Estimate", "reviews": "Plan symbol check",
         "quick": "Quick estimate", "plan-sets": "the plan set's page", "bids": "Quotes", "projects": "Project home"}


def page_of(route: str) -> tuple[str, str | None, int | None, str]:
    """(page, what its number is of, the number, the screen) of an address such as /estimator/#/takeoffs/22?audit=1."""
    path = str(route or "").partition("#")[2].partition("?")[0].strip("/")
    for pat, page, kind, screen in _PAGES:
        m = re.fullmatch(pat, path)
        if m:
            return page, kind, int(m.group(1)), screen
    first = path.split("/")[0] or "dashboard"
    first = "ai_log" if path.startswith("agents/ai-log") else "reviews" if first == "m" else first
    return (first if first in ABOUT else "dashboard"), None, None, first


def _people(text) -> str:
    """The Director's words without what is only for an AI: "(approve=true)", "(est_director_next(...))"."""
    t = str(text or "")
    for _ in range(3):
        t = re.sub(r"\s*\([^()]*(?:=|\best_|\bbid_)[^()]*\)", "", t)
    t = re.sub(r"\b(\d+)((?: \w+){1,3})\(s\)", lambda m: m.group(1) + m.group(2) + ("" if m.group(1) == "1" else "s"), t)
    return re.sub(r"\s+", " ", t).strip()


def _where(link: str | None) -> str:
    path = str(link or "").lstrip("#/").partition("?")[0]
    if re.fullmatch(r"projects/\d+/plans", path):
        return WHERE["project_plans"]
    if re.fullmatch(r"projects/\d+/symbols", path):
        return WHERE["reviews"]
    return WHERE.get(path.split("/")[0], "")


def _plan_steps(conn, ctx, eid: int) -> list[dict]:
    """What the drawings themselves still need: names, numbers used twice."""
    from estimator.api import workspace_api
    from estimator.drawing_model import store
    if ctx.role not in store.EDIT_ROLES:
        return []
    now = [s for s in workspace_api.drawings(conn, ctx, eid)["sheets"] if not s["replaced"]]
    unnamed = [s for s in now if not (s["sheet_no"] and s["title"])]
    by: dict = {}
    for s in now:
        if s["sheet_no"]:
            by.setdefault(re.sub(r"\s+", "", s["sheet_no"]).upper(), []).append(s)
    twice = [v[0]["sheet_no"] for v in by.values() if len(v) > 1]
    at, out = f"#/projects/{eid}/plans", []
    if unnamed:
        out.append({"key": "names", "text": f"Name {_n(len(unnamed), 'sheet')} that {'has' if len(unnamed) == 1 else 'have'} no title or number yet", "link": at,
                    "why": "named sheets are easy to find, and AI-Prowler uses the titles to read the drawings on them"})
    if twice:
        out.append({"key": "same_no", "text": f"Fix the sheet number that's on more than one sheet: {', '.join(twice[:4])}", "link": at,
                    "why": "two sheets of one set usually don't share a number"})
    return out


def _n(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def how_to(key: str, text: str, trades: list[str]) -> tuple[str, str]:
    """(how a step is done, naming the button; that button's id). One place for the Director's panel and for Lexi (2026-12-23, David: "Both
    should agree"): the Director's own steps carry these, and Lexi reads them from there."""
    from estimator.api.autorun_api import STRATEGIES
    if key != "measure":
        return HOW.get(key, ("", ""))
    if str(text).startswith("Approve"):
        return "Look at each one in the list, then press Approve, or Approve all.", "bp-bulk"
    if trades and not any(t in STRATEGIES for t in trades):
        return MEASURE_BY_HAND, "bp-tools"
    return "Press 🤖 AI Auto Measure/Count. When it's done, look at what it found and approve it.", "bp-auto-run"


def _steps(conn, ctx, eid: int, trades: list[str], ns: dict) -> list[dict]:
    """Every step still open, in the Director's order, each with how to do it."""
    out = []
    for t in ns.get("todo") or []:
        if t.get("done") or t["key"].startswith("change_"):
            continue
        out.append({**{k: t.get(k) for k in ("key", "why", "link")}, "how": t.get("how") or "", "target": t.get("target") or "", "text": _people(t["text"])})
        if t.get("choices"):
            out[-1]["choices"] = [c["label"] for c in t["choices"]]
    # The sheets' names aren't a step of the Director's: said after its own next step, so both always start with the same one.
    more = _plan_steps(conn, ctx, eid) if conn.execute("SELECT 1 FROM plan_sets WHERE company_id = ? AND estimate_id = ? LIMIT 1", (ctx.company_id, eid)).fetchone() else []
    for s in more:
        s["how"], s["target"] = how_to(s["key"], s["text"], trades)
    before = [i for i, s in enumerate(out) if s["key"] in ("trades", "plans", "design_busy", "design_review", "read", "reading", "failed", "scale")]
    at = before[-1] + 1 if before else min(1, len(out))
    return out[:at] + more + out[at:]


def _later(ns: dict, ctx, eid: int, bid) -> dict | None:
    """Past building the estimate: approving, sending, the customer's answer."""
    stage = str(ns.get("stage") or "")
    if not ns.get("say") or stage == "build":
        return None
    roles = ns.get("approver_roles") or ns.get("reviewer_roles") or []
    mine = not roles or ctx.role in roles
    text = ns.get("show_waiting") if ns.get("show_waiting") and not mine else ns.get("show") or _people(ns.get("say"))
    link = f"#/bids/{bid['id']}" if bid and nav.can_open(ctx.role, "bids") else f"#/projects/{eid}"
    return {"key": "quote" if bid else "approve", "text": _people(text).rstrip("."), "why": ns.get("why") or "", "link": link, "how": "", "target": "director-panel"}


def _changed(conn, ctx, eid: int) -> list[dict]:
    """After approval, what the Director's panel leads with: the plans were measured again, or the tax review is older than the prices."""
    from estimator.api.router import _plans_changed, _tax_review_outdated
    out, pc = [], _plans_changed(conn, ctx, eid)
    if pc and pc["waiting"]:
        out.append({"key": "measure", "text": f"The plans were measured again: approve the {_n(pc['waiting'], 'new measurement')}", "link": f"#/takeoffs/{eid}",
                    "why": "the approved price doesn't include them yet", "how": "Look at each one in the list, then press Approve, or Approve all.", "target": "bp-bulk"})
    elif pc:
        out.append({"key": "price", "text": f"The approved measurements changed for {', '.join(pc['trades'])}: update the prices", "link": f"#/projects/{eid}",
                    "why": "the approved price doesn't match the plans any more", "how": "Under the Director, press 🔄 Update from the plans.", "target": "director-plans-update"})
    if _tax_review_outdated(conn, ctx, eid):
        out.append({"key": "tax", "text": "Run the tax collection review again", "link": f"#/estimates/{eid}", "why": "prices changed since the last one",
                    "how": "Open the estimate and press the tax review button.", "target": "director-tax-open"})
    return out


def guide(conn, ctx: RequestContext, route: str) -> dict:
    page, kind, ident, screen = page_of(route)
    label, about = ABOUT[page]
    out = {"page": page, "label": label, "about": about, "project": None, "here": [], "steps": [], "notes": [], "state": "no_project"}
    eid = None
    if kind:
        if not nav.can_open(ctx.role, screen):
            return {**out, "state": "not_allowed"}
        from estimator.api import workspace_api
        eid = workspace_api.project_of(conn, ctx, kind, ident)
    if eid is None:
        out["projects"] = _open_projects(conn, ctx)
        return out
    from estimator.bids import service as bids
    from estimator.director import engine
    from estimator.estimating import service
    try:
        est = service.get_estimate(conn, ctx, eid)
    except EstimatorError:
        return out
    out["project"] = {"id": eid, "title": est["title"] or f"project {eid}", "status": est["status"]}
    if ctx.role not in service.EDIT_ROLES:
        return {**out, "state": "look_only"}
    got = engine.adopt(conn, ctx, eid)
    if got is None or got["job"]["state"] in ("done", "cancelled"):
        ns = (got or {}).get("next_step") or {}
        return {**out, "state": "finished", "notes": [_people(ns["say"])] if ns.get("newer_estimate_id") else []}
    ns = got.get("next_step") or {}
    trades = list(ns.get("trades_wanted") or ns.get("trades_priced") or [])
    bid = bids.latest_for_estimate(conn, ctx, eid)
    later = _later(ns, ctx, eid, bid)
    steps = _changed(conn, ctx, eid) + [later] if later else _steps(conn, ctx, eid, trades, ns)
    if not later:
        must = [s for s in steps if s["key"] != "customer"]
        if not must:
            steps = [{"key": "ready", "text": "Look the estimate over. When it's complete, press ✓ The estimate is ready", "link": f"#/estimates/{eid}",
                      "why": "the checks, the approval and the quote start only when you say it's complete", "target": "director-ready",
                      "how": "The button is under the Director, on this page and on Project home."}] + steps
    if page == "sheet":                                      # this very sheet, not the count of all
        row = conn.execute("SELECT units FROM sheets WHERE id = ?", (ident,)).fetchone()
        vps = conn.execute("SELECT scale_ratio, is_nts FROM viewports WHERE sheet_id = ?", (ident,)).fetchall()
        if row and row[0] == "paper_in" and (not vps or any(not v[0] and not v[1] for v in vps)):
            how, target = HOW["sheet_scale"]
            steps.insert(0, {"key": "sheet_scale", "text": "Set this sheet's scale", "why": "nothing on it can be measured in feet without one",
                             "link": f"#/sheets/{ident}", "how": how, "target": target})
    keys = HERE.get(page)
    for s in steps:
        s["here"] = keys is None and page == "project" or any(s["key"] == k or (k.endswith("*") and s["key"].startswith(k[:-1])) for k in keys or ())
        s["where"] = "" if s["here"] else _where(s.get("link"))
        s["comes_first"] = not s["here"] and s["key"] in ("trades", "plans", "read", "reading", "failed", "scale", "symbols")
    out.update(state="working", steps=steps, here=[s for s in steps if s["here"]], notes=[_people(n) for n in (ns.get("notices") or [])[:3]] if later else [])
    return out


def _open_projects(conn, ctx) -> list[dict]:
    """A few projects still being worked on, the last touched first."""
    if not nav.can_open(ctx.role, "projects"):
        return []
    rows = conn.execute("SELECT j.estimate_id, e.title, MAX(j.updated_at) AS at FROM director_jobs j JOIN estimates e ON e.id = j.estimate_id"
                        " WHERE j.company_id = ? AND j.state NOT IN ('done', 'cancelled') AND e.status NOT IN ('archived', 'lost', 'expired')"
                        " GROUP BY j.estimate_id ORDER BY at DESC LIMIT 3", (ctx.company_id,)).fetchall()
    return [{"id": r[0], "title": r[1] or f"project {r[0]}", "link": f"#/projects/{r[0]}"} for r in rows]
