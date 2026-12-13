"""
crm_pwa_leadsources.py - the Lead sources tab of the CRM app (2026-12-10, David; spec 9.14).

One card per place leads can come from (crm_lead_catalog): what it is, who it suits, how it charges, how its leads
reach the CRM (and the steps), your numbers (from crm_lead_intake.sources_report), its leads, a trial you start on
purpose (budget, end date, goal) with a Today reminder when it ends, the month's spend, and its sign-in (encrypted
with crm_secrets, like bid sites). A coverage plan card on top: sources in use and on trial, this month's leads and
cost, the best / worst cost per booked job, trials ending soon, gaps, and a suggested order to try them in.

Also the owner's settings for the company's Request-a-bid page (crm_request).

Nothing here buys leads, signs up or signs in to a site for the owner. crm_pwa_api.crm_app adds these ACTIONS;
MANAGER_ACTIONS are owner / manager only.
"""
from __future__ import annotations

import datetime
import re

import crm_lead_catalog as cat
import crm_lead_intake as li
from crm_db import CRMError, reading, transaction
from crm_schema import utcnow_iso

STATUSES = ("not_tried", "trying", "using", "paused", "stopped")
STATUS_WORDS = {"not_tried": "Not tried", "trying": "Trying", "using": "Using", "paused": "Paused",
                "stopped": "Stopped"}
CONNECTIONS = tuple(cat.CONNECTION_WORDS)
HIDDEN = {"other", "repeat"}                     # not sources you "try"
WEBHOOK_FOR = {"thumbtack": "thumbtack", "angi": "angi"}   # source key -> crm_webhooks provider
PAID_GROUPS = ("per_lead", "ads")


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _today() -> datetime.date:
    return datetime.date.today()


def _numbers(db: str) -> tuple[dict, dict]:
    """(last 90 days, this month) per source key from the 9.10 report."""
    t = _today()
    q = {r["source_key"]: r for r in li.sources_report(db)["sources"]}
    m = {r["source_key"]: r for r in li.sources_report(db, start=t.replace(day=1).isoformat(),
                                                          end=t.isoformat())["sources"]}
    return q, m


def _status(src: dict, n90: dict | None) -> str:
    st = _s(src.get("status"))
    if st in STATUSES:
        return st
    return "using" if n90 and n90.get("leads") else "not_tried"


def _short(n: dict | None) -> dict:
    n = n or {}
    return {k: n.get(k) for k in ("leads", "replied_in_time", "median_reply_minutes", "booked_jobs", "revenue",
                                  "spend", "cost_per_booked_job", "return")}


def _card(src: dict, n90: dict | None, nm: dict | None) -> dict:
    c = cat.entry(src["source_key"]) or {}
    st = _status(src, n90)
    out = {"key": src["source_key"], "name": src["name"], "group": c.get("group") or "own",
           "status": st, "status_words": STATUS_WORDS[st], "status_reason": src.get("status_reason") or "",
           "trial_end": src.get("trial_end") or "", "trial_budget": src.get("trial_budget"),
           "trial_goal": src.get("trial_goal") or "", "cost_words": c.get("cost_words") or "",
           "suits": c.get("suits") or "", "typical": c.get("typical") or "",
           "connection": src.get("connection") or ((c.get("connection") or ["manual"])[0]),
           "has_login": bool(src.get("login_user") or src.get("has_password") or src.get("has_api_key")),
           "in_catalog": bool(c), "reply_minutes": src.get("reply_minutes"),
           "q": _short(n90), "month": _short(nm)}
    return out


def _sources(db: str) -> list:
    return [s for s in li.list_sources(db, include_inactive=True) if s["source_key"] not in HIDDEN]


# -- the tab --------------------------------------------------------------------------------------------

def _plan(db: str, cards: list) -> dict:
    t = _today()
    using = [c for c in cards if c["status"] == "using"]
    trying = []
    for c in cards:
        if c["status"] != "trying":
            continue
        end = c["trial_end"][:10]
        days = (datetime.date.fromisoformat(end) - t).days if end else None
        spent = c["q"].get("spend") or 0
        trying.append({"key": c["key"], "name": c["name"], "trial_end": end, "days_left": days,
                       "leads": c["q"].get("leads") or 0, "booked": c["q"].get("booked_jobs") or 0, "spend": spent,
                       "budget": c["trial_budget"], "goal": c["trial_goal"],
                       "over_budget": bool(c["trial_budget"]) and spent > float(c["trial_budget"])})
    month = {"leads": sum(c["month"].get("leads") or 0 for c in cards),
             "spend": round(sum(c["month"].get("spend") or 0 for c in cards), 2),
             "booked": sum(c["month"].get("booked_jobs") or 0 for c in cards)}
    priced = [c for c in cards if c["q"].get("cost_per_booked_job") is not None]
    best = min(priced, key=lambda c: c["q"]["cost_per_booked_job"]) if priced else None
    worst = max(priced, key=lambda c: c["q"]["cost_per_booked_job"]) if len(priced) > 1 else None
    gaps = []
    by = {c["key"]: c for c in cards}
    if by.get("google_profile", {}).get("status") in (None, "not_tried"):
        gaps.append("Your Google Business Profile isn't set up here yet - it's free and most people find local "
                    "services there.")
    import crm_request
    if not crm_request.is_on(db):
        gaps.append("Turn on your Request-a-bid page - your own lead form, nothing to pay per lead.")
    paid_trials = [x for x in trying if (cat.BY_KEY.get(x["key"]) or {}).get("group") in PAID_GROUPS]
    if len(paid_trials) > 1:
        gaps.append("You are trying " + " and ".join(x["name"] for x in paid_trials) + " at the same time - with "
                    "two paid trials at once it's hard to tell which one worked.")
    for x in trying:
        if x["over_budget"]:
            gaps.append(f"{x['name']}: ${x['spend']:,.0f} spent - over the ${float(x['budget']):,.0f} trial budget.")
    try:
        import crm_bids
        trades = crm_bids.chosen_trades(crm_bids.get_settings(db))
    except Exception:  # noqa: BLE001
        trades = []
    order = [{"key": k, "name": by[k]["name"], "status": by[k]["status"], "status_words": by[k]["status_words"]}
             for k in cat.starting_order(trades) if k in by]
    return {"using": [{"key": c["key"], "name": c["name"]} for c in using], "trying": trying, "month": month,
            "best": {"name": best["name"], "cost": best["q"]["cost_per_booked_job"]} if best else None,
            "worst": {"name": worst["name"], "cost": worst["q"]["cost_per_booked_job"]} if worst else None,
            "gaps": gaps, "order": order, "trades": trades}


def lead_sources(db: str, **_) -> dict:
    """Everything for the Lead sources tab: the plan card, the cards by group, the Request-a-bid page summary."""
    q, m = _numbers(db)
    cards = [_card(s, q.get(s["source_key"]), m.get(s["source_key"])) for s in _sources(db)]
    pos = {k: i for i, k in enumerate(cat.ORDER)}
    cards.sort(key=lambda c: (pos.get(c["key"], 999), c["name"].lower()))
    groups = [{"key": g, "title": t, "why": w, "cards": [c for c in cards if c["group"] == g]}
              for g, t, w in cat.GROUPS]
    own = [c for c in cards if c["group"] == "own"]
    if own:
        groups.append({"key": "own", "title": "More sources", "why": "Sources you added, and other ways leads come in.",
                       "cards": own})
    import crm_request
    rp = crm_request.get_settings(db)
    return {"plan": _plan(db, cards), "groups": groups,
            "request_page": {"on": rp["on"], "title": rp["title"], **crm_request.stats(db)},
            "statuses": [[k, STATUS_WORDS[k]] for k in STATUSES],
            "connections": [[k, v] for k, v in cat.CONNECTION_WORDS.items()],
            "kinds": list(li.KINDS)}


def lead_source(db: str, key="", **_) -> dict:
    """One source card in full: what it is, charges, how to connect, numbers, its leads, spend, trial, sign-in."""
    src = li.get_source(db, _s(key))
    q, m = _numbers(db)
    card = _card(src, q.get(src["source_key"]), m.get(src["source_key"]))
    c = cat.entry(src["source_key"]) or {}
    card.update({"what": c.get("what") or "", "charges": c.get("charges") or "", "checked": c.get("checked") or "",
                 "steps": c.get("steps") or [], "links": c.get("links") or [],
                 "connections": [[k, cat.CONNECTION_WORDS[k]] for k in (c.get("connection") or ["manual"])],
                 "notes": src.get("notes") or "", "account_url": src.get("account_url") or "",
                 "trial_start": src.get("trial_start") or "", "login_user": src.get("login_user") or "",
                 "has_password": src.get("has_password"), "has_api_key": src.get("has_api_key"),
                 "login_note": src.get("login_note") or "", "kind": src.get("kind")})
    with reading(db) as conn:
        card["leads"] = [dict(r) for r in conn.execute(
            "SELECT lead_id, name, phone, email, interest, status, customer_id, received_at, reply_due_at,"
            " first_reply_at, lead_cost FROM crm_leads WHERE source_key = ? ORDER BY COALESCE(received_at, created_at)"
            " DESC LIMIT 30", (src["source_key"],))]
        card["spend_months"] = [dict(r) for r in conn.execute(
            "SELECT month, SUM(amount) AS amount FROM crm_source_spend WHERE source_key = ? GROUP BY month ORDER BY"
            " month DESC LIMIT 6", (src["source_key"],))]
    card["webhook_provider"] = WEBHOOK_FOR.get(src["source_key"], "")
    card["zapier"] = "zapier" in (c.get("connection") or [])
    return {"source": card}


def lead_source_connect(db: str, key="", **_) -> dict:
    """Owner / manager: the private web addresses for this source's live connection (webhook / Zapier). The app adds
    its own address in front. Anyone with an address can post leads, so staff never see them."""
    import crm_webhooks
    src = li.get_source(db, _s(key))
    out = {}
    prov = WEBHOOK_FOR.get(src["source_key"])
    if prov:
        out[prov] = crm_webhooks.path_for(db, prov)
    c = cat.entry(src["source_key"]) or {}
    if "zapier" in (c.get("connection") or []) or not c:
        out["zapier"] = crm_webhooks.path_for(db, "zapier")
    return {"paths": out, "source_key": src["source_key"]}


def lead_source_save(db: str, key="", status=None, status_reason=None, connection=None, notes=None, account_url=None,
                     reply_minutes=None, user="", **_) -> dict:
    """Owner / manager: status (with a reason), how it's connected, notes, its account address, reply minutes."""
    src = li.get_source(db, _s(key))
    sets, args = [], []
    if status is not None:
        st = _s(status)
        if st not in STATUSES:
            raise CRMError(f"Status must be one of: {', '.join(STATUS_WORDS.values())}.")
        sets.append("status = ?")
        args.append(st)
        if st != "trying":
            sets.append("trial_end = CASE WHEN status = 'trying' THEN ? ELSE trial_end END")
            args.append(_today().isoformat())
    if status_reason is not None:
        sets.append("status_reason = ?")
        args.append(_s(status_reason)[:300] or None)
    if connection is not None:
        cn = _s(connection)
        if cn and cn not in CONNECTIONS:
            raise CRMError(f"Connection must be one of: {', '.join(CONNECTIONS)}.")
        sets.append("connection = ?")
        args.append(cn or None)
    if notes is not None:
        sets.append("notes = ?")
        args.append(_s(notes)[:2000] or None)
    if account_url is not None:
        u = _s(account_url)
        if u and not re.match(r"^https?://\S+$", u):
            raise CRMError("The account address must start with https://")
        sets.append("account_url = ?")
        args.append(u[:500] or None)
    if reply_minutes is not None and _s(reply_minutes):
        li.save_source(db, src["source_key"], reply_minutes=int(float(reply_minutes)))
    if sets:
        with transaction(db) as conn:
            conn.execute(f"UPDATE crm_lead_sources SET {', '.join(sets)}, last_edited_at = ? WHERE source_key = ?",
                         (*args, utcnow_iso(), src["source_key"]))
    elif reply_minutes is None:
        raise CRMError("Nothing to change.")
    return {"message": f"{src['name']} saved.", **lead_source(db, src["source_key"])}


def lead_source_trial(db: str, key="", step="start", days=30, budget=None, goal="", user="", **_) -> dict:
    """Owner / manager: try a source on purpose. step = start (days, budget, goal), extend (days more), keep
    (-> Using), stop (-> Stopped). A Today item comes up when the trial ends."""
    src = li.get_source(db, _s(key))
    act, t = _s(step) or "start", _today()
    try:
        d = int(float(days or 30))
    except (TypeError, ValueError):
        raise CRMError("Days must be a number.") from None
    if not 1 <= d <= 365:
        raise CRMError("A trial runs 1 to 365 days.")
    with transaction(db) as conn:
        if act == "start":
            b = None
            if _s(budget):
                try:
                    b = round(float(budget), 2)
                except (TypeError, ValueError):
                    raise CRMError("The budget must be an amount, e.g. 200.") from None
            conn.execute("UPDATE crm_lead_sources SET status = 'trying', trial_start = ?, trial_end = ?,"
                         " trial_budget = ?, trial_goal = ?, status_reason = NULL, last_edited_at = ? WHERE source_key = ?",
                         (t.isoformat(), (t + datetime.timedelta(days=d)).isoformat(), b, _s(goal)[:200] or None,
                          utcnow_iso(), src["source_key"]))
            msg = f"Trying {src['name']} until {(t + datetime.timedelta(days=d)).isoformat()}. Today reminds you then."
        elif act == "extend":
            base = _s(src.get("trial_end"))[:10] or t.isoformat()
            end = max(datetime.date.fromisoformat(base), t) + datetime.timedelta(days=d)
            conn.execute("UPDATE crm_lead_sources SET status = 'trying', trial_end = ?, last_edited_at = ? WHERE"
                         " source_key = ?", (end.isoformat(), utcnow_iso(), src["source_key"]))
            msg = f"{src['name']} trial extended to {end.isoformat()}."
        elif act in ("keep", "stop"):
            conn.execute("UPDATE crm_lead_sources SET status = ?, trial_end = COALESCE(trial_end, ?), last_edited_at = ?"
                         " WHERE source_key = ?", ("using" if act == "keep" else "stopped", t.isoformat(), utcnow_iso(),
                                                   src["source_key"]))
            msg = f"{src['name']}: " + ("keeping it." if act == "keep" else "stopped.")
        else:
            raise CRMError("step must be start, extend, keep or stop.")
    return {"message": msg, **lead_source(db, src["source_key"])}


def lead_source_spend(db: str, key="", month="", amount="", note="", user="", **_) -> dict:
    """Owner / manager: what you paid this source in a month (subscription, ad spend, credits bought)."""
    r = li.add_spend(db, _s(key), _s(month) or _today().strftime("%Y-%m"), amount, note=_s(note)[:300],
                     actor=user or "crm")
    return {"message": f"Spend saved: ${r['amount']:,.2f} for {r['month']}.", **lead_source(db, r["source_key"])}


def lead_source_add(db: str, name="", url="", kind="other", notes="", reply_minutes=60, user="", **_) -> dict:
    """Owner / manager: a source that isn't in the list (a local Facebook group, a supplier's referral program)."""
    nm = _s(name)
    if not nm:
        raise CRMError("Give the source a name.")
    key = re.sub(r"[^a-z0-9]+", "_", nm.lower()).strip("_")[:40] or "source"
    have = {s["source_key"] for s in li.list_sources(db, include_inactive=True)}
    base, i = key, 2
    while key in have:
        key, i = f"{base}_{i}", i + 1
    li.save_source(db, key, name=nm[:80], kind=_s(kind) if _s(kind) in li.KINDS else "other",
                   reply_minutes=int(float(reply_minutes or 60)))
    lead_source_save(db, key, notes=notes or "", account_url=url or "", status="not_tried")
    return {"message": f"Added {nm}.", **lead_source(db, key)}


def lead_source_lead_add(db: str, key="", name="", phone="", email="", service="", message="", cost="", user="",
                         **_) -> dict:
    """+ Add a lead from here: one lead typed in by hand, counted for this source (repeats ignored)."""
    if not _s(name):
        raise CRMError("Type the person's name.")
    if not (_s(phone) or _s(email)):
        raise CRMError("Give a phone number or an email.")
    c = None
    if _s(cost):
        try:
            c = round(float(cost), 2)
        except (TypeError, ValueError):
            raise CRMError("The cost must be an amount, e.g. 25.") from None
    out = li.ingest(db, _s(key), "", {"name": _s(name), "phone": _s(phone), "email": _s(email),
                                      "service": _s(service), "message": _s(message)}, cost=c, actor=user or "crm")
    return {"message": out["message"], "result": out.get("status"), **lead_source(db, key)}


def lead_source_login(db: str, key="", **_) -> dict:
    """Owner / manager: this source's account user name, note and API key shown (👁 Show). No password is kept."""
    import crm_secrets
    with reading(db) as conn:
        r = conn.execute("SELECT * FROM crm_lead_sources WHERE source_key = ?", (_s(key),)).fetchone()
    if r is None:
        raise CRMError(f"No lead source '{key}'.")
    r = dict(r)
    out = {"login_user": r.get("login_user") or "", "login_note": r.get("login_note") or "", "api_key": "", "problem": ""}
    try:
        out["api_key"] = crm_secrets.unprotect(r.get("api_key_secret") or "")
    except crm_secrets.SecretError as e:
        out["problem"] = str(e)
    return {"login": out}


def lead_source_login_save(db: str, key="", login_user=None, password=None, api_key=None, login_note=None,
                           clear_password=False, clear_api_key=False, user="", **_) -> dict:
    """Owner / manager: save the account user name, note and API key (encrypted; blank = keep what is saved).
    2026-12-12: passwords are no longer kept - AI-Prowler never signs in to a lead site."""
    import crm_secrets
    src = li.get_source(db, _s(key))
    if password:
        raise CRMError("AI-Prowler doesn't keep site passwords - the Bid Scout never signs in to sites. Keep the password in your password manager; save the user name and any API key here.")
    sets, args = [], []
    if login_user is not None:
        sets.append("login_user = ?")
        args.append(_s(login_user)[:200] or None)
    if login_note is not None:
        sets.append("login_note = ?")
        args.append(_s(login_note)[:300] or None)
    try:
        if clear_password:
            sets.append("login_secret = NULL")
        if clear_api_key:
            sets.append("api_key_secret = NULL")
        elif _s(api_key):
            sets.append("api_key_secret = ?")
            args.append(crm_secrets.protect(_s(api_key)))
    except crm_secrets.SecretError as e:
        raise CRMError(str(e)) from None
    if not sets:
        raise CRMError("Nothing to change.")
    with transaction(db) as conn:
        conn.execute(f"UPDATE crm_lead_sources SET {', '.join(sets)}, last_edited_at = ? WHERE source_key = ?",
                     (*args, utcnow_iso(), src["source_key"]))
    return {"message": f"Saved the account details for {src['name']} (the API key is kept encrypted).",
            **lead_source(db, src["source_key"])}


# -- the Request-a-bid page (owner's settings) -----------------------------------------------------------

def request_page(db: str, **_) -> dict:
    """Owner / manager: the page's settings, the services it will offer, and its numbers."""
    import crm_request
    s = crm_request.get_settings(db)
    return {"settings": s, "offered": crm_request.services(db), "stats": crm_request.stats(db),
            "path": crm_request.PATH, "business": crm_request.business_name(db),
            "heard": [[k, w] for k, w, _ in crm_request.HEARD]}


def request_page_save(db: str, on=None, **changes) -> dict:
    """Owner / manager: turn the page on / off and change its words, services, reply promise and auto-reply."""
    import crm_request
    changes.pop("user", None)
    msg = ""
    if on is not None:
        msg = crm_request.set_on(db, bool(on) and str(on).lower() not in ("0", "false", "off", "no"))
    known = {k: v for k, v in changes.items() if k in crm_request.DEFAULTS}
    if known:
        crm_request.save_settings(db, **known)
        msg = msg or "Request-a-bid page saved."
    if not msg:
        raise CRMError("Nothing to change.")
    return {"message": msg, **request_page(db)}


# -- Today ------------------------------------------------------------------------------------------------

def today_items(db: str) -> list:
    """A trial that ends within 3 days (or has ended): the numbers so far and Keep / Extend / Stop on the card."""
    t = _today()
    with reading(db) as conn:
        rows = [dict(r) for r in conn.execute("SELECT source_key, name, trial_end, trial_budget, trial_goal FROM"
                                              " crm_lead_sources WHERE status = 'trying' AND trial_end IS NOT NULL")]
    if not rows:
        return []
    q = {r["source_key"]: r for r in li.sources_report(db)["sources"]}
    out = []
    for r in rows:
        end = datetime.date.fromisoformat(r["trial_end"][:10])
        if (end - t).days > 3:
            continue
        n = q.get(r["source_key"]) or {}
        when = "ended" if end < t else ("ends today" if end == t else f"ends {end.strftime('%a %b %d')}")
        out.append({"type": "source_trial", "id": r["source_key"], "label": "Lead source trial",
                    "title": f"{r['name']} trial {when}: {n.get('leads') or 0} leads, "
                             f"${(n.get('spend') or 0):,.0f} spent, {n.get('booked_jobs') or 0} booked - keep it?",
                    "due": r["trial_end"][:10], "overdue": end < t,
                    "note": f"Goal: {r['trial_goal']}" if r.get("trial_goal") else ""})
    return out


MANAGER_ACTIONS = {"lead_source_connect", "lead_source_save", "lead_source_trial", "lead_source_spend",
                   "lead_source_add", "lead_source_login", "lead_source_login_save", "request_page",
                   "request_page_save"}
ACTIONS = {"lead_sources": lead_sources, "lead_source": lead_source, "lead_source_connect": lead_source_connect,
           "lead_source_save": lead_source_save, "lead_source_trial": lead_source_trial,
           "lead_source_spend": lead_source_spend, "lead_source_add": lead_source_add,
           "lead_source_lead_add": lead_source_lead_add, "lead_source_login": lead_source_login,
           "lead_source_login_save": lead_source_login_save, "request_page": request_page,
           "request_page_save": request_page_save}
