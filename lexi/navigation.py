"""Phase 4 navigation: exact record landing (Sprint 5, spec 8.2).

Deep links land on the exact record where the app supports it: the route
carries ``?lexi_open=<type>:<id>&lexi_highlight=1`` and the shared Lexi
widget in every app parses it, reports the record as Lexi's location,
calls the app's own open function where one exists, and highlights the
record element. Where no exact landing exists (Remote, unknown type, no
id) the route is the app screen plus an honest manual instruction --
opening an app is never used to smuggle in an unconfirmed action.
"""
from __future__ import annotations

import re
from urllib.parse import quote

APP_ROUTES = {
    "jobs": "/jobs/", "crm": "/crm/", "desk": "/desk/",
    "estimator": "/estimator/", "hr_admin": "/hr_admin/",
    "hr_portal": "/hr_portal/", "remote": "/remote/",
}
APP_LABELS = {
    "jobs": "Jobs", "crm": "CRM", "desk": "Service Desk",
    "estimator": "Estimator", "hr_admin": "HR Admin",
    "hr_portal": "HR Portal", "remote": "Remote",
}
# Record types each app can land on exactly (widget open-hook per type).
RECORD_TYPES = {
    "jobs": ("job", "customer", "invoice", "quote"),
    "crm": ("customer", "deal", "followup", "unmatched", "request"),
    "desk": ("ticket",),
    "estimator": ("estimate", "change_order"),
    "hr_admin": ("employee", "request", "candidate"),
    "hr_portal": ("employee", "request"),
    "remote": (),
}
# Summary kind -> record type, per app (Sprint 3 items carry kind+record_id).
_KIND_TYPE = {
    "jobs": {"overdue": "job", "today": "job", "upcoming": "job",
             "unscheduled": "job", "paused": "job",
             "invoice_not_sent": "invoice", "unpaid": "invoice",
             "money_overdue": "invoice"},
    "crm": {"followup": "followup", "follow_up": "followup",
            "unmatched": "unmatched", "deal": "deal",
            "open_deal": "deal", "request": "request",
            "service_request": "request", "customer": "customer"},
    "desk": {"ticket": "ticket", "open_ticket": "ticket",
             "overdue_ticket": "ticket", "unanswered": "ticket"},
    "estimator": {"estimate": "estimate", "draft": "estimate",
                  "review": "estimate", "approved_unsent": "estimate",
                  "sent_stale": "estimate",
                  "change_order": "change_order"},
    "hr_admin": {"request": "request", "pending_request": "request",
                 "employee": "employee"},
    "hr_portal": {"request": "request", "employee": "employee"},
}
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:-]")


def infer_record_type(app: str, kind: str = "", record_type: str = "") -> str:
    app = str(app or "").strip().lower()
    rt = re.sub(r"[^a-z_]", "", str(record_type or "").lower())
    if rt in RECORD_TYPES.get(app, ()):
        return rt
    return _KIND_TYPE.get(app, {}).get(str(kind or "").strip().lower(), "")


def landing(app: str, record_type: str = "", record_id: str = "",
            kind: str = "", label: str = "") -> dict:
    """Exact-record route, or honest app-screen fallback.

    Returns {app, route, exact, record_type, record_id, fallback,
    highlight}. Never invents a record: no id or unsupported type means
    exact=False and the fallback says what to do by hand.
    """
    app = str(app or "").strip().lower()
    base = APP_ROUTES.get(app, "/lexi/")
    label_app = APP_LABELS.get(app, app or "the app")
    rt = infer_record_type(app, kind, record_type)
    rid = _SAFE_ID.sub("", str(record_id or ""))[:80]
    if app in APP_ROUTES and rt and rid:
        route = (f"{base}?lexi_open={quote(rt)}:{quote(rid)}"
                 "&lexi_highlight=1")
        name = label or f"{rt.replace('_', ' ')} {rid}"
        return {"app": app, "route": route, "exact": True,
                "record_type": rt, "record_id": rid, "highlight": True,
                "fallback": (f"Open {label_app} and find {name}; "
                             "Lexi highlighted it if the app showed it.")}
    return {"app": app, "route": base, "exact": False,
            "record_type": rt, "record_id": rid, "highlight": False,
            "fallback": (f"Open {label_app} and find the record there; "
                         "this app does not support landing on that "
                         "exact record yet.")}


# ---- "go to ...", "go back to ...", "take me to ...": one way of hearing it for every app, every tab and the AI-Prowler window (2026-12-26)
POLITE = r"^(?:(?:hey|hi|ok|okay|please|lexi|alright|now|then|just|first|lets|let's|let us|can you|could you|will you|would you|can we|could we|i want to|i need to|i'd like to|i would like to|id like to)\s+)*"
SURE = (r"(?:(?:go|get|head|jump|move|switch|return|navigate|change|hop)(?: me| us| over| back| across)*(?: to| into| in(?= the))|(?:over |back )to|"
        r"(?:take|bring|get|send|move|switch) (?:me|us)(?: over| back| across)*(?: to| into)|how (?:do|can) i get(?: back)? to)")
_TAB_SAID = re.compile(POLITE + r"(?:" + SURE + r"|open(?: up)?|show me|show|bring up|pull up|click(?: on)?)\s+"
                       r"(?:the\s+|my\s+)?(.+?)(\s+(?:tab|page|screen))?(?:\s+(?:please|for me|now|again))*$")


def parse_tab_command(text: str, server: bool = False) -> str:
    """'go to settings' / 'open the Estimator tab' -> the tab of the AI-Prowler window, or ''. The name of an app needs "tab"."""
    from . import app_pages
    m = _TAB_SAID.match(app_pages.tab_key(re.sub(r"[^\w\s&]", " ", str(text or "")).replace(" and ", " & ")))
    if not m:
        return ""
    said = {"links": "links & analysis", "business": "small business", "indexing": "index docs", "index": "index docs"}.get(m.group(1), m.group(1))
    if said not in app_pages.DESKTOP or said in (("home",) if server else ("server", "admin")):
        return ""
    return said if m.group(2) or said not in ("estimator",) else ""


_HR = r"(?:hr|human resources)"
_HR_OWN = rf"{_HR} (?:for )?(?:the )?employee(?:'?s)?(?: portal)?|employee(?:'?s)? {_HR}(?: portal)?|{_HR}(?: app| portal)? for (?:the )?(?:employees|staff)|{_HR} employees'? portal"
_HR_OWN_APP = rf"{_HR} (?:employees'?|staff)|(?:employees'?|staff) {_HR}|staff"
_APPS_SAID = {                                             # (always, only with "app" or "program" after it)
    "jobs": (r"jobs(?: tracker)?|job tracker", r"job|schedule|scheduling"),
    "crm": (r"crm", r"customers?|sales"),
    "desk": (r"service desk|help desk|desk", r"support|tickets?"),
    "estimator": (r"estimator|estimating", r"estimates?|estimation"),
    "hr_admin": (r"hr admin(?:istration|istrator)?", r"admin hr"),
    # "the HR employee app" is the employees' own one, never HR Admin (2026-12-29, the owner on his phone)
    "hr_portal": (r"(?:hr|human resources|employees?(?:'?s)?|staff) portal|" + _HR_OWN, r"employees?(?:'?s)?|portal|" + _HR_OWN_APP),
    # "AR app": how a phone may hear "HR app"; "AR" alone stays accounts receivable
    "hr": (r"hr|human resources", r"hr|human resources|ar|a r"),
    "remote": (r"remote(?: control)?", r"files?"),
    # her own page, an app of its own on a phone (2026-12-29, the owner: "it did not recognize that app exist"); "lexie", "lexy": as a phone may write it down
    "lexi": (r"(?:the )?(?:full |big )?(?:lexi|lexie|lexy)(?:'?s)?(?: (?:own|full|main|home|big))?(?: (?:page|screen|app|assistant))?", r"assistant|voice assistant"),
    "desktop_gui": (r"ai ?prowler(?:'s)?(?: (?:main|home))?|(?:main|ai ?prowler) (?:window|program|screen)|gui|ai ?prowler desktop|desktop(?: app| program| window| gui)?|(?:ai ?prowler )?gui|home base", r"main|desktop"),
}
_APP_TAIL = r"(?: (?:app|apps|application|program|gui|window|software|website|site|main window|main screen))"
_LATER = r"(?: (?:please|now|again|for me|instead|on (?:my|the|this) (?:pc|computer|phone|cell|cell phone|cellphone|iphone)))*$"


def said_app(name: str, tail: bool = False) -> str:
    """'service desk' -> 'desk'; tail: "app" or "program" stood after it. '' when it is no app."""
    name = re.sub(r"^(?:the|my|our|your) ", "", name.strip())
    for app, (always, with_tail) in _APPS_SAID.items():
        if re.fullmatch(always, name) or (tail and re.fullmatch(with_tail, name)):
            return app
    return ""


def parse_app(text: str) -> str:
    """The app this asks to be taken to ('hr': "the HR app", which is the HR Portal, 'desktop_gui': the AI-Prowler window), or ''. Pure."""
    low = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9' ]", " ", str(text or "").lower().replace("’", "'"))).strip()
    low = re.sub(r"\bh r\b", "hr", low)                      # "H.R.", as the phone writes it down
    m = re.match(POLITE + r"(?:" + SURE + r"|open(?: up)?|launch|start|show me|bring up|pull up)\s+(?P<name>[a-z' ]{2,40}?)(?P<tail>" + _APP_TAIL + r")?" + _LATER, low)
    if not m:
        return ""
    return said_app(m["name"], bool(m["tail"])) or said_app(m["name"] + (m["tail"] or ""))


_JOIN = re.compile(r"\s*[,;.]\s*(?:and\s+|then\s+)*|\s+(?:and then|and|then)\s+|\s+to\s+(?=(?:check|see|find|look|show|add|ask|get|make|create|request|tell|count|read|send|search|set|change|review|list)\b)", re.I)


def split_go(text: str):
    """'go to the Customers tab and check who owes me' -> [('go to the Customers tab', 'check who owes me'), ...]: every place it can be cut
    in "where" and "what to do there"; also 'on the Customers tab, check ...'. The caller takes the first whose start is a place. Pure."""
    text = str(text or "").strip()
    out = [(text[:m.start()].strip(), text[m.end():].strip()) for m in _JOIN.finditer(text)]
    m = re.match(r"(?i)^(?:(?:please|lexi|ok|now)[ ,]+)*(?:on|in|from) (the .{2,40}? (?:tab|page|app|screen|window))\b[ ,]+(.+)$", text)
    if m:
        out.append(("go to " + m[1], m[2].strip()))
    return [(a, b) for a, b in out if a and len(b) > 2]


# "Turn on the CRM", "change my choices" (2026-12-30, the owner: "let the user decide to use it using Lexi by the change my choices button").
# What each app's box says in that list (setup_wizard's choices; a test compares them).
SWITCH_BOX = {"crm": "Keep in touch with customers and find new work (CRM)", "desk": "File and track tickets (customer requests, to-dos)",
              "estimator": "Estimate and bid jobs (construction trades, service quotes)", "jobs": "service business (jobs, invoices, crew routes)",
              "hr": "Employee records, forms and time off (HR apps)"}
_SWITCH_APP = {"crm": r"crm", "desk": r"service desk|tickets|ticketing(?: system)?", "estimator": r"estimator|estimating", "jobs": r"jobs? (?:app|tracker)|jobs",
               "hr": r"hr|hr portal|hr admin", "": r"apps?|services?|other apps?|another app|more apps|new apps?"}
_SWITCH_ASK = re.compile(r"^(?:(?:lexi|please|hey|ok|okay|can you|could you|can i|will you|would you|how do i|how can i|how would i|how to|show me how to|where do i|where can i|"
                         r"i want to|i d like to|i would like to|i need to|let s|help me|now|just) )*")
_SWITCH_CHOICES = re.compile(r"(?:change|open|show(?: me)?|see|edit|update|go to|where is|find)(?: me)?(?: the| my)? ?(?:change my )?(?:choices|chosen services|services i chose)(?: button)?")
_SWITCH_LIST = re.compile(r"(?:what|which) (?:other )?apps (?:can i (?:use|turn on|add|get|have)|are (?:there|on|off|installed)|do (?:i|you) have)")


def parse_switch(text: str):
    """"Turn on the CRM" -> (app, "on" / "off" / "use" / "list" / "", its app or "" for all of them), or None. "use": only means switching when it's off. Pure."""
    low = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]", " ", str(text or "").lower().replace("h.r.", "hr"))).strip()
    low = re.sub(r"(?: (?:please|for me|now|again|lexi))+$", "", _SWITCH_ASK.sub("", low))
    if _SWITCH_CHOICES.fullmatch(low):
        return "", ""
    if _SWITCH_LIST.fullmatch(low):
        return "", "list"
    for app, names in _SWITCH_APP.items():
        x = rf"(?:(?:the|an?|my|some) )?(?:{names})(?: (?:app|apps|program))?(?: (?:on|or) off)?"
        for way, pattern in (("on", rf"(?:turn|switch) on {x}|(?:turn|switch) {x} (?:back )?on|(?:enable|activate|install) {x}|(?:turn|switch) back on {x}"),
                             ("off", rf"(?:turn|switch) off {x}|(?:turn|switch) {x} off|(?:disable|deactivate) {x}"),
                             ("", rf"(?:turn|switch) {x} on (?:or|and) off|(?:turn|switch) on (?:or|and) off {x}"),
                             ("use", rf"(?:start using|use|start|add|get) {x}")):
            if re.fullmatch(pattern, low) and (app or way != "use" or low.startswith("add ")):
                return app, way
    return None


def parse_open_command(text: str):
    """'open job 42' / 'show me estimate 18' / 'open CRM' -> landing
    request dict, or None. Deterministic; no model spend."""
    low = " " + re.sub(r"\s+", " ", str(text or "").strip().lower()) + " "
    if not re.search(r"\b(open|show me|take me (?:back )?to|(?:go|return|switch)(?: back)? to|(?:how|what) about (?:opening|going to))\b", low):
        return None
    type_app = {"job": "jobs", "customer": "crm", "invoice": "jobs",
                "ticket": "desk", "estimate": "estimator",
                "deal": "crm", "employee": "hr_admin"}
    m = re.search(r"\b(job|customer|invoice|ticket|estimate|deal|"
                  r"employee)\s+#?([A-Za-z0-9][A-Za-z0-9_-]*)", low)
    if m and any(c.isdigit() for c in m.group(2)):       # "the employee app", "the customer page" are no records (2026-12-26)
        return {"app": type_app[m.group(1)], "record_type": m.group(1),
                "record_id": m.group(2)}
    app_words = {"jobs": "jobs", "crm": "crm", "service desk": "desk",
                 "desk": "desk", "estimator": "estimator",
                 "hr admin": "hr_admin", "hr portal": "hr_portal",
                 "remote": "remote"}
    if not re.search(r"\b(open|take me|go|return|switch|opening|going)\b", low) and not parse_app(text):
        return None                                      # "show me jobs for Smith" asks for jobs, not for the app
    if re.search(rf"\b(?:{_HR_OWN}|{_HR_OWN_APP}|{_HR}) (?:app|portal|page|site)\b|\b(?:{_HR_OWN})[ .!?]*$", re.sub(r"\bh\.? ?r\b\.?", "hr", low)):
        return {"app": "hr_portal", "record_type": "", "record_id": ""}
    for word, app in app_words.items():
        if f" {word} " in low or f" {word}." in low:
            return {"app": app, "record_type": "", "record_id": ""}
    return None


def validate_navigation() -> list:
    errors = []
    for app, route in APP_ROUTES.items():
        if not route.startswith("/") or not route.endswith("/"):
            errors.append(f"{app}: bad route {route}")
        for rt in RECORD_TYPES.get(app, ()):
            got = landing(app, rt, "123")
            if not got["exact"] or "lexi_open=" not in got["route"]:
                errors.append(f"{app}/{rt}: no exact landing")
    if landing("remote", "job", "1")["exact"]:
        errors.append("remote must fall back, not claim exact landing")
    return errors
