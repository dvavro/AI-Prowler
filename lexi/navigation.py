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


def parse_open_command(text: str):
    """'open job 42' / 'show me estimate 18' / 'open CRM' -> landing
    request dict, or None. Deterministic; no model spend."""
    low = " " + re.sub(r"\s+", " ", str(text or "").strip().lower()) + " "
    if not re.search(r"\b(open|show me|take me to|go to)\b", low):
        return None
    type_app = {"job": "jobs", "customer": "crm", "invoice": "jobs",
                "ticket": "desk", "estimate": "estimator",
                "deal": "crm", "employee": "hr_admin"}
    m = re.search(r"\b(job|customer|invoice|ticket|estimate|deal|"
                  r"employee)\s+#?([A-Za-z0-9][A-Za-z0-9_-]*)", low)
    if m:
        return {"app": type_app[m.group(1)], "record_type": m.group(1),
                "record_id": m.group(2)}
    app_words = {"jobs": "jobs", "crm": "crm", "service desk": "desk",
                 "desk": "desk", "estimator": "estimator",
                 "hr admin": "hr_admin", "hr portal": "hr_portal",
                 "remote": "remote"}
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
