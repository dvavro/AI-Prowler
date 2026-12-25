"""Lexi target registry seed (Sprint 0 contract, Sprint 1 data).

Desktop setup targets mirror setup_wizard.MODULES tabs + SECTIONS
markers; app targets cover the seven apps. Targets are data, not model
guesses: a missing target falls back to the manual instruction.
Sprint 2: setup targets carry web route (where an app screen exists)
and desktop_required; the GUI bridge highlights tab/section/setting.
"""
from __future__ import annotations

from .contracts import Target

# module_id -> (label, desktop tab, section marker) from setup_wizard.py
SETUP_TARGETS = {
    "index": ("Index your first folder", "Index Docs", "Directory Queue"),
    "connect_ai": ("Connect your AI (Claude, Grok, Muse)", "Settings", "Connect Claude.ai"),
    "auto_index": ("Keep your index up to date", "Schedule", "File Watchdog"),
    "links": ("Scheduled AI analyses", "Links & Analysis", "AI Analysis Tasks"),
    "learnings": ("Teach AI-Prowler (Learnings)", "Learnings", "All Learnings"),
    "email": ("Email", "Settings", "Email Configuration"),
    "remote": ("Remote Access", "Settings", "Remote Access"),
    "remote_pwa": ("Remote app on your phone", "Settings", "Remote Control URL:"),
    "jobs": ("Jobs app", "Small Business", "Jobs App"),
    "payments": ("Payment links", "Small Business", "Online Payment Links"),
    "routes": ("Crew routes", "Small Business", "Route flow"),
    "desk": ("Service Desk", "Small Business", "Service Desk"),
    "crm": ("CRM", "Small Business", "CRM"),
    "estimator": ("Estimator", "Estimator", "Estimator setup"),
    "agent_key": ("Agent API Key", "Small Business", "Agent API Key"),
    # AI-Prowler Server only (2026-12-23)
    "server_link": ("Server link", "Settings", "Server Connection Test"),
    "users": ("Add your team", "Admin", "User & Seat Management"),
    "hr": ("HR apps", "Small Business", "HR Admin"),
}

APP_TARGETS = [
    Target("app.jobs", "Jobs app", "jobs", phase=4, route="/jobs/",
           fallback="Open the Jobs app from your phone home screen."),
    Target("app.crm", "CRM app", "crm", phase=4, route="/crm/",
           fallback="Open the CRM app from your phone home screen."),
    Target("app.desk", "Service Desk app", "desk", phase=4, route="/desk/",
           fallback="Open the Service Desk app from your phone home screen."),
    Target("app.estimator", "Estimator", "estimator", phase=4, route="/estimator/",
           fallback="Open the Estimator tab in AI-Prowler on the desktop."),
    Target("app.hr_admin", "HR Admin", "hr_admin", phase=4, route="/hr_admin/",
           role_min="manager",
           fallback="HR Admin is on the AI-Prowler server (owners/managers)."),
    Target("app.hr_portal", "HR Portal", "hr_portal", phase=4, route="/hr_portal/",
           role_min="field_crew",
           fallback="HR Portal is on the AI-Prowler server."),
    Target("app.remote", "Remote app", "remote", phase=4, route="/remote/",
           fallback="The Remote app is a personal-install feature."),
]


# Web/PWA screen per setup step, where one exists (else desktop-only).
SETUP_ROUTES = {"remote_pwa": "/remote/", "jobs": "/jobs/",
                "desk": "/desk/", "crm": "/crm/",
                "estimator": "/estimator/"}


def all_targets() -> list:
    targets = []
    for mid, (label, tab, section) in SETUP_TARGETS.items():
        route = SETUP_ROUTES.get(mid, "")
        targets.append(Target(
            f"setup.{mid}", label, "desktop", phase=1, tab=tab,
            section=section, route=route,
            fallback=f"On the desktop, open the {tab} tab and find '{section}'."))
    return targets + list(APP_TARGETS)


def get_target(target_id: str):
    for t in all_targets():
        if t.target_id == target_id:
            return t
    return None


def validate_targets() -> list:
    errors, seen = [], set()
    for t in all_targets():
        if t.target_id in seen:
            errors.append(f"duplicate target {t.target_id}")
        seen.add(t.target_id)
        if not t.fallback:
            errors.append(f"{t.target_id}: no manual fallback")
        if t.surface == "desktop" and not (t.tab and t.section):
            errors.append(f"{t.target_id}: desktop target needs tab+section")
        if t.surface != "desktop" and not t.route:
            errors.append(f"{t.target_id}: app target needs route")
    return errors
