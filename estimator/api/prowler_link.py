"""How the Estimator web app plugs into the running AI-Prowler (Coder 2, Sprint 1).

ai_prowler_mcp.py calls start_from_ai_prowler() once, from the process that
owns AI-Prowler's own HTTP server (never from a stdio copy started by Claude
Desktop, never under pytest). This module keeps the glue out of that 37k-line
file so it can be tested on its own.

Server mode sign-in uses AI-Prowler's accounts (users.json), the same check
the Service Desk app's /desk-api/auth/login does: the user types their name
and their AI-Prowler password (their access token); the token must belong to
an active user whose name matches.

The Estimator uses the same four roles as AI-Prowler (2026-12-07, David):
owner, manager, staff and field crew. The owner, managers and staff have full
access (create, edit, margins, approve, send bids, settings); field crew can
only look at plans and estimates, never costs or margins, and change nothing.

Scopes (office, sales, ops, field) are data-access groups for directory
viewing/usage - they are NOT roles and never grant Estimator access.

A user can still be given a different Estimator role with "estimator_role" in
users.json (owner, manager, staff or field); it wins over their account role.
"none" keeps them out of the Estimator. A legacy "markup" override maps to
field; legacy "estimator"/"reviewer"/"office" overrides fall through to the
account role's mapping.
"""
from __future__ import annotations

import logging
import os
import sys
from typing import Callable

from estimator.context import PERSONAL_COMPANY_ID, ROLES

log = logging.getLogger("estimator.api.prowler_link")

ROLE_MAP = {"owner": "owner", "manager": "manager", "staff": "staff", "field_crew": "field"}
NO_ACCESS = "none"


def estimator_role(user: dict) -> str:
    """The Estimator role for an AI-Prowler user, or "" for no access."""
    override = str(user.get("estimator_role") or "").strip().lower()
    if override == NO_ACCESS:
        return ""
    if override in ROLES:
        return override
    if override == "markup":          # legacy markup seat (2026-12-04): field crew now
        return "field"
    role = str(user.get("role") or "").strip().lower()
    # Legacy "estimator"/"reviewer"/"office" overrides fall through: the account
    # role already carries the same trust (manager/staff have full access).
    return ROLE_MAP.get(role, "")


def make_server_verifier(load_users: Callable[[], "dict | None"],
                         resolve_user: Callable[["dict | None", str], "dict | None"]):
    """A verifier for auth.configure(): (name, password) -> who, or None.

    load_users():                 AI-Prowler's users.json (re-read each time, so
                                  a revoked user is out at once).
    resolve_user(data, token):    AI-Prowler's own lookup (active users only,
                                  adds the stable "id").
    """
    def verify(username: str, password: str) -> "dict | None":
        name = (username or "").strip()
        if not name or not password:
            return None
        data = load_users()
        user = resolve_user(data, password) if data else None
        if not user or str(user.get("name") or "").strip().lower() != name.lower():
            return None
        role = estimator_role(user)
        if not role:
            return None
        return {"user_id": str(user.get("id") or name), "role": role, "name": str(user.get("name") or name),
                "company_id": str((data or {}).get("company_id") or PERSONAL_COMPANY_ID)}
    return verify


def personal_app_token_resolver(is_valid: Callable[[str], bool], owner_name: Callable[[], str] | None = None):
    """Personal mode: a valid AI-Prowler app token (the Jobs app's Bearer) is the owner."""
    def resolve(token: str) -> "dict | None":
        if not token or not is_valid(token):
            return None
        name = ""
        if owner_name is not None:
            try:
                name = owner_name() or ""
            except Exception:  # noqa: BLE001 - the name is only for display
                name = ""
        return {"user_id": "owner", "role": "owner", "name": name or "Owner", "company_id": PERSONAL_COMPANY_ID}
    return resolve


def server_app_token_resolver(raw_token_for: Callable[[str], "str | None"],
                              load_users: Callable[[], "dict | None"],
                              resolve_user: Callable[["dict | None", str], "dict | None"]):
    """Server mode: the Jobs app's access token -> its users.json user (active only) -> Estimator role.
    raw_token_for(access_token) is AI-Prowler's own lookup (it also applies the Jobs app's idle timeout)."""
    def resolve(token: str) -> "dict | None":
        raw = raw_token_for(token) if token else None
        if not raw:
            return None
        data = load_users()
        user = resolve_user(data, raw) if data else None
        if not user:
            return None
        role = estimator_role(user)
        if not role:
            return None
        return {"user_id": str(user.get("id") or ""), "role": role, "name": str(user.get("name") or ""),
                "company_id": str((data or {}).get("company_id") or PERSONAL_COMPANY_ID)}
    return resolve


def connect_app_tokens(resolver) -> None:
    """Called from AI-Prowler's port-8000 router once its token store exists. Never raises."""
    try:
        from estimator.api import auth
        auth.set_app_token_resolver(resolver)
    except Exception as e:  # noqa: BLE001
        log.warning("Estimator: app sign-in not connected: %s", e)


def should_start(is_http_server: bool) -> tuple[bool, str]:
    """Whether this process should run the web app, and why not."""
    if not is_http_server:
        return False, "not AI-Prowler's own HTTP server process (stdio copy or imported module)"
    if "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
        return False, "running under pytest"
    if os.environ.get("ESTIMATOR_WEB", "").strip().lower() in ("off", "0", "false", "no"):
        return False, "ESTIMATOR_WEB=off"
    return True, ""


def start_from_ai_prowler(*, is_http_server: bool, server_mode: bool,
                          load_users: Callable[[], "dict | None"] | None = None,
                          resolve_user: Callable | None = None) -> str:
    """Configure sign-in for this AI-Prowler and start the web app. Never raises.
    Returns the local URL, or "" when it didn't start."""
    try:
        ok, why = should_start(is_http_server)
        if not is_http_server:
            log.info("Estimator web app not started: %s", why)
            return ""
        # Sign-in is set up even when the web app's own port isn't started: AI-Prowler's own port-8000 server also serves the
        # Estimator (/estimator, /estimator-api) for the Jobs app, Lexi and Remote Access, and on a company server it must
        # never be left thinking it's a personal install (2026-12-24).
        from estimator.api import auth, server
        if server_mode:
            auth.configure(mode="server")                   # first: whatever goes wrong below, nobody gets in as "the owner"
            if load_users is None or resolve_user is None:
                log.warning("Estimator web app not started: Server mode needs AI-Prowler's account lookup")
                return ""
            # users.json is read at each sign-in (not here): this runs while ai_prowler_mcp.py is
            # still loading, and the company id comes back with each verified user.
            auth.configure(mode="server", verifier=make_server_verifier(load_users, resolve_user))
        else:
            auth.configure(mode="personal")
        if not ok:
            log.info("Estimator web app on its own port not started (%s); still served by AI-Prowler", why)
            return ""
        return server.start_with_ai_prowler()
    except Exception as e:  # noqa: BLE001 - the Estimator must never stop AI-Prowler starting
        log.warning("Estimator web app not started: %s", e)
        return ""
