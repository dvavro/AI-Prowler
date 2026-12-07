"""
crm_settings_phone.py - change CRM settings from the phone / CRM app (2026-12-06, Jamie:
"on the settings tab under connections it won't let me set it up").

Owners and managers can change, from the app:
  - business name, review link, website sign-up form on/off
  - reply-time targets, customer health numbers
  - automatic follow-ups (on/off, days)
Staff can look but not change (all write actions are manager-only).

Email, texting (Twilio), WhatsApp, the AI phone and the web portal need passwords or
account keys. Those are only typed on the computer, never in the app: their
Connections tiles show plain step-by-step directions instead (crm_inbox.SETUP_STEPS).
"""
from __future__ import annotations

import crm_insights
import crm_marketing
import crm_messages
import crm_service
import crm_signup
from crm_db import CRMError


def _num(raw, name, cast):
    try:
        v = cast(str(raw).strip())
    except (TypeError, ValueError):
        raise CRMError(f"{name} must be a number.")
    if v <= 0:
        raise CRMError(f"{name} must be more than 0.")
    return v


def settings_full(db: str) -> dict:
    """The settings screen's data, plus the review link and the sign-up switch."""
    import crm_pwa_api
    s = crm_pwa_api.settings(db)
    s["review_link"] = crm_marketing.get_review_link(db) or ""
    s["signup_on"] = crm_signup.is_on(db)
    raw = crm_messages.get_business_name(db)
    s["business_name"] = "" if raw == "us" else raw
    return s


def save(db: str, business_name=None, review_link=None, targets=None, health=None) -> dict:
    done = []
    if business_name is not None:
        name = str(business_name).strip()[:120]
        if not name:
            raise CRMError("Type your business name.")
        crm_messages.set_business_name(db, name)
        done.append("business name")
    if review_link is not None:
        crm_marketing.set_review_link(db, str(review_link))
        done.append("review link")
    if targets:
        crm_service.set_response_targets(db, **{k: _num(v, k, float) for k, v in dict(targets).items()})
        done.append("reply-time targets")
    if health:
        crm_insights.set_settings(db, **{k: _num(v, k.replace("_", " "), int) for k, v in dict(health).items()})
        done.append("customer health")
    if not done:
        raise CRMError("Nothing to save.")
    return {"message": "Saved " + ", ".join(done) + "."}


def rule_set(db: str, rule_id: int, enabled=None, delay_days=None) -> dict:
    if delay_days not in (None, ""):
        try:
            delay_days = int(str(delay_days).strip())
        except ValueError:
            raise CRMError("Days must be a whole number.")
    else:
        delay_days = None
    if enabled is not None:
        enabled = enabled in (True, 1, "1", "true", "on", "yes")
    crm_insights.update_rule(db, int(rule_id), enabled=enabled, delay_days=delay_days)
    return {"message": "Follow-up saved."}


# -- crm_app actions --------------------------------------------------------------------------

def a_settings(db: str, **_) -> dict:
    return settings_full(db)


def a_settings_save(db: str, business_name=None, review_link=None, targets=None, health=None, **_) -> dict:
    return save(db, business_name, review_link, targets, health)


def a_rule_set(db: str, rule_id=0, enabled=None, delay_days=None, **_) -> dict:
    return rule_set(db, int(rule_id or 0), enabled, delay_days)


def a_signup_set(db: str, on=False, **_) -> dict:
    return {"message": crm_signup.set_on(db, on in (True, 1, "1", "true", "on", "yes")), "on": crm_signup.is_on(db)}


ACTIONS = {"settings": a_settings, "settings_save": a_settings_save, "rule_set": a_rule_set,
           "signup_set": a_signup_set}
MANAGER_ACTIONS = frozenset({"settings_save", "rule_set", "signup_set"})
