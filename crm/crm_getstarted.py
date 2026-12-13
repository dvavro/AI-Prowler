"""
crm_getstarted.py - the "Get started" guide on the CRM's Home screen (2026-12-06).

Three plain steps for a new owner, shown on Home until they are done or the
owner taps "Hide this":
  1. What kind of business is this?  (name + Service business / Software sales
     / Something else - sets up the sales steps)
  2. Your customers                  (how many are already here from the Jobs
     app; buttons to add a lead or bring in a list)
  3. Your review link                (so "Ask for reviews" can include it)

Actions for crm_app (phone and /crm/ app): getstarted, getstarted_save
(owners/managers only), getstarted_hide. Writes only crm_meta settings; nothing
is sent or deleted.
"""
from __future__ import annotations

import crm_marketing as mk
import crm_messages
import crm_sales
from crm_db import CRMError, reading

META_DONE = "getstarted_done"
TYPES = (("home_services", "Service business"), ("software", "Software sales"), ("blank", "Something else"))


def _count(db: str, sql: str) -> int:
    try:
        with reading(db) as conn:
            return int(conn.execute(sql).fetchone()[0])
    except Exception:
        return 0


def status(db: str) -> dict:
    name = crm_messages.saved_business_name(db)          # not the "us" stand-in (2026-12-08)
    btype = crm_sales.get_setup(db) or ""
    review = mk.get_review_link(db) or ""
    customers = _count(db, "SELECT COUNT(*) FROM customers")
    leads = _count(db, "SELECT COUNT(*) FROM crm_leads")
    steps = [
        {"key": "business", "title": "Tell us about your business", "done": bool(name and btype)},
        {"key": "customers", "title": "Your customers", "done": bool(customers or leads),
         "customers": customers, "leads": leads},
        {"key": "review", "title": "Your review link", "done": bool(review)},
    ]
    all_done = all(s["done"] for s in steps)
    hidden = mk._meta(db, META_DONE) == "yes"
    return {"show": not hidden and not all_done, "steps": steps, "done_count": sum(s["done"] for s in steps),
            "business_name": name, "business_type": btype, "review_link": review,
            "types": [{"key": k, "label": v} for k, v in TYPES]}


def save(db: str, business_name: str = "", business_type: str = "", review_link: str = "") -> str:
    """Save whatever the guide's step holds. Checks first, then saves."""
    name = (business_name or "").strip()
    btype = (business_type or "").strip()
    link = (review_link or "").strip()
    if btype and btype not in crm_sales.SETUPS:
        raise CRMError("Pick a type of business from the list.")
    if link and not link.lower().startswith(("http://", "https://")):
        raise CRMError("The review link should start with https://")
    if len(name) > 120:
        raise CRMError("That business name is too long.")
    saved = []
    if name:
        crm_messages.set_business_name(db, name)
        saved.append("business name")
    if btype and btype != crm_sales.get_setup(db):
        had_steps = bool(crm_sales.list_stages(db, include_inactive=True))
        crm_sales.apply_setup(db, btype)
        if had_steps:
            mk._set_meta(db, "sales_setup", btype)
        saved.append("type of business")
    if link:
        mk.set_review_link(db, link)
        saved.append("review link")
    return ("Saved: " + ", ".join(saved) + ".") if saved else "Nothing to save yet."


def hide(db: str, hidden: bool = True) -> None:
    mk._set_meta(db, META_DONE, "yes" if hidden else "")


# -- crm_app actions --------------------------------------------------------------------------

def a_getstarted(db: str, **_) -> dict:
    return status(db)


def a_save(db: str, business_name="", business_type="", review_link="", **_) -> dict:
    msg = save(db, str(business_name or ""), str(business_type or ""), str(review_link or ""))
    return {"message": msg, "status": status(db)}


def a_hide(db: str, show="", **_) -> dict:
    again = str(show).lower() in ("1", "true", "yes")
    hide(db, not again)
    return {"message": "The guide is back on Home." if again else "Hidden. You can change these any time in Settings."}


ACTIONS = {"getstarted": a_getstarted, "getstarted_save": a_save, "getstarted_hide": a_hide}
MANAGER_ACTIONS = frozenset({"getstarted_save"})
