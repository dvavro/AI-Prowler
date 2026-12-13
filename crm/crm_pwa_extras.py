"""
crm_pwa_extras.py - Software sales extras and seasonal reminders for the CRM
phone screens. crm_pwa_growth adds these ACTIONS to its own
(and so to crm_app). Same rules: JSON in and out, nothing deleted; the only
thing that sends is campaign_send, after the owner or a manager confirms.
"""

import crm_sales
import crm_seasonal
import crm_software
from crm_db import CRMError


def _s(v) -> str:
    return "" if v is None else str(v).strip()


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def is_software(db: str) -> bool:
    return crm_sales.get_setup(db) == "software"


# -- Software sales -------------------------------------------------------------------------

def follow_up_todo(db: str) -> list:
    """Due follow-ups as Sales to-do items that open their deal."""
    out = []
    for t in crm_software.follow_ups_due(db):
        try:
            d = crm_sales.get_deal(db, t["deal_id"])
        except CRMError:
            continue
        out.append({"type": "deal", "why": t["title"], "task_id": t["task_id"], "deal_id": d["deal_id"],
                    "title": d["title"], "who": d["who"], "value": d["value"], "stage": d["stage"],
                    "stage_id": d["stage_id"], "status": d["status"], "next_step": d["next_step"],
                    "next_step_at": d["next_step_at"], "due_date": t["due_date"]})
    return out


def account(db: str, deal_id=0, **_) -> dict:
    acc = crm_software.get_account(db, _int(deal_id))
    acc["labels"] = crm_software.DATE_LABELS
    return {"account": acc}


def account_save(db: str, deal_id=0, user="", **params) -> dict:
    fields = {k: _s(params[k]) for k in crm_software.DATE_FIELDS + crm_software.TEXT_FIELDS if k in params}
    if not fields:
        raise CRMError("Nothing to change.")
    acc = crm_software.save_account(db, _int(deal_id), actor=user, **fields)
    n = sum(1 for t in acc["follow_ups"] if t["status"] == "open")
    return {"message": f"Saved. {n} reminder{'s' if n != 1 else ''} set." if n else "Saved.", "account": acc}


def follow_up_done(db: str, task_id=0, status="done", user="", **_) -> dict:
    t = crm_software.finish_follow_up(db, _int(task_id), _s(status) or "done", actor=user)
    return {"message": "Done. Nice work!" if t["status"] == "done" else "Skipped."}


def onboarding_start(db: str, deal_id=0, user="", **_) -> dict:
    return {"message": "Checklist ready.", "onboarding": crm_software.start_onboarding(db, _int(deal_id), actor=user)}


def onboarding_add(db: str, deal_id=0, title="", user="", **_) -> dict:
    return {"message": "Added.", "onboarding": crm_software.add_onboarding_item(db, _int(deal_id), _s(title), actor=user)}


def onboarding_mark(db: str, item_id=0, status="done", user="", **_) -> dict:
    items = crm_software.mark_onboarding_item(db, _int(item_id), _s(status) or "done", actor=user)
    left = sum(1 for i in items if i["status"] == "open")
    return {"message": "All set up!" if not left else f"{left} step{'s' if left != 1 else ''} left.",
            "onboarding": items}


# -- Seasonal reminders ---------------------------------------------------------------------

def seasonal(db: str, **_) -> dict:
    rows = crm_seasonal.list_seasonal(db, include_inactive=True)
    return {"seasonal": rows, "due": [r for r in rows if r["ready"]], "months": list(crm_seasonal.MONTHS)}


def seasonal_save(db: str, season_id=0, name="", service_type="", month="", day="", text="", channel="",
                  active="", user="", **_) -> dict:
    act = None if _s(active) == "" else _s(active).lower() in ("1", "true", "yes", "on")
    r = crm_seasonal.save_seasonal(db, name=_s(name), service_type=_s(service_type), month=_s(month) or None,
                                   day=_int(day, 1), text=_s(text), channel=_s(channel) or "any",
                                   season_id=_int(season_id), active=act, actor=user)
    n = len(crm_seasonal.who_gets_it(db, r["season_id"]))
    return {"message": f"Saved. {r['when']}, to {n} customer{'s' if n != 1 else ''} who had {r['service_type']}.",
            "season": r}


def seasonal_who(db: str, season_id=0, **_) -> dict:
    people = crm_seasonal.who_gets_it(db, _int(season_id))
    return {"people": [{"customer_id": p["customer_id"], "name": p["name"], "last_job": p["last_job"]}
                       for p in people]}


def seasonal_make(db: str, season_id=0, user="", **_) -> dict:
    c = crm_seasonal.make_seasonal(db, _int(season_id), actor=user)
    return {"message": f"Group message ready: {c['name']}. Make the messages, then read and send each one.",
            "campaign_id": c["campaign_id"]}


# -- Products and prices (plans to sell, e.g. AI Prowler plans) ------------------------------

BILLING_WORDS = {"one_time": "One time", "monthly": "Monthly", "yearly": "Yearly"}


def products(db: str, **_) -> dict:
    return {"products": crm_sales.list_products(db, include_inactive=True), "billing": BILLING_WORDS}


def product_save(db: str, product_id=0, name="", price="", billing="", active="", user="", **_) -> dict:
    act = None if _s(active) == "" else _s(active).lower() in ("1", "true", "yes", "on")
    price = _s(price).replace("$", "").replace(",", "")
    p = crm_sales.save_product(db, _s(name), price=price if price != "" else (None if _int(product_id) else 0),
                               billing=_s(billing), product_id=_int(product_id), active=act)
    if act is False:
        return {"message": f"{p['name']} is turned off. Old deals keep it.", "product": p}
    return {"message": f"Saved: {p['name']}, ${p['price']:,.2f} {BILLING_WORDS.get(p['billing'], p['billing']).lower()}.",
            "product": p}


# -- Free-trial sign-ups and sending a group message in one go -------------------------------

def trial_add(db: str, name="", email="", phone="", company="", start="", plan="", notes="", user="", **_) -> dict:
    import crm_trials
    return crm_trials.add_trial(db, name=_s(name), email=_s(email), phone=_s(phone), company=_s(company),
                                start=_s(start), plan=_s(plan), notes=_s(notes), actor=user)


def trial_import(db: str, text="", user="", **_) -> dict:
    import crm_trials
    return crm_trials.import_trials(db, text=text or "", actor=user)


def campaign_file(db: str, campaign_id=0, **_) -> dict:
    import crm_bulk
    return crm_bulk.save_messages_file(db, _int(campaign_id))


def campaign_all_sent(db: str, campaign_id=0, draft_ids="", user="", **_) -> dict:
    import crm_bulk
    ids = draft_ids if isinstance(draft_ids, list) else [x for x in _s(draft_ids).replace(" ", "").split(",") if x]
    return crm_bulk.mark_all_sent(db, _int(campaign_id), draft_ids=[_int(i) for i in ids] or None, actor=user)


def campaign_send(db: str, campaign_id=0, confirm="", user="", **_) -> dict:
    """Send the next batch of ready messages now (2026-12-08). confirm must be
    "yes": the app only sends it from the second tap of Send ("Yes, send N")."""
    import crm_bulk
    if _s(confirm).lower() != "yes":
        raise CRMError("Tap Send, then Yes, to send these messages.")
    return crm_bulk.send_ready(db, _int(campaign_id), actor=user)


ACTIONS = {
    "trial_add": trial_add, "trial_import": trial_import,
    "campaign_file": campaign_file, "campaign_all_sent": campaign_all_sent,
    "campaign_send": campaign_send,
    "products": products, "product_save": product_save,
    "account": account, "account_save": account_save, "follow_up_done": follow_up_done,
    "onboarding_start": onboarding_start, "onboarding_add": onboarding_add, "onboarding_mark": onboarding_mark,
    "seasonal": seasonal, "seasonal_save": seasonal_save, "seasonal_who": seasonal_who, "seasonal_make": seasonal_make,
}
# Owners and managers only (staff can still tick off follow-ups and onboarding steps).
MANAGER_ACTIONS = frozenset({"seasonal_save", "seasonal_make", "product_save",
                             "trial_import", "campaign_file", "campaign_all_sent", "campaign_send"})
