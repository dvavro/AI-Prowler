"""
crm_extras_tools.py - CRM tools for Claude, Muse or Grok: Software sales
extras (trial / renewal dates, follow-up reminders, setup checklist) and
seasonal reminders. crm_mcp_tools adds these to its TOOLS. Nothing is sent
and nothing is deleted. On the AI Prowler server, crm_seasonal_reminders is
for owners and managers only.
"""

from typing import Optional

import crm_seasonal
import crm_software
from crm_sales_tools import _db, _safe


def _account_text(a) -> str:
    lines = [f"Deal #{a['deal_id']} {a['title']}" + (f" (plan: {a['plan']})" if a.get("plan") else "")]
    lines.append("Dates: " + ", ".join(f"{crm_software.DATE_LABELS[k]} {a.get(k) or 'not set'}"
                                       for k in crm_software.DATE_FIELDS))
    open_tasks = [t for t in a["follow_ups"] if t["status"] == "open"]
    if open_tasks:
        lines.append("Reminders:")
        lines += [f"- task #{t['task_id']} {t['due_date']}: {t['title']}" for t in open_tasks]
    if a["onboarding"]:
        lines.append(f"Setup checklist ({a['onboarding_done']} of {len(a['onboarding'])} done):")
        lines += [f"- step #{i['item_id']} [{i['status']}] {i['title']}" for i in a["onboarding"]]
    return "\n".join(lines)


def crm_software_account(deal_id: int = 0, demo_date: Optional[str] = None, trial_start: Optional[str] = None,
                         trial_end: Optional[str] = None, live_date: Optional[str] = None,
                         renewal_date: Optional[str] = None, plan: Optional[str] = None, seats: Optional[str] = None,
                         notes: Optional[str] = None, task_id: int = 0, task_status: str = "done",
                         start_setup: bool = False, add_step: str = "", step_id: int = 0, step_status: str = "done",
                         days_ahead: int = 0) -> str:
    """CRM Software sales - trial and renewal dates, follow-up reminders and
    the setup (onboarding) checklist for a deal. Made for selling AI Prowler
    itself, works for any subscription.
    - No deal_id: follow-up reminders due today (days_ahead looks further).
    - deal_id alone: that deal's dates, reminders and checklist.
    - Dates (YYYY-MM-DD or words like "next Friday"; "" clears one):
      demo_date, trial_start, trial_end (empty = start + 14 days), live_date,
      renewal_date (empty = live + 1 year). Also plan, seats, notes.
      Reminders are made by themselves: 2 days after the demo, 3 days before
      the trial ends, 2 weeks after going live, 30 days before renewal.
    - task_id + task_status (done / skipped): finish a reminder.
    - start_setup=True: add the setup checklist (also automatic when a deal
      is won in the Software sales setup). add_step: add your own step.
      step_id + step_status (done / open / skipped): tick a step.

    Voice examples: "Desert Bloom's trial started today", "What follow-ups
    are due?", "Mark the training call done for deal 12"."""
    db = _db()
    if task_id:
        t = crm_software.finish_follow_up(db, task_id, task_status or "done")
        return f"Reminder #{task_id} {t['status']}: {t['title']}"
    if step_id:
        items = crm_software.mark_onboarding_item(db, step_id, step_status or "done")
        left = sum(1 for i in items if i["status"] == "open")
        return f"Step #{step_id} marked {step_status}. {left} step(s) left."
    if not deal_id:
        due = crm_software.follow_ups_due(db, days_ahead=max(0, int(days_ahead or 0)))
        if not due:
            return "No follow-up reminders due."
        return "\n".join([f"Follow-ups due ({len(due)}):"] +
                         [f"- task #{t['task_id']} {t['due_date']} deal #{t['deal_id']} {t['deal_title']}: {t['title']}"
                          for t in due])
    fields = {k: v for k, v in (("demo_date", demo_date), ("trial_start", trial_start), ("trial_end", trial_end),
                                ("live_date", live_date), ("renewal_date", renewal_date), ("plan", plan),
                                ("seats", seats), ("notes", notes)) if v is not None}
    if fields:
        crm_software.save_account(db, deal_id, **fields)
    if start_setup:
        crm_software.start_onboarding(db, deal_id)
    if add_step:
        crm_software.add_onboarding_item(db, deal_id, add_step)
    return _account_text(crm_software.get_account(db, deal_id))


def crm_seasonal_reminders(season_id: int = 0, service_type: str = "", month: str = "", day: int = 1,
                           text: str = "", channel: str = "any", name: str = "", active: Optional[bool] = None,
                           make_message: bool = False, who: bool = False) -> str:
    """CRM Marketing - seasonal reminders: every year on a day you pick, get
    a group message ready for customers who had a service (last 24 months).
    Messages are only drafted; people who opted out are left out.
    - No arguments: all reminders, which are ready now and when each is next.
    - service_type + month (name or 1-12) [+ day, text, channel]: add one.
      text may use {first_name}, {service_type}, {business_name}; empty uses
      the ready-made seasonal message.
    - season_id + who=True: who would get it. season_id + make_message=True:
      make this year's group message (a campaign; then make and send the
      drafts with crm_campaign_drafts). season_id + active=False turns it off.

    Voice examples: "Every March remind my pressure washing customers",
    "Which seasonal reminders are ready?"."""
    db = _db()
    if not season_id and service_type:
        r = crm_seasonal.save_seasonal(db, name=name, service_type=service_type, month=month, day=day,
                                       text=text, channel=channel or "any")
        n = len(crm_seasonal.who_gets_it(db, r["season_id"]))
        return f"Saved reminder #{r['season_id']} {r['name']}: {r['when']}, {n} customer(s) would get it now."
    if season_id:
        if make_message:
            c = crm_seasonal.make_seasonal(db, season_id)
            return (f"Group message #{c['campaign_id']} {c['name']} is ready (draft). Make the drafts with "
                    f"crm_campaign_drafts, then read and send each one.\nMessage: {c['body']}")
        if who:
            people = crm_seasonal.who_gets_it(db, season_id)
            return "\n".join([f"{len(people)} customer(s):"] +
                             [f"- {p['customer_id']} {p['name']} (last job {p['last_job']})" for p in people[:100]])
        if active is not None or month or text or name or service_type:
            crm_seasonal.save_seasonal(db, season_id=season_id, name=name, service_type=service_type,
                                       month=month or None, day=day, text=text, channel=channel or "", active=active)
        r = crm_seasonal.get_seasonal(db, season_id)
        return (f"#{r['season_id']} {r['name']}: {r['when']}, " + ("ready now" if r["ready"] else f"next {r['next_date']}")
                + ("" if r["is_active"] else " (turned off)"))
    rows = crm_seasonal.list_seasonal(db, include_inactive=True)
    if not rows:
        return "No seasonal reminders yet."
    return "\n".join(f"- #{r['season_id']} {r['name']}: {r['when']}, "
                     + ("turned off" if not r["is_active"] else "READY NOW" if r["ready"] else f"next {r['next_date']}")
                     for r in rows)


def crm_trial_signups(name: str = "", email: str = "", phone: str = "", company: str = "", start: str = "",
                      plan: str = "", notes: str = "", file_path: str = "") -> str:
    """CRM Sales - free-trial sign-ups become leads with a trial deal (Trial
    step, trial start/end dates and a reminder 3 days before the trial ends).
    Someone already here (same email or phone) is not added twice.
    - name / email / phone [/ company, start (empty = today), plan, notes]: add one sign-up.
    - file_path: bring in a CSV list of sign-ups (columns like Name or First/Last
      Name, Email, Phone, Company, Signed up, Plan).
    - No arguments: check the trial sign-up folder (Documents\\AI Prowler trial
      sign-ups) and bring in any new CSV files saved there.

    Voice examples: "Sam Patel from Desert Bloom started a free trial, sam@desertbloom.com",
    "Bring in the trial sign-ups from C:\\Users\\me\\Downloads\\signups.csv"."""
    import crm_trials
    db = _db()
    if not (name or email or phone or file_path):
        r = crm_trials.scan_folder(db)
        where = crm_trials.trial_folder(db)
        if not r:
            return f"No new sign-up files. Save CSV files of trial sign-ups in {where} and they come in by themselves."
        return "\n".join([r["message"]] + [f"- {p['file']} row {p['row']} {p['who']}: {p['why']}" for p in r["problems"][:50]])
    if file_path:
        r = crm_trials.import_trials(db, path=file_path)
        return "\n".join([r["message"]] + [f"- row {p['row']} {p['who']}: {p['why']}" for p in r["problems"][:50]])
    r = crm_trials.add_trial(db, name=name, email=email, phone=phone, company=company, start=start, plan=plan,
                             notes=notes)
    return f"{r['message']} (lead #{r['lead_id']}, deal #{r['deal_id']}, trial ends {r['trial_end']})"


_RAW = (crm_software_account, crm_seasonal_reminders, crm_trial_signups)
TOOLS = tuple(_safe(fn) for fn in _RAW)
MANAGER_ONLY = frozenset({"crm_seasonal_reminders"})
