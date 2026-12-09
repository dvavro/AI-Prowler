# AI Prowler CRM

A customer relationship management (CRM) app for AI Prowler, built to help small business owners manage customer service.

Full spec: https://claude.ai/artifact/GusCbwpwzvC5JQLBnLz3DY

## Goals

- Keep every customer's contact details, history and notes in one place
- Track customer service requests from first contact to resolution
- Remind the owner about follow-ups so no customer falls through the cracks
- Work alongside AI Prowler's existing tools (tickets, jobs, quotes, invoices)

## Features

- **Customers:** contact info, addresses, tags, notes and full activity history
- **Service requests:** log, assign, prioritize and close customer issues
- **Follow-ups and reminders:** scheduled check-ins and overdue alerts
- **Communication log:** emails, calls and texts tied to each customer
- **Reports:** open requests, response times and customers needing attention

## Status

Phases 1 to 4 are written and tested: foundation, service requests and follow-ups, communication (texts, WhatsApp, emails, calls and voicemails on each customer's timeline), and smart features (customer health, win-back list, automatic follow-up rules and reports). It runs inside AI Prowler, on a personal install and on the AI Prowler server (see below).

Approved by David Vavro.

## Files

| File | What it does |
| --- | --- |
| crm_schema.py | Adds the crm_ tables to AI Prowler's job database. Only adds tables, never changes existing ones, and backs up the database before the first run. |
| crm_db.py | Customer profiles (status, tags, preferred contact, notes), extra contacts, interaction log, customer search, phone and email matching. |
| crm_timeline.py | One customer's history, newest first: CRM interactions plus existing jobs, quotes and invoices, with paid to date, open balance and next job. |
| crm_service.py | Service requests (priority, status, assigned person, response-time targets: Urgent 1h, High 4h, Normal 24h, Low 72h by default), follow-ups, a check-in 3 days after a request is resolved, satisfaction scores, and the Today list. |
| crm_comm_sync.py | Reads (never changes) AI Prowler's SMS/WhatsApp inbox and sent log, help desk tickets and emails, and phone calls and voicemails, and puts each one on the matching customer's timeline. Messages from unknown numbers go to an Unmatched inbox. |
| crm_messages.py | Message templates, drafts that respect Do not contact and text/email opt-outs, and the 1 to 5 satisfaction check (a 1 or 2 reply puts a call back on the Today list). The CRM drafts; AI Prowler's existing send tools do the sending. |
| crm_insights.py | Customer health (Good, Watch, At risk) with the reason, the win-back list (good customers with no job in 12 months), automatic follow-up rules (check in 3 days after a completed job, follow up 7 days after an unanswered quote; each rule acts on a job or quote only once), and reports (requests, response times, satisfaction, customers) with CSV export to ~/.ai-prowler/crm_reports. |
| crm_mcp_tools.py | 24 tools for Claude, Muse or Grok, starting with crm_. Includes crm_today, crm_get_customer_timeline, service requests, follow-ups, crm_unmatched_inbox, crm_draft_message, crm_needs_attention, crm_winback_list, crm_followup_rules, crm_report and crm_health_settings. Also checks server roles. |
| crm_pwa_api.py | JSON actions behind the CRM browser/phone app (PWA), including customers, requests, reports, Sales and Marketing. |
| index.html | The CRM browser/phone app served at /crm/. Built from jobs/index.html by build_crm_app.py; do not edit it directly. |
| crm_gui_links.py | The Small Business/Business tab CRM section in the desktop app: CRM app and sign-up URLs, QR/copy/email/website code, page words, and CRM settings. This is configuration only; CRM users work in the PWA. |
| tests/ | Tests that run against a throwaway copy of the database and message files, including server role rules and PWA parity. |
| run_crm_tests.py | Runs the tests: `python run_crm_tests.py` |
| check_crm_hookup.py | Loads AI Prowler's tool list (without starting a server) and confirms all 24 crm_ tools are there. |

## How it runs inside AI Prowler

- The CRM lives in `AI-Prowler\CRM`. A guarded "CRM add-on" block near the end of ai_prowler_mcp.py (just above `if __name__ == "__main__":`) loads it at startup. If anything in the CRM fails, AI Prowler logs a warning and starts without it.
- CRM users use the browser/phone app at /crm/ (the same CRM screens are also inside the Jobs app). The desktop app has no CRM tab; its Small Business/Business tab CRM section only provides the CRM/sign-up URLs and configuration.
- The installer (AI-Prowler-Setup.iss) installs the CRM code to `{app}\CRM`, and scripts/release.py ships the same files in auto-updates. Tests are not shipped.
- On the AI Prowler server, only owner, manager and staff accounts can use the crm_ tools. Field crew get "The CRM is only available to owner, manager and staff accounts." On a personal install with no login, everything works as before.
- The CRM uses the same database AI Prowler does (`~/.ai-prowler/jobs_database/ai_prowler_jobs.db` for whichever Windows account runs AI Prowler), so on the server it automatically uses the server's customers.
- Restart AI Prowler after an update to load new CRM code.
