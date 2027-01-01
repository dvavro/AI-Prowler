"""The owner's review sheet (2026-12-31): its 100 lines, asked just as they are written there, in the app they belong to. Beside each one the
walk-through that has to come: on a personal AI-Prowler, and on a company server (None: that app or page isn't there)."""
import pytest

from lexi import howto

SHEET = [
    ('jobs', 'send a receipt after someone pays', 'receipt', 'receipt'),
    ('jobs', 'record that a job was cancelled when we arrived', 'arrival_cancelled', 'arrival_cancelled'),
    ('jobs', 'add a stop to a route', 'route_stop', 'route_stop'),
    ('jobs', 'change a route that is already approved', 'route_change', 'route_change'),
    ('jobs', 'plan the whole week', 'week_plan', 'week_plan'),
    ('jobs', 'open the route in Maps', 'maps', 'maps'),
    ('jobs', 'fix a wrong trip or a missing day', 'trip_fix', 'trip_fix'),
    ('jobs', 'enter an odometer reading', 'odometer', 'odometer'),
    ('jobs', 'add a vehicle', 'vehicle', 'vehicle'),
    ('jobs', 'lock a month', 'mile_lock', 'mile_lock'),
    ('jobs', 'get my miles as an Excel file', 'mile_export', 'mile_export'),
    ('jobs', 'see who changed something', 'trip_history', 'trip_history'),
    ('jobs', 'approve or reject what the agent suggests', 'jobs_agent', 'jobs_agent'),
    ('crm', 'bring in a list of customers', 'crm_import', 'crm_import'),
    ('crm', 'bring back or permanently delete a customer', 'delete_customer', 'delete_customer'),
    ('crm', 'add another contact or address to a customer', 'crm_contact', 'crm_contact'),
    ('crm', 'link a message from an unknown number to a customer', 'crm_unknown', 'crm_unknown'),
    ('crm', 'turn a lead into a customer', 'crm_convert', 'crm_convert'),
    ('crm', 'mark a sale won or lost', 'crm_won', 'crm_won'),
    ('crm', 'set the area to search for bids', 'crm_bidarea', 'crm_bidarea'),
    ('crm', 'approve the bid sites it searches', 'crm_bidsites', 'crm_bidsites'),
    ('crm', 'go after a bid and start its bid package', 'crm_pursue', 'crm_pursue'),
    ('crm', 'keep track of licenses, insurance and bonds', 'win_licenses', 'win_licenses'),
    ('crm', 'put a Request-a-bid button on my website', 'crm_webbutton', 'crm_webbutton'),
    ('crm', "add a lead source that isn't listed", 'crm_newsource', 'crm_newsource'),
    ('crm', 'record what I spent on a source', 'crm_spend', 'crm_spend'),
    ('crm', 'try a source and stop the trial', 'crm_trial', 'crm_trial'),
    ('crm', 'make a marketing plan', 'crm_plan', 'crm_plan'),
    ('crm', 'record who referred a customer', 'crm_referral', 'crm_referral'),
    ('crm', 'connect my email and texting', 'crm_connect', 'crm_connect'),
    ('crm', 'approve or reject what the agent suggests', 'crm_agent', 'crm_agent'),
    ('desk', 'approve, move or decline a booking', 'desk_approve', 'desk_approve'),
    ('desk', 'connect my Google Calendar', 'win_calendar', 'win_calendar_server'),
    ('desk', 'reopen a closed ticket', 'desk_reopen', 'desk_reopen'),
    ('desk', 'send the customer a link to see the status', 'desk_status', 'desk_status'),
    ('desk', 'add someone who should be kept informed', 'desk_watch', 'desk_watch'),
    ('desk', 'set up the phone assistant', 'win_phoneassistant', 'win_phoneassistant'),
    ('desk', 'set up the customer chat assistant', 'desk_chat', 'win_deskchat'),
    ('desk', 'add a queue or a rule', None, 'win_queue'),
    ('desk', 'bring in tickets from a file', 'desk_import', 'desk_ticket'),
    ('desk', 'restore a backup', 'desk_restore', 'win_deskdata'),
    ('hr_admin', 'give an employee an AI-Prowler login', None, 'hr_login'),
    ('hr_admin', 'add someone who applied', None, 'hr_candidate'),
    ('hr_admin', 'set up an interview', None, 'hr_interview'),
    ('hr_admin', 'send an offer letter', None, 'hr_offer'),
    ('hr_admin', 'record someone as late or absent', None, 'hr_attendance'),
    ('hr_admin', 'choose or change our payroll company', None, 'hr_payroll'),
    ('hr_admin', "add someone's benefits", None, 'hr_benefits'),
    ('hr_admin', 'start an improvement plan', None, 'hr_pip'),
    ('hr_admin', 'set a goal or give praise', None, 'hr_goal'),
    ('hr_admin', 'give someone a training to do', None, 'hr_training'),
    ('hr_admin', 'add a deadline', None, 'hr_deadline'),
    ('hr_admin', 'close an incident report', None, 'hr_incident'),
    ('hr_admin', 'answer a schedule change request', None, 'hr_shiftrequest'),
    ('hr_admin', 'change the states we work in', None, 'hr_states'),
    ('hr_admin', 'back up HR', None, 'hr_backup'),
    ('hr_portal', "tell HR I'm late or can't come in", None, 'hp_late'),
    ('hr_portal', 'read and sign a document', None, 'hp_sign'),
    ('hr_portal', 'finish a training', None, 'hp_training'),
    ('hr_portal', 'see my benefits', None, 'hp_benefits'),
    ('hr_portal', 'answer a time-off request from my team', None, 'hp_teamtimeoff'),
    ('hr_portal', 'give my team a task', None, 'hp_teamtask'),
    ('hr_portal', "ask HR's assistant a question", None, 'hp_ask'),
    ('hr_portal', 'send an idea or a compliment', None, 'hp_idea'),
    ('remote', 'get a file from my PC', 'rem_get', None),
    ('remote', 'turn write access off again', 'rem_unwrite', None),
    ('remote', 'run a report now', 'rem_run', 'crm_report'),
    ('remote', 'put the Remote app on my phone', 'rem_install', 'win_remote'),
    ('estimator', 'set the scale of a drawing', 'est_scale', 'est_scale'),
    ('estimator', 'count all the same symbols', 'est_count', 'est_count'),
    ('estimator', 'fix sheet names', 'est_names', 'est_names'),
    ('estimator', 'let the AI measure the plans', 'est_ai', 'est_ai'),
    ('estimator', 'approve or change what it measured', 'est_accept', 'est_accept'),
    ('estimator', 'bring in a takeoff from Bluebeam or PlanSwift', 'est_import', 'est_import'),
    ('estimator', 'make a takeoff report', 'est_takeoffreport', 'est_takeoffreport'),
    ('estimator', 'measure a job on the satellite map', 'est_satellite', 'est_satellite'),
    ('estimator', 'check licenses, permits and tax', 'est_rules', 'est_rules'),
    ('estimator', 'put photos of the job in a quote', 'est_quotephoto', 'est_quotephoto'),
    ('estimator', 'turn a won quote into a job', 'est_won', 'est_won'),
    ('estimator', 'make a change order', 'est_changeorder', 'est_changeorder'),
    ('estimator', 'make a new version of a project', 'est_version', 'est_version'),
    ('estimator', 'share the work with someone', 'win_estsend', None),
    ('estimator', 'fill in a public bid package', 'est_bidform', 'est_bidform'),
    ('estimator', 'check an addendum or a new spec', 'est_spec', 'est_spec'),
    ('estimator', 'restore a backup', 'win_estrestore', 'win_estrestore'),
    ('desktop_gui', 'download Qwen4 and switch it on', 'win_qwen', 'win_qwen'),
    ('desktop_gui', 'set a monthly AI budget', 'win_budget', 'win_budget'),
    ('desktop_gui', 'choose which AI does the work', 'win_whichai', 'win_whichai'),
    ('desktop_gui', 'set up Twilio for calls and texts', 'win_twilio', 'win_twilio'),
    ('desktop_gui', "get Lexi's own voice or Live Lexi", 'win_voice', 'win_voice_server'),
    ('desktop_gui', 'put Lexi on my phone', 'win_lexiphone', 'win_lexiphone_server'),
    ('desktop_gui', 'update to a new version', 'win_version', 'win_version_server'),
    ('desktop_gui', 'subscribe to and activate mobile', 'win_subscribe', 'win_subscribe'),
    ('desktop_gui', 'move AI-Prowler to a new PC', 'win_move', 'win_move'),
    ('desktop_gui', 'let the AI change files in a folder', 'win_write', 'win_write'),
    ('desktop_gui', 'fix or delete something I taught it', 'win_unlearn', 'win_unlearn'),
    ('desktop_gui', "find out why the AI isn't connected", 'win_noconnect', 'win_noconnect'),
    ('desktop_gui', 'bring in my QuickBooks records', 'win_quickbooks', 'win_quickbooks'),
    ('desktop_gui', 'choose which folders each person can see', 'win_index', 'win_scopes'),
    ('desktop_gui', 'send someone a new sign-in token', None, 'win_token'),
]


@pytest.mark.parametrize("app,question,personal,server", SHEET, ids=[f"{a}-{q[:40]}" for a, q, _, _ in SHEET])
def test_a_line_of_the_sheet_opens_its_walk_through(app, question, personal, server):
    for mode, want in ((False, personal), (True, server)):
        if want is not None:
            assert howto.match(f"How do I {question}?", app, mode) is howto.GUIDES[want], (mode, want)


def test_all_hundred_are_there_and_none_without_an_answer():
    assert len(SHEET) == 100 and [s for s in SHEET if s[2] is None and s[3] is None] == []


@pytest.mark.parametrize("app,want", [("desk", "desk_restore"), ("estimator", "win_estrestore"), ("jobs", "win_jobsbackup"), ("crm", "win_jobsbackup")])
def test_a_backup_is_the_apps_own(app, want):
    """"Restore a backup" says nothing about whose: the app they are in. Named, it is that one from anywhere."""
    assert howto.match("How do I restore a backup?", app, False) is howto.GUIDES[want]
    assert howto.match("How do I restore an estimator backup?", app, False) is howto.GUIDES["win_estrestore"]
