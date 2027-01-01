"""Every "How do I ...?" that Lexi can show: what a person asks opens that one and no other, she starts it, and each place it points at is in the
app's own page (2026-12-31, the owner: "Make sure you have tests for each How do I sequence and trigger"). The steps themselves are walked on the
real pages by tests/e2e/desk/test_lexi_show_me_e2e.py and tests/gui/test_lexi_window_tour.py. No AI and nothing on the internet in here."""
import re
from pathlib import Path

import pytest

from lexi import gui_bridge, howto, howto_apps, howto_more
from test_lexi_howto import HR_OWNER, OWNER, lexi, say  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
# the way people ask: at least two ways for each of the new ones
ASK = {
    # ---- Jobs
    "receipt": ["How do I send a receipt after someone pays?", "how do I email a receipt to a customer", "how do I text a receipt"],
    "arrival_cancelled": ["How do I record that a job was cancelled when we arrived?", "how do I log a job that was canceled when we got there"],
    "route_stop": ["How do I add a stop to a route?", "how do I put another stop on my route"],
    "route_change": ["How do I change a route that is already approved?", "how do I un-approve the route"],
    "week_plan": ["How do I plan the whole week?", "how do I plan my week"],
    "maps": ["How do I open the route in Maps?", "how do I get directions to a job"],
    "trip_fix": ["How do I fix a wrong trip or a missing day?", "How do I fix my mileage log?", "how do I delete a trip"],
    "odometer": ["How do I enter an odometer reading?", "how do I add an odometer reading"],
    "vehicle": ["How do I add a vehicle?", "how do I add a new truck"],
    "mile_lock": ["How do I lock a month?", "how do I lock my mileage for the year"],
    "mile_export": ["How do I get my miles as an Excel file?", "how do I export my mileage to excel", "how do I print my mileage report"],
    "trip_history": ["How do I see who changed a trip?", "how do I see the change history of a trip"],
    "jobs_agent": ["How do I approve what the agent suggests?", "how do I reject something from the agent"],
    "delete_customer": ["How do I delete a customer?", "How do I remove a customer?"],
    "customer_back": ["How do I bring back a customer?", "how do I put a customer back"],
    # ---- CRM
    "crm_import": ["How do I bring in a list of customers?", "how do I import customers from a spreadsheet", "how do I upload a csv of leads"],
    "crm_inactive": ["How do I bring back a customer?", "how do I make a customer inactive"],
    "crm_contact": ["How do I add another contact to a customer?", "how do I add a second contact"],
    "crm_unknown": ["How do I link a message from an unknown number to a customer?", "how do I match a text to a customer"],
    "crm_convert": ["How do I turn a lead into a customer?", "how do I convert a lead to a customer"],
    "crm_won": ["How do I mark a sale won or lost?", "how do I close a deal", "how do I mark a deal as won"],
    "crm_bidarea": ["How do I set the area to search for bids?", "how do I change the miles for my bid search"],
    "crm_bidsites": ["How do I approve the bid sites it searches?", "how do I add a bid site"],
    "crm_pursue": ["How do I go after a bid?", "how do I start a bid package"],
    "crm_webbutton": ["How do I put a Request-a-bid button on my website?", "how do I add a request form to my web site"],
    "crm_newsource": ["How do I add a lead source that isn't listed?", "how do I add a new lead source"],
    "crm_spend": ["How do I record what I spent on a source?", "how do I enter what I paid for yelp ads"],
    "crm_trial": ["How do I try a source and stop the trial?", "how do I test a lead source"],
    "crm_plan": ["How do I make a marketing plan?", "how do I create a marketing plan for the season"],
    "crm_referral": ["How do I record who referred a customer?", "how do I add a referral"],
    "crm_connect": ["How do I connect my email and texting?", "how do I set up texting"],
    "crm_agent": ["How do I approve what the agent suggests?", "how do I check what the agent did"],
    # ---- Service Desk
    "desk_approve": ["How do I approve a booking?", "how do I decline a booking", "how do I move a booking"],
    "desk_reopen": ["How do I reopen a closed ticket?", "how do I reopen a ticket"],
    "desk_status": ["How do I send the customer a link to see the status?", "how do I share the status of a ticket"],
    "desk_watch": ["How do I add someone who should be kept informed?", "How do I add a watcher?"],
    "desk_chat": ["How do I set up the customer chat assistant?", "how do I turn on the chat"],
    "desk_import": ["How do I bring in tickets from a file?", "how do I import tickets"],
    "desk_restore": ["How do I restore a Service Desk backup?", "how do I restore my tickets"],
    # ---- Estimator
    "est_scale": ["How do I set the scale of a drawing?", "How do I set the scale on a plan?", "how do I calibrate the scale"],
    "est_count": ["How do I count all the same symbols?", "how do I count the outlets"],
    "est_names": ["How do I fix sheet names?", "how do I rename a sheet"],
    "est_ai": ["How do I let the AI measure the plans?", "how do I have the AI do the takeoff"],
    "est_accept": ["How do I approve what it measured?", "how do I change a measurement"],
    "est_import": ["How do I bring in a takeoff from Bluebeam?", "how do I import a takeoff from planswift"],
    "est_takeoffreport": ["How do I make a takeoff report?", "how do I print a takeoff"],
    "est_satellite": ["How do I measure a job on the satellite map?", "how do I use the satellite map"],
    "est_rules": ["How do I check licenses, permits and tax?", "how do I see if I need a permit"],
    "est_quotephoto": ["How do I put photos of the job in a quote?", "How do I add a photo to an estimate?", "how do I put a picture in an estimate"],
    "est_won": ["How do I turn a won quote into a job?", "how do I make an estimate into a job"],
    "est_changeorder": ["How do I make a change order?", "how do I write a change order"],
    "est_version": ["How do I make a new version of a project?", "how do I make a new version of a quote"],
    "est_bidform": ["How do I fill in a public bid package?", "How do I bid on a public project? How do I fill out the form?"],
    "est_spec": ["How do I check an addendum?", "how do I compare a new spec"],
    # ---- HR Admin
    "hr_login": ["How do I give an employee an AI-Prowler login?", "how do I link someone's login"],
    "hr_candidate": ["How do I add someone who applied?", "how do I add a candidate"],
    "hr_interview": ["How do I set up an interview?", "how do I schedule an interview"],
    "hr_offer": ["How do I send an offer letter?", "how do I write an offer"],
    "hr_attendance": ["How do I record someone as late or absent?", "how do I log an absence"],
    "hr_payroll": ["How do I choose our payroll company?", "how do I change payroll"],
    "hr_benefits": ["How do I add someone's benefits?", "how do I add health insurance for someone"],
    "hr_pip": ["How do I start an improvement plan?", "how do I write a pip"],
    "hr_goal": ["How do I set a goal?", "how do I give praise"],
    "hr_training": ["How do I give someone a training to do?", "how do I assign a training"],
    "hr_deadline": ["How do I add a deadline?", "how do I set a deadline"],
    "hr_incident": ["How do I close an incident report?", "how do I resolve an incident"],
    "hr_shiftrequest": ["How do I answer a schedule change request?", "how do I approve a schedule change"],
    "hr_states": ["How do I change the states we work in?", "how do I add a state"],
    "hr_backup": ["How do I back up HR?", "how do I back up the employee records"],
    # ---- HR Portal
    "hp_late": ["How do I tell HR I'm late?", "how do I tell HR I can't come in", "how do I call in sick, how do I report it"],
    "hp_sign": ["How do I sign a document?", "how do I read and sign the handbook"],
    "hp_training": ["How do I finish a training?", "how do I take a training"],
    "hp_benefits": ["How do I see my benefits?", "how do I find my dental insurance"],
    "hp_teamtimeoff": ["How do I answer a time-off request from my team?", "how do I approve my team's vacation"],
    "hp_teamtask": ["How do I give my team a task?", "how do I assign a task to someone"],
    "hp_ask": ["How do I ask HR's assistant a question?", "how do I talk to the assistant"],
    "hp_idea": ["How do I send an idea?", "how do I give a compliment"],
    # ---- Remote
    "rem_get": ["How do I get a file from my PC?", "how do I download a file"],
    "rem_unwrite": ["How do I turn write access off again?", "how do I take away write access"],
    "rem_run": ["How do I run a report now?", "how do I run a task"],
    "rem_install": ["How do I put the Remote app on my phone?", "how do I install the remote app"],
    # ---- the AI-Prowler window
    "win_qwen": ["How do I download Qwen4?", "how do I switch on qwen", "how do I install Qwen4"],
    "win_lexifast": ["How do I make Lexi answer faster?", "how do I get faster answers from Lexi", "how do I make you faster"],
    "win_budget": ["How do I set a monthly AI budget?", "How do I set my monthly AI budget?", "how do I change the budget"],
    "win_whichai": ["How do I choose which AI does the work?", "how do I switch to grok"],
    "win_twilio": ["How do I set up Twilio?", "how do I set up twilio for calls and texts"],
    "win_voice": ["How do I get Lexi's own voice?", "how do I turn on Live Lexi"],
    "win_lexiphone": ["How do I put Lexi on my phone?", "how do I install Lexi on my iphone"],
    "win_version": ["How do I update to a new version?", "how do I update AI-Prowler"],
    "win_subscribe": ["How do I subscribe?", "how do I activate mobile", "how do I turn on mobile access"],
    "win_move": ["How do I move AI-Prowler to a new PC?", "how do I move to another computer"],
    "win_write": ["How do I let the AI change files in a folder?", "how do I let it write in a folder"],
    "win_unlearn": ["How do I fix something I taught it?", "how do I delete a learning"],
    "win_noconnect": ["How do I find out why the AI isn't connected?", "how do I fix the connection"],
    "win_quickbooks": ["How do I bring in my QuickBooks records?", "how do I import from quickbooks"],
    "win_licenses": ["How do I keep track of my licenses?", "how do I add my insurance", "how do I add a bond"],
    "win_calendar": ["How do I connect my Google Calendar?", "how do I sync my calendar"],
    "win_phoneassistant": ["How do I set up the phone assistant?", "How do I set up my phone assistant?"],
    "win_estrestore": ["How do I restore an Estimator backup?", "how do I restore an estimate"],
    "win_jobsbackup": ["How do I back up my jobs?", "how do I restore my customers"],
    "win_estsend": ["How do I share a project with someone?", "how do I send a project to the server"],
    # ... and on a company server
    "win_voice_server": ["How do I get Lexi's own voice?"], "win_lexiphone_server": ["How do I put Lexi on my phone?"], "win_version_server": ["How do I update to a new version?"],
    "win_scopes": ["How do I choose which folders each person can see?", "how do I set which documents the team can see"],
    "win_token": ["How do I send someone a new sign-in token?", "how do I make a new token"],
    "win_queue": ["How do I add a queue?", "how do I add a rule for tickets"],
    "win_deskdata": ["How do I restore the Service Desk?", "how do I import tickets"],
    "win_calendar_server": ["How do I connect my Google Calendar?", "how do I sync my calendar"],
    "win_deskchat": ["How do I set up the customer chat assistant?", "how do I turn on the chat"],
    # ---- in the car
    "lexi_carplay": ["How do I add Lexi to CarPlay through Siri's iPhone app?", "how do I use Lexi in CarPlay", "how do I set up Hey Siri", "How do I add Lexi to Siri?"],
    "lexi_android": ["How do I add Lexi to Google?", "how do I use Lexi in Android Auto", "how do I use Lexi on Android", "how do I ask Lexi with Google Assistant"],
}
NEW = {**howto_more.JOBS, **{k: v for some in howto_more.MORE.values() for k, v in some.items()}, **howto_more.LEXI}


def _where(g):
    return g["app"] if g["app"] != "lexi" else "jobs", bool(g["server"])


@pytest.mark.parametrize("gid,text", [(gid, t) for gid, asks in ASK.items() for t in asks])
def test_what_people_ask_opens_that_one(gid, text):
    app, server = _where(howto.GUIDES[gid])
    got = howto.match(text, app, server)
    assert got and got["id"] == gid, (text, got and got["id"])


def test_none_is_forgotten():
    assert sorted(ASK) == sorted(NEW)
    walked = {**howto.JOBS, **{k: v for some in howto.APPS.values() for k, v in some.items()}}                   # what the two tests that walk them go through
    assert sorted(set(howto.GUIDES) - set(walked)) == sorted(howto_more.LEXI)                                    # those two are words only


@pytest.mark.parametrize("gid", sorted(set(howto.GUIDES) - {"win_apps", "win_apps_server"}))      # those two are session._switch's: test_lexi_change_my_choices.py
def test_its_own_name_opens_it(gid):
    """Also the ones from before: "How do I <its title>?" in its own app."""
    g = howto.GUIDES[gid]
    app, server = _where(g)
    got = howto.match(f"How do I {g['title']}?", app, server)
    assert got and got["title"] == g["title"], got and got["id"]


@pytest.mark.parametrize("text,app,want", [
    ("How do I delete a ticket?", "desk", None), ("How do I add a photo to an estimate?", "estimator", "est_quotephoto"), ("How do I delete an estimate?", "estimator", None),
    ("How do I email an estimate?", "estimator", "est_send"), ("How do I bid on a public project?", "estimator", None), ("How do I fix my mileage log?", "jobs", "trip_fix"),
    ("How do I change my tax form?", "hr_portal", None), ("How do I sign a document?", "hr_portal", "hp_sign"), ("How do I set my monthly AI budget?", "jobs", "win_budget"),
    ("How do I remove a customer?", "jobs", "delete_customer"), ("How do I delete a quote?", "jobs", None), ("How do I delete an invoice?", "jobs", None), ("How do I merge two customers?", "crm", None),
    ("How do I print an invoice?", "jobs", None), ("How do I cancel my subscription?", "jobs", None), ("How do I change my password?", "jobs", None), ("How do I do my taxes?", "jobs", None),
    ("How do I read my hours on the moon page?", "jobs", None), ("How do I cook an egg?", "jobs", None), ("How do I delete an employee?", "hr_admin", None)])
def test_a_question_about_something_else_doesnt_open_the_wrong_one(text, app, want):
    server = app.startswith("hr")
    got = howto.match(text, app, server)
    assert (got and got["id"]) == want


# ---- asked, she starts it ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("gid", sorted(NEW))
def test_asked_she_shows_it(lexi, monkeypatch, tmp_path, gid):                                       # noqa: F811
    """From the question in her popup to the walk-through the page gets, for each one."""
    monkeypatch.setattr(howto.server_limits, "app_on", lambda app: True)
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "q.json"))
    g = howto.GUIDES[gid]
    app, server = _where(g)
    s = lexi(HR_OWNER if server else OWNER, app)
    if app == "desktop_gui":
        gui_bridge.report_tab("home")
    text, card = say(s, ASK[gid][0])
    if g["app"] == "lexi":
        assert card is None and text.startswith("How to use Lexi") and all(x["say"].rstrip(".") in text for x in g["steps"])
    elif app == "desktop_gui":
        assert card["type"] == "howto_window" and card["id"] == gid and [c["id"] for c in gui_bridge.claim()] == [gid]
    else:
        assert card["type"] == "howto_tour" and card["tour"]["id"] == gid and card["tour"]["steps"] == g["steps"] and card["route"] == f"/{app}/?lexi_show={gid}"
        assert howto.find_tour(HR_OWNER if server else OWNER, gid)[0]["steps"] == g["steps"]                  # and the page that is opened for it finds it
    if g["app"] == "lexi":
        return
    words, _ = say(s, "just explain")
    assert words.startswith("How to " + g["title"])


def test_in_the_car_she_says_it_too(lexi):                                                             # noqa: F811
    s = lexi()
    sid = s.register_surface(kind="assistant", app="", client_surface_id="x")["surface_id"]
    s.surfaces[sid + ":assistant-1"] = dict(s.surfaces[sid])
    assert "Ask Lexi" in say(s, "how do I use Lexi in CarPlay", sid + ":assistant-1")[0]


# ---- every place she points at is there ---------------------------------------------------------------------------------
FILES = {"jobs": ["jobs/index.html"], "crm": ["crm/index.html"], "desk": ["desk/index.html"], "hr_admin": ["hr_admin/index.html"], "hr_portal": ["hr_portal/index.html"],
         "remote": ["remote/index.html"], "lexi": ["lexi/web/index.html"], "estimator": ["estimator/ui/web/*.js", "estimator/ui/web/*.html"]}
_SOURCE = {}


def _source(app):
    if app not in _SOURCE:
        t = "\n".join(p.read_text(encoding="utf-8", errors="replace") for pat in FILES[app] for p in sorted(ROOT.glob(pat)))
        for a, b in (("\\'", "'"), ("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">")):
            t = t.replace(a, b)
        _SOURCE[app] = t
    return _SOURCE[app]


@pytest.mark.parametrize("gid", sorted(g for g in NEW if howto.GUIDES[g]["app"] != "desktop_gui"))
def test_each_place_is_in_the_apps_own_page(gid):
    """Also the ones that only show with plans, a trial or an approved route, which the walk goes on without."""
    g, missing = howto.GUIDES[gid], []
    t = _source(g["app"])
    made = {"crm": ["crm-tab-", "crm-add-"], "jobs": ["Customers"], "estimator": []}.get(g["app"], [])                   # names put together in the page
    for s in g["steps"]:
        for at in filter(None, (s["at"], s["wait"])):
            for i in re.findall(r"#([A-Za-z][\w-]*)", at):
                if not re.search(rf"""(?:id=["']|id: ["']|\.id = ["']|\$\(["']){re.escape(i)}["']""", t):
                    missing.append("#" + i)
            for k, v in re.findall(r"\[(data-[\w-]+)[\^*]?=['\"]?([\w-]+)", at):
                if not any(v.startswith(m) for m in made) and not re.search(rf"""["'\s{{]{re.escape(k)}["']?\s*[=:]\s*["']{re.escape(v)}["']""", t) and v not in ("trades", "plans", "measure", "takeoff",
                                                                                                                                       "agent_ask_who", "agent_enabled") and f'"{v}"' not in t:
                    missing.append(f"{k}={v}")
            for f in re.findall(r"onclick[\^*]?=[\"'](\w+)\(?", at):
                if f + "(" not in t:
                    missing.append(f)
        if s["has"] and s["has"] not in t:
            missing.append(s["has"])
    assert missing == []


def test_what_the_car_steps_name_is_in_her_settings():
    t = re.sub(r"\s+", " ", _source("lexi").replace("&ldquo;", "").replace("&rdquo;", ""))
    for name in ("Ask Lexi from your phone's voice assistant", "Add Ask Lexi to Siri", "Open Shortcuts", "Create a key for a phone", "Copy script", "HTTP Shortcuts", "Scripting"):
        assert name in t, name


def test_the_new_file_goes_to_everyone():
    for rel in ("AI-Prowler-Setup.iss", "scripts/release.py"):
        t = (ROOT / rel).read_text(encoding="utf-8", errors="replace").replace("\\", "/")
        assert t.count("lexi/howto_more.py") == 1, rel
    assert howto_apps.WINDOW is howto.APPS["desktop_gui"]
