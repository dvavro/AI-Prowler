"""The second part of Lexi's walk-throughs (2026-12-31, the owner: "can you add all the How Do I in the list now"): what was missing after going
through every page of every app. The format and the helpers are howto_apps.py's; howto.py puts them together.
Each one is asked for in words by tests/lexi/test_lexi_howto_every_one.py and walked on the real page by tests/e2e/desk/test_lexi_show_me_e2e.py
and tests/gui/test_lexi_window_tour.py. A step that needs something the page may not have yet has skip=True, and the last step says it in full."""
from __future__ import annotations

import re

from .howto_apps import _CHIP, _GO, _PROJECT, _TICKET, G, _crm, _desk, _est, _hp, _hr, _t, look, press, tab, you  # noqa: F401

# ==== Jobs =============================================================================================================
_J = "[data-testid=nav-{}]".format
_MI = press(_J("mileage"), "First, the Mileage page.", "#screen-mileage.active")
_NO_MI = "Mileage tracking is switched off here. It's turned on in Database, Settings."
_PICK_JOB = you("[data-testid=job-card]", "Tap the job you want. I'll wait.", "#jobModal.open", "There are no jobs on this page yet. Add one first with + Add, then ask me again.")
_JOBS = press(_J("jobs"), "First, the Jobs page.", "#screen-jobs.active")
_ROUTE = press(_J("route"), "First, the Route page.", "#routeDatePicker")
JOBS = {
    "receipt": G(
        "send a receipt", ("send email text give make", "receipt receipts"),
        _JOBS, _PICK_JOB,
        you("#jobModal button", "Press Email Receipt. If they paid with cash or a check, it's the button that says so. It goes to the customer right away, so that one is yours.",
            has="Email Receipt", missing="This job has no receipt button. Set how they paid first, with Edit Job."),
        who="staff", example="Email Jane Smith a receipt, she paid by check"),
    "arrival_cancelled": G(
        "record that a job was cancelled when we arrived", ("record mark log enter add", "cancelled canceled cancel", "arrived arrive arrival got there drove"),
        _MI,
        press("[data-testid=mi-cancelled]", "Cancelled on arrival. The miles still count, because you drove there.", "#miC_note", _NO_MI),
        look("#miC_job", "Tap the job in the list, or type its number here."), look("#miC_note", "What happened, for example: customer not home."),
        you("[data-testid=mi-cancelled-save]", "Then press Record cancelled on arrival. That one is yours."),
        example="The Jane Smith job was cancelled when we got there"),
    "route_stop": G(
        "add a stop to a route", ("add put insert include", "stop stops", "-trip -mileage -miles"),
        _ROUTE, look("#routeDatePicker", "Pick the day."),
        look("#routeStopsList", "A route is made of that day's jobs. So to add a stop, give the job this day: add it on the Jobs page, or open the job there and change its date."),
        you("#routeTodayBtnRoute", "Then come back and press this. The new stop gets the best place in the order. It costs no AI credits. That one is yours."),
        example="Add the Jane Smith job to tomorrow's route"),
    "route_change": G(
        "change a route that is already approved", ("change edit fix undo un unapprove", "route routes", "approved approve unapprove already sent"),
        _ROUTE, look("#routeDatePicker", "Pick the day."),
        look("#routeUnapproveBtn", "Press Un-approve first. Then nobody follows the old route while you change it.", skip=True),
        look("#routeStopsList", "Now move the stops: drag one, or use the arrows. The bin takes a stop off, and the job stays."),
        look("#routeApproveBtn", "Then approve it again.", skip=True),
        you("#routeEmailRouteBtn", "Last, send the crew the new one with this button. These presses are all yours."),
        example="Un-approve today's route and move Jane Smith to the first stop"),
    "week_plan": G(
        "plan the whole week", ("plan sort organize group", "week weekly", "-repeat -recurring -letter -report"),
        _ROUTE, press("[data-testid=route-week-plan-btn]", "Plan Week puts jobs that are near each other on the same day.", "#wpWeek"),
        look("#wpWeek", "Pick any day of the week you mean."),
        look("#wpCopy", "Copy week prompt. Paste it into Claude, Grok or Muse. It suggests moves for the jobs whose day is flexible."),
        you("#wpCheck", "When your AI says it's done, press Check for suggestions. Tick the moves you like and approve them. Those are yours to press, and nothing moves before that."),
        who="staff", example="Which jobs next week are close together?"),
    "maps": G(
        "open the route in Maps", ("open see get show use", "maps map directions navigation", "-satellite -plan -full"),
        _ROUTE,
        look("#routeApproveBtn", "When the route is approved, it gets one link with all its stops in order.", skip=True),
        look("#routeEmailRouteBtn", "This emails the route with that link. Tap the link on the phone, and Maps drives you from stop to stop."),
        press(_J("jobs"), "For one job only, the Jobs page.", "#screen-jobs.active"), _PICK_JOB,
        you("#jobModal button", "Then press Open in Maps, at the bottom of the job. That one is yours.", has="Open in Maps"),
        example="Give me the Maps link for today's route"),
    "trip_fix": G(
        "fix a wrong trip or a missing day", ("fix correct change edit remove delete missing wrong", "trip trips mileage miles", "-job -jobs"),
        _MI, look("[data-testid=mi-gaps]", "Needs fix lists the days where something is missing. Press Fix there.", skip=True),
        look("#miRangeSelect", "Pick the days to look at. Then tap a trip in the list to change it, add a stop to it, or remove it. It asks why, because the tax office wants to know.", _NO_MI),
        you("#miToolsRow button", "Is a whole day wrong or missing? Press Recalculate a day. It makes the trips again from the clock times. That one is yours.", has="Recalculate a day"),
        example="Change yesterday's trip to Home Depot to 14 miles"),
    "odometer": G(
        "enter an odometer reading", ("enter add record log put", "odometer reading"),
        _MI, you("[data-testid=mi-vehicles]", "Your vehicles are here. Press Odometer next to the right one, type what it shows, and save. Those are yours. No vehicle yet? Press + Add first.",
                 missing=_NO_MI),
        example="The truck's odometer is at 48,210"),
    "vehicle": G(
        "add a vehicle", ("add new enter put set create", "vehicle vehicles truck trucks van car", "-carplay -lexi -siri -odometer -android"),
        _MI, press("[onclick='miAddVehicleForm()']", "Vehicles, and + Add opens an empty one.", "#miV_vin", _NO_MI),
        look("#miV_vin", "The VIN. It's on the driver's door frame and on the registration."), look("#miV_nick", "A name you know it by, like White truck."),
        look("#miV_odo", "What the odometer shows now."),
        you("[data-testid=mi-save-vehicle]", "Then press Add vehicle. That one is yours."),
        example="Add a vehicle: white Ford F-150, and I'll read you the VIN"),
    "mile_lock": G(
        "lock a month of mileage", ("lock unlock close", "month months year mileage miles"),
        _MI, press("[onclick='miLockForm()']", "Lock a month, under Owner tools. Do it when you've checked that month.", "#miL_p", _NO_MI),
        look("#miL_p", "Which month, or a whole year."),
        you("#miSheetBody button", "Then press Lock. That one is yours. A locked month can't be changed, until you unlock it here.", has="Lock"),
        who="owner", example="Lock my mileage for November"),
    "mile_export": G(
        "get my miles as an Excel file", ("get export download print save send", "mile miles mileage trip trips", "excel pdf csv spreadsheet file log report accountant tax taxes"),
        _MI, look("#miRangeSelect", "Pick the days: a month, or this year.", _NO_MI),
        you("[data-testid=mi-export] button", "Then press Excel, or PDF beside it. That one is yours. It's the mileage log your accountant asks for.", has="Excel"),
        example="Give me this year's mileage log as an Excel file"),
    "trip_history": G(
        "see who changed a trip", ("who history", "changed edited change history", "trip trips mileage miles something"),
        _MI, look("#miRangeSelect", "Pick the days to look at.", _NO_MI),
        you("#miContent", "Tap the trip in this list, then Change history at the bottom. It shows who changed it, when, and why. This is kept for trips only."),
        example="Who changed the Home Depot trip?"),
    "jobs_agent": G(
        "approve or reject what the Jobs agent suggests", ("approve reject answer check see", "agent agent's", "-key -folder -ticket -tickets"),
        press(_J("agent"), "First, the Agent page.", "#agStatus", "The Agent page is for managers and the owner."),
        look("#agStatus", "Whether it's on, and what it has spent this month."),
        you("#screen-agent", "What it wants to do is listed here, under this. Read it, then press Approve, Edit or Reject. Those are yours. In practice mode you only rate it."),
        who="manager", example="What is the agent waiting for?"),
    "delete_customer": G(
        "delete a customer", ("delete remove erase", "customer customers client clients", "-job -quote -invoice -list -spreadsheet -lead"),
        press(_J("sheet"), "First, Database.", "#sheetTabs [data-sheet]", "The Database page is for the office. Ask the owner or a manager."),
        press("#sheetTabs [data-sheet=Customers]", "Then the Customers tab.", "#showInactiveBtn"),
        look(".sheet-row-edit-btn[data-sheet=Customers]", "Stopped working for someone? Press Edit on that row and set the status to Inactive. They leave the list, and their history stays. That's enough most of the time.",
             "There are no customers in the list yet."),
        you("#showInactiveBtn", "To take them out for good: press Show Inactive, then Delete on that row. It takes their jobs and invoices too, and it can't be undone. Those are yours."),
        who="manager", example="Set Jane Smith to inactive"),
    "customer_back": G(
        "bring back a customer", ("bring put make set restore", "customer customers client clients", "back inactive active restore", "-list"),
        press(_J("sheet"), "First, Database.", "#sheetTabs [data-sheet]", "The Database page is for the office. Ask the owner or a manager."),
        press("#sheetTabs [data-sheet=Customers]", "Then the Customers tab.", "#showInactiveBtn"),
        you("#showInactiveBtn", "Press Show Inactive. Then press Edit on that customer, set the status to Active, and press Save Changes. Those are yours. All their old jobs are still there."),
        who="staff", example="Set Jane Smith to active again"),
}

# ==== CRM ==============================================================================================================
_SRC = [_crm("sources", "First, the Lead sources tab.", _t("crls-plan")), you(_t("crls-card"), "Tap the source. I'll wait.", _t("crls-spend"))]
CRM = {
    "crm_import": G(
        "bring in a list of customers", ("bring import add upload load", "list spreadsheet csv excel file", "customer customers lead leads contacts people"),
        _crm("sales", "First, the Sales tab.", _t("crm-import")),
        look(_t("crm-import"), "Bring in a list. Save your spreadsheet as CSV first. It needs a column for the email or the phone."),
        you(_t("crm-import") + " label", "Then pick the file here. That one is yours. They come in as leads, and anyone you have already is skipped. From QuickBooks? Ask Claude to bring them in."),
        who="manager", example="Bring my customers in from QuickBooks"),
    "crm_inactive": G(
        "bring back or put away a customer", ("bring put set make restore", "customer customers client", "back away inactive active restore", "-list -lead"),
        _crm("customers", "First, the Customers tab.", "#crmCustList"),
        look("#crmBody .crm-seg button", "Inactive shows the ones you put away.", has="Inactive"),
        you("#crmCustList .crm-li", "Tap the customer. I'll wait.", _t("crm-edit-customer"), "There are no customers in this list."),
        press(_t("crm-edit-customer"), "This opens the status.", "#crmEditStatus"),
        look("#crmEditStatus", "Active brings them back. Inactive puts them away and keeps their history. Do not contact stops all messages."),
        you(_t("crm-edit-save"), "Then press Save. That one is yours. Deleting someone for good is done in the Jobs app, under Database, Customers."),
        who="staff", example="Set Jane Smith to active again"),
    "crm_contact": G(
        "add another contact to a customer", ("add another second new put", "contact contacts", "-emergency -list -spreadsheet"),
        _crm("customers", "First, the Customers tab.", "#crmCustList"),
        you("#crmCustList .crm-li", "Tap the customer. I'll wait.", _t("crm-add-contact"), "There are no customers in the list yet."),
        press(_t("crm-add-contact"), "+ Add contact, for a husband, a wife or an office manager.", "#crmContactName"),
        look("#crmContactName", "Their name. What they do and how to reach them is just below."),
        you(_t("crm-contact-save"), "Then press Add contact. That one is yours."),
        who="staff", example="Add Tom as a second contact for Jane Smith, 386-555-0102"),
    "crm_unknown": G(
        "link a message from an unknown number to a customer", ("link match connect join", "message messages text number unknown", "customer customers client unknown"),
        _crm("messages", "First, the Messages tab.", _t("crm-msg-all")),
        look(_t("crm-unknown"), "New people: these came from someone who isn't a customer yet.", skip=True),
        you(_t("crm-msg-all"), "When a stranger writes, their message stands right below, under New people. Press Link to customer and pick who it is, or Make a lead. Those are yours."),
        who="staff", example="The text from 386-555-0144 is from Jane Smith"),
    "crm_convert": G(
        "turn a lead into a customer", ("turn make convert change", "lead leads", "customer customers client"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-lead")),
        press("[onclick*=\"crmShow('leads')\"]", "Leads.", "#crmBody [onclick^='crgLeadSheet(']"),
        you("#crmBody [onclick^='crgLeadSheet(']", "Tap the lead. I'll wait.", _t("crg-convert"), "There are no open leads right now."),
        you(_t("crg-convert"), "Then press They bought. That one is yours. It makes the customer, and the Jobs app has them too."),
        who="staff", example="Zoe Miller bought, make her a customer"),
    "crm_won": G(
        "mark a sale won or lost", ("mark set record close", "won lost win lose sale sales deal", "-ticket -month"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-deal")),
        you(_t("crg-deal"), "Tap the sale. I'll wait.", _t("crg-won"), "There are no open deals at this step. Pick another step above the list, or add a deal first."),
        you(_t("crg-won"), "Then press Won it, or Lost it beside it. It asks why you lost one. Those are yours."),
        who="staff", example="The Jane Smith deal is won"),
    "crm_bidarea": G(
        "set the area to search for bids", ("set change choose pick", "area zip miles distance far where", "bid bids search scout", "-people -clock"),
        _crm("bids", "First, the Public bids tab.", "#crgAreaZip"),
        look("#crgAreaZip", "Your ZIP code."), look("#crgAreaMiles", "How many miles you'd drive for a job."), look("#crgAreaStates", "Only some states? Name them here, or leave it empty."),
        you(_t("crg-area-save"), "Then press Save area. That one is yours."),
        who="manager", example="Search for bids within 40 miles of 32168"),
    "crm_bidsites": G(
        "approve the bid sites it searches", ("approve add pick choose allow find", "site sites", "bid bids searches scout"),
        _crm("bids", "First, the Public bids tab.", _t("crg-sub-sites")),
        press(_t("crg-sub-sites"), "Bid sites.", _t("crg-sites-find"), "The bid sites are for managers and the owner.", nav=True),
        look(_t("crg-sites-add"), "Know a site yourself? Add it here."),
        you(_t("crg-sites-find"), "Find more sites looks for the ones near you. Then press Approve on each one that fits. Those are yours. Only approved sites are searched."),
        who="manager", example="Which bid sites are waiting for my OK?"),
    "crm_pursue": G(
        "go after a bid and start its bid package", ("go start pursue begin", "bid bids", "after package pursue", "-form -fill -area"),
        _crm("bids", "First, the Public bids tab.", _t("crg-bids-intro")),
        look(_t("crg-ready"), "Can we bid? These have all you need, and these are missing a license or insurance.", skip=True),
        look(_t("crg-bids-intro"), "The bids are listed below. Tap one to read what it asks for."),
        you(_t("crg-bids-intro"), "In the bid, press Go after it. It asks once more, then the Estimator gets the project and the bid package. That one is yours."),
        who="manager", example="Go after the City Hall window cleaning bid"),
    "crm_webbutton": G(
        "put a Request-a-bid button on my website", ("put add get make", "button page form link", "website web site"),
        _crm("sources", "First, the Lead sources tab.", _t("crls-request")),
        look(_t("crls-request-onoff"), "Your own page where people ask for a price. Turn it on here first.", "This part is for managers and the owner."),
        look(_t("crls-request-edit"), "Your words, and the services they can pick."),
        you(_t("crls-request"), "Once it's on, Button for your website is here too. Copy what it gives you and paste it on your web page. Those are yours."),
        who="manager", example="Is my request page on?"),
    "crm_newsource": G(
        "add a lead source that isn't listed", ("add new make create", "source sources", "-spend -spent"),
        _crm("sources", "First, the Lead sources tab.", _t("crls-add")),
        press(_t("crls-add"), "At the bottom of the page: Add a source that isn't listed.", "#crlsAName", "Adding one is for managers and the owner."),
        look("#crlsAName", "What it is, for example a Facebook group or door hangers."), look("#crlsAUrl", "Its web address, if it has one."),
        you(_t("crls-add-save"), "Then press Add. That one is yours."),
        who="manager", example="Add a lead source: the Edgewater Facebook group"),
    "crm_spend": G(
        "record what I spent on a lead source", ("record add enter put log", "spent spend cost paid", "source sources ads ad advertising leads yelp google thumbtack"),
        *_SRC, press(_t("crls-spend"), "Add spend.", "#crlsAmt"),
        look("#crlsMonth", "Which month."), look("#crlsAmt", "How much you paid them."),
        you(_t("crls-spend-save"), "Then press Save. That one is yours. Now you can see what each new job from there costs you."),
        who="manager", example="I spent 120 dollars on Yelp this month"),
    "crm_trial": G(
        "try a lead source and stop the trial", ("try test trial stop start", "source sources trial", "-subscription"),
        *_SRC, look(_t("crls-try"), "Try it. You set how many days and how much you'd spend.", skip=True),
        you("#crmSheet", "While you're trying it, this card has three buttons: Keep it, 2 more weeks, and Stop the trial. They're yours. It tells you when the time is up."),
        who="manager", example="Try Thumbtack for 30 days with 150 dollars"),
    "crm_plan": G(
        "make a marketing plan", ("make create start new add", "plan plans", "marketing season campaign"),
        _crm("marketing", "First, the Marketing tab.", _t("crg-plan-new")),
        press(_t("crg-plan-new"), "Make a plan.", _t("crg-plan-make")),
        look("#crmSheet .crg-opt", "Pick a ready-made one. Each has a goal and its steps."), look("#crgStart", "When it starts."), look("#crgBudget", "What you want to spend, if anything."),
        you(_t("crg-plan-make"), "Then press Make the plan. That one is yours. You look it over before anything goes out."),
        who="manager", example="Make a spring marketing plan with 200 dollars"),
    "crm_referral": G(
        "record who referred a customer", ("record add enter note thank put set", "referral referrals referred refer recommended"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-lead")),
        press(_t("crg-new-lead"), "New lead.", "#crgRefBtn"), look("#crgName", "The new person's name and phone."),
        look("#crgRefBtn", "And here, pick the customer who sent them."),
        you(_t("crg-lead-save"), "Then press Save lead. That one is yours. On the Marketing tab, Thank a referral writes the thank-you."),
        who="staff", example="Jane Smith sent us Tom Jones"),
    "crm_connect": G(
        "connect my email and texting to the CRM", ("connect set setup link", "email texting texts text sms", "crm texting messages"),
        _crm("settings", "First, the CRM's Settings tab.", _t("crm-connections")),
        you(_t("crm-connections"), "Connections shows what works and what doesn't yet. Tap a line that says Set up, and it gives you the steps. Passwords are only typed in the AI-Prowler window on your PC, never here and never to me. That part is yours."),
        who="manager", example="Is my texting working?"),
    "crm_agent": G(
        "approve or reject what the CRM agent suggests", ("approve reject answer check see", "agent agent's", "-key -folder -ticket -tickets"),
        _crm("agent", "First, the Agent tab.", "#crcAgStatus"),
        look("#crcAgStatus", "Whether it's on, and what it has spent this month.", "The Agent tab is for managers and the owner."),
        you(_t("crm-agent"), "What it wants to do is listed here. Read it, then press Approve, Edit or Reject. Those are yours. In practice mode you only rate it."),
        who="manager", example="What is the CRM agent waiting for?"),
}

# ==== Service Desk =====================================================================================================
DESK = {
    "desk_approve": G(
        "approve, move or decline a booking", ("approve decline move accept confirm answer change", "booking bookings", "-online"),
        look("#tabs", "When someone books a visit, a tab To approve shows up in this row."),
        press("#tabs .tab[data-filter=bookings]", "Here it is.", "", skip=True, nav=True),
        you("#app", "Each booking there has the time they want. Press Approve, or pick another time and press Suggest this time, or Decline. Those are yours, and the customer hears about it."),
        who="staff", example="Which bookings are waiting for me?"),
    "desk_reopen": G(
        "reopen a closed ticket", ("reopen again back", "ticket tickets", "-close -backup"),
        _desk("closed", "First, Closed: the tickets that are done."),
        you("#app", "Open the ticket here, then press Assigned. That one is yours. It asks why, and the ticket goes back to work. The customer can do it too, for 7 days."),
        example="Reopen ticket T-0012, it's streaky again"),
    "desk_status": G(
        "send the customer a link to see the status", ("send give copy get share", "status link", "customer customers ticket tickets", "-website -web"),
        _desk("open", "First, Open."), _TICKET,
        look("#lnk", "Copy status link. Paste it in a text or an email.", skip=True),
        you("#app .card", "On a customer's ticket, Copy status link is in this first part. Press it, and paste the link in a text or an email. Those are yours. There they see how far it is, without signing in."),
        example="Send Jane Smith the status of ticket T-0012"),
    "desk_watch": G(
        "add someone who should be kept informed", ("add keep put tell let", "informed watcher watchers watch watching loop posted"),
        _desk("open", "First, Open."), _TICKET,
        look("#wCard", "Watchers get an email each time the ticket moves on."), look("#wEmail", "Type a name or an email address."),
        you("#wAdd", "Then press Add. That one is yours."),
        example="Keep Sam informed about ticket T-0012"),
    "desk_chat": G(
        "set up the customer chat assistant", ("set setup turn start use", "chat chatbot", "-lexi -claude"),
        _desk("settings", "First, the Settings tab.", "#agSave"),
        look("[data-agb=agent_enabled]", "The agent has to be on. It works on your Agent API Key."), look("[data-ag=agent_ask_who]", "Who may ask it something."),
        look("[data-agb=agent_ask_services]", "What it may talk about: your services, and your products."),
        look("#agAskContextFile", "A text file with things it should know, like your rules and your hours."),
        you("#agSave", "Then press Save agent settings. That one is yours. Try it on your own request page first."),
        who="owner", server=False, example="Is the customer chat on?"),
    "desk_import": G(
        "bring in tickets from a file", ("bring import load", "ticket tickets"),
        _desk("settings", "First, the Settings tab.", "#impFile"),
        look("#impFile", "Under Data, pick the file: Excel, CSV, or an export from another Service Desk."),
        you("#impDry", "Then press Check file. It tells you what it found, and only then you can press Import now. Those are yours. An import can be undone just below."),
        who="owner", server=False, example="How many tickets do I have?"),
    "desk_restore": G(
        "restore a Service Desk backup", ("restore recover", "desk ticket tickets"),
        _desk("settings", "First, the Settings tab.", "#bkList"),
        you("#bkList", "Your backups are here. Press Restore next to one. It asks if you want one ticket or everything back. Those are yours. It makes a safety copy first."),
        who="owner", server=False, example="When was my last ticket backup?"),
}


# ==== Estimator ========================================================================================================
def _step(k, say, wait="", skip=False):
    """A step of the open project, in the menu."""
    return [press("#menu-toggle", "The menu.", "#nav.open", skip=True), press(f"#nav a[data-step={k}]", say, wait, "That part isn't in your menu. It may not be for your role.", skip=skip, nav=True)]


_OPEN = [*_est("projects", "First, Projects.", "#new-title"), _PROJECT]
_PLANS = [*_OPEN, *_step("plans", "Plans and drawings.", "#drawings-files")]
_MEASURE = [*_OPEN, *_step("measure", "Measure.")]
_ESTIMATE = [*_OPEN, press("#project-estimate", "Open the estimate.", "#estimate-actions")]
_WIN_AI = "It's switched on in the AI-Prowler window, on the Estimator tab, under AI agents and budget."
ESTIMATOR = {
    "est_scale": G(
        "set the scale of a drawing", ("set fix read enter check calibrate change", "scale scales"),
        *_PLANS,
        look("#scales-start", "Read the scales finds each drawing and reads its scale. You check them before you approve them.", skip=True),
        you("#drawings-files", "By hand: click the drawing on this page. Type the scale the way it's written on the plan and press Set. Or press Calibrate and click both ends of a length you know. Those are yours."),
        who="staff", example="Which sheets still need a scale?"),
    "est_count": G(
        "count all the same symbols", ("count find", "symbol symbols same like outlets lights fixtures doors windows"),
        *_MEASURE, look("#bp-tools", "The tools.", skip=True),
        you("#main h2", "On the plan, right-click one of the symbols, then press Count all like this: on this sheet, or on every sheet. It shows what it found, and you save the count. Those are yours."),
        who="staff", example="How many outlets are on the Garcia plans?"),
    "est_names": G(
        "fix sheet names", ("fix change rename correct name edit", "sheet sheets", "-scale"),
        *_PLANS, look("#names-start", "Name the sheets reads the number and the title from each sheet. You check the list before it renames any.", skip=True),
        you("#drawings-files", "One at a time works too: click the name under a drawing on this page, type the right one and press Enter. That one is yours."),
        who="staff", example="Rename sheet 3 to A-101 Floor Plan"),
    "est_ai": G(
        "let the AI measure the plans", ("let have use make start", "ai agent agents", "measure measures measuring takeoff plans plan", "-symbol -report"),
        *_OPEN, *_step("trades", "Trade by trade.", skip=True),
        you("#main h2", "With plans read in, Trade by trade is in the menu. Each trade has its sheets there. Press AI measure this sheet next to one. That one is yours, and it costs a little on your Agent API Key. " + _WIN_AI),
        who="staff", example="Measure the drywall on the Garcia plans"),
    "est_accept": G(
        "approve or change what was measured", ("approve reject change correct check", "measured measurement measurements measure takeoff", "-company"),
        *_MEASURE,
        you("#main h2", "Click a measurement in the list beside the plan. It lights up on the drawing. Under Detail, press Approve, Correct or Reject. Those are yours. Only what you approve gets a price."),
        who="staff", example="Which measurements are waiting for my OK?"),
    "est_import": G(
        "bring in a takeoff from Bluebeam or PlanSwift", ("bring import load get use", "bluebeam planswift zztakeoff takeoff takeoffs", "-measure -report -export -print"),
        *_PLANS,
        you("#drawings-files", "Press this one to go to the files. A PDF with Bluebeam's measurements in it goes in like any plan.", "#project-plans"),
        you("#project-plans", "Then open the plan here and press Import a takeoff. It takes what's in the PDF, or a CSV or Excel file from PlanSwift, zzTakeoff or Bluebeam. You approve each line. Those are yours."),
        who="staff", example="Tap + here, add the Bluebeam file, and say: bring this takeoff into the Garcia project"),
    "est_takeoffreport": G(
        "make a takeoff report", ("make get print export create send", "takeoff takeoffs measurements quantities", "report pdf excel print"),
        *_est("reports", "First, Reports.", "#report-tabs"),
        press("#report-tabs a[data-tab=takeoff]", "Then the takeoff report.", "#report-body"),
        you("#report-body", "Pick the project here. It lists what you should check first. Below that, press Export the takeoff report: a PDF with pictures, or Excel. That one is yours."),
        who="staff", example="Make a takeoff report for the Garcia project"),
    "est_satellite": G(
        "measure a job on the satellite map", ("measure highlight mark draw see use", "satellite map maps", "-route -stop"),
        *_est("quick", "First, Quick estimate.", "#quick-module"),
        you("#quick-module", "Pick a service here, such as pressure washing. I'll wait.", "#quick-price"),
        look("#job-map", "Satellite map. Type the address, then draw over the driveway or the roof. It works out the size.", skip=True),
        you("#quick-price", "For services, Satellite map is on this page. The size you drew goes into the answers. Then press this for the price. Those are yours."),
        who="staff", example="Quick estimate: pressure wash the driveway at 12 Main Street, Edgewater"),
    "est_rules": G(
        "check licenses, permits and tax for a job", ("check see find look review", "license licenses permit permits tax taxes code inspection", "-revenue -owe -form"),
        *_ESTIMATE, look("#tax-review", "Tax review: the sales tax for this address, and who has to pay it.", skip=True),
        look("#tax-run", "Run it here.", skip=True),
        you("#estimate-actions", "On this page, each trade has an Inspection review: the building code, the permits and the licenses for that ZIP code. Under it is the Tax review. Press Run on each. Those are yours. " + _WIN_AI),
        who="staff", example="Do I need a permit for the Garcia roof?"),
    "est_quotephoto": G(
        "put photos of the job in a quote", ("put add show include", "photo photos picture pictures", "quote quotes estimate estimates bid"),
        *_OPEN, look("#project-pictures", "The pictures and maps of the job are here. Add them first.", skip=True),
        you("#director-panel", "Before you approve the price, the Director shows the pictures here. Tick the ones the customer should see, and they're printed in the quote. Those are yours."),
        who="staff", example="Tap + here, add the picture, and say: put this on the Garcia estimate"),
    "est_won": G(
        "turn a won quote into a job", ("turn make convert change", "quote quotes estimate estimates bid", "job jobs won"),
        *_OPEN,
        you("#director-panel", "When the quote is sent, the Director has a button here: Customer said yes. Press it. Then it asks for the customer and the day, and makes the job in the Jobs app. Those are yours."),
        who="staff", example="The Garcias said yes, make it a job for Monday"),
    "est_changeorder": G(
        "make a change order", ("make create add write new do", "order orders", "change", "-route -stop"),
        *_ESTIMATE, look("#estimate-change-order", "Change order.", skip=True),
        you("#estimate-actions", "Once the customer has said yes to the quote, Change order is one of these buttons. Say what's extra, and it makes a small estimate for just that. Those are yours. The signed quote stays as it is."),
        who="staff", example="Make a change order for the Garcia job: 10 more feet of patio"),
    "est_version": G(
        "make a new version of a quote", ("make create new", "version versions revision copy", "-lexi -prowler"),
        *_ESTIMATE, look("#estimate-revise", "New version.", skip=True),
        you("#estimate-actions", "When the estimate is approved, these buttons have New version and Reopen for changes. A new version is a copy you can change, and the old one stays. Those are yours."),
        who="staff", example="Make a new version of the Garcia estimate without the garage"),
    "est_bidform": G(
        "fill in a public bid package", ("fill complete finish do prepare", "bid bids form package", "public package form agency"),
        *_est("bid_packages", "First, Public bids.", "#bp-new-title"),
        look("#bp-new-title", "Start one here: what it's for, who's asking, and the day it's due. Or open one from the list."),
        look("#bp-new-url", "The link to the bid's page."),
        you("#bp-new-start", "Then press Start bid package. On its page, add the papers, let the AI read them, and work down the checklist. Show the fill sheet gives you each number for their form. Signing and sending it is yours."),
        who="manager", example="What's missing for the City Hall bid?"),
    "est_spec": G(
        "check an addendum or a new spec", ("check compare read see use", "addendum addenda spec specs specification specifications"),
        *_ESTIMATE, look("#spec-check", "Spec check.", skip=True),
        you("#main h2", "Spec check is on this page, for a construction trade. Add the old spec if you have it, then the new one or the addendum. It lists what changed and what that does to your price. The presses are yours, and nothing changes by itself."),
        who="staff", example="What does addendum 2 change on the Garcia estimate?"),
}

# ==== HR Admin and HR Portal (company server only) =======================================================================
HR_ADMIN = {
    "hr_login": G(
        "give an employee an AI-Prowler login", ("give add link connect set make", "login logins sign-in signin access account", "employee employees someone person staff"),
        *_hr("employees", "Then Employees.", "#btn-add-emp"),
        look("#btn-add-emp", "The person has to be on this list first."),
        you("#tab-employees", "Open the person, then the Info tab, and tap AI-Prowler login. Pick their user and save. Those are yours. The user itself is made in the AI-Prowler window on the server, on the Admin tab, with Add User."),
        who="manager", server=True, example="Which employees have no login yet?"),
    "hr_candidate": G(
        "add someone who applied", ("add enter put record new", "applied applicant applicants candidate candidates applying"),
        *_hr("recruiting", "Then Recruiting.", "#rsnav-pipeline"),
        press("#rsnav-pipeline", "Pipeline: everyone who applied, step by step.", "[onclick^='openAddCandidateAtStage(']"),
        you("[onclick^='openAddCandidateAtStage(']", "Press the + at the step they're at. Put in the name, the phone and the job, then add them. Those are yours. A position has to be open first."),
        who="manager", server=True, example="Who applied this week?"),
    "hr_interview": G(
        "set up an interview", ("set setup schedule plan make add", "interview interviews"),
        *_hr("recruiting", "Then Recruiting.", "#rsnav-interviews"),
        press("#rsnav-interviews", "Interviews.", "[onclick='openScheduleInterview()']"),
        press("[onclick='openScheduleInterview()']", "+ Schedule Interview.", "#int-cand"),
        look("#int-cand", "Who it is."), look("#int-dt", "The day and time."), look("#int-type", "By phone, by video or in person."), look("#int-who", "And who talks to them."),
        you("[onclick='saveInterview()']", "Then press Schedule. That one is yours. Two buttons above it write the emails for you."),
        who="manager", server=True, example="Which interviews are coming up?"),
    "hr_offer": G(
        "send an offer letter", ("send make write create give", "offer offers"),
        *_hr("recruiting", "Then Recruiting.", "#rsnav-offers"),
        press("#rsnav-offers", "Offers.", "[onclick='openCreateOffer()']"),
        you("[onclick='openCreateOffer()']", "Press Create Offer. I'll wait.", "#of-cand"),
        look("#of-cand", "Who it's for. Only people at the Interview or Offer step are in this list."), look("#of-salary", "The pay."), look("#of-start", "The first day."),
        look("[onclick='_offGenerateLetter()']", "This writes the letter."),
        you("[onclick='saveOffer()']", "Press Create Offer first. The email button above it then opens the letter in your own email. Sending is yours."),
        who="manager", server=True, example="Which offers are still open?"),
    "hr_attendance": G(
        "record someone as late or absent", ("record mark log enter put add", "late absent absence sick attendance missed"),
        *_hr("attendance", "Then Time and Attendance.", "[onclick='openLogAttendance()']"),
        press("[onclick='openLogAttendance()']", "The + at the top.", "#att-emp"),
        look("#att-emp", "Who."), look("#att-date", "Which day."), look("#att-status", "Late, absent or time off."), look("#att-note", "And why, if you know."),
        you("[onclick='saveAttendance()']", "Then press Log. That one is yours."),
        who="manager", server=True, example="Who was late this week?"),
    "hr_payroll": G(
        "choose or change our payroll company", ("choose change set pick add", "payroll", "-stub -bank"),
        *_hr("payroll", "Then Payroll.", "[onclick='togglePayrollShowcase()']"),
        press("[onclick='togglePayrollShowcase()']", "Change payroll platform.", "#payroll-showcase-grid"),
        you("#payroll-showcase-grid", "Pick the one you use. That one is yours. It's only a link to them: AI-Prowler doesn't sign you up and doesn't run the pay."),
        who="owner", server=True, example="Which payroll company do we use?"),
    "hr_benefits": G(
        "add someone's benefits", ("add enter set change put", "benefit benefits insurance dental vision 401k", "-license -bond -see"),
        *_hr("benefits", "Then Benefits.", "#ben-nav-employees"),
        press("#ben-nav-employees", "Employee Benefits.", "#ben-body"),
        you("#ben-body", "Press Edit on the person. Pick the benefit at the top, set if they're in or not, fill it in and save. Those are yours. They see it in the HR Portal."),
        who="manager", server=True, example="Who has dental insurance?"),
    "hr_pip": G(
        "start an improvement plan", ("start make write add create", "improvement pip pips"),
        *_hr("performance", "Then Performance.", "#perf-nav-pips"),
        press("#perf-nav-pips", "PIPs. That's short for performance improvement plans.", "[onclick='_perfOpenPIP()']"),
        you("[onclick='_perfOpenPIP()']", "Press New PIP. Pick the person, write what has to get better and by when, and save. Those are yours. Talk to them before they read it."),
        who="manager", server=True, example="Who is on an improvement plan?"),
    "hr_goal": G(
        "set a goal or give praise", ("set add give make write", "goal goals praise recognition award thanks"),
        *_hr("performance", "Then Performance.", "#perf-nav-goals"),
        press("#perf-nav-goals", "Goals.", "[onclick='_perfOpenGoal()']"), look("[onclick='_perfOpenGoal()']", "Add Goal: who, what, and by when."),
        press("#perf-nav-recognition", "And Recognition, for praise.", "[onclick='_perfOpenRecognition()']"),
        you("[onclick='_perfOpenRecognition()']", "Give Recognition: pick the person and say what they did well. That one is yours."),
        who="manager", server=True, example="Which goals are not done yet?"),
    "hr_training": G(
        "give someone a training to do", ("give assign add set", "training trainings course courses", "-see -finish"),
        *_hr("tasks", "Then Admin Tasks.", "[onclick='openCreateTask()']"),
        press("[onclick='openCreateTask()']", "The + makes a task.", "#ct-title"),
        look("#ct-title", "Name the training here."), look("#ct-emp", "Who has to do it."), look("#ct-due", "And by when."),
        you("[onclick='doCreateTask()']", "Then create it. That one is yours. When they've done it, keep their certificate under Training."),
        who="manager", server=True, example="Who hasn't finished the safety training?"),
    "hr_deadline": G(
        "add a deadline", ("add set enter put new", "deadline deadlines"),
        *_hr("compliance", "Then Compliance.", "#comp-nav-deadlines"),
        press("#comp-nav-deadlines", "Deadlines.", "[onclick='_compOpenDeadline()']"),
        press("[onclick='_compOpenDeadline()']", "+ Add Deadline.", "#dl-title"),
        look("#dl-title", "What has to be done, like a report to the state."), look("#dl-date", "And by when."),
        you("[onclick='_compSaveDeadline()']", "Then press Add Deadline. That one is yours."),
        who="manager", server=True, example="Which deadlines are coming up?"),
    "hr_incident": G(
        "close an incident report", ("close finish resolve answer end", "incident incidents accident accidents"),
        *_hr("incidents", "Then Incident Reports.", "#incidents-list"),
        press("[onclick^=\"filterIncidents('open'\"]", "Open: the ones still waiting."),
        you("#incidents-list", "Tap a report to read it. At the bottom, press Under Review while you look into it, and Resolved when it's done. Those are yours."),
        who="manager", server=True, example="Which incident reports are open?"),
    "hr_shiftrequest": G(
        "answer a schedule change request", ("answer approve deny see", "schedule shift shifts", "change request requests swap", "-time -off"),
        *_hr("schedule", "Then Schedule.", "#schedule-change-requests-list"),
        you("#schedule-change-requests-list", "The requests are here at the top: what they work now and what they'd like. Press Approve or Deny. Those are yours."),
        who="manager", server=True, example="Who wants to change their schedule?"),
    "hr_states": G(
        "change the states we work in", ("change set add choose", "state states", "-status -ticket"),
        *_hr("settings", "Then Settings.", "[onclick='openStateRules()']"),
        you("[onclick='openStateRules()']", "Press Configure Work States and tick each state where someone works. Those are yours. The papers and rules you need go by it."),
        who="owner", server=True, example="Which states are we set up for?"),
    "hr_backup": G(
        "back up HR", ("back backup backups", "hr employee employees"),
        *_hr("settings", "Then Settings.", "#bk-now-btn"),
        look("#bk-dir", "The folder for the copies. Best is another drive."), look("#bk-schedule", "How often it's done by itself."),
        you("#bk-now-btn", "Or press Back up now. That one is yours. It copies everyone's records and papers."),
        who="owner", server=True, example="When was the last HR backup?"),
}
_TEAM = [*_hp("my-team", "My Team: who works for you, and who is out today."),
         look("#page-my-team", "This list is for looking only.", skip=True)]
_TEAM[1]["skip"] = True                                       # only managers have it in their menu
_WRITE = [*_hp("messages", "Then Messages.", "#portal-msg-body"), look("#portal-msg-body", "Write it here, with the name and the days.")]
_WRITE[0]["at"] = "body:not(:has(.sidebar.mobile-open)) #mobile-menu-btn"        # no My Team in the menu: it is still open, a press would shut it
HR_PORTAL = {
    "hp_late": G(
        "tell HR I'm late or can't come in", ("tell let say report call", "late absent sick come", "-time -customer -accident"),
        *_hp("timeclock", "First, Time Clock.", "#clock-btn"),
        look("[onclick=\"selfReportAttendance('late')\"]", "On your way, but late? Press Running Late."),
        you("[onclick=\"selfReportAttendance('absent')\"]", "Not coming at all? Press Out Today. Those are yours to press, and HR sees it right away."),
        server=True, example="Tell HR I'm running late"),
    "hp_sign": G(
        "read and sign a document", ("sign read confirm review", "document documents paper papers policy handbook announcement"),
        *_hp("docs", "First, Documents.", "#docs-mine"),
        look("#docs-mine", "Your own papers from HR. Tap one to open it. If it has to be signed, sign it and give it back to HR."), look("#docs-company", "And the company's files."),
        *_hp("feed", "Then Home, the news from HR."),
        you("#page-feed", "If HR wants to know that you've read something, it has a button here: I've reviewed this. That one is yours."),
        server=True, example="Is there anything I still have to read?"),
    "hp_training": G(
        "finish a training", ("finish do take start complete", "training trainings course courses"),
        *_hp("trainings", "First, Trainings.", "#trn-required"),
        look("#trn-required", "The ones you have to do, with the date. Tap one to open it."),
        you("#trn-required", "Go through the pages, and press the button at the end that says you've finished. That one is yours. HR sees it's done."),
        server=True, example="Which trainings do I still have to do?"),
    "hp_benefits": G(
        "see my benefits", ("see find check what look show", "benefit benefits insurance dental vision 401k"),
        *_hp("pay", "First, Pay and Benefits.", "#pyb-benefits"),
        look("#pyb-benefits", "Your benefits are here. Something wrong or missing? Write to HR under Messages."),
        server=True, example="What benefits do I have?"),
    "hp_teamtimeoff": G(
        "answer a time-off request from my team", ("answer approve deny", "team employee crew people", "time vacation off day days request"),
        *_TEAM, *_WRITE,
        you("#portal-msg-btn", "Time off is answered by HR, in the HR Admin app. So write HR if it's fine with you, and press Send Message to HR. That one is yours."),
        server=True, example="Who in my team is off next week?"),
    "hp_teamtask": G(
        "give my team a task", ("give assign add make", "task tasks", "team someone crew people"),
        *_TEAM, *_WRITE,
        you("#portal-msg-btn", "Tasks for other people are made by HR, in the HR Admin app. Write HR who has to do what and by when, and press Send Message to HR. That one is yours."),
        server=True, example="What tasks does my team have?"),
    "hp_ask": G(
        "ask HR's assistant a question", ("ask use talk", "assistant helper question", "-lexi -phone"),
        *_hp("help", "First, Help and Support.", "#help-ai-input"),
        look("#help-ai-input", "Type your question here."),
        you("#help-ai-send", "Then press Send. That one is yours. If it can't help, press Ask HR's assistant under the answer. That one writes back under Messages."),
        server=True, example="How many vacation days do I have left?"),
    "hp_idea": G(
        "send an idea or a compliment", ("send give share tell make", "idea ideas compliment feedback suggestion"),
        *_hp("help", "First, Help and Support.", ".help-option[onclick*='openFeedbackModal']"),
        you(".help-option[onclick*='openFeedbackModal']", "Press Submit Feedback. I'll wait.", "#fb-subject"),
        look("[onclick*=\"selectFeedbackType(this,'idea')\"]", "Pick what it is: an idea, a problem or a compliment."), look("#fb-message", "Say it here."),
        look("#fb-anon", "Tick this if HR shouldn't see your name."),
        you("#fb-submit-btn", "Then press Send Feedback. That one is yours."),
        server=True, example="Did HR answer me?"),
}

# ==== Remote (personal only) =============================================================================================
REMOTE = {
    "rem_get": G(
        "get a file from my PC", ("get download bring open", "file files", "-ticket -job -employee -miles -mileage -excel"),
        press("#navFiles", "Files.", "#fileList"),
        you("#fileList", "Press Download next to the folder it's in, open the folders under it, and tap the file. It comes to this phone. Those are yours."),
        server=False, example="Email me the price list"),
    "rem_unwrite": G(
        "turn write access off again", ("turn take stop switch remove", "write change access", "off away stop remove", "-alerts -booking -app"),
        press("#navPerms", "Permissions.", "#permList"),
        you("#permList", "Your folders are here. Turn off the switch next to the one the AI shouldn't change any more. That one is yours. It works right away, and it can still read the folder."),
        server=False, example="Which folders may the AI change?"),
    "rem_run": G(
        "run a report now", ("run start", "report task reports tasks", "-crm -hr -takeoff"),
        press("#navTasks", "Tasks.", "#taskList"),
        you("#taskList", "Your reports are here. Press Run now on one. That one is yours. It costs a few cents on your Agent API Key, and then it's in the list."),
        server=False, example="Run my weekly summary now"),
    "rem_install": G(
        "put the Remote app on my phone", ("put get install add", "remote"),
        look("#topbarSub", "Open this page on your phone and sign in."),
        you("#navDash", "On an iPhone, in Safari: press Share, then Add to Home Screen. On Android, in Chrome: the three dots, then Install app. Those are yours. After that it has its own picture next to your other apps."),
        server=False, example="How do I open AI-Prowler on my phone?"),
}

# ==== the AI-Prowler window ================================================================================================
_KEY, _SB, _DESK = "🔑 Agent API Key", "small business", "🎫 Service Desk"
_CARD = "Lexi — your AI-Prowler assistant"


def _both(gid, title, asks, steps, **more):
    """The first tab is Home on a personal PC and Server on a company server: the same walk-through for each."""
    return {gid + end: G(title, asks, *[tab(name if n == "home" else n, at, say.replace("HOME", name.capitalize())) for n, at, say in steps], who="owner", server=srv, **more)
            for end, name, srv in (("", "home", False), ("_server", "server", True))}


WINDOW = {
    "win_qwen": G(
        "download Qwen4 and switch it on", ("download get use set setup install switch turn run", "qwen4 qwen local offline"),
        tab(_SB, "🖥 An AI on this PC", "On the Small Business tab: An AI on this PC. It needs a very powerful PC, and it says there if yours is. If it is, press Download, and wait. It's a big one. To experiment on a smaller PC, tick Use it anyway first, and press Test run to see how good and how fast it is."),
        tab(_SB, "Use an AI on this PC", "Then tick this and press Save. Those are yours. From then on, writing and questions cost nothing. Pictures and web searches still need an API key."),
        who="owner"),
    "win_lexifast": G(
        "make Lexi answer faster with Qwen4", ("make get have choose set", "faster quicker fast speed", "lexi you qwen4 qwen answer answers"),
        tab(_SB, "🖥 An AI on this PC", "On the Small Business tab: An AI on this PC. Once Qwen4 and my own voice are both on your PC, you can choose there. Her own voice is how I sound "
                                       "now. Faster answers gives my voice's room on the graphics card to Qwen4, and I use your device's voice. That choice is yours."),
        who="owner"),
    "win_budget": G(
        "set a monthly AI budget", ("set change put limit", "budget limit spending", "-key"),
        tab(_SB, "Monthly budget $", "On the Small Business tab, under Agent API Key: tick Monthly budget, type the dollars, and press Save beside it. That one is yours. All the agents and I share it, and stop when it's used up."),
        who="owner"),
    "win_whichai": G(
        "choose which AI does the work", ("choose change pick switch which", "ai claude grok muse model models", "-folder -write -connect -budget -key"),
        tab(_SB, _KEY, "On the Small Business tab: Agent API Key. Save a key for Claude, Grok or Muse. You can have all three."),
        tab(_SB, "Use", "Then tick Use next to the one that should work. That one is yours. The agents and I all use that one."),
        who="owner"),
    "win_twilio": G(
        "set up Twilio for calls and texts", ("set setup connect get start", "twilio texting sms texts", "-crm"),
        tab("settings", "📱 SMS / Text Messaging", "On the Settings tab: SMS and Text Messaging."),
        tab("settings", "🧙 Twilio setup wizard", "The wizard goes through nine steps with you: your own Twilio account, a phone number, and the approval for texting. It checks each step. Paying Twilio and typing the keys is yours. Never tell me the keys."),
        who="owner"),
    **_both("win_voice", "get Lexi's own voice or Live Lexi", ("get set download install turn use switch", "voice live face", "-carplay -siri"),
            [("home", _CARD, "On the HOME tab, this is my part. Her own voice and Live Lexi each say what your PC needs, and have a Download or Remove button."),
             ("home", _CARD, "Press Download, then tick what you want. Those are yours. They're big, and they run on your PC for free. Live Lexi needs the voice first.")]),
    **_both("win_lexiphone", "put Lexi on my phone", ("put get install add use open", "lexi you", "phone iphone mobile", "-carplay -siri -car -auto -google -message"),
            [("settings", "📡 Remote Access", "Your phone reaches me through Remote Access, on the Settings tab. That has to be on."),
             ("home", _CARD, "Then, on the HOME tab: next to my link are Copy, Email and QR. Point your phone's camera at the QR code. Sign in there, and choose Add to Home Screen. Those are yours.")]),
    **_both("win_version", "update AI-Prowler to a new version", ("update upgrade get install", "version prowler update", "-index -phone -documents -folder -folders -claude -grok"),
            [("home", "", "When there's a new version, a notice with Download Update shows on the HOME tab. No notice? In the Help menu at the top, open Notifications Status and press Refresh Now."),
             ("home", "", "After the download, press Restart Now. Those are yours. It only installs when AI-Prowler starts again. Your data stays.")]),
    "win_subscribe": G(
        "subscribe and turn on mobile access", ("subscribe activate buy pay start turn", "mobile subscription subscribe activation"),
        tab("settings", "🛒 Subscribe", "On the Settings tab, under Remote Access: Subscribe opens the page where you pay. That's yours. You get a code by email."),
        tab("settings", "⚡ Configure Mobile Access|⚡ Auto-Configure Server", "Put the code in the box beside this button and press it. That one is yours. It does the rest."),
        who="owner"),
    "win_move": G(
        "move AI-Prowler to a new PC", ("move switch transfer copy bring", "pc computer laptop", "new another other", "-file -files"),
        tab(_SB, "🗄️ Backup Now", "Install AI-Prowler on the new PC. On the old one, on the Small Business tab, Backup Now makes one file with your customers, jobs and CRM."),
        tab("estimator", "📤 Pack up my data to move", "On the Estimator tab, this packs your estimates."),
        tab("learnings", "📤 Export Pack", "And on the Learnings tab, Export Pack takes what you taught it."),
        tab(_SB, "♻️ Restore from Backup", "Copy those files over. On the new PC, the buttons beside these bring them back. Then index your folders there. All of it is yours to press."),
        who="owner"),
    "win_write": G(
        "let the AI change files in a folder", ("let allow give", "change write edit", "file files folder folders"),
        tab("update index", "Tracked Directories & Files", "On the Update Index tab, double-click a folder in this list. W in front of it means the AI may change files there. Double-click again to take that away. Those are yours."),
        who="owner"),
    "win_unlearn": G(
        "fix or delete something I taught it", ("fix delete change correct remove edit", "taught learning learnings teach"),
        tab("learnings", "📚 All Learnings", "On the Learnings tab, find it in this list and click it."),
        tab("learnings", "✏️ Edit Selected", "Then press Edit Selected to fix it."),
        tab("learnings", "🗑 Delete Selected", "Or Delete Selected to take it out for good. Those are yours."),
        who="owner"),
    "win_noconnect": G(
        "find out why the AI isn't connected", ("find see check fix", "connected connection connecting connect", "-email -calendar"),
        tab("settings", "HTTP MCP Server", "On the Settings tab, look at these lines. They should say Running. If not, press Start HTTP Server."),
        tab("settings", "▶ Start Tunnel", "The tunnel is the way in from the internet. If it's stopped, press Start Tunnel. Those are yours."),
        tab("links & analysis", "📋  Copy Command", "Then test it: copy this and paste it into your AI chat. If it still can't, take AI-Prowler out of your AI's connectors and add it again."),
        who="owner"),
    "win_quickbooks": G(
        "bring in my QuickBooks records", ("bring import get connect use load", "quickbooks"),
        tab("links & analysis", "🌐 Open Claude.ai", "On the Links and Analysis tab, open Claude. In its settings, under Connectors, connect QuickBooks Online. That sign-in is yours."),
        tab(_SB, "🗄️ Jobs App", "Then say to Claude: import my customers from QuickBooks into AI-Prowler. They come into your Jobs app, and nobody is added twice. You can ask for the invoices the same way."),
        who="owner"),
    "win_scopes": G(
        "choose which folders each person can see", ("choose set change pick limit", "folder folders scope scopes documents", "person people user users team see", "-write"),
        tab("admin", "🏷️ Manage Scopes", "On the Admin tab, Manage Scopes makes the groups, like Office or Crew. Then select a person, press Edit, and tick the groups they belong to."),
        tab("update index", "🔀 Change Scope for Selected", "On the Update Index tab, select a folder and press Change Scope for Selected. Only people with that group find what's in it. Those are yours."),
        tab("update index", "Update Selected", "Last, press Update Selected, so it counts from now on."),
        who="owner", server=True),
    "win_token": G(
        "send someone a new sign-in token", ("send give make get new", "token tokens"),
        tab("admin", "🔑 Regenerate Token", "On the Admin tab, select the person and press Regenerate Token. Their old one stops working."),
        tab("admin", "📧 Send Token Email", "Then press Send Token Email, or send it by text with the button beside it. Those are yours. Never read a token to me."),
        who="owner", server=True),
    # what the apps' own pages can't do: it is set in the window
    "win_licenses": G(
        "keep track of licenses, insurance and bonds", ("keep add track enter put update", "license licenses insurance bond bonds", "-quotes -dental -benefits -someone's"),
        tab(_SB, "🤝 CRM — Licenses", "On the Small Business tab: Licenses, insurance and bonds. Press Add for each one, with its amount and the day it runs out. That one is yours. Then the CRM can tell you which public bids you can go after."),
        who="owner"),
    "win_calendar": G(
        "connect my Google Calendar", ("connect use set link sync add", "calendar", "-meeting -reminder -event -holiday"),
        tab(_SB, _DESK, "On the Small Business tab, in the Service Desk's settings: open Web forms, then Calendar and openings. Tick Google Calendar and type its name."),
        tab(_SB, _DESK, "Then press Copy sync prompt and paste it into Claude, Grok or Muse, with its own Google Calendar connected. Create scheduled sync does it every hour. Those are yours. The Service Desk has to be switched on for this."),
        who="owner", server=False),
    "win_calendar_server": G(
        "connect a Google Calendar on a server", ("connect use set link sync add", "calendar", "-meeting -reminder -event -holiday"),
        tab(_SB, _DESK, "A company server doesn't use Google Calendar. The open times come from the Jobs app's schedule."),
        tab(_SB, _DESK, "Extra openings and closed days are on the Small Business tab, in the Service Desk's settings: Web forms, then Calendar and openings. Adding one is yours."),
        who="owner", server=True),
    "win_deskchat": G(
        "set up the customer chat assistant on a server", ("set setup turn start use", "chat chatbot", "-lexi -claude"),
        tab(_SB, _DESK, "On the Small Business tab, in the Service Desk's settings: AI Agent. It has to be on, and it works on your Agent API Key."),
        tab(_SB, _DESK, "Under Customer chat, say who may ask and what it may talk about. Then press Save agent settings. That one is yours. Try it on your own request page first."),
        who="owner", server=True),
    "win_phoneassistant": G(
        "set up the phone assistant", ("set setup turn start use", "phone calls call", "assistant answer answers"),
        tab("settings", "🧙 Twilio setup wizard", "First the phone number. On the Settings tab, the Twilio setup wizard gets you one."),
        tab(_SB, _DESK, "Then the Small Business tab, in the Service Desk's settings: AI Phone. Say what it may do, and press Try it before you switch it on. Those are yours. Its calls show in the Service Desk, under Calls."),
        who="owner"),
    "win_queue": G(
        "add a queue or a rule for tickets", ("add make set create new", "queue queues rule rules", "-expense"),
        tab(_SB, _DESK, "On the Small Business tab, in the Service Desk's settings: Team. A queue is a group that takes turns with new tickets. A rule sends a ticket to someone by its words. Fill it in and save. Those are yours."),
        who="owner", server=True),
    "win_deskdata": G(
        "restore Service Desk backups or bring in tickets", ("restore recover import bring", "desk ticket tickets"),
        tab(_SB, _DESK, "On a company server, it's on the Small Business tab, in the Service Desk's settings, under Data and backups: Import a file, and Restore a backup. Those are yours, and each one asks first."),
        who="owner", server=True),
    "win_estrestore": G(
        "restore an Estimator backup", ("restore recover", "estimator estimate estimates"),
        tab("estimator", "💾 Data and backups", "On the Estimator tab: Data and backups."),
        tab("estimator", "♻️ Restore a backup", "Press Restore a backup and pick the day. That one is yours. It asks first, because what you did after that day is replaced."),
        who="owner"),
    "win_jobsbackup": G(
        "back up or restore my jobs and customers", ("back backup backups restore recover", "job jobs customer customers crm", "-desk -hr -inactive"),
        tab(_SB, "🗄️ Backup Now", "On the Small Business tab: Backup Now makes a copy of your customers, jobs, invoices and the CRM. It's also done by itself every day."),
        tab(_SB, "♻️ Restore from Backup", "Restore from Backup puts an old copy back. It shows how much is in it first. Those are yours."),
        who="owner"),
    "win_estsend": G(
        "share a project with someone on the server", ("share send", "project projects work", "-quote -order -orders -crew -job"),
        tab("estimator", "📤 Send a project to the server", "On the Estimator tab: Send a project to the server. Pick the project and press Send. That one is yours. Then the crew and the office can open it with their own sign-in."),
        who="owner", server=False),
}

# ==== Lexi herself, on a phone and in the car (2026-12-31, the owner: "how do I add Lexi to CarPlay through Siri's iPhone app, and also Google"). In words:
# it is done on the phone, in Lexi's own settings and in the phone's apps, where her cursor can't go.
_BOX = "#askLexiBox"
LEXI = {
    "lexi_carplay": G(
        "use Lexi in the car with CarPlay and Siri", ("add put use get talk ask connect set setup have run start hear", "carplay siri"),
        look(_BOX, "CarPlay talks to me through Siri, so you set it up once on your iPhone. Your AI-Prowler needs Remote Access, so the phone can reach it from the road."),
        look(_BOX, "On the iPhone, open the Lexi app and go to Settings. Open Ask Lexi from your phone's voice assistant."),
        look(_BOX, "Tap Add Ask Lexi to Siri. I copy a setup code for that phone."),
        look(_BOX, "Tap Open Shortcuts. It opens Apple's Shortcuts app. Paste the code when it asks, and tap Add Shortcut."),
        look(_BOX, "Try it before you drive. Say: Hey Siri, Ask Lexi. Then ask your question. The first time, the iPhone may ask if the shortcut may connect. Say yes to that."),
        look(_BOX, "In the iPhone's Settings, under Siri, switch on Allow Siri When Locked. Then it works with the phone in your pocket."),
        look(_BOX, "In the car, connect the iPhone to CarPlay as always. Say Hey Siri, Ask Lexi, or hold the voice button on the steering wheel and say Ask Lexi. Siri's voice reads my answer. I have no picture on the car's screen."),
        example="Hey Siri, Ask Lexi"),
    "lexi_android": G(
        "use Lexi on Android or with Google Assistant", ("add put use get talk ask connect set setup have run start hear", "android google gemini", "-calendar -review -reviews -carplay -siri -remote -ads -spent -grok"),
        look(_BOX, "Hey Google can't ask me anything yet, and I'm not in Android Auto. Google only lets apps from its store do that. On an Android phone I'm one tap away instead."),
        look(_BOX, "On the phone, install HTTP Shortcuts from Google Play. It's free."),
        look(_BOX, "Then open the Lexi app, go to Settings, and open Ask Lexi from your phone's voice assistant. Press Create a key for a phone, then Copy script."),
        look(_BOX, "In HTTP Shortcuts, make a new shortcut of the kind Scripting. Call it Ask Lexi, paste the script, and put it on the home screen."),
        look(_BOX, "Tap it, press the microphone on the keyboard, and ask. The phone reads my answer out loud. It needs your eyes and a hand, so don't use it while you drive."),
        example="Open the Lexi app on your phone"),
}

LONG = 180


def _short(steps) -> list:
    """No more on her bar at once than one can read: a long step becomes two at the same place, and the press stays with the last one."""
    out = []
    for s in steps:
        parts = [""]
        for one in re.findall(r"[^.!?]+[.!?]+(?:\s+|$)", s["say"]):
            if parts[-1] and len(parts[-1]) + len(one) > LONG:
                parts.append("")
            parts[-1] += one
        out += [dict(s, say=p.strip(), do="look", wait="") for p in parts[:-1]] + [dict(s, say=parts[-1].strip())]
    return out


for _some in (JOBS, CRM, DESK, ESTIMATOR, HR_ADMIN, HR_PORTAL, REMOTE, WINDOW, LEXI):
    for _g in _some.values():
        _g["steps"] = _short(_g["steps"])

MORE = {"crm": CRM, "desk": DESK, "estimator": ESTIMATOR, "hr_admin": HR_ADMIN, "hr_portal": HR_PORTAL, "remote": REMOTE, "desktop_gui": WINDOW}
