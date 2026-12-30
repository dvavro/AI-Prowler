"""Lexi's walk-throughs for the apps besides Jobs, and for the AI-Prowler window (2026-12-26, the owner: "can you finish with all the apps").
howto.py finds the one a question asks for and hands it over; here are only the words and the places of the real buttons.
tests/e2e/desk/test_lexi_show_me_e2e.py and tests/gui/test_lexi_window_tour.py walk every one of them."""
from __future__ import annotations


def press(at, say, wait="", missing="", has="", skip=False, nav=False):
    """Her cursor presses it. wait: what must be on the page after that. nav: an app's own tab or menu entry ("Pay & Benefits" is no payment)."""
    return {"do": "press", "at": at, "say": say, "wait": wait, "missing": missing, "has": has, "skip": skip, "nav": nav}


def look(at, say, missing="", has="", skip=False):
    """She points at it. skip: not on this person's page? Then without it."""
    return {"do": "look", "at": at, "say": say, "wait": "", "missing": missing, "has": has, "skip": skip}


def you(at, say, until="", missing="", has=""):
    """The person's own press. until: what shows that it was pressed; '' = the last step."""
    return {"do": "you", "at": at, "say": say, "wait": until, "missing": missing, "has": has, "skip": False}


def tab(name, show, say):
    """In the AI-Prowler window: a tab, and what to point at there ('' = the tab itself). The words are app_pages.DESKTOP's."""
    return {"do": "look", "tab": name, "at": show, "say": say, "wait": "", "missing": "", "has": "", "skip": False}


CHOICES = "➕ Add a service|Change my choices"           # one button: its words change when the list under it is open


def G(title, asks, *steps, who="", do="", example="", says="", server=None):
    """title: "add a new customer" (after "how to"). asks: groups of words, one of each group must be in the question; a word with - in
    front must not. do: the form of howto_form.py. example: what to tell her when there is no form (then the AI does it).
    server: True = only on a company server, False = only on a personal AI-Prowler."""
    return {"title": title, "asks": asks, "steps": list(steps), "who": who, "do": do, "example": example, "says": says, "server": server}


# ==== CRM ============================================================================================================
def _t(k):
    return f"[data-testid={k}]"


def _crm(k, say, wait=""):
    return press(_t("crm-tab-" + k), say, wait, nav=True)


_PLUS = press(_t("crm-fab"), "The + button is on every page of the CRM. It adds anything.", _t("crm-add-note"))
_PICK = "Type their name here and tap them in the list. I'll wait."
_GO = "#crmSheet .crm-go"
CRM = {
    "crm_customer": G(
        "add a new customer", ("add create new enter put make", "customer customers client clients", "-job -quote -invoice -delete -remove -text -email -note -request -call -follow"),
        _crm("customers", "First, the Customers tab.", _t("crm-new-customer")),
        press(_t("crm-new-customer"), "This button, + New customer, opens an empty form.", "#nc_first_name"),
        look(_t("nc-kind-customer"), "Did they book a job? Then they're a customer. If they're only asking, pick a lead."),
        look("#nc_first_name", "Their name. For a company, use Company just below."),
        look("#nc_phone", "Their phone number, so you can call and text them."),
        look("#nc_street_address", "Their address. The Jobs app uses the same list, so it's there too."),
        you(_t("nc-save"), "Then press Add. That one is yours. If they look like someone you have already, it tells you first."),
        who="staff", do="customer", says="add the customer for you"),
    "crm_edit": G(
        "change a customer's details", ("change edit update correct fix rename", "customer customers client clients customer's", "-job -quote -invoice -add"),
        _crm("customers", "First, the Customers tab.", "#crmCustList"),
        you("#crmCustList .crm-li", "Tap the customer. I'll wait.", _t("crm-edit-contact"), "There are no customers in the list yet."),
        press(_t("crm-edit-contact"), "This opens their name, phone and address.", _t("ec-save")),
        look("#ec_phone", "Change what you need. It changes in the Jobs app too."),
        you(_t("ec-save"), "Then press Save. That one is yours."),
        who="staff", example="Change Jane Smith's phone number to 386-555-0101"),
    "crm_note": G(
        "write a note about a customer", ("add write put make leave record log", "note notes", "-job -ticket -photo -photos"),
        _PLUS, press(_t("crm-add-note"), "Note.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crmFText"),
        look("#crmFText", "Write the note here. It stays on the customer's page, with the date."),
        you(_t("crm-form-save"), "Then press Save. That one is yours."),
        who="staff", do="note", says="write the note for you"),
    "crm_call": G(
        "log a phone call", ("log record write enter add put", "call calls phoned", "-voicemail"),
        _PLUS, press(_t("crm-add-call"), "Log a call.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crmFDir"),
        look("#crmFDir", "Who called: they called you, or you called them."),
        look("#crmFText", "What it was about."),
        you(_t("crm-form-save"), "Then press Save. That one is yours."),
        who="staff", do="call", says="log the call for you"),
    "crm_followup": G(
        "set a follow-up with a customer", ("set schedule add make plan create", "follow followup follow-up followups callback", "-ticket"),
        _PLUS, press(_t("crm-add-followup"), "Follow-up.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crmFWhen"),
        look("#crmFWhen", "When. Tap one of these, or pick a date below."),
        look("#crmFKind", "What kind: call back, check in, send a quote, or yearly service."),
        you(_GO, "Then press Schedule. That one is yours. It shows on Today when it's time.", has="Schedule"),
        who="staff", do="followup", says="set the follow-up for you"),
    "crm_request": G(
        "open a service request", ("open add make create new enter log write", "request requests complaint complaints warranty", "-time -off -bid"),
        _PLUS, press(_t("crm-add-request"), "Service request.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crmFPri"),
        look("#crmFText", "What it's about, in a few words."),
        look("#crmFPri", "How urgent it is. The CRM keeps an eye on how long they wait."),
        you(_GO, "Then press Open request. That one is yours. It shows on the Requests tab.", has="Open request"),
        who="staff", do="request", says="open the request for you"),
    "crm_message": G(
        "write a message to a customer", ("send write draft text email message", "message text email customer customers client", "-group -invoice -route -hr -invoices -quote -bid -ticket -answer -reply -respond -employee"),
        _PLUS, press(_t("crm-add-draft"), "Draft a message.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crmFTpl"),
        look("#crmFTpl", "Start from a ready-made message, or write your own."),
        look("#crmFChannel", "By text or by email."),
        look("#crmFText", "Your message. First name fills itself in."),
        you(_GO, "Then press Make draft. You read it once more, and sending it is yours too.", has="Make draft"),
        who="staff", example="Email Jane Smith that we can come on Friday"),
    "crm_lead": G(
        "add a lead", ("add new enter create put make", "lead leads prospect prospects", "-source -sources"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-lead")),
        press(_t("crg-new-lead"), "New lead: someone who might buy.", "#crgName"),
        look("#crgName", "Their name."), look("#crgPhone", "A phone number or an email. One of them is enough."),
        look("#crgWant", "What they want, for example window cleaning."),
        look("#crgSrc", "How they found you. Then Lead sources can show you what pays off."),
        you(_t("crg-lead-save"), "Then press Save lead. That one is yours."),
        who="staff", do="lead", says="add the lead for you"),
    "crm_deal": G(
        "add a deal", ("add new open create start make enter", "deal deals sale sales opportunity", "-lead -move"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-deal")),
        press(_t("crg-new-deal"), "New deal: a sale you're working on.", "#crmPickQ"),
        you("#crmPickQ", _PICK, "#crgTitle"),
        look("#crgTitle", "What you're selling."), look("#crgValue", "How much it's worth."),
        look("#crgNext", "The next step, so it doesn't stand still."),
        you(_t("crg-deal-save"), "Then press Save deal. That one is yours."),
        who="staff", example="Open a deal for Jane Smith: spring cleaning, 400 dollars"),
    "crm_board": G(
        "move a deal along", ("move change update drag", "deal deals sale stage", "-add -new"),
        _crm("sales", "First, the Sales tab.", _t("crg-new-lead")),
        press(_t("crm-board-open"), "This opens the board, with a column for each step.", _t("crm-board"),
              missing="There is no board yet. Pick what you sell at the top of this page first, then ask me again."),
        look(_t("crm-board"), "Drag a deal to the next column when it moves on, or tap Move on it. That's yours to do. Dropping it on Won or Lost asks you why."),
        who="staff", example="Move the Jane Smith deal to Quote sent"),
    "crm_meeting": G(
        "add a meeting", ("add new schedule make create set plan book put", "meeting meetings demo", "-hr"),
        _crm("calendar", "First, the Calendar tab.", _t("cal-add")),
        press(_t("cal-add"), "+ Meeting opens an empty one.", "#mtgDay"),
        look("#crmSheet button", "Pick the customer here.", has="Pick a customer"),
        look("#mtgDay", "The day."), look("#mtgTime", "The time, if you know it."), look("#mtgNote", "What it's about."),
        you(_GO, "Then press Save. That one is yours.", has="Save"),
        who="staff", example="Set a meeting with Jane Smith on Friday at 2 PM about the spring plan"),
    "crm_reminder": G(
        "set a reminder", ("set add make create new put", "reminder reminders remind", "-seasonal -season -yearly -customers -hr"),
        _crm("calendar", "First, the Calendar tab.", _t("cal-reminders")),
        press(_t("cal-reminders"), "Reminders.", "[onclick='crmReminderSheet()']"),
        press("[onclick='crmReminderSheet()']", "+ Add a reminder opens an empty one.", "#remNote"),
        look("#remNote", "What to remind you of."), look("#remDay", "The day, and a time below if you like."),
        you(_t("rem-save"), "Then press Save. That one is yours."),
        who="staff", example="Remind me to order flyers on Monday"),
    "crm_season": G(
        "set a seasonal reminder for customers", ("set add make create new start send", "seasonal season yearly annual", "-day"),
        _crm("marketing", "First, the Marketing tab.", _t("crg-season-new")),
        press(_t("crg-season-new"), "+ New, next to Seasonal reminders.", "#crgSvc"),
        look("#crgSvc", "Which service it's about."),
        look("#crgMDay", "Pick the month above, and here the day of the month."),
        look("#crgSTxt", "Your words, or leave it empty for ready-made ones."),
        you(_t("crg-season-save"), "Then press Save. That one is yours. Each year it makes the messages, and you still send them yourself."),
        who="manager", example="Every March, remind my pressure washing customers"),
    "crm_group": G(
        "message a group of customers", ("message send email text write", "group everyone all many campaign newsletter customers", "-invoice -hr"),
        _crm("marketing", "First, the Marketing tab.", _t("crg-msg-group")),
        look(_t("crg-msg-group"), "Message a group. You pick who, then a ready-made message or your own words."),
        look(_t("crg-plan-new"), "Or make a plan for a whole season, with its steps."),
        you(_t("crg-msg-group"), "Press Message a group to start. You read every message first. Sending is yours, and it asks once more."),
        who="manager", example="Write a spring message for my window cleaning customers"),
    "crm_reviews": G(
        "ask customers for a review", ("ask get request send collect", "review reviews google rating", "-performance"),
        _crm("marketing", "First, the Marketing tab.", _t("crg-reviews")),
        you(_t("crg-reviews"), "Ask for reviews. It lists the happy customers from finished jobs. Pick who gets it. Sending is yours, and it asks first."),
        who="manager", example="Ask Jane Smith for a review"),
    "crm_reply": G(
        "answer customers who wrote", ("answer reply respond read see", "message messages customer customers wrote", "-ticket -hr"),
        _crm("messages", "First, the Messages tab. Texts and emails from customers come here.", _t("crm-msg-reply")),
        look(_t("crm-msg-reply"), "Needs a reply shows only the ones still waiting. Open one and press Reply. You see it first, and sending it is yours."),
        who="staff", example="Which customers are waiting for an answer?"),
    "crm_bids": G(
        "find public bids", ("find search look get see", "bid bids tender tenders government", "-send -quote"),
        _crm("bids", "The Public bids tab: work that cities and schools put out.", "#crgAreaZip"),
        look("#crgAreaZip", "First your ZIP code, and how many miles you'd go."),
        look(_t("crg-area-trades-change"), "Then the trades you do."),
        press(_t("crg-sub-sites"), "Bid sites. She only searches the ones you allow.", _t("crg-sites-find")),
        look(_t("crg-sites-find"), "This finds sites near you. Approving each one is yours."),
        press(_t("crg-sub-bids"), "Back to Bids.", _t("crg-scout-run")),
        look(_t("crg-scout-run"), "And this looks for bids now. After that the Bid Scout can look by itself every morning."),
        who="staff", example="Are there new public bids for me?"),
    "crm_sources": G(
        "set up where new customers come from", ("set turn add track use see", "source sources nextdoor yelp thumbtack", "-new"),
        _crm("sources", "The Lead sources tab.", _t("crls-plan")),
        look(_t("crls-plan"), "What works for you so far, and what to try next."),
        look(_t("crls-request"), "Your own page where people ask for a price. Turning it on is yours."),
        look(_t("crls-card"), "One card for each source. Open it to add your sign-in and what you spend."),
        who="staff", example="Which lead source brings me the most work?"),
    "crm_trades": G(
        "set my trades and services", ("set pick choose change add", "trade trades services", "-price -prices -pricing"),
        _crm("settings", "First, the CRM's Settings tab.", _t("crm-trades-change")),
        press(_t("crm-trades-change"), "Pick trades and services.", _t("crm-trades-list")),
        look(_t("crm-trades-list"), "Tick everything you do. The Bid Scout and the lead sources use it."),
        you(_t("crm-trades-save"), "Then press Save. That one is yours."),
        who="manager", example="Add gutter cleaning to my trades"),
    "crm_report": G(
        "see a CRM report", ("see run make get view show", "report reports", "-ticket -tickets -incident -hr -revenue -incidents -estimate"),
        _crm("reports", "The Reports tab.", _t("crm-report-kind")),
        look(_t("crm-report-kind"), "Which report."), look("#crmReportStart", "From which day to which day."),
        look(_t("crm-report-run"), "Run report shows it here."), look(_t("crm-report-csv"), "And this opens it in Excel."),
        who="staff", example="How many leads did I get this month?"),
}


# ==== Service Desk =====================================================================================================
def _desk(k, say, wait=""):
    return press(f"#tabs .tab[data-filter={k}]", say, wait, "That tab isn't on your screen. It may not be for your role.", nav=True)


_TICKET = you("[data-open]", "Tap the ticket. I'll wait.", "#msgGo", "There are no open tickets here right now.")
DESK = {
    "desk_ticket": G(
        "file a ticket", ("file add create new open make write enter", "ticket tickets problem", "-close -assign -answer"),
        press("#fab", "This + button, on every page of the Service Desk, starts a new ticket.", "#nGo"),
        look("#nKind", "Who it's for: a customer, your own team, or a subcontractor."),
        look("#nTitle", "What's wrong, in a few words."), look("#nDesc", "The details."),
        look("#nPri", "How urgent. P1 is the most urgent, P3 is normal."),
        look("#nDue", "When it should be done."),
        you("#nGo", "Then press File ticket. That one is yours."),
        do="ticket", says="file the ticket for you"),
    "desk_answer": G(
        "answer a ticket", ("answer reply respond add write", "ticket tickets", "-close -assign -file -new"),
        _desk("open", "First, Open: every ticket that isn't finished."), _TICKET,
        look("#msg", "Write here."),
        look("#msgVis", "For a customer's ticket, choose: a note only your team sees, or a reply that goes to the customer.", skip=True),
        you("#msgGo", "Then press Add. That one is yours."),
        example="Add a note to ticket T-0012: parts are ordered"),
    "desk_close": G(
        "move or close a ticket", ("close finish move change resolve hold reopen", "ticket tickets state status"),
        _desk("open", "First, Open."), _TICKET,
        look("#resEdit", "Write what you did. It's kept with the ticket."),
        you("[data-move]", "These buttons move it along, up to Closed. Those are yours to press."),
        example="Set ticket T-0012 to In Progress"),
    "desk_assign": G(
        "give a ticket to someone", ("assign give hand put", "ticket tickets"),
        _desk("open", "First, Open."), _TICKET,
        look("#asg", "Pick the person."),
        you("#asgGo", "Then press Assign. That one is yours. They get an alert."),
        who="manager", server=True, example="Assign ticket T-0012 to Sam"),
    "desk_photo": G(
        "add a photo to a ticket", ("add put attach upload", "photo photos picture file files", "-job -jobs -employee"),
        _desk("open", "First, Open."), _TICKET,
        you("label:has(#cam)", "Camera takes a picture. File, beside it, takes any file you have. Those are yours to press."),
        example="Tap + here, add the picture, and say: put this on ticket T-0012"),
    "desk_alerts": G(
        "set where ticket alerts go", ("set change get turn where", "alert alerts notification notifications", "-morning -report"),
        _desk("settings", "First, the Settings tab.", "#alSave"),
        look("#alEmail", "The email address for your alerts."), look("#alPhone", "Your mobile, for alerts by text."),
        you("#alSave", "Then press Save alert contacts. That one is yours."),
        who="owner", server=False, example="What are my ticket alerts set to?"),
    "desk_booking": G(
        "set up online booking", ("set turn use start allow", "booking bookings book online", "-job"),
        _desk("settings", "First, the Settings tab.", "#bkSettings"),
        look("#bkSettings", "Booking and scheduling: what the assistant may do with people who ask for a time. Each choice says what it does."),
        you("#bkSaveBooking", "Then press Save booking settings. That one is yours. New requests show under To approve."),
        who="owner", server=False, example="Is online booking on?"),
    "desk_backup": G(
        "back up the Service Desk", ("back backup backups", "desk ticket tickets up"),
        _desk("settings", "First, the Settings tab.", "#bkNow"),
        look("#bkOn", "Automatic backups, on or off."), look("#bkFreq", "How often."),
        you("#bkNow", "Or press Back up now. That one is yours."),
        who="owner", server=False, example="Back up my tickets now"),
    "desk_report": G(
        "see how tickets are going", ("see show how view report reports", "ticket tickets desk", "-file -close -assign -answer -add -new"),
        _desk("reports", "The Reports tab.", "[data-days='30']"),
        look("[data-days='30']", "The last 7, 30 or 90 days. Below: how many came in, how fast they were answered, and by whom."),
        who="manager", example="How many tickets are overdue?"),
}


# ==== Estimator ========================================================================================================
def _est(k, say, wait=""):
    return [press("#menu-toggle", "The menu.", "#nav.open", skip=True), press(f"#nav a[data-screen={k}]", say, wait, "That screen isn't in your menu. It may not be for your role.", nav=True)]


_PROJECT = you("tr[data-id] a", "Open the project. I'll wait.", "#project-plans", "There are no projects yet. Start one first, then ask me again.")
ESTIMATOR = {
    "est_project": G(
        "start an estimate", ("start create make new add begin do", "estimate estimates project projects", "-quick -line -change -send -approve -practice -price"),
        *_est("projects", "First, Projects.", "#new-title"),
        look("#new-title", "A name for it: the customer or the building."), look("#new-address", "The address. The sales tax goes by it."),
        look(".trade-opt", "Tick the trades you're pricing."),
        you("#new-create", "Then press Create project. That one is yours. After that the Director tells you each next step."),
        who="staff", do="estimate", says="start the project for you"),
    "est_quick": G(
        "make a quick estimate", ("quick fast simple service", "estimate quote price", "-plans"),
        *_est("quick", "First, Quick estimate. It needs no plans.", "#quick-module"),
        you("#quick-module", "Pick the service here. I'll wait.", "#quick-price"),
        look("#quick-title", "A name for the job."),
        you("#quick-price", "Answer the questions, then press this for the price. That one is yours."),
        who="staff", example="Quick estimate: pressure wash a 600 square foot driveway"),
    "est_plans": G(
        "upload plans", ("upload add put send bring", "plan plans drawing drawings blueprint blueprints pdf", "-compare -message"),
        *_est("projects", "First, Projects.", "#new-title"), _PROJECT,
        look("#plan-file", "Choose the files here. More than one is fine: PDF, DXF or DWG. Photos of plans can't be used."),
        you("#plan-upload", "Then press Upload and read. That one is yours. She reads the sheets and their scales."),
        who="staff", example="Tap + here and add the plans"),
    "est_measure": G(
        "measure from the plans", ("measure takeoff count scale", "plan plans drawing drawings takeoff length area pipe scale sheet"),
        *_est("takeoffs", "First, Measure. It lists the projects with plans."),
        look("#main .page-head", "Open a project here. Then check the scale of the sheet, pick Length, Area or Count, and draw on the plan."),
        look("#main .help-link", "Help on that screen shows each tool. Approving a measurement is yours: only approved ones get a price."),
        who="staff", example="What still has to be measured on the Garcia project?"),
    "est_price": G(
        "price an estimate", ("price calculate recalculate total finish check", "estimate estimates project", "-quick -book"),
        *_est("projects", "First, Projects.", "#new-title"), _PROJECT,
        press("#project-estimate", "Open the estimate.", "#estimate-calc"),
        look("#estimate-calc", "Recalculate works out every line from the approved measurements and your Price Book. The total is at the bottom of the page."),
        look("#estimate-validate", "This checks it: missing prices, or lines without a measurement."),
        look("#estimate-totals", "And here is the total, with your markups and the tax. Approving it is yours, on the project's page.", skip=True),
        who="staff", example="What is the total of the Garcia estimate?"),
    "est_book": G(
        "change a price in the Price Book", ("change add set edit update", "price prices cost costs book", "-service -quote"),
        *_est("price_book", "First, the Price Book.", "#pb-find"),
        look("#pb-module", "Pick the trade."), look("#pb-find", "Or type a few letters to find a price."),
        you("button[data-edit]", "Then press Edit on that line. Saving the new price is yours. It asks first and keeps the old one."),
        who="manager", example="Set the price of concrete to 180 dollars a yard"),
    "est_markup": G(
        "set overhead, profit and tax", ("set change where edit", "overhead profit markup markups tax burden", "-rate -business"),
        *_est("settings", "First, Settings.", "#settings-tabs"),
        press("#settings-tabs a[data-tab=money]", "Tax, markups and labor.", "#settings-body"),
        look("#settings-body", "Overhead, profit, labor burden and the tax rules. Each change asks you first, and saving is yours."),
        who="owner", example="What are my markups?"),
    "est_company": G(
        "put my company on the quotes", ("put set change add where", "logo license letterhead company", "-handbook -news"),
        *_est("settings", "First, Settings.", "#set-company-save"),
        look("#set-name", "Your company name, as it's printed on the quote."), look("#set-license", "Your license number, if your trade has one."),
        look("#set-logo", "Your logo."),
        you("#set-company-save", "Then press Save. That one is yours."),
        who="owner", example="What company name is on my quotes?"),
    "est_send": G(
        "send a quote", ("send email", "quote quotes bid estimate", "-invoice -package"),
        *_est("bids", "First, Bids. Every approved estimate has its quote here.", "#bids-status"),
        look("#bids-status", "Look at the ones that aren't sent yet, with this list."),
        look("#main .page-head", "Open the quote, read it as the customer will, and press Send. That one is yours, because it goes out right away."),
        who="staff", example="Which quotes haven't been sent yet?"),
    "est_assembly": G(
        "make my own assembly", ("make create add new build", "assembly assemblies"),
        *_est("price_book", "First, the Price Book.", "#pb-assemblies"),
        press("#pb-assemblies", "Company assemblies.", "#asm-new"),
        look("[data-copy]", "Ready-made ones to copy and change."),
        you("#asm-new", "Or press New assembly: the questions it asks, and the lines it makes from them. That one is yours."),
        who="manager", example="What assemblies do I have?"),
    "est_symbol": G(
        "teach a new symbol", ("teach add new define make", "symbol symbols"),
        *_est("symbol_library", "First, the Symbol Library.", "#symlib-new"),
        look("#symlib-trade", "Look first whether your trade has it already."),
        you("#symlib-new", "If not, press New symbol. That one is yours. After that it's counted on every plan."),
        who="manager", example="Which electrical symbols do we have?"),
    "est_backup": G(
        "back up the Estimator", ("back backup backups restore", "estimator estimates estimate"),
        *_est("settings", "First, Settings.", "#settings-tabs"),
        press("#settings-tabs a[data-tab=data]", "Data and backups.", "#settings-body"),
        look("#settings-body", "Automatic backups and how often, a backup now, and Restore. Those are yours to press."),
        who="owner", example="When was the last estimator backup?"),
    "est_report": G(
        "see how my bids are doing", ("see show how view win won", "win won lost bids rate estimates report", "-ticket -public -overhead -tax"),
        *_est("reports", "The Reports screen.", "#report-tabs"),
        look("#report-tabs", "Won and lost, measurements, plan revisions, and what a job really cost."),
        who="staff", example="How many bids did I win this year?"),
}


# ==== HR Admin and HR Portal (company server only) =======================================================================
def _hr(k, say, wait=""):
    return [press("#btn-hamburger", "The menu.", "#sidebar.open"), press(f".sidebar-item[data-tab={k}]", say, wait, nav=True)]


_CHIP = "[onclick^=\"setTimeOffFilter('{}'\"]"
HR_ADMIN = {
    "hr_employee": G(
        "add an employee", ("add hire new create enter", "employee employees person staff worker", "-review -document -file -position"),
        *_hr("employees", "Then Employees.", "#btn-add-emp"),
        press("#btn-add-emp", "The person with a plus.", "#nef-first"),
        look("#nef-first", "First and last name."), look("#nef-title", "Their job title."), look("#nef-start-date", "The first day of work."),
        look("#nef-work-state", "The state they work in. The papers they need go by it."),
        you("[onclick='saveNewEmployee()']", "Then save. That one is yours. Their list of papers is made for you."),
        who="manager", server=True, example="Show me the employees who aren't finished onboarding"),
    "hr_timeoff": G(
        "answer a time off request", ("approve deny answer see", "time vacation leave pto sick request requests", "-ticket -customer -ask -my"),
        *_hr("timeoff", "Then Scheduled Task. That's the time off page."),
        look(_CHIP.format("balances"), "Balances shows how many days someone has left."),
        press(_CHIP.format("pending"), "Pending: the ones waiting for you."),
        look(_CHIP.format("pending"), "Approve and Deny are on each request, and yours to press. The person gets your answer."),
        who="manager", server=True, example="Who is waiting for an answer about time off?"),
    "hr_message": G(
        "write to an employee", ("write send message", "employee employees team staff", "-customer"),
        *_hr("messages", "Then Messages.", "[onclick='openComposeModal()']"),
        press("[onclick='openComposeModal()']", "New Message.", "#compose-body"),
        look("#compose-to", "Who it's for."), look("#compose-body", "Your message. They read it in their HR Portal."),
        you("#compose-send-btn", "Then press Send. That one is yours."),
        who="manager", server=True, example="Any new messages from employees?"),
    "hr_task": G(
        "add an HR task", ("add create new make", "task tasks", "-ai"),
        *_hr("tasks", "Then Admin Tasks.", "[onclick='openCreateTask()']"),
        press("[onclick='openCreateTask()']", "The + makes a new one.", "#ct-title"),
        look("#ct-title", "What has to be done."), look("#ct-emp", "For which employee."), look("#ct-due", "And by when."),
        you("[onclick='doCreateTask()']", "Then create it. That one is yours."),
        who="manager", server=True, example="Which HR tasks are overdue?"),
    "hr_position": G(
        "open a position", ("open add new post create", "position positions vacancy opening"),
        *_hr("recruiting", "Then Recruiting.", "[onclick='openAddPosition()']"),
        press("[onclick='openAddPosition()']", "The + adds a position.", "#pos-title"),
        look("#pos-title", "The job."), look("#pos-pay", "What it pays. Some states want that in the ad."),
        you("[onclick='savePosition()']", "Then save it. That one is yours. People who apply go under Candidates."),
        who="manager", server=True, example="Which positions are open?"),
    "hr_document": G(
        "add a paper to an employee's file", ("add upload put save", "document documents paper papers file files", "-ticket -job -photo -plans"),
        *_hr("documents", "Then Employee Files.", "[onclick='openUploadDoc()']"),
        press("[onclick='openUploadDoc()']", "This opens the form for it.", "#up-emp"),
        look("#up-emp", "Whose file."), look("#up-cat", "What kind of paper."), look("#up-file", "And the file itself."),
        you("#up-submit-btn", "Then press the button to add it. That one is yours."),
        who="manager", server=True, example="Which papers are missing for Jane Smith?"),
    "hr_review": G(
        "write a performance review", ("write add new do make", "review reviews performance", "-customer -google"),
        *_hr("performance", "Then Performance.", "[onclick^='_perfOpenReview']"),
        look("#perf-nav-goals", "Goals you agreed on are here. Look at them first."),
        you("[onclick^='_perfOpenReview']", "Then press New Review next to the person. That one is yours."),
        who="manager", server=True, example="Who hasn't had a review this year?"),
    "hr_location": G(
        "add a place where people clock in", ("add new set create", "location locations site sites place"),
        *_hr("locations", "Then Job Locations.", "[onclick='openAddLocation()']"),
        press("[onclick='openAddLocation()']", "+ Add Job Site.", "#loc-name"),
        look("#loc-name", "A name for it."), look("#loc-address", "The address."), look("#loc-radius", "How close someone must be to clock in there."),
        you("[onclick='saveNewLocation()']", "Then save it. That one is yours."),
        who="manager", server=True, example="Which job sites do we have?"),
    "hr_holiday": G(
        "set the company holidays", ("set add change make", "holiday holidays"),
        *_hr("timeoff", "Then Scheduled Task. That's the time off page."),
        press(_CHIP.format("holidays"), "Holidays."),
        look(_CHIP.format("holidays"), "The list is below. Adding and taking off days is yours. Everyone sees them in the HR Portal."),
        who="manager", server=True, example="Which holidays do we have this year?"),
    "hr_ptorules": G(
        "set how many vacation days people get", ("set change how", "vacation pto sick days policy", "-request -ask -my -holiday"),
        *_hr("settings", "Then Settings.", "#pp-days"),
        look("#pp-days", "Vacation days a year."), look("#pp-carry", "How many they may take along to next year."), look("#pp-sick", "And sick days."),
        you("[onclick='savePtoPolicy()']", "Then press Save policy. That one is yours."),
        who="owner", server=True, example="How many vacation days do people get?"),
    "hr_leave": G(
        "let someone go", ("let terminate fire end offboard", "go employee employees someone person termination"),
        *_hr("offboarding", "Then Offboarding.", "[onclick='openStartOffboardingPicker()']"),
        you("[onclick='openStartOffboardingPicker()']", "This starts it. That one is yours. It goes step by step: the last pay, the papers for your state, and what has to come back."),
        who="manager", server=True, example="Who is leaving right now?"),
    "hr_i9": G(
        "finish someone's I-9", ("do finish check fill see complete", "i9 i9s compliance eligibility"),
        *_hr("compliance", "Then Compliance.", "#comp-nav-i9"),
        press("#comp-nav-i9", "I-9 Tracking."),
        you("[onclick^='_compEditI9']", "Press Edit next to the person. That one is yours. Look at their papers in person, within three days of the first day."),
        who="manager", server=True, example="Which I-9s are still open?"),
    "hr_report": G(
        "see an HR report", ("see get print make run show", "hr employees employee staff", "-task -add -message -write -ticket"),
        *_hr("reports", "Then Reports. People, hours, time off and more: open one, then save or print it.", "[onclick='loadReports()']"),
        look("[onclick='loadReports()']", "This loads them again with today's numbers."),
        who="manager", server=True, example="How many people work here?"),
}


def _hp(k, say, wait=""):
    return [press("#mobile-menu-btn", "The menu.", ".sidebar.mobile-open", skip=True), press(f"[data-page='{k}']", say, wait, nav=True)]


HR_PORTAL = {
    "hp_timeoff": G(
        "ask for time off", ("ask request take get put need", "time vacation day days pto off sick", "-customer -clock -how-many"),
        *_hp("pto", "First, PTO and Time Off.", "#pto-type"),
        look("#pto-type", "Vacation, sick or something else."), look("#pto-start", "The first day off."), look("#pto-end", "And the last one."),
        you("[onclick='submitPTORequest()']", "Then press Submit Request. That one is yours. The answer shows on this page."),
        server=True, example="How many vacation days do I have left?"),
    "hp_clock": G(
        "clock in at work", ("clock punch", "in out start stop work", "-job"),
        *_hp("timeclock", "First, Time Clock.", "#clock-btn"),
        look("[onclick=\"selfReportAttendance('late')\"]", "Running late, or can't come? Tell HR with these."),
        you("#clock-btn", "Press Clock In when you start, and the same button again when you stop. That one is yours."),
        server=True, example="Did I clock in today?"),
    "hp_message": G(
        "write to HR", ("write message ask contact send tell", "hr human", "-customer"),
        *_hp("messages", "First, Messages.", "#portal-msg-body"),
        look("#portal-msg-subject", "What it's about."), look("#portal-msg-body", "Your message. Only HR reads it."),
        you("#portal-msg-btn", "Then press Send Message to HR. That one is yours."),
        server=True, example="Did HR answer me?"),
    "hp_stub": G(
        "get a pay stub", ("get see find ask where print", "stub stubs w2 paystub paycheck"),
        *_hp("pay", "First, Pay and Benefits.", "[onclick='payOpenEmail()']"),
        you("[onclick='payOpenEmail()']", "Press Ask HR for a pay stub or W-2, and pick which one. That one is yours."),
        server=True, example="When do I get paid?"),
    "hp_bank": G(
        "change where my pay goes", ("change set add update", "bank deposit deposits account", "-email"),
        *_hp("deposits", "First, Deposits.", "[onclick='openBankModal()']"),
        you("[onclick='openBankModal()']", "Press Update Bank Account. That one is yours. Type the numbers only in that form, never to me."),
        server=True, example="Who do I ask about my pay?"),
    "hp_incident": G(
        "report an accident", ("report tell file write", "accident incident injury injured hurt", "-customer"),
        *_hp("incident-reports", "First, Incident Reports.", "[onclick='openIncidentModal()']"),
        press("[onclick='openIncidentModal()']", "New Incident Report opens the form.", "#ir_name"),
        look("#ir_date", "When it happened."), look("#ir_description", "What happened, as exactly as you can."),
        you("#incidentSubmitBtn", "Then send it. That one is yours. If someone needs a doctor, do that first."),
        server=True, example="Who do I tell about an accident?"),
    "hp_swap": G(
        "trade a shift", ("trade swap switch change give", "shift shifts"),
        *_hp("schedule", "First, Schedule.", "[onclick='toggleSwapPanel()']"),
        you("[onclick='toggleSwapPanel()']", "Press Swap a Shift, pick a coworker, and send them a message. Those are yours to press."),
        server=True, example="When do I work this week?"),
    "hp_emergency": G(
        "add an emergency contact", ("add change set put", "emergency"),
        *_hp("emergency", "First, Emergency Contacts.", "[onclick=\"abEdit('emergency')\"]"),
        you("[onclick=\"abEdit('emergency')\"]", "Press Edit, put in who to call and the number, then save. Those are yours to press."),
        server=True, example="Who is my emergency contact?"),
    "hp_find": G(
        "find a coworker's number", ("find see get look call", "coworker coworker's colleague directory teammate"),
        *_hp("directory", "First, the Directory.", "#dir-search"),
        look("#dir-search", "Type a name or a job here."),
        server=True, example="What is Sam's phone number?"),
    "hp_paper": G(
        "find my papers", ("find see get sign read where", "papers paper documents document handbook"),
        *_hp("docs", "Documents: your papers from HR."),
        look("h1", "What you have to read or sign is marked on this page. Company rules are under HR Handbook.", has="Documents"),
        server=True, example="Is there anything I still have to sign?"),
}


# ==== Remote (personal only) =============================================================================================
REMOTE = {
    "rem_search": G(
        "search my documents", ("search find look", "document documents files file knowledge", "-upload -send"),
        press("#navSearch", "First, Search.", "#searchInput"),
        look("#searchInput", "Type what you're looking for, in your own words."),
        you("[onclick='doSearch()']", "Then press Search. That one is yours."),
        server=False, example="Find the warranty for the pressure washer"),
    "rem_file": G(
        "send a file to my PC", ("send upload put get download move", "file files pc computer home", "-ticket -job -employee -folder"),
        press("#navFiles", "Files.", "#fileList"),
        look("#fileList", "Each folder has Upload, to send a file to the PC, and Download, to get one from it. Those are yours to press."),
        server=False, example="Email me the price list"),
    "rem_write": G(
        "let the AI read or change a folder", ("let allow give may turn", "folder folders read write change access"),
        press("#navPerms", "Permissions.", "#aoInput"),
        look("#aoInput", "To let the AI read a folder without searching all of it, type the folder here."),
        look("#screenPerms", "Above are your folders. Write access has its own switch, asks for your sign-in again, and is yours to turn on or off."),
        server=False, example="Which folders may the AI change?"),
    "rem_learn": G(
        "teach AI-Prowler something", ("teach add new remember put", "learning learnings something fact", "-symbol"),
        press("#navLearn", "Learnings.", "[onclick='toggleLearnForm()']"),
        press("[onclick='toggleLearnForm()']", "+ Add Learning.", "#lnTitle"),
        look("#lnTitle", "A short title."), look("#lnContent", "And what it should remember."),
        you("#learnFormSubmitBtn", "Then save it. That one is yours."),
        do="learning", says="remember it for you", server=False),
    "rem_task": G(
        "have a report written by the AI", ("have make add new schedule create set", "ai task tasks report", "-hr -ticket"),
        press("#navTasks", "Tasks.", "[onclick='showNewTaskForm()']"),
        press("[onclick='showNewTaskForm()']", "+ New Custom AI Task.", "#ntLabel"),
        look("#ntLabel", "A name."), look("#ntPrompt", "What it should do, in your own words."), look("#ntSchedule", "Once, or every day or week."),
        you("#taskFormSubmitBtn", "Then make it. That one is yours. Each run costs a few cents on your Agent API Key."),
        server=False, example="Every Monday, write me a summary of last week's jobs"),
}


# ==== the AI-Prowler window ================================================================================================
WINDOW = {
    "win_index": G(
        "add a folder the AI can search", ("add index new search choose", "folder folders documents files", "-remove -forget -write"),
        tab("index docs", "", "The Index Docs tab."),
        tab("index docs", "📁 Add Folder", "Press Add Folder and pick the folder."),
        tab("index docs", "➕ Add to Queue", "Then Add to Queue. You can add more than one."),
        tab("index docs", "▶ Start Indexing Queue", "Then Start Indexing Queue. That one is yours. The first time can take a while."),
        who="owner"),
    "win_update": G(
        "bring the index up to date", ("update refresh reindex", "index documents folder folders"),
        tab("update index", "", "The Update Index tab. It lists the folders AI-Prowler knows."),
        tab("update index", "Update All", "Update All reads new and changed files. That one is yours to press."),
        who="owner"),
    "win_forget": G(
        "take a folder out", ("remove forget take delete stop", "folder folders index", "-files"),
        tab("update index", "Tracked Directories & Files", "Select the folder in this list, on the Update Index tab."),
        tab("update index", "🗑 Remove Selected  (untrack", "Then press Remove Selected. That one is yours. Your files stay where they are; it only forgets them."),
        who="owner"),
    "win_auto": G(
        "keep the index up to date by itself", ("keep automatic automatically watch watchdog", "index documents files folder folders date"),
        tab("schedule", "Start Watchdog", "On the Schedule tab, Start Watchdog reads new files as they appear."),
        tab("schedule", "✅ Set Schedule", "Or pick a time and days, and press Set Schedule. Those are yours to press."),
        who="owner"),
    "win_types": G(
        "choose which files are read", ("choose change which set", "types type kinds kind extension extensions", "-work"),
        tab("smart scan", "", "The Smart Scan tab. It works for most people as it is."),
        tab("smart scan", "💾 Save Changes", "Type a file ending, press Add, then Save Changes. That one is yours."),
        who="owner"),
    "win_email": G(
        "set up email", ("set setup connect", "email mail gmail outlook", "-customer -invoice -send"),
        tab("settings", "@email", "On the Settings tab: Email Configuration. Put in your address and its app password, then test it. Saving is yours. Never tell me the password."),
        who="owner"),
    "win_remote": G(
        "reach AI-Prowler from my phone", ("reach set setup open use get put connect", "phone remote mobile iphone android", "-call -customer -number -crew"),
        tab("settings", "@remote", "On the Settings tab: Remote Access. It gives your AI-Prowler an address on the internet, with your own sign-in."),
        tab("small business", "📱 Jobs App", "Then the Small Business tab has the link for each app. Open it on your phone and add it to the home screen. That's yours to do."),
        who="owner"),
    "win_connect": G(
        "connect Claude, Grok or Muse", ("connect link add set", "claude grok muse chatgpt ai", "-key -task -report -folder"),
        tab("settings", "@connect_ai", "On the Settings tab: Connect your AI. It has the address and the steps. The last press, in your AI's own settings, is yours."),
        tab("links & analysis", "📋  Copy Command", "Then test it: copy this command and paste it into your AI chat."),
        who="owner"),
    "win_key": G(
        "add an Agent API Key", ("add set put enter save", "key api budget"),
        tab("small business", "🔑 Agent API Key", "On the Small Business tab: Agent API Key. Paste your key here and set a monthly budget next to it. Saving is yours. Never tell me the key."),
        who="owner"),
    "win_crew": G(
        "send an app to my crew", ("send give put get install", "crew app apps employees team", "-route -email -invoice"),
        tab("small business", "📱 Jobs App", "On the Small Business tab: the Jobs App, with its link and a button to send it."),
        tab("small business", "🎫 Service Desk", "The Service Desk and the CRM are below it. Sending is yours to press."),
        who="owner"),
    "win_learn": G(
        "teach AI-Prowler something", ("teach add new remember", "learning learnings something", "-symbol"),
        tab("learnings", "➕  New Learning", "On the Learnings tab, New Learning opens an empty one."),
        tab("learnings", "📚 All Learnings", "Everything you taught it is in this list. Changing one is yours."),
        who="owner", do="learning", says="remember it for you"),
    "win_task": G(
        "have a report written by the AI", ("have make add new schedule create set", "ai task tasks report reports", "-hr"),
        tab("links & analysis", "+ New Task", "On the Links and Analysis tab, New Task: a name, what it should do, and when. Saving it is yours."),
        who="owner"),
    "win_alerts": G(
        "get a morning briefing", ("get turn set start want", "briefing alerts alert morning", "-ticket"),
        tab("links & analysis", "⏰  Proactive Alerts", "On the Links and Analysis tab: Proactive Alerts. Turning on the ones you want is yours."),
        who="owner"),
    "win_tools": G(
        "switch tools on or off", ("switch turn choose", "tool tools mcp", "-company"),
        tab("settings", "🧩 MCP Tool Configuration", "On the Settings tab: MCP Tool Configuration. Each group has its own switch, and they're yours. Your AI sees the change after you connect it again."),
        who="owner"),
    "win_trades": G(
        "set up estimating", ("set setup start", "estimator estimating trades", "-tax -logo"),
        tab("estimator", "Setup checklist", "On the Estimator tab, this list shows what's still missing."),
        tab("estimator", "🏢 Company and pricing", "Your company, markups and taxes. Saving them is yours."),
        tab("estimator", "🎓 Make a practice project", "And a practice project, to try it safely."),
        who="owner"),
    "win_user": G(
        "add someone to my team", ("add new create give", "user users team login member someone person token", "-ticket -job"),
        tab("admin", "➕ Add User", "On the Admin tab, Add User: a name and a role. The role decides what they may see."),
        tab("admin", "📧 Send Token Email", "Then select them and press Send Token Email. That one is yours. It sends them their sign-in."),
        who="owner", server=True),
    "win_desk": G(
        "change the Service Desk's settings", ("set change turn make who start back use", "queue queues alerts alert booking bookings desk", "-answer -close -assign -file -report -folder -out"),
        tab("small business", "🎫 Service Desk", "On a company server, the Service Desk's settings are here, on the Small Business tab: alerts, bookings, who gets new tickets, and backups. Saving is yours."),
        who="owner", server=True),
    "win_apps": G(
        "turn an app on or off", ("change", "choices"),
        tab("home", "", "The Home tab."),
        tab("home", CHOICES, "This button is Change my choices. While the list is closed it says Add a service. Press it, tick what you want to use, and press Save. Those are yours to press."),
        tab("home", CHOICES, "Then AI-Prowler asks to restart. When it's back, what you ticked is on. What you untick keeps everything you saved."),
        who="owner", server=False),
    "win_apps_server": G(
        "turn an app on or off", ("change", "choices"),
        tab("server", "", "The Server tab."),
        tab("server", CHOICES, "This button is Change my choices. While the list is closed it says Add a service. Press it, tick what you want to use, and press Save. Those are yours to press."),
        tab("server", CHOICES, "Then AI-Prowler asks to restart, which stops everyone's apps for a moment. What you untick keeps everything you saved."),
        who="owner", server=True),
    "win_suspend": G(
        "stop someone's access", ("stop suspend remove block take", "user users access someone someone's login", "-folder"),
        tab("admin", "🚫 Suspend/Activate", "On the Admin tab, select the person and press Suspend. That one is yours. It works right away, and the same button lets them back in."),
        who="owner", server=True),
}

APPS = {"crm": CRM, "desk": DESK, "estimator": ESTIMATOR, "hr_admin": HR_ADMIN, "hr_portal": HR_PORTAL, "remote": REMOTE, "desktop_gui": WINDOW}
