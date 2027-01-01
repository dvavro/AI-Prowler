"""\"How do I ...?\": Lexi does it, shows it, or explains it (2026-12-26, David: "Is it possible for Lexi to explain how (you can ask me to do
that, or you can do it in the Jobs App yourself), and then Lexi asks which do you prefer ... can Lexi click/navigate at human speed through
the App (with a Lexi cursor) to the pages necessary and then explain from there?").

GUIDES are the walk-throughs (JOBS here, the other apps in howto_apps.py), written ahead: words and the places of the real buttons, no AI, no key, no credits. web/tour.js walks them on
the page with Lexi's cursor. A step the cursor presses only opens a page, a tab or an empty form; saving, sending, deleting and paying are
always the person's own press (tour.js refuses such a button, and tests/e2e/desk/test_lexi_show_me_e2e.py walks every guide in the real app).
"Do it for me" asks for what is needed one item at a time (howto_form.py) and saves after Approve.
"Take me to the Customers tab" uses the same cursor.
"""
from __future__ import annotations

import re

from . import app_pages, howto_more, navigation, server_limits
from .howto_apps import APPS, G, look, press, you

def _nav(k):
    return f"[data-testid=nav-{k}]"


def _col(name):
    return f'#jfGenericInputs [data-col-name^="{name}"]'


_SETTING = '[onclick^="_settingsItemClicked("]'
DB = press(_nav("sheet"), "First, Database. Every list is kept there.", "#sheetTabs [data-sheet]",
           "The Database page isn't on your screen. It's for the office; ask the owner or a manager.")
FORM = ".modal-overlay.open, #jobFormModal"
SAVE = "#jobFormSaveBtn"
JOBS_PAGE = press(_nav("jobs"), "First, the Jobs page.", "#screen-jobs.active")
PICK_JOB = you("[data-testid=job-card]", "Tap the job you want. I'll wait.", "#jobModal.open",
               "There are no jobs on this page yet. Add one first with + Add, then ask me again.")
EDIT_JOB = press("#jobModal button", "Here is the job. I'm opening Edit Job.", "#jfDate", "", "Edit Job")


def _sheet(name, say, wait="#sheetAddBtn"):
    return press(f"#sheetTabs [data-sheet={name}]", say, wait, f"The {name} list isn't on your screen. It may be for managers and the owner.")


JOBS = {
    # ---- customers
    "add_customer": G(
        "add a new customer", ("add create new enter put make", "customer customers client clients", "-job -quote -invoice -delete -remove -text -email"),
        DB, _sheet("Customers", "Then the Customers tab: everyone you work for."),
        press("#sheetAddBtn", "This button, + Add, opens an empty form.", _col("Company Name")),
        look(_col("Company Name"), "Type the company's name here. For a person, use First Name and Last Name just below."),
        look(_col("Phone"), "Their phone number, so you can text and call them."),
        look(_col("Email"), "Their email. Quotes and invoices go there."),
        look(_col("Street Address"), "Their address. Routes and the map use it, with city, state and ZIP."),
        you(SAVE, "When it's filled in, press Create. That one is yours to press; I never save for you here."),
        who="staff", do="customer", says="add the customer for you"),
    "edit_customer": G(
        "change a customer's details", ("change edit update correct fix rename inactive deactivate", "customer customers client clients customer's",
                                        "-job -quote -invoice -add"),
        DB, _sheet("Customers", "Then the Customers tab.", ".sheet-row-edit-btn[data-sheet=Customers]"),
        you(".sheet-row-edit-btn[data-sheet=Customers]", "Find the customer in the list and press Edit on that row. I'll wait.", _col("Phone"),
            "There are no customers in the list yet."),
        look(_col("Phone"), "Change what you need: phone, email, address, gate code."),
        look(_col("Status Active/Inactive"), "To stop working for someone, set the status to Inactive. Their history stays."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        who="staff", example="Change Jane Smith's phone number to 386-555-0101"),
    # ---- jobs
    "add_job": G(
        "add a new job", ("add create new schedule book make enter put", "job jobs appointment visit work", "-quote -invoice -photo -photos -note -notes -miles -crew -technician -worker -recurring -repeat -every"),
        JOBS_PAGE, press("#jobsAddBtn", "This button, + Add, opens an empty job.", "#jfCustomer"),
        look("#jfCustomer", "Pick the customer. A new customer has to be added first, or ask me to do it."),
        look("#jfDate", "The day of the job."),
        look("#jfStart", "The start time. Leave it empty if any time that day is fine."),
        look("#jfService", "What kind of work it is."),
        look("#jfQuote", "The price, before tax. The invoice uses it later."),
        you(SAVE, "Then press the button at the bottom to save the job. That one is yours to press."),
        who="staff", do="job", says="schedule the job for you"),
    "move_job": G(
        "move a job to another day", ("move reschedule change postpone push", "job jobs appointment visit date day time", "-customer -customer's -quote -invoice -stop -order"),
        JOBS_PAGE, PICK_JOB, EDIT_JOB,
        look("#jfDate", "Pick the new day here."), look("#jfStart", "And the new start time, if it changes."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        example="Move the Jane Smith job to Friday at 9 AM"),
    "pause_job": G(
        "pause or cancel a job", ("cancel pause stop hold", "job jobs appointment visit service", "-invoice -quote"),
        JOBS_PAGE, PICK_JOB, EDIT_JOB,
        look("#jfPaused", "To put it on hold, tick this. It moves to Unscheduled until you resume it."),
        look("#jfStatus", "To cancel it, set the job status to Cancelled."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        example="Pause the Jane Smith job"),
    "assign_crew": G(
        "put a crew member on a job", ("assign put give add send", "crew technician worker someone employee helper", "-route -email"),
        JOBS_PAGE, PICK_JOB, EDIT_JOB,
        look("#jfCrewPicker, #jfCrew", "Pick who does this job. More than one person is fine. It then shows on each one's route."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        who="staff", example="Put Sam on the Jane Smith job"),
    "repeat_job": G(
        "make a job repeat", ("repeat recurring regular recurrence every monthly weekly", "job jobs visit service customer make set schedule", "-invoice"),
        JOBS_PAGE, PICK_JOB, EDIT_JOB,
        look("#jfRecurrence", "Pick how often: weekly, monthly and so on. The next visit is made for you when this one is completed."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        who="staff", example="Make the Jane Smith job repeat every month"),
    # ---- money
    "add_quote": G(
        "make a quote", ("make create add new write give enter", "quote quotes", "-invoice -delete"),
        DB, _sheet("Quotes", "Then the Quotes tab."),
        press("#sheetAddBtn", "This button, + Add, opens an empty quote.", _col("Customer Name")),
        look(_col("Customer Name"), "Who the quote is for."),
        look(_col("Service Description"), "What you will do, in words the customer understands."),
        look(_col("Subtotal"), "The price before tax."),
        look(_col("Valid Until"), "How long the price is good."),
        you(SAVE, "Then press Create. That one is yours to press."),
        who="staff", do="quote", says="make the quote for you"),
    "add_invoice": G(
        "make an invoice", ("make create add new write do", "invoice invoices bill", "-send -email -text -quote -paid -print"),
        DB, _sheet("Invoices", "Then the Invoices tab."),
        press("#sheetAddBtn", "This button, + Add, shows the jobs that have no invoice yet.", "#invoicePickerModal.open"),
        you(".invoice-picker-row", "Tap the job to invoice. I'll wait.", "#ifQuote", "Every job has an invoice already, or there are no jobs yet."),
        look("#ifQuote", "The price comes from the job. Change it here if it was more or less."),
        look("#ifDueDays", "How many days they have to pay."),
        you("#ifSubmitBtn", "Check the total, then press Create Invoice. That one is yours. After that you can email or text it."),
        who="staff", do="invoice", says="make the invoice for you"),
    "send_invoice": G(
        "send an invoice", ("send email text", "invoice invoices bill"),
        JOBS_PAGE, PICK_JOB,
        look("#jobModal button", "If there is no invoice yet, press Create Invoice first.", has="Create Invoice", skip=True),
        you("#jobModal button", "Press Email Invoice, or Text Invoice beside it. It goes to the customer right away, so that one is yours.", has="Email Invoice",
            missing="This job has no Email Invoice button. It may be paid already."),
        who="staff", example="Email the invoice to Jane Smith"),
    "mark_paid": G(
        "mark a job as paid", ("mark record enter put got received set", "paid payment cash check", "-owe -owes"),
        JOBS_PAGE, PICK_JOB, EDIT_JOB,
        look("#jfPayment", "Pick how they paid: cash, check, Zelle, Venmo."),
        you(SAVE, "Then press Save Changes. That one is yours. The job then offers to send a receipt."),
        who="staff", example="Mark the Jane Smith job paid by check"),
    "who_owes": G(
        "see who still owes me", ("owe owes unpaid outstanding overdue paid", "who which what see find invoices customers money", "-mark -record -enter"),
        JOBS_PAGE, press("#jobsViewBillingBtn", "Billing lists the jobs by money.", "#jobsBillingChips, [onclick*=\"setBillingChip('unpaid')\"]"),
        press("[onclick*=\"setBillingChip('unpaid')\"]", "Unpaid: invoices that are out and not paid yet."),
        press(_nav("reports"), "The Reports page has it by age, in AR Aging.", "#arAgingCard", "That's all for you here: Reports is for managers and the owner."),
        look("#arAgingCard", "Start with the oldest ones."),
        who="staff", example="Who still owes me money?"),
    "add_price": G(
        "add a service and its price", ("add create new enter change set put", "price prices pricing service services rate", "-customer -job -tax"),
        DB, _sheet("Services_Pricing", "Then the Pricing tab: your services and what they cost."),
        press("#sheetAddBtn", "This button, + Add, opens an empty service.", _col("Service Code")),
        look(_col("Service Code"), "A short code of your own, like WIN-EXT. No two services can have the same one."),
        look(_col("Service Name"), "The name customers see.", skip=True),
        look(_col("Base Price"), "The price.", skip=True),
        you(SAVE, "Then press Create. That one is yours to press."),
        who="manager", example="Add a service: exterior windows, 150 dollars, code WIN-EXT"),
    # ---- the day
    "clock": G(
        "clock in and out", ("clock punch hours time timer", "in out start stop track log enter see", "-start-time -schedule -move -day"),
        press(_nav("clock"), "First, the Clock page.", "#clockJobSelect"),
        look("#clockJobSelect", "Pick the job you're at."),
        look("#clockInBtn", "Press Clock In when you start."),
        you("#clockOutBtn", "And Clock Out when you're done. Both are yours to press; your hours are counted from them."),
        do="clock", says="clock you in or out"),
    "route": G(
        "make today's route", ("route routes stops drive driving", "make plan build create order see set do best put", "-send -email -mileage -miles"),
        press(_nav("route"), "First, the Route page.", "#routeDatePicker"),
        look("#routeDatePicker", "Pick the day."),
        look("#routeTodayBtnRoute", "This puts the day's stops in the best order. It's free: no AI credits."),
        look("#routeStopsList", "The stops show here. Drag one, or use the arrows, to change the order."),
        look("#routeApproveBtn", "When it's right, press Approve. The crew can open it only after that.", skip=True),
        you("#routeEmailRouteBtn", "And this emails the approved route to the crew. Those are yours to press."),
        example="Make today's route"),
    "send_route": G(
        "send the route to the crew", ("send email give text", "route routes"),
        press(_nav("route"), "First, the Route page.", "#routeDatePicker"),
        look("#routeDatePicker", "Pick the day, and the crew beside it."),
        look("#routeApproveBtn", "Approve it first. Only an approved route can be sent.", skip=True),
        you("#routeEmailRouteBtn", "Then press Email Approved Route Now. That one is yours."),
        who="staff", example="Email today's route to the crew"),
    "photos": G(
        "add photos to a job", ("add upload take put attach save send", "photo photos picture pictures file files document"),
        press(_nav("photos"), "First, the Photos page.", "#photoJobSelect"),
        look("#photoJobSelect", "Pick the job the photos belong to."),
        look(".upload-zone-half", "Add Photos opens the camera or your pictures. Add Files, beside it, takes any file."),
        look("#photoNotes", "A note about them, if you like."),
        you("#uploadBtn", "Then press Upload, which is yours to press. It lights up once there is a job and a photo."),
        example="Tap + here, add the picture, and say: save this to the Jane Smith job"),
    "text_customer": G(
        "text a customer", ("text message sms", "customer customers client send someone reply replies", "-invoice -route"),
        press(_nav("messages"), "First, the Messages page.", "#smsTo"),
        look("#smsTo", "The customer's name or phone number."),
        look("#smsMessage", "Your message."),
        you("#sendSmsBtn", "Then press Send. That one is yours, because it goes out right away. Their answers show below."),
        example="Text Jane Smith that I'm 15 minutes away"),
    "trip": G(
        "log business miles", ("log add enter track record put", "mile miles mileage trip trips driving drive", "-fix -wrong -correct -missing -export -lock -cancelled -canceled"),
        press(_nav("mileage"), "First, the Mileage page.", "#screen-mileage.active"),
        press("[data-testid=mi-add]", "Add trip opens an empty trip.", "#miF_to", "Mileage tracking is switched off here. It's turned on in Database, Settings."),
        look("#miF_to", "Where you went."), look("#miF_purpose", "Why. The tax office wants a real reason, like supplies or an estimate."),
        look("#miF_miles", "The miles. Leave it empty and it's worked out from the places."),
        you("[data-testid=mi-save-trip]", "Then press Save trip. That one is yours."),
        do="trip", says="log the trip for you"),
    # ---- looking things up
    "calendar": G(
        "see what's coming up", ("calendar upcoming ahead coming schedule", "see find look view open where what show check", "-job -move -add"),
        press(_nav("calendar"), "The Calendar.", "#screen-calendar.active"),
        look("#screen-calendar .section-head", "The next two weeks are at the top, then the whole year. Tap a day to see its jobs."),
        example="What's on my schedule next week?"),
    "revenue": G(
        "see my revenue", ("revenue income earned sales money made report reports tax", "see find how much what view where show check run collected", "-owe -owes -invoice -settings -rate"),
        press(_nav("reports"), "The Reports page.", "#screen-reports.active", "Reports is for managers and the owner."),
        look("#arAgingCard", "At the top: who owes you, by age."),
        look("#staleCustomerDays", "Then revenue week by week and the tax you collected, and here customers you haven't seen in a while."),
        who="manager", example="How much did I make this month?"),
    "remind": G(
        "remind customers I haven't seen in a while", ("remind reminder reminders stale old lost win back again", "customer customers clients"),
        press(_nav("reports"), "The Reports page.", "#staleCustomerDays", "Reports is for managers and the owner."),
        look("#staleCustomerDays", "How many days since the last visit."),
        look("[onclick='findStaleCustomers()']", "Find Customers lists them. Then tick who gets a message, and send it. Sending is yours to press."),
        who="staff", example="Which customers haven't had a visit in 90 days?"),
    "settings": G(
        "change the business settings", ("change set edit update where find", "settings setting tax business hours", "-price -customer -customer's"),
        DB, _sheet("Settings", "Then the Settings tab.", _SETTING),
        you(_SETTING, "Business name, address, tax rate, working days. Tap the one to change. I'll wait.", _col("Value")),
        look(_col("Value"), "Type the new value here."),
        you(SAVE, "Then press Save Changes. That one is yours."),
        who="manager", example="Set the tax rate to 6.5 percent"),
}
JOBS.update(howto_more.JOBS)
for _a, _some in howto_more.MORE.items():
    APPS[_a].update(_some)
GUIDES = {k: dict(v, id=k, app=a) for a, some in {"jobs": JOBS, **APPS, "lexi": howto_more.LEXI}.items() for k, v in some.items()}
APP_NAME = {"jobs": "the Jobs app", "crm": "the CRM", "desk": "the Service Desk", "estimator": "the Estimator", "hr_admin": "HR Admin", "hr_portal": "the HR Portal",
            "remote": "the Remote app", "desktop_gui": "the AI-Prowler window", "lexi": "the Lexi app"}
# What closes an open form when she goes back a step
CLOSE = {"jobs": ["[onclick='closeInvoiceForm()']", "#jobFormModal [onclick='closeJobFormModal()']", "[onclick='miCloseSheet()']",
                  "#jobModal [onclick*='closeModalBack()']"],
         "crm": ["#crmSheetBg"], "desk": ["#back"], "hr_admin": ["[onclick='closeModal()']", "[onclick='closeNewEmployee()']", "[onclick='closeComposeModal()']"],
         "hr_portal": ["[onclick='closeIncidentModal()']"], "remote": []}

# ---- which question is it? ----------------------------------------------------------------------------------------
_HOW = re.compile(r"\b(?:how (?:do|can|would|should|could|to|does)|show me how|teach me|where (?:do|can|would|should) (?:i|you|we)|what(?: is|s) the way to|"
                  r"(?:help|guide|walk) me (?:to |through |how )?|steps to|explain how|i (?:want|need|would like|d like) to (?:know|learn|see) how|"
                  r"i (?:dont|do not) know how)\b")
_NOT_HOW = re.compile(r"\bhow (?:many|much (?:is|was|will)|long|old|far|is|are|was|did)\b")


def _norm(text) -> str:
    low = re.sub(r"[’'`]s\b", "'s", str(text or "").lower())
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9' ]", " ", low.replace("'s ", "'s ").replace("’", "'"))).strip()


# What a question is about can't be left out: "delete a ticket" isn't "see how tickets are going", and "add a photo to an estimate" isn't about a
# ticket (2026-12-31). A guide that doesn't know one of these words isn't the answer.
_MUST = set("delete remove erase restore recover reopen export download import merge lock unlock sign disconnect uninstall print "
            "estimate ticket invoice quote employee vehicle mileage odometer receipt budget form assistant tax bid route lead payroll training interview "
            "backup password token carplay siri qwen qwen4 twilio quickbook bluebeam photo".split())


def _one(w) -> str:
    return w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w


def _knows(g) -> set:
    if "knows" not in g:
        g["knows"] = {_one(w) for part in (*(a for a in g["asks"] if not a.startswith("-")), g["title"].lower().replace("'", " ")) for w in re.findall(r"[a-z0-9]+", part)}
    return g["knows"]


# "How do I restore a backup?" says nothing about whose: then it is the app they are in (2026-12-31).
_HERE = {"desk": "desk", "estimator": "estimator", "jobs": "job", "crm": "crm", "hr_admin": "hr"}
_WHOSE = set("desk ticket tickets estimator estimate estimates job jobs customer customers crm hr employee employees learning learnings lexi file files folder "
             "trip trips mileage index everything".split())


def match(text, app="", server=None) -> dict | None:
    """The guide this question asks for, or None. server: on a company server (its own guides only), or not. Pure."""
    low = re.sub(r"\b(i 9|w 2)(s?)\b", lambda m: m[1].replace(" ", "") + m[2], _norm(text))
    if not low or len(low) > 160 or not _HOW.search(low.replace("'", "")) or _NOT_HOW.search(low):
        return None
    if re.search(r"^(?:lexi |please |can you |could you )*help me .* for (?!an? |an |the |my |our |some|any|one|every|each|this|that|new )\w", low):
        return None                                                # "help me create a job for Alvarez": to be done, not explained
    if "help me set" in low:                                      # that is the guided set-up (setup_engine.py)
        return None
    words, best = set(low.split()), None
    words |= {w[:-2] for w in words if w.endswith("'s")}
    if "back" in words and not words & {"win", "bring", "put"} and "back up" not in low:
        words.discard("back")
    if len(re.findall(r"\bdo\b", low)) == 1 and re.search(r"\b(?:how|where) do\b", low):       # the "do" of "how do I" says nothing
        words.discard("do")
    if app in _HERE and not words & _WHOSE and (words & {"backup", "backups"} or "back up" in low):
        words.add(_HERE[app])
    must = {_one(w) for w in words} & _MUST
    for g in GUIDES.values():
        if server is not None and g["server"] not in (None, server):
            continue
        if must - _knows(g):
            continue
        score = 0
        for group in g["asks"]:
            ws = group.split()
            if ws[0].startswith("-"):
                if any(w[1:] in words for w in ws):
                    score = 0
                    break
                continue
            hit = [w for w in ws if w in words]
            if not hit:
                score = 0
                break
            score += 1
        if score:
            # its own nouns count: "schedule a recurring job" is about repeating, "email an invoice" about sending
            score += sum(w in words for w in g["title"].split() if len(w) > 3) * 0.5 + (0.6 if g["app"] == app else 0)
            if best is None or score > best[0]:
                best = (score, g)
    return best[1] if best else None


_P = app_pages.P
ESTIMATOR = {
    "quick": _P("Quick estimate", "Price a service job in two minutes, without plans.", who="staff"), "jobs": _P("the Jobs board", "Every estimate, and who it's waiting for."),
    "dashboard": _P("the Estimator's Dashboard", "Your numbers, and what needs you."), "projects": _P("Projects", "Every estimate starts here."),
    "plans": _P("Plans", "Every set of plans, by project."), "takeoffs": _P("Measure", "Lengths, areas and counts from the plans.", who="staff"),
    "reviews": _P("the Plan symbol check", "Symbols it counted, for you to check."), "estimates": _P("Estimates", "Every estimate with its lines and total."),
    "bids": _P("Bids", "Your quotes: send them, and mark them won or lost.", who="staff"), "price_book": _P("the Price Book", "What everything costs you.", who="staff"),
    "symbol_library": _P("the Symbol Library", "What each symbol on a plan means.", who="staff"), "agents": _P("Agents", "What the measuring agents did.", who="staff"),
    "bid_packages": _P("the Estimator's Public bids", "Bid packages you're filling in.", who="staff"), "reports": _P("the Estimator's Reports", "Won and lost, and what jobs really cost.", who="staff"),
    "settings": _P("the Estimator's Settings", "Company, markups, tax, people and backups.", who="staff"), "help": _P("the Estimator's Help", "Guides for every screen.")}
PAGES = {**{a: p for a, p in app_pages.PAGES.items() if a != "desktop_gui"}, "estimator": ESTIMATOR}


# ---- "take me to the Customers tab" ---------------------------------------------------------------------------------
_REMOTE = {"dash": "#navDash", "files": "#navFiles", "search": "#navSearch", "perms": "#navPerms", "learn": "#navLearn", "tasks": "#navTasks", "system": "#navSystem"}
_PRESS = {"jobs": lambda k: _nav(k), "crm": lambda k: f"[data-testid=crm-tab-{k}]", "desk": lambda k: f"#tabs .tab[data-filter={k}]",
          "hr_admin": lambda k: f".sidebar-item[data-tab={k}]", "hr_portal": lambda k: f"[data-page='{k}']", "remote": lambda k: _REMOTE.get(k, ""), "estimator": lambda k: f"#nav a[data-screen={k}]"}
_MENU = {"hr_admin": ("#btn-hamburger", "#sidebar.open"), "hr_portal": ("#mobile-menu-btn", ".sidebar.mobile-open"), "estimator": ("#menu-toggle", "#nav.open")}
_NOT_A_TAB = {"jobs": {"jobform"}, "crm": {"customer"}, "desk": {"ticket", "new", "call"}}
SHEETS = {"Jobs_Schedule": ("jobs list", "jobs table", "all jobs"), "Customers": ("customers", "customer", "customer list", "customers list"),
          "Invoices": ("invoices", "invoice", "invoice list"), "Quotes": ("quotes", "quote", "quote list"), "TimeLog": ("time log", "timelog", "hours"),
          "Services_Pricing": ("pricing", "prices", "price list", "services"), "Settings": ("settings", "business settings"), "Miles": ("miles",)}
SHEET_ABOUT = {"Jobs_Schedule": "Every job, one per row.", "Customers": "Everyone you work for.", "Invoices": "Every invoice and what is still owed.",
               "Quotes": "Every quote and whether it was approved.", "TimeLog": "Who worked when, on which job.",
               "Services_Pricing": "Your services and what they cost.", "Settings": "Your business name, address, tax rate and working days.",
               "Miles": "Every business trip."}
SHEET_OFFICE = {"Settings", "Services_Pricing", "Quotes", "Invoices"}                     # not for field crew (jobs/index.html says the same)
_MORE = {("jobs", "sheet"): ("database", "data base", "spreadsheet"), ("jobs", "board"): ("board", "job board"), ("jobs", "clock"): ("clock", "time tracking", "time clock"),
         ("jobs", "route"): ("route", "routes", "map"), ("jobs", "profile"): ("profile", "my profile"), ("desk", "mine"): ("my tickets",),
         ("crm", "bids"): ("public bids", "bids"), ("hr_portal", "pto"): ("time off", "vacation"), ("hr_portal", "tasks"): ("tasks projects", "projects"),
         ("hr_portal", "news"): ("daily news", "news"), ("hr_admin", "tasks"): ("admin tasks", "tasks"), ("hr_admin", "timeoff"): ("scheduled tasks", "time off", "vacation"), ("remote", "dash"): ("dashboard",),
         **{("estimator", k): (k.replace("_", " "),) for k in ESTIMATOR}, ("estimator", "takeoffs"): ("measure", "takeoff", "takeoffs"), ("estimator", "reviews"): ("symbol check",)}
_GO = re.compile(navigation.POLITE + r"(?:(?P<sure>" + navigation.SURE + r"|open(?: up)?|click(?: on)?)|"
                 r"(?P<page>show me|show|find|where is|where's|where do i find|where can i find|bring up|pull up)) (?P<rest>.{2,80}?)(?: (?:please|now|again|for me))*$")
_KIND = re.compile(r"^(.+?) (page|tab|screen|section|list|table)$")


def _said(text) -> tuple:
    """(how sure it asks to be taken somewhere, [(name, "tab"/"page"/... or "", the app it says it is in)]), the likeliest first. Pure."""
    m = _GO.match(_norm(text))
    if not m:
        return "", []
    rest, cuts = m["rest"], []
    for c in reversed(list(re.finditer(r" (?:in|on|of|inside|from) (?:the |my )?", rest))):      # "the Clock In/Out Log in HR Admin": the last one
        said = navigation.said_app(re.sub(r" (?:app|program|window)$", "", rest[c.end():]), rest.endswith((" app", " program", " window")))
        if said:
            cuts.append((rest[:c.start()], "hr_portal" if said == "hr" else said))
    out = []
    for name, app in cuts + [(rest, "")]:
        k = _KIND.match(name)
        out.append((_bare(k[1]) if k else _bare(name), k[2] if k else "", app))
    return ("sure" if m["sure"] else m["page"]), out


def _bare(name) -> str:
    return re.sub(r"^(?:(?:the|a|an|your|my|our) )+", "", name.strip())


def _names(app, key) -> set:
    lab = _norm(PAGES[app][key]["label"])
    lab = _bare(lab)
    short = re.sub(r" (?:page|tab|screen|list)$", "", lab)
    out = {lab, short, key.replace("-", " ")} | set(_MORE.get((app, key), ()))
    out |= {re.sub(r"^(?:estimator's|crm|service desk|hr|remote) ", "", n) for n in out}      # "the Estimator's Public bids" is "Public bids" there
    out |= {n[:-1] if n.endswith("s") else n + "s" for n in out if len(n) > 3}
    return {n for n in out if n}


def place(text, app="") -> dict | None:
    """{"app", "key", "sheet"} of the page this asks to be taken to, or None. Pure."""
    how, names = _said(text)
    for what, kind, said in names:
        if how == "sure" or kind:
            got = _place(what, kind, said, app)
            if got:
                return got
    return None


def _place(what, kind, said, app) -> dict | None:
    if said and said not in _PRESS:                   # the AI-Prowler window: session.py asks that itself
        return None
    order = [said] if said else ([app] if app in _PRESS else []) + [a for a in ("jobs", "crm", "desk", "estimator", "hr_portal", "hr_admin", "remote") if a != app]
    for a in order:
        if a == "jobs":                            # a tab of the Database page before a page elsewhere with the same name
            for whole in (f"{what} {kind}", what):       # "the jobs list" is one, "the jobs page" isn't
                for s, listed in SHEETS.items():
                    if whole in listed:
                        return {"app": "jobs", "key": "sheet", "sheet": s}
        for k in PAGES[a]:
            if k not in _NOT_A_TAB.get(a, ()) and (what in _names(a, k) or f"{what} {kind}" in _names(a, k)):
                return {"app": a, "key": k, "sheet": ""}
    return None


def tabs_of(app) -> list:
    """The names of an app's tabs, as she says them."""
    return [re.sub(r"^(?:the |your )?(?:Estimator's |CRM |Service Desk )?", "", PAGES[app][k]["label"]) for k in PAGES.get(app, {}) if k not in _NOT_A_TAB.get(app, ())]


def no_such_tab(text, app="") -> str:
    """'go to the moon tab': what to say when a tab was asked for by a name that isn't one, or ''."""
    how, names = _said(text)
    if how != "sure" or not names or place(text, app):
        return ""
    what, kind, said = names[0]
    a = said or app
    if kind not in ("page", "tab", "screen") or a not in _PRESS:
        return ""
    return f"{APP_NAME[a][0].upper() + APP_NAME[a][1:]} has no {what} {kind}. It has these: {', '.join(tabs_of(a))}. Which one?"


def place_tour(p) -> dict:
    page = PAGES[p["app"]][p["key"]]
    label = page["label"]
    steps = [press(_PRESS[p["app"]](p["key"]), f"Here's {label}." if not p["sheet"] else "The Database page.", "",
                   f"{label[0].upper() + label[1:]} isn't on your screen. It may be switched off, or not for your role.")]
    if p["app"] in _MENU:                                  # its pages are behind a menu button (on the HR Portal only on a phone)
        steps.insert(0, dict(press(_MENU[p["app"]][0], "The menu.", _MENU[p["app"]][1]), skip=True))
    if p["sheet"]:
        name = p["sheet"].replace("_", " ").replace("Jobs Schedule", "Jobs")
        steps[0]["wait"] = "#sheetTabs [data-sheet]"
        steps.append(_sheet(p["sheet"], f"And the {name} tab.", ""))
        label, about = f"the {name} tab", SHEET_ABOUT[p["sheet"]]
    else:
        about = page["about"]
    return {"id": f"go:{p['app']}:{p['key']}:{p['sheet']}", "title": label, "app": p["app"], "auto": True, "steps": steps, "close": CLOSE.get(p["app"], []),
            "say": f"Here's {label}. {about}"}


# ---- for one person ------------------------------------------------------------------------------------------------
def role(identity) -> tuple:
    return server_limits.role_of(identity), server_limits.on_server(identity)


def not_for(identity, g) -> str:
    """Why this person can't use this guide, or ''."""
    blocked = server_limits.app_block(identity, g["app"])
    if blocked:
        return blocked
    r, server = role(identity)
    if g["server"] is not None and g["server"] != server:
        return "That's for a company AI-Prowler Server with a team. This one is personal, so everything here is yours." if g["server"] else \
            "That's only on a personal AI-Prowler, not on this server."
    if not app_pages.allowed(r, g["who"], server):
        who = {"staff": "the office", "manager": "managers and the owner", "owner": "the owner"}[g["who"]]
        return f"Only {who} can {g['title']} here. Ask them, or ask me something else."
    return ""


def tour(g) -> dict:
    """What web/tour.js needs to walk it."""
    return {"id": g["id"], "title": g["title"][0].upper() + g["title"][1:], "app": g["app"], "auto": False, "steps": g["steps"], "close": CLOSE.get(g["app"], [])}


def find_tour(identity, tid: str) -> tuple:
    """(tour, why not) by its id, for a page that was opened to show it."""
    if str(tid).startswith("go:"):
        _go, app, key, sheet = (str(tid).split(":") + ["", "", ""])[:4]
        if app not in _PRESS or key not in PAGES.get(app, {}) or (sheet and sheet not in SHEETS):
            return None, "I don't know that page."
        p = {"app": app, "key": key, "sheet": sheet}
        why = place_block(identity, p)
        return (None, why) if why else (place_tour(p), "")
    g = GUIDES.get(str(tid))
    if g is None:
        return None, "I don't have that walk-through."
    why = not_for(identity, g)
    if g["app"] == "desktop_gui":
        return None, "That one is in the AI-Prowler window on the PC. Ask me there."
    return (None, why) if why else (tour(g), "")


def place_block(identity, p) -> str:
    why = server_limits.app_block(identity, p["app"])
    r, server = role(identity)
    page = PAGES[p["app"]][p["key"]]
    if not why and server and p["app"] == "jobs" and r == "field_crew" and p["sheet"] in SHEET_OFFICE:
        why = "That list is for the office. Ask the owner or a manager if you need something from it."
    # the crew does have the Database page in the Jobs app, with the lists that are theirs
    if not why and not app_pages.allowed(r, page["who"], server) and not (p["app"] == "jobs" and p["key"] == "sheet"):
        why = f"{page['label'][0].upper() + page['label'][1:]} isn't for your role. Ask the owner or a manager."
    return why


def explain(g) -> str:
    """The steps in words."""
    out = []
    for s in g["steps"]:
        say = re.sub(r"\s*(?:I'll wait\.|That one is yours(?: to press)?(?:; I never save for you here)?\.|Those are yours to press\.)", "", s["say"])
        if say in ("The menu.", "Note.", "Log a call.", "Follow-up.", "Service request.", "Draft a message."):
            say = {"The menu.": "Open the menu."}.get(say, f"Press {say}")
        out.append(say.strip())
    return f"How to {g['title']} in {APP_NAME[g['app']]}:\n" + "\n".join(f"{i}. {t}" for i, t in enumerate(out, 1))


# ---- "which do you prefer?" ------------------------------------------------------------------------------------------
_PICK = {
    "do": r"(?:(?:you )?do it(?: for me)?|do (?:that|this)(?: for me)?|you do (?:it|that)|for me|tell lexi|tell you|i ?ll tell you|let me tell you|you|yes do it|"
          r"add it(?: for me)?|make it(?: for me)?|you add it|the first(?: one)?|first(?: one)?)",
    "show": r"(?:(?:yes )?show me(?: how)?(?: please)?|show(?: it)?(?: to me)?|let me see|take me there|walk me through(?: it)?|in the app|myself|i ?ll do it(?: myself)?|"
            r"the second(?: one)?|second(?: one)?)",
    "explain": r"(?:(?:just )?explain(?: it)?(?: to me)?|(?:just )?tell me(?: how)?|just (?:the )?(?:words|steps)|in words|read it(?: to me)?|the (?:third|last)(?: one)?|third(?: one)?)",
}


def choice(text) -> str:
    low = re.sub(r"[^a-z ]", " ", str(text or "").lower().replace("'", " ").replace("’", " "))
    low = re.sub(r"\s+", " ", re.sub(r"\b(?:please|lexi|ok|okay|thanks|thank you)\b", " ", low)).strip()
    return next((k for k, p in _PICK.items() if re.fullmatch(p, low)), "")
