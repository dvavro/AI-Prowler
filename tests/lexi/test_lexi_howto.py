"""\"How do I ...?\": do it for me, show me, or just explain (lexi/howto.py, howto_form.py, 2026-12-26). No AI anywhere in here; the walk-throughs
themselves run in the real Jobs app in tests/e2e/desk/test_lexi_show_me_e2e.py."""
import datetime as dt
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, gui_bridge, howto, howto_apps, howto_form, panel  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "ownerH", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crewH", "name": "Cris", "role": "field_crew", "mode": "server"}
HR_OWNER = {"id": "bossH", "name": "Olive", "role": "owner", "mode": "server"}
STAFF = {"id": "staffH", "name": "Sam", "role": "staff", "mode": "server"}
SAT = dt.date(2026, 12, 26)
PEOPLE = """📋 Customers
   3 row(s)
────────────────────

  CustomerID (CUST-####): CUST-0001
  First Name: Jane
  Last Name: Smith
  Street Address: 1 A St
  City: Edgewater

  CustomerID (CUST-####): CUST-0002
  Company Name: Blue Wave Cafe
  City: New Smyrna Beach

  CustomerID (CUST-####): CUST-0003
  Company Name: Blue Door
"""
WORK = """📋 Jobs_Schedule
   2 row(s)
────────────────────

  JobID (JOB-####): JOB-0007
  Customer Name / Company: Jane Smith
  Service Date: 12/28/2026
  Quote Amount ($): 150

  JobID (JOB-####): JOB-0008
  Customer Name / Company: Blue Wave Cafe
  InvoiceID (INV-####): INV-0003
"""


class Tools:
    def __init__(self):
        self.calls, self.answers = [], {}

    def call_tool(self, name, args):
        self.calls.append((name, args))
        if name == "read_job_spreadsheet":
            return PEOPLE if args["sheet_name"] == "Customers" else WORK
        return self.answers.get(name, "✅ Row created\nNEW_CUST_ID=CUST-0009")

    def list_tools(self): return []
    def close(self): pass

    @property
    def saved(self): return [c for c in self.calls if c[0] != "read_job_spreadsheet"]


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    for k in ("LEXI_DEBUG_PATH", "LEXI_AUDIT_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_JOBS_DB", "LEXI_ESTIMATOR_DB", "LEXI_HR_DB", "LEXI_SETUP_PROGRESS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(ls._audit_store, "path", tmp_path / "audit.jsonl")
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: pytest.fail("no AI for this"))
    monkeypatch.setattr(ls, "provider_status", lambda: {"ready": True})
    monkeypatch.setattr(ls.LexiSession, "_ai_answers", lambda self: False)    # with an AI the question is the AI's first: test_lexi_shortcuts_stay_out.py
    monkeypatch.setattr(howto.server_limits, "app_on_here", lambda app: True)         # not whatever this PC has switched on
    store = SettingsStore(tmp_path / "s.json")

    def make(who=OWNER, app="jobs"):
        s = ls.LexiSession(who, store=store)
        store.update(s.user_id, s.device_class, {"mode": "both", "enabled": True})
        s.operate_engine = actions.OperateEngine(executor=Tools())
        s.tools = s.operate_engine.executor
        s.sid = s.register_surface(kind="widget", app=app, location={"app": app, "screen": "jobs"})["surface_id"]
        s.location = {"app": app, "route": "", "screen": "jobs", "record": None}
        return s
    return make


def say(s, text, sid=None):
    """(what she said, her card)"""
    ev = s.message(text, surface_id=sid or s.sid)
    cards = [e["card"] for e in ev if e["type"] in ("card", "confirmation_request")]
    return s.turns[-1]["text"], cards[-1] if cards else None


def approve(s, method="tap"):
    a, token = s.pending
    out = s.resolve_pending(surface_id=s.sid, action_id=a.action_id, token=token, method=method)
    assert out["ok"], out
    cards = [e["card"] for e in out["events"] if e["type"] == "card"]
    return s.turns[-1]["text"], cards[-1] if cards else None


# ---- which question ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text,want", [
    ("How do I add a new customer?", "add_customer"), ("how can I add a client", "add_customer"), ("show me how to add a customer", "add_customer"),
    ("where do I enter a new customer", "add_customer"), ("I don't know how to add a customer", "add_customer"), ("help me add a customer", "add_customer"),
    ("how do I change a customer's phone number", "edit_customer"), ("how do I delete a customer", "delete_customer"),
    ("how do I add a job", "add_job"), ("how do I schedule a job", "add_job"), ("how do I book an appointment for a customer", "add_job"),
    ("how do I move a job to friday", "move_job"), ("how do I reschedule a job", "move_job"), ("how do I cancel a job", "pause_job"),
    ("how do I assign crew to a job", "assign_crew"), ("how do I put a technician on a job", "assign_crew"),
    ("how do I make a job repeat every month", "repeat_job"), ("how do I schedule a recurring job", "repeat_job"),
    ("how do I create a quote", "add_quote"), ("how do I make a quote for a customer", "add_quote"), ("how do I create an invoice", "add_invoice"),
    ("how do I send an invoice", "send_invoice"), ("how do I email an invoice to a customer", "send_invoice"),
    ("how do I mark a job paid", "mark_paid"), ("how do I record a check payment", "mark_paid"), ("how do I see who owes me money", "who_owes"),
    ("how do I add a new service price", "add_price"), ("how do I clock in", "clock"), ("how do I clock out of a job", "clock"),
    ("how do I plan my route", "route"), ("how do I make a route for today", "route"), ("how do I send the route to the crew", "send_route"),
    ("how do I add photos to a job", "photos"), ("how do I text a customer", "text_customer"), ("how do I send a text message to a customer", "text_customer"),
    ("how do I log my miles", "trip"), ("how do I see my calendar", "calendar"), ("how do I see my revenue", "revenue"),
    ("how do I remind old customers", "remind"), ("how do I change the tax rate", "settings")])
def test_the_right_walk_through(text, want):
    assert howto.match(text)["id"] == want


@pytest.mark.parametrize("text", [
    "how many customers do I have", "how is the weather", "help me set up email", "help me set up the estimator", "how do I add a job note", "add a customer named Jane",
    "how long is the job", "how do I set up a new computer", "help me create a job for Alvarez", "what do I do next", "how do I delete a job", "how much was the last invoice", "customers", ""])
def test_other_questions_are_left_alone(text):
    assert howto.match(text) is None


@pytest.mark.parametrize("text,app,want", [
    ("take me to the customers tab", "jobs", ("jobs", "sheet", "Customers")), ("go to the database page", "jobs", ("jobs", "sheet", "")),
    ("Take me to the customers page", "crm", ("crm", "customers", "")), ("open the reports page", "", ("jobs", "reports", "")),
    ("where is the calendar page", "jobs", ("jobs", "calendar", "")), ("take me to the customers page in the crm", "jobs", ("crm", "customers", "")),
    ("go to the board", "desk", ("desk", "board", "")), ("take me to payroll", "jobs", ("hr_portal", "payroll", "")), ("go to invoices please", "", ("jobs", "sheet", "Invoices")),
    ("show me customers", "jobs", None), ("open jobs", "crm", ("jobs", "jobs", "")), ("go to bed", "jobs", None), ("take me home", "jobs", None), ("find Jane Smith", "jobs", None)])
def test_take_me_to(text, app, want):
    p = howto.place(text, app)
    assert (p and (p["app"], p["key"], p["sheet"])) == want


def test_every_page_can_be_gone_to(monkeypatch):
    monkeypatch.setattr(howto.server_limits, "app_on", lambda app: True)
    monkeypatch.setattr(howto.server_limits, "app_on_here", lambda app: True)
    for app in howto._PRESS:
        for key in howto.PAGES[app]:
            if key not in howto._NOT_A_TAB.get(app, ()):
                t = howto.place_tour({"app": app, "key": key, "sheet": ""})
                assert t["auto"] and t["steps"][-1]["at"] == howto._PRESS[app](key) and {s["do"] for s in t["steps"]} == {"press"} and \
                    howto.find_tour(HR_OWNER if app.startswith("hr") else OWNER, t["id"])[0] == t, (app, key)


@pytest.mark.parametrize("gid", sorted(howto.GUIDES))
def test_a_guide_is_whole(gid):
    g = howto.GUIDES[gid]
    assert g["do"] or g["example"] or g["app"] == "desktop_gui"
    assert 1 <= len(g["steps"]) <= 14 and (not g["do"] or g["do"] in howto_form.FORMS)
    for s in g["steps"]:
        assert (s["at"] or s.get("tab")) and s["say"] and s["say"][-1] in ".!?" and len(s["say"]) < 190
    assert [s for s in g["steps"][:-1] if s["do"] == "you" and not s["wait"]] == []
    never = re.compile(re.search(r"var NEVER = /(.+?)/i;", (Path(howto.__file__).parent / "web/tour.js").read_text(encoding="utf-8"))[1], re.I)
    # what her cursor presses never saves or sends: tour.js would refuse it, and the button's own words say so in the real app's test
    assert [s for s in g["steps"] if s["do"] == "press" and not s.get("nav") and never.search(s["has"])] == []
    tabs = re.compile(r"\[data-testid=(?:crm-tab|nav)-|\.tab\[data-filter=|\.sidebar-item\[data-tab=|\[data-page='|#nav a\[data-(?:screen|step)=|\[data-testid=crg-sub-")
    assert [s["at"] for s in g["steps"] if s.get("nav") and not tabs.search(s["at"])] == []                       # only an app's own tabs
    assert any(re.search(r"\byours\b", s["say"]) for s in g["steps"]) or g["title"].startswith(("see ", "find ")) or gid in ("hr_i9", "win_types") or g["app"] == "lexi"
    assert howto.explain(g).startswith("How to ") and "I'll wait" not in howto.explain(g)


# ---- every app's own (2026-12-26) ------------------------------------------------------------------------------------
@pytest.mark.parametrize("app,text,want", [
    ("crm", "How do I add a new customer?", "crm_customer"), ("jobs", "How do I add a new customer?", "add_customer"), ("crm", "how do I log a phone call", "crm_call"),
    ("crm", "how do I write a note about a customer", "crm_note"), ("crm", "how do I set a follow up", "crm_followup"), ("crm", "how do I open a service request", "crm_request"),
    ("crm", "how do I add a lead", "crm_lead"), ("crm", "how do I turn on a lead source", "crm_sources"), ("crm", "how do I add a deal", "crm_deal"), ("crm", "how do I move a deal", "crm_board"),
    ("crm", "how do I answer a message", "crm_reply"), ("crm", "how do I ask for a review", "crm_reviews"), ("crm", "how do I find public bids", "crm_bids"),
    ("desk", "how do I file a ticket", "desk_ticket"), ("desk", "how do I reply to a ticket", "desk_answer"), ("desk", "how do I close a ticket", "desk_close"),
    ("desk", "how do I back up the tickets", "desk_backup"), ("desk", "how do I change my alerts", "desk_alerts"), ("desk", "how do I turn on online booking", "desk_booking"),
    ("estimator", "how do I start an estimate", "est_project"), ("estimator", "how do I make a quick estimate", "est_quick"), ("estimator", "how do I upload plans", "est_plans"),
    ("estimator", "how do I change a price", "est_book"), ("estimator", "how do I send a quote", "est_send"), ("estimator", "how do I back up the estimator", "est_backup"),
    ("hr_admin", "how do I add an employee", "hr_employee"), ("hr_admin", "how do I approve time off", "hr_timeoff"), ("hr_admin", "how do I finish an I-9", "hr_i9"),
    ("hr_portal", "how do I request time off", "hp_timeoff"), ("hr_portal", "how do I clock in", "hp_clock"), ("jobs", "how do I clock in", "clock"), ("hr_portal", "how do I get my W-2", "hp_stub"),
    ("remote", "how do I upload a file", "rem_file"), ("remote", "how do I search my documents", "rem_search"),
    ("desktop_gui", "how do I add a folder", "win_index"), ("desktop_gui", "how do I set up email", "win_email"), ("desktop_gui", "how do I use it on my phone", "win_remote"),
    ("desktop_gui", "how do I add my api key", "win_key"), ("desktop_gui", "how do I add a user", "win_user")])
def test_the_right_one_for_the_app_it_is_asked_in(app, text, want):
    assert howto.match(text, app)["id"] == want


def test_a_server_and_a_personal_one_have_their_own():
    assert howto.match("how do I request time off", "jobs", True)["id"] == "hp_timeoff" and howto.match("how do I request time off", "jobs", False) is None
    assert howto.match("how do I add a user", "", False) is None and howto.match("how do I let the AI change a folder", "remote", True)["id"] == "win_write"
    assert howto.match("how do I turn on online booking", "desk", True)["id"] == "win_desk"
    assert "personal, so everything here is yours" in howto.not_for(OWNER, howto.GUIDES["win_user"])


@pytest.mark.parametrize("text,app,want", [
    ("take me to the price book", "jobs", ("estimator", "price_book")), ("take me to measure", "estimator", ("estimator", "takeoffs")), ("take me to reports", "crm", ("crm", "reports")),
    ("go to the bids page", "estimator", ("estimator", "bids")), ("take me to the settings page in the estimator", "jobs", ("estimator", "settings"))])
def test_take_me_into_the_estimator(text, app, want):
    p = howto.place(text, app)
    assert (p["app"], p["key"]) == want


@pytest.mark.parametrize("gid", sorted(howto_apps.WINDOW))
def test_the_windows_own_places_are_known(gid):
    for s in howto_apps.WINDOW[gid]["steps"]:
        assert gui_bridge.known_show(s["tab"], s["at"]), s


def _beside(lexi, monkeypatch, tmp_path, who=OWNER):
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "q.json"))
    s = lexi(who, "desktop_gui")
    s.location = {"app": "desktop_gui", "screen": "home", "route": "", "record": None}
    return s


def test_show_me_in_the_window(lexi, monkeypatch, tmp_path):
    s = _beside(lexi, monkeypatch, tmp_path)
    text, card = say(s, "how do I add a folder")
    assert "can't reach the AI-Prowler window" in text and "Add Folder" in text and card is None                    # closed: the words instead
    gui_bridge.report_tab("home")
    text, card = say(s, "how do I add a folder")
    assert card["beside"] and "Watch my cursor" in text and [o["id"] for o in card["options"]][-1] == "explain"
    assert card["type"] == "howto_window" and [c["id"] for c in gui_bridge.claim()] == ["win_index"]
    assert gui_bridge.tour_state(card["at"]) is None
    gui_bridge.report_tour("win_index", 1, "Press Add Folder.")
    st, d = panel.api_response("/lexi-api/desktop", "POST", ('{"tour_since": %s}' % card["at"]).encode(), OWNER, "application/json", store=s.store)
    assert st == 200 and d["tour"] == {"id": "win_index", "step": 1, "say": "Press Add Folder.", "over": "", "box": None, "bar": None}
    assert gui_bridge.enqueue_tour("o", "add_customer")["error"] == "unknown_target"


def test_the_window_asked_about_from_a_phone_or_an_app(lexi, monkeypatch, tmp_path):
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "q.json"))
    s = lexi()
    text, card = say(s, "how do I add a folder to the index")
    assert "Add Folder" in text and "on the PC" in text and card is None
    s = lexi(dict(OWNER, mode="server"))
    text, card = say(s, "how do I teach it a new learning")
    assert card["options"] == [{"id": "do", "label": "Do it for me"}]
    assert say(s, "do it for me")[1]["type"] == "howto_form"
    gui_bridge.report_tab("home")                                 # it is open: she takes them there and shows it
    s = lexi()
    text, card = say(s, "how do I add a folder to the index")
    got = gui_bridge.claim()
    assert "brought it to the front" in text and not card["beside"] and got[0]["id"] == "win_index" and got[0]["front"] is True
    s.surfaces[s.sid]["device_class"] = "phone"
    assert "on the PC" in say(s, "how do I add a folder to the index")[0] and gui_bridge.claim() == []


def test_the_window_is_the_owners_on_a_server(lexi):
    assert "Only the owner" in say(lexi(STAFF), "how do I add a user")[0]


# ---- the other apps' forms ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("form,answers,says,tool,args", [
    ("crm_note", ["jane", "Gate code is 1234"], 'Write a note for Jane Smith (CUST-0001): "Gate code is 1234".', "crm_add_interaction",
     {"customer_id": "CUST-0001", "channel": "note", "summary": "Gate code is 1234"}),
    ("crm_call", ["jane", "they did", "wants a new date"], "Log a call from Jane Smith (CUST-0001), about: wants a new date.", "crm_add_interaction",
     {"customer_id": "CUST-0001", "channel": "call", "direction": "in", "summary": "wants a new date"}),
    ("crm_request", ["jane", "streaks upstairs", "asap"], "Open a service request for Jane Smith (CUST-0001), urgent urgency: streaks upstairs.", "crm_create_service_request",
     {"customer_id": "CUST-0001", "title": "streaks upstairs", "priority": "Urgent"}),
    ("crm_lead", ["sam patel, 623 555 0404", "window cleaning", "skip"], "Add Sam Patel as a new lead: 623-555-0404, wants window cleaning.", "crm_add_lead",
     {"name": "Sam Patel", "phone": "623-555-0404", "interest": "window cleaning"}),
    ("desk_ticket", ["The printer is broken", "my own team", "normal", "skip"], "File a ticket for your own team: The printer is broken. Urgency: normal.", "create_ticket",
     {"title": "The printer is broken", "priority": "P3", "kind": "internal"}),
    ("desk_ticket", ["Streaky windows", "a customer", "Mrs Lopez", "skip", "l@example.com", "high", "skip"],
     "File a ticket for the customer Mrs Lopez, l@example.com: Streaky windows. Urgency: high.", "create_ticket",
     {"title": "Streaky windows", "priority": "P2", "kind": "external", "contact_name": "Mrs Lopez", "contact_email": "l@example.com"}),
    ("est_project", ["Garcia house", "12 Oak St, Edgewater FL 32132", "skip"], "Start the project Garcia house, at 12 Oak St, Edgewater FL 32132.", "est_create_estimate",
     {"title": "Garcia house", "address": "12 Oak St, Edgewater FL 32132"}),
    ("win_learn", ["Crabby's pays only on Mondays", "Crabby's pay day"], 'Remember this: "Crabby\'s pays only on Mondays", under the title "Crabby\'s pay day".', "record_learning",
     {"title": "Crabby's pay day", "content": "Crabby's pays only on Mondays"})])
def test_the_other_forms(lexi, form, answers, says, tool, args):
    s = lexi()
    s.howto_action("do", form, s.sid)
    for a in answers:
        text, card = say(s, a)
    assert card["type"] == "confirmation_card" and says in text and s.tools.saved == []
    s.tools.answers[tool] = "✅ Saved"
    approve(s)
    assert s.tools.saved == [(tool, args)]


def test_a_follow_up_has_its_day(lexi):
    s = lexi()
    s.howto_action("do", "crm_followup", s.sid)
    for a in ("jane", "tomorrow", "call them back", "about the gate"):
        text, card = say(s, a)
    s.tools.answers["crm_schedule_followup"] = "✅ Follow-up set"
    approve(s)
    assert s.tools.saved == [("crm_schedule_followup", {"customer_id": "CUST-0001", "due": (dt.date.today() + dt.timedelta(1)).isoformat(), "kind": "call_back", "note": "about the gate"})]


def test_a_lead_needs_one_way_to_be_reached():
    f = howto_form.Form("lead", lambda sheet: PEOPLE, 1)
    f.answer("Sam", 2, SAT)
    f.answer("skip", 2, SAT)
    assert "phone number or an email" in f.answer("skip", 2, SAT)["text"] and f.field["key"] == "email"


# ---- the three choices ---------------------------------------------------------------------------------------------
def test_showing_is_the_standard_way(lexi):
    """2026-12-26: "I like the cursor movements and light up buttons ... make that the default/standard way"."""
    s = lexi()
    text, card = say(s, "How do I add a new customer?")
    assert text == "Here's how to add a new customer in the Jobs app. Watch my cursor. I can also do it for you, or just explain it."
    assert card["type"] == "howto_tour" and card["tour"]["id"] == "add_customer" and [o["label"] for o in card["options"]] == ["Do it for me", "Just explain"]
    assert say(s, "do it for me")[1]["type"] == "howto_form"
    st, d = panel.api_response("/lexi-api/howto", "POST", b'{"id": "add_customer"}', OWNER, "application/json", store=s.store)
    assert st == 200 and [o["id"] for o in d["tour"]["options"]] == ["do", "explain"]                    # also in another app


@pytest.mark.parametrize("answer", ["Show me", "show me please", "Show me how", "I'll do it myself"])
def test_show_me_sends_the_walk_through(lexi, answer):
    s = lexi()
    say(s, "how do I add a customer")
    text, card = say(s, answer)
    assert card["type"] == "howto_tour" and card["route"] == "/jobs/?lexi_show=add_customer" and "won't save" in text
    assert [x["at"] for x in card["tour"]["steps"]][:3] == ["[data-testid=nav-sheet]", "#sheetTabs [data-sheet=Customers]", "#sheetAddBtn"]
    assert s.tools.calls == []


def test_just_explain_is_words(lexi):
    s = lexi()
    say(s, "how do I add a customer")
    text, card = say(s, "just explain")
    assert "1. First, Database." in text and "+ Add" in text and card["options"] == [{"id": "show", "label": "Show me"}]
    assert say(s, "show me")[1]["type"] == "howto_tour"                                      # and still


def test_show_me_means_nothing_without_a_question_first(lexi, monkeypatch):
    s = lexi()
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: {"text": "the AI", "card": None})
    assert say(s, "show me")[0] == "the AI"


def test_what_there_is_no_form_for_she_asks_to_be_told(lexi, monkeypatch):
    s = lexi()
    say(s, "how do I move a job to another day")
    text, card = say(s, "do it for me")
    assert "Move the Jane Smith job to Friday at 9 AM" in text and card is None and s.howto_form is None
    monkeypatch.setattr(ls, "provider_status", lambda: {"ready": False})                      # that way needs the AI: without a key it isn't offered
    assert [o["id"] for o in say(s, "how do I move a job")[1]["options"]] == ["explain"]


def test_roles_on_a_server(lexi):
    crew, staff = lexi(CREW), lexi(STAFF)
    assert "Only the office can add a new customer here" in say(crew, "how do I add a customer")[0]
    assert say(crew, "how do I clock in")[1]["type"] == "howto_tour"
    assert "do" in [o["id"] for o in say(staff, "how do I add a customer")[1]["options"]]
    assert "Only managers and the owner" in say(staff, "how do I add a new service price")[0]
    assert "for the office" in say(crew, "take me to the invoices tab")[0]
    assert say(crew, "take me to the customers tab")[1]["type"] == "howto_tour"
    # the Estimator to look at (2026-12-27): the pages the app itself gives field crew, no others
    from estimator.api import nav
    mine = {s["id"] for s in nav.screens_for("field")}
    for key in howto.ESTIMATOR:
        assert (howto.place_block(CREW, {"app": "estimator", "key": key, "sheet": ""}) == "") is (key in mine), key
        assert howto.place_block(STAFF, {"app": "estimator", "key": key, "sheet": ""}) == "", key
    assert say(crew, "take me to the plans page in the estimator")[1]["type"] == "howto_tour"
    assert "isn't for your role" in say(crew, "take me to the price book")[0]
    assert howto.find_tour(CREW, "add_customer")[0] is None and howto.find_tour(CREW, "go:jobs:sheet:Settings")[0] is None
    st, d = panel.api_response("/lexi-api/howto", "POST", b'{"id": "add_customer"}', CREW, "application/json", store=crew.store)
    assert st == 200 and not d["ok"] and "tour" not in d


@pytest.mark.parametrize("tid", ["", "nope", "go:", "go:jobs:nope:", "go:jobs:sheet:Nope", "go:lexi:x:", "../x"])
def test_a_made_up_walk_through(tid):
    assert howto.find_tour(OWNER, tid)[0] is None


def test_siri_gets_the_words(lexi):
    s = lexi()
    sid = s.register_surface(kind="assistant", app="", client_surface_id="x")["surface_id"]
    s.surfaces[sid + ":assistant-1"] = dict(s.surfaces[sid])
    assert say(s, "how do I add a customer", sid + ":assistant-1")[0].startswith("How to add a new customer")


# ---- do it for me --------------------------------------------------------------------------------------------------------
def test_a_customer_from_the_first_question_to_saved(lexi):
    s = lexi()
    say(s, "how do I add a customer")
    text, card = say(s, "Do it for me")
    assert text.endswith("What's the customer's name?") and card["type"] == "howto_form" and not card["optional"]
    assert say(s, "Bella Rosa")[1]["choices"] == ["Company", "Person"]                          # Spanish words are a name here
    assert "phone" in say(s, "Company")[0]
    assert "ten digits" in say(s, "555")[0]
    assert "email" in say(s, "386 555 0101")[0]
    assert "street" in say(s, "skip")[0]
    assert "city" in say(s, "42 Beachside Dr")[0]
    text, card = say(s, "New Smyrna Beach, FL 32168")
    assert card["type"] == "confirmation_card" and "Add Bella Rosa as a new customer (company): 386-555-0101, 42 Beachside Dr, New Smyrna Beach, FL 32168." in text
    assert s.tools.saved == []                                                                 # nothing before Approve
    text, card = approve(s)
    assert text == "The customer is added: CUST-0009." and card["outcome"] == "done"
    assert s.tools.saved == [("create_customer", {"updates": {
        "Phone": "386-555-0101", "Street Address": "42 Beachside Dr", "Company Name": "Bella Rosa", "ZIP": "32168", "State": "FL", "City": "New Smyrna Beach",
        "Status Active/Inactive": "Active"}})]
    assert s.howto_form is None


def test_everything_in_one_go(lexi):
    s = lexi()
    s.howto_action("do", "add_customer", s.sid)
    assert "company or a person" in say(s, "jane doe, 386-555-0101, jane@example.com")[0]
    assert "street" in say(s, "person")[0] and s.howto_form.args()["updates"]["Last Name"] == "Doe"


def test_a_name_that_is_there_already_is_said(lexi):
    s = lexi()
    s.howto_action("do", "add_customer", s.sid)
    assert "You already have Jane Smith (CUST-0001)" in say(s, "Jane Smith")[0]


def test_hold_saves_nothing_and_back_changes_it(lexi):
    s = lexi()
    s.howto_action("do", "trip", s.sid)
    for a in ("Home Depot", "ladders", "12", "yesterday"):
        text, card = say(s, a)
    assert card["type"] == "confirmation_card" and "12 miles to Home Depot" in text
    assert "nothing was saved" in approve(s, "decline")[0] and s.tools.saved == []
    assert "Which day" in say(s, "back")[0]
    say(s, "today")
    s.tools.answers["add_mileage_trip"] = "✅ Trip saved: 12 mi"
    assert approve(s)[0].startswith("The trip is logged") and s.tools.saved[0][1]["confirm"] is False


def test_cancel_and_a_question_in_between(lexi):
    s = lexi()
    s.howto_action("do", "add_customer", s.sid)
    say(s, "Blue Door LLC")
    assert say(s, "how do I send an invoice?")[1]["type"] == "howto_tour"                    # her answer, not the phone number
    assert "phone" in say(s, "go on")[0]
    text, card = say(s, "cancel")
    assert "Nothing was saved" in text and card["type"] == "howto_over" and s.howto_form is None
    s.howto_action("do", "add_customer", s.sid)
    s.howto_form.touched -= howto_form.TTL + 1                                                  # an hour later it isn't still waiting
    assert s._howto_answer("Jane", s.sid) is None and s.howto_form is None


def test_a_job_for_someone_new_adds_the_customer_first_and_goes_on(lexi):
    s = lexi()
    s.howto_action("do", "add_job", s.sid)
    text, card = say(s, "blue")
    assert text == "Which one do you mean?" and card["choices"] == ["Blue Wave Cafe, New Smyrna Beach (CUST-0002)", "Blue Door (CUST-0003)"]
    text, card = say(s, "Bob Marley")
    assert card["choices"] == ["Add Bob Marley as a new customer"]
    say(s, card["choices"][0])
    for a in ("person", "skip", "skip", "skip", "skip"):
        text, card = say(s, a)
    global PEOPLE
    old, PEOPLE = PEOPLE, PEOPLE + "\n  CustomerID (CUST-####): CUST-0009\n  First Name: Bob\n  Last Name: Marley\n  City: Oak Hill\n"
    try:
        text, card = approve(s)
        assert text.startswith("The customer is added: CUST-0009. Which day?") and card["type"] == "howto_form"
        for a in ("tomorrow at 9 am", "windows", "150"):
            text, card = say(s, a)
    finally:
        PEOPLE = old
    assert "Add a job for Bob Marley (CUST-0009)" in text and "at 9:00 AM: windows, $150.00 before tax" in text
    s.tools.answers["create_job"] = "✅ ok\nNEW_JOB_ID=JOB-0040"
    assert approve(s)[0] == "The job is added: JOB-0040."
    got = s.tools.saved[-1][1]["updates"]
    assert got["CustomerID"] == "CUST-0009" and got["City"] == "Oak Hill" and got["Start Time"] == "9:00 AM" and got["Job Status"] == "Scheduled"


def test_an_invoice_only_for_a_job_without_one(lexi):
    s = lexi()
    s.howto_action("do", "add_invoice", s.sid)
    assert "has an invoice already: INV-0003" in say(s, "blue wave")[0]
    text, card = say(s, "jane")
    assert "Make an invoice for Jane Smith (JOB-0007), $150 before tax. It is not sent yet." in text
    s.tools.answers["create_invoice"] = "❌ Job JOB-0007 has no quote amount."
    text, card = approve(s)
    assert "didn't work, and nothing was saved. Job JOB-0007 has no quote amount." in text and card["outcome"] == "failed"


def test_clock_in(lexi):
    s = lexi(CREW)
    s.howto_action("do", "clock", s.sid)
    say(s, "in")
    say(s, "JOB-0007")
    approve(s)
    assert s.tools.saved == [("log_time_entry", {"job_identifier": "JOB-0007", "action": "start"})]


def test_a_role_that_changed_meanwhile_saves_nothing(lexi):
    s = lexi(STAFF)
    s.howto_action("do", "trip", s.sid)
    s.howto_action("do", "add_quote", s.sid)
    for a in ("jane", "ten windows", "150"):
        say(s, a)
    s.identity = dict(STAFF, role="field_crew")
    assert "current role" in approve(s)[0] and s.tools.saved == []


def test_clearing_the_conversation_ends_it(lexi):
    s = lexi()
    s.howto_action("do", "add_customer", s.sid)
    s.clear_transcript()
    assert s.howto_form is None and s.howto_offer is None


# ---- reading answers -------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text,want", [
    ("tomorrow", "2026-12-27"), ("Friday", "2027-01-01"), ("next Monday", "2026-12-28"), ("1/5", "2027-01-05"), ("January 5th", "2027-01-05"), ("the 5th of March", "2027-03-05"),
    ("in two weeks", "2027-01-09"), ("2027-02-03", "2027-02-03"), ("2/30", None), ("banana", None)])
def test_days(text, want):
    got = howto_form.read_date(text, SAT)
    assert (got and got.isoformat()) == want


@pytest.mark.parametrize("text,want", [("9", "9:00 AM"), ("2", "2:00 PM"), ("9am", "9:00 AM"), ("2:30 p.m.", "2:30 PM"), ("14:00", "2:00 PM"), ("noon", "12:00 PM"),
                                       ("7 in the evening", "7:00 PM"), ("12 am", "12:00 AM"), ("whenever", None)])
def test_times(text, want):
    assert howto_form.read_time(text) == want


def test_the_numbers_as_they_really_are():
    """CUST-2026-1, not CUST-0001."""
    real = lambda sheet: (PEOPLE if sheet == "Customers" else WORK).replace("CUST-000", "CUST-2026-").replace("JOB-000", "JOB-2026-")
    f = howto_form.Form("job", real, 1)
    for a in ("Blue", "Blue Wave Cafe, New Smyrna Beach (CUST-2026-2)", "tomorrow", "skip", "windows", "150"):
        got = f.answer(a, 2, SAT)
    f = howto_form.Form("clock", real, 1)
    f.answer("in", 2, SAT)
    got = f.answer("job-2026-8", 2, SAT)
    assert got["state"] == "done" and f.args() == {"job_identifier": "JOB-2026-8", "action": "start"}
    assert howto_form.done_words("customer", "x", "ok\nNEW_CUST_ID=CUST-2026-14\n") == (True, "The customer is added: CUST-2026-14.")


def test_a_day_in_the_past_is_asked_again():
    f = howto_form.Form("job", lambda sheet: PEOPLE, time.time())
    f.answer("jane", 1, SAT)
    assert "in the past" in f.answer("yesterday", 1, SAT)["text"] and f.field["key"] == "date"


# ---- the page ---------------------------------------------------------------------------------------------------------------
def test_the_cursor_is_served_and_fresh():
    st, body, ctype, extra = panel.static_response("tour.js")
    assert st == 200 and "javascript" in ctype and ("cache-control", "no-cache") in extra and b"LexiTour" in body


@pytest.mark.parametrize("words,never", [("Save Changes", True), ("Create", True), ("📧 Email Invoice", True), ("🗑 Delete", True), ("▶ Clock In", True), ("Send", True), ("✅ Approve", True),
                                         ("+ Add", False), ("Database", False), ("👤 Customers", False), ("✏️ Edit Job", False), ("🧾 Billing", False), ("＋ Add trip", False)])
def test_what_she_never_presses(words, never):
    js = (Path(howto.__file__).parent / "web/tour.js").read_text(encoding="utf-8")
    assert bool(re.search(re.search(r"var NEVER = /(.+?)/i;", js)[1], words, re.I)) is never
