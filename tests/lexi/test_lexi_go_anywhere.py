"""Lexi goes from any app to any app, to every tab of each, and to and from the AI-Prowler window (2026-12-26, David: "Lexi should be able to go
from any app to any app and to/from AI-Prowler GUI ... go to the tab first then do the ask ... make double sure with testing that Lexi can go to all
tabs in all apps"). Words only here; tests/e2e/desk/test_lexi_go_anywhere_e2e.py does it in the running apps, tests/gui/test_lexi_window_tour.py
in the real window."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_lexi_howto import CREW, HR_OWNER, OWNER, STAFF, lexi, say  # noqa: E402,F401

from lexi import app_pages, gui_bridge, howto, navigation, panel, server_limits  # noqa: E402

SAID = {"jobs": "the Jobs app", "crm": "the CRM", "desk": "the Service Desk", "estimator": "the Estimator", "hr_admin": "HR Admin", "hr_portal": "the HR Portal",
        "remote": "the Remote app"}
TABS = [(a, k) for a in howto._PRESS for k in howto.PAGES[a] if k not in howto._NOT_A_TAB.get(a, ())]


@pytest.fixture
def at(lexi, monkeypatch, tmp_path):      # noqa: F811
    """at(app): someone in that app; the AI-Prowler window is open on Home."""
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "q.json"))
    monkeypatch.setattr(server_limits, "app_on", lambda app: True)
    monkeypatch.setattr(server_limits, "app_on_here", lambda app: True)
    gui_bridge.report_tab("home")

    def make(app, who=OWNER):
        s = lexi(who, app)
        s.location = {"app": app, "screen": "home", "route": "", "record": None}
        s.surfaces[s.sid]["location"] = dict(s.location)
        return s
    return make


def who_for(app):
    return HR_OWNER if app.startswith("hr") else OWNER


def words_for(app, key):
    lab = howto.PAGES[app][key]["label"]
    return lab if lab.lower().startswith(("the ", "a ", "an ")) else "the " + lab + (" tab" if not lab.lower().endswith((" tab", " page")) else "")


@pytest.mark.parametrize("app,key", TABS)
def test_every_tab_of_the_app_you_are_in(at, app, key):
    s = at(app, who_for(app))
    for text in (f"go to {words_for(app, key)}", f"Lexi, take me back to {words_for(app, key)} please"):
        said, card = say(s, text)
        assert card["type"] == "howto_tour" and card["tour"]["id"] == f"go:{app}:{key}:", (text, said)


@pytest.mark.parametrize("app,key", TABS)
def test_every_tab_from_every_other_app_and_the_window(at, app, key):
    for here in ("jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal", "remote", "desktop_gui"):
        if here == app or "remote" in (here, app) and (here + app).count("hr"):
            continue                                                                  # the Remote app and HR are never on one AI-Prowler
        s = at(here, HR_OWNER if (here + app).count("hr") else OWNER)
        text = f"go to {words_for(app, key)} in {SAID[app]}"
        said, card = say(s, text)
        assert card and card["type"] == "howto_tour" and card["tour"]["id"] == f"go:{app}:{key}:", (here, text, said)
        assert card["route"] == f"{navigation.APP_ROUTES[app]}?lexi_show=go:{app}:{key}:"


@pytest.mark.parametrize("sheet", sorted(howto.SHEETS))
def test_every_list_of_the_database_page(at, sheet):
    s = at("jobs")
    for name in howto.SHEETS[sheet]:
        said, card = say(s, f"go to the {name} tab" if not name.endswith(("list", "table")) else f"go to the {name}")
        assert card["tour"]["id"] == f"go:jobs:sheet:{sheet}", (name, said)


@pytest.mark.parametrize("server", [False, True])
def test_every_tab_of_the_window(at, server):
    who = dict(OWNER, mode="server") if server else OWNER
    for key, p in app_pages.DESKTOP.items():
        if key in (("home",) if server else ("server", "admin")):
            continue
        s = at("desktop_gui", who)
        say(s, f"go to {p['label']}")
        got = gui_bridge.claim()
        assert [c["tab"] for c in got] == [key] and not got[0]["front"], key
        for here in ("jobs", "crm", "estimator"):                                      # from an app the window comes to the front as well
            s = at(here, who)
            said, card = say(s, f"go to {p['label']} in the AI-Prowler window")
            got = gui_bridge.claim()
            assert [c["tab"] for c in got] == [key] and got[0]["front"] is True and p["label"] in said, (here, key, said)


@pytest.mark.parametrize("text", ["go back to AI-Prowler", "go to the AI-Prowler GUI", "take me back to the AI-Prowler window", "switch to the main window", "open the GUI",
                                  "Lexi, can you go back to AI Prowler please?", "return to the AI-Prowler program", "go to the desktop app"])
def test_back_to_the_window_from_any_app(at, text):
    for here in ("jobs", "crm", "desk", "estimator", "remote"):
        s = at(here)
        said, card = say(s, text)
        got = gui_bridge.claim()
        assert len(got) == 1 and got[0]["front"] is True and got[0]["tab"] == "" and "to the front" in said, (here, said)


@pytest.mark.parametrize("verb", ["go to", "go back to", "take me to", "take me back to", "switch to", "switch back to", "return to", "open", "bring me back to", "jump to"])
def test_every_app_from_every_app(at, verb):
    names = {"jobs": "the Jobs app", "crm": "the CRM app", "desk": "Service Desk", "estimator": "the estimate app", "remote": "the Remote app"}
    for here in [*names, "desktop_gui"]:
        for there, name in names.items():
            if here == there:
                continue
            s = at(here)
            said, card = say(s, f"{verb} {name}")
            assert card and card["type"] == "navigation" and card["route"] == navigation.APP_ROUTES[there] and said.startswith("Opening "), (here, there, said)


def test_already_there(at):
    said, card = say(at("jobs"), "go to the jobs app")
    assert said == "You're in Jobs already." and card is None
    assert "already" in say(at("desktop_gui"), "go to AI-Prowler")[0] and gui_bridge.claim() == []


# ---- what isn't here is not opened -----------------------------------------------------------------------------------
@pytest.mark.parametrize("text", ["go to the HR apps", "go to the employee app", "open HR admin", "go to the HR portal", "take me to payroll", "go to human resources",
                                  "go to the employees tab", "go to the HR app and add an employee"])
def test_a_personal_ai_prowler_has_no_hr_and_opens_nothing(at, text):
    s = at("desktop_gui")
    said, card = say(s, text)
    assert "HR apps belong to AI-Prowler Server" in said and "stay right here" in said and card is None and s.after == {}


def test_hr_on_a_server_is_the_right_one_for_each(at):
    assert say(at("jobs", HR_OWNER), "go to HR")[1]["route"] == "/hr_portal/"              # HR Admin only by its name (2026-12-29)
    assert say(at("jobs", HR_OWNER), "go to HR Admin")[1]["route"] == "/hr_admin/"
    assert say(at("jobs", CREW), "go to the HR app")[1]["route"] == "/hr_portal/"
    assert say(at("jobs", HR_OWNER), "go to the employee app")[1]["route"] == "/hr_portal/"


def test_an_app_that_is_switched_off_is_not_opened(at, monkeypatch):
    s = at("jobs")
    monkeypatch.setattr(server_limits, "app_on_here", lambda app: app != "crm")
    said, card = say(s, "go to the CRM")
    assert "switched off on this AI-Prowler" in said and card is None
    assert list(server_limits.apps_not_here(OWNER)) == ["crm", "hr_admin", "hr_portal"]
    st, d = panel.api_response("/lexi-api/surface", "POST", b'{"action": "register", "app": "jobs"}', OWNER, "application/json", store=s.store)
    assert st == 200 and set(d["apps_not_here"]) == {"crm", "hr_admin", "hr_portal"}


def test_an_app_is_no_record(at):
    assert navigation.parse_open_command("go to the employee app") is None and navigation.parse_open_command("open the customer page") is None
    assert navigation.parse_open_command("open job 42")["record_id"] == "42" and navigation.parse_open_command("show me jobs for Smith") is None


# ---- first there, then the rest --------------------------------------------------------------------------------------
def rest(s, card, **more):
    body = {"then": card["then"], "surface_id": s.sid, "location": {"app": s.surfaces[s.sid]["app"], "screen": "customers"}, **more}
    return panel.api_response("/lexi-api/message", "POST", json.dumps(body).encode(), dict(s.identity), "application/json", store=s.store)


@pytest.mark.parametrize("text,tour,then", [
    ("go to the customers tab and check who owes me money", "go:jobs:sheet:Customers", "check who owes me money"),
    ("take me to the invoices tab, then show me the unpaid ones", "go:jobs:sheet:Invoices", "show me the unpaid ones"),
    ("go to the calendar to see what is on Friday", "go:jobs:calendar:", "see what is on Friday"),
    ("On the reports page, tell me my revenue this month", "go:jobs:reports:", "tell me my revenue this month"),
    ("go to the sales tab in the CRM and add a deal for Smith", "go:crm:sales:", "add a deal for Smith")])
def test_the_tab_first_then_the_rest(at, text, tour, then):
    s = at("jobs")
    said, card = say(s, text)
    assert card["tour"]["id"] == tour and s.after[card["then"]]["text"] == then
    assert card["route"].endswith(f"?lexi_show={tour}&lexi_then={card['then']}")


def test_the_rest_is_done_once_there_and_only_once(at, monkeypatch):
    from lexi import session as ls
    s = at("jobs")
    monkeypatch.setattr(ls, "get_or_create_session", lambda *a, **k: s)
    seen = []
    monkeypatch.setattr(type(s), "_operate_reply", lambda self, text, sid=None: seen.append((text, self.location["screen"])) or self._reply("Three people."))
    said, card = say(s, "go to the customers tab and check who owes me money")
    before = [t["text"] for t in s.turns if t["role"] == "user"]
    assert seen == []                                                                 # not before she is there
    st, d = rest(s, card)
    assert st == 200 and seen == [("check who owes me money", "customers")] and "Three people." in [e.get("text") for e in d["events"]]
    assert [t["text"] for t in s.turns if t["role"] == "user"] == before               # said once, written once
    assert rest(s, card)[1]["events"] == [] and len(seen) == 1
    s.after["old"] = {"text": "x", "at": 0, "location": None}
    assert s.follow_on("old", s.sid) is None and s.follow_on("made up", s.sid) is None


def test_another_app_or_the_window_and_then_the_rest(at, monkeypatch):
    s = at("estimator")
    said, card = say(s, "go back to the jobs app and check my schedule for tomorrow")
    assert card["type"] == "navigation" and card["route"] == "/jobs/?lexi_then=" + next(iter(s.after)) == card["intent"]["route"]
    said, card = say(s, "go to the AI-Prowler window. What do I do next?")
    assert card["type"] == "then" and gui_bridge.claim()[0]["front"] is True
    s.follow_on(card["then"], s.sid)
    assert "the Home tab" in s.turns[-1]["text"]                                      # about the window, though it was asked in the Estimator
    s = at("desktop_gui")
    said, card = say(s, "go to the settings tab, then what do I do next?")
    assert card["type"] == "then" and gui_bridge.claim()[0]["tab"] == "settings"
    said, card = say(at("jobs"), "go to the jobs app and open the board")
    assert card["type"] == "then"


def test_a_name_with_and_in_it_is_one_place(at):
    s = at("desktop_gui")
    say(s, "go to links and analysis")
    assert gui_bridge.claim()[0]["tab"] == "links & analysis" and s.after == {}


@pytest.mark.parametrize("app,said,key", [("estimator", "Public bids", "bid_packages"), ("estimator", "Bids", "bids"), ("hr_admin", "Admin Task", "tasks"), ("hr_admin", "Scheduled Task", "timeoff"),
                                          ("hr_portal", "Tasks / Projects", "tasks"), ("hr_portal", "Daily News", "news"), ("crm", "Request", "requests")])
def test_the_name_that_stands_on_the_tab(at, app, said, key):
    """Where the tab says something else than the page's title (found by the live test, 2026-12-26)."""
    assert say(at(app, who_for(app)), f"go to the {said} tab")[1]["tour"]["id"] == f"go:{app}:{key}:"


def test_a_tab_that_does_not_exist_is_said(at):
    said, card = say(at("crm"), "go to the moon tab")
    assert said.startswith("The CRM has no moon tab. It has these: Home page, Today, ") and card is None
    assert "The Jobs app has no moon tab" in say(at("crm"), "go to the moon tab in the jobs app")[0]


def test_ordinary_questions_are_left_alone(at):
    s = at("jobs")
    for text in ("who owes me money", "show me the invoices for Smith", "send the route to the crew and text Jane", "go ahead and send it", "go to bed",
                 "what is on today", "add a customer and a job", "open an estimate for Garcia", "get to work"):
        assert s._go(text, s.sid) is None, text


def test_siri_has_no_screen(at, monkeypatch):
    s = at("jobs")
    sid = s.register_surface(kind="widget", app="", location={})["surface_id"] + ":assistant-1"
    assert "can't open" in say(s, "go to the CRM", sid)[0]
    monkeypatch.setattr(type(s), "_operate_reply", lambda self, text, sid=None: self._reply("did: " + text))
    assert say(s, "go to the customers tab and check who owes me money", sid)[0] == "did: check who owes me money"


# ---- who and where -------------------------------------------------------------------------------------------------------
def test_the_window_is_the_owners_and_not_for_a_phone(at):
    for who in (CREW, STAFF):
        assert "only the owner uses it" in say(at("jobs", who), "go to the AI-Prowler window")[0]
    s = at("jobs")
    s.surfaces[s.sid]["device_class"] = "phone"
    assert "can't show it on this phone" in say(s, "go back to AI-Prowler")[0] and gui_bridge.claim() == []
    s = at("jobs")
    gui_bridge.report_tab("")
    assert "isn't open on your PC" in say(s, "go back to AI-Prowler")[0]


@pytest.mark.parametrize("popup", [True, False])
def test_her_popup_goes_along_as_it_is(at, popup, monkeypatch):
    from lexi import session as ls
    s = at("jobs")
    monkeypatch.setattr(ls, "get_or_create_session", lambda *a, **k: s)
    body = {"text": "go back to AI-Prowler", "surface_id": s.sid, "popup": popup, "location": {"app": "jobs", "screen": "jobs"}}
    st, d = panel.api_response("/lexi-api/message", "POST", json.dumps(body).encode(), OWNER, "application/json", store=s.store)
    assert st == 200 and gui_bridge.claim()[0]["popup"] is popup


def test_the_ai_can_take_them_there_too(at):
    s = at("estimator")
    ev = s._local_reply({"local": "go_to", "args": {"place": "the Jobs app", "then": "check tomorrow's schedule"}}, "whatever", s.sid)
    card = [e["card"] for e in ev if e.get("card")][-1]
    assert card["app"] == "jobs" and next(iter(s.after.values()))["text"] == "check tomorrow's schedule"
    ev = s._local_reply({"local": "go_to", "args": {"place": "the moon"}}, "whatever", s.sid)
    assert "I don't know a page called the moon" in s.turns[-1]["text"]


def test_a_form_that_waits_for_an_answer_lets_them_go(at):
    s = at("estimator")
    s.howto_action("do", "add_customer", s.sid)
    said, card = say(s, "go back to the jobs app")
    assert card["type"] == "navigation" and s.howto_form is not None and "name" in say(s, "go on")[0].lower()
