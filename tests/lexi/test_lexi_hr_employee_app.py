"""2026-12-29, the owner on his phone: "I ask to go the HR employee App ... it says going to HR admin app, which is wrong". The employees' own app is
the HR Portal, also for an owner or manager. Later that day: "only when the user ask to go to the HR Admin app does it go to the HR Admin app"."""
import pytest
from test_lexi_go_anywhere import at  # noqa: F401
from test_lexi_howto import CREW, HR_OWNER, lexi, say  # noqa: F401

from lexi import navigation


@pytest.mark.parametrize("name", ["HR employee app", "HR employee App", "H.R. employee app", "HR employees app", "HR employee portal", "employee HR app", "employee HR",
                                  "HR employee", "HR employees' app", "HR app for employees", "human resources employee app", "HR staff app", "employee app", "HR portal",
                                  "employee portal", "employees portal", "staff portal", "HR app", "HR", "H.R. app", "HR Portal app", "AR app", "A.R. app", "human resources"])
@pytest.mark.parametrize("go", ["go to the {}", "open the {}", "Can you take me to the {}?", "I want to go to the {} please"])
def test_the_employees_app_is_the_portal(at, name, go):
    said, card = say(at("estimator", HR_OWNER), go.format(name))
    assert card and card["app"] == "hr_portal" and card["route"] == "/hr_portal/", said
    assert "HR Portal" in said and "HR Admin" not in said


@pytest.mark.parametrize("text,app", [("go to HR admin", "hr_admin"), ("open the HR admin app", "hr_admin"), ("take me to H.R. admin", "hr_admin"), ("go to the HR administration app", "hr_admin")])
def test_hr_admin_is_still_there(at, text, app):
    assert say(at("estimator", HR_OWNER), text)[1]["app"] == app


def test_a_crew_member_gets_the_same(at):
    assert say(at("jobs", CREW), "go to the HR employee app")[1]["app"] == "hr_portal"


def test_a_tab_that_both_have_is_the_portals(at):
    assert say(at("jobs", HR_OWNER), "go to the time off tab in the HR app")[1]["route"].startswith("/hr_portal/")
    assert say(at("jobs", HR_OWNER), "go to the scheduled tasks tab in HR admin")[1]["route"].startswith("/hr_admin/")


def test_ar_alone_is_no_app():
    assert navigation.parse_app("go to AR") == ""


def test_said_in_the_middle_of_a_sentence():
    p = navigation.parse_open_command
    assert p("ok lexi so now I would like you to open the HR app")["app"] == "hr_portal"
    assert p("ok lexi so now I would like you to open the HR admin app")["app"] == "hr_admin"
    assert p("ok lexi so now I would like you to open the HR employee app")["app"] == "hr_portal"
    assert (p("open the hr admin employee list") or {}).get("app") != "hr_portal"
    assert (p("show me the hr employee list") or {}).get("app") != "hr_portal"
