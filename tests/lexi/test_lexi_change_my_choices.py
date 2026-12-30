"""Lexi leads to "Change my choices" (2026-12-30, the owner: "CRM should be installed but let the user decide to use it using Lexi by the change
my choices button"): in words of every kind, without an AI key, and she never presses it herself."""
import re
from pathlib import Path

import pytest

import setup_wizard as sw
from lexi import app_pages, gui_bridge, howto_apps, navigation, server_limits
from test_lexi_in_the_window import CREW, OWNER, _sandbox, beside, call, said  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
BOSS = {"id": "owner", "name": "Owner", "role": "owner", "mode": "server", "account": {"id": "owner", "role": "owner"}}


@pytest.fixture(autouse=True)
def _apps(_sandbox, monkeypatch):  # noqa: F811
    on = {"estimator", "desk"}
    monkeypatch.setattr(server_limits, "_on", lambda app, mode: app in on)
    gui_bridge.report_tab("home")
    return on


def ask(text, who=OWNER, sid=None):
    _, r = call("message", who, text=text, surface_id=sid or beside("home", who))
    return said(r), [c.get("id") for c in gui_bridge.claim()]


def in_jobs(device="browser", who=OWNER):
    return call("session", who, surface={"kind": "widget", "app": "jobs", "client_surface_id": "j", "device_class": device,
                                         "location": {"app": "jobs", "screen": "jobs"}}, device_class=device)[1]["surface_id"]


@pytest.mark.parametrize("words", ["turn on the CRM", "Lexi, can you turn the CRM on please?", "how do I turn on the CRM?", "I want to use the CRM",
                                   "enable the crm app", "how do I get the CRM", "open the CRM", "switch on CRM"])
def test_the_crm_that_is_off(words):
    text, tours = ask(words)
    assert "installed, but switched off" in text and navigation.SWITCH_BOX["crm"] in text and tours == ["win_apps"]
    assert "AI key" not in text


def test_all_of_them():
    text, tours = ask("change my choices")
    assert tours == ["win_apps"] and "On now: the Service Desk, the Estimator." in text and "Switched off: the Jobs app, the CRM." in text
    assert ask("what apps can I use?")[1] == ["win_apps"] == ask("add a service")[1]


def test_what_is_on_already(_apps):
    assert ask("turn on the estimator") == ("The Estimator is on already. If you turned it on just now, restart AI-Prowler first.", [])
    assert ask("turn off the crm") == ("The CRM is off already.", [])
    text, tours = ask("turn off the estimator")
    assert "The Estimator is on." in text and tours == ["win_apps"]
    _apps.add("crm")
    assert navigation.parse_switch("I want to use the CRM") == ("crm", "use")
    assert "switched off" not in ask("I want to use the CRM")[0]


def test_in_an_app_and_on_a_phone():
    sid = in_jobs()
    text, tours = ask("what apps do I have", sid=sid)
    assert "Switched off" in text and "window" not in text and tours == []                          # never about the setup by herself
    assert ask("open the CRM", sid=sid)[1] == [] and "Change my choices" in ask("open the CRM", sid=sid)[0]
    text, tours = ask("turn on the CRM", sid=sid)
    assert "brought it to the front" in text and tours == ["win_apps"]
    text, tours = ask("turn on the CRM", sid=in_jobs("phone"))
    assert "Change my choices" in text and "on the PC" in text and tours == []


def test_on_a_server_only_the_owner():
    gui_bridge.report_tab("server")
    text, tours = ask("turn on the CRM", BOSS, beside("server", BOSS))
    assert "switched off" in text and tours == ["win_apps_server"]
    text, tours = ask("turn on the CRM", CREW, in_jobs(who=CREW))
    assert "Only the owner" in text and tours == []


@pytest.mark.parametrize("words", ["turn on online booking", "turn on the CRM agent", "how do I add a service and its price", "add a job for Bob", "use the crm data to find Bob",
                                   "Add a service: exterior windows, 150 dollars", "turn off the lights", "start a job", "add a ticket", "get my hours", "add an employee",
                                   "how do I add an app to my phone", "turn on lead sources", "go to settings", "show me jobs today", "show me the service desk"])
def test_everything_else_is_left_alone(words):
    assert navigation.parse_switch(words) is None


def test_add_a_service_in_the_jobs_app_is_one_with_a_price():
    assert "turn an app" not in ask("how do I add a service", sid=in_jobs())[0]


def test_the_words_are_those_of_the_window():
    boxes = " | ".join(str(x) for x in (sw.SERVICES, getattr(sw, "SERVER_SERVICES", "")))
    source = (ROOT / "setup_wizard.py").read_text(encoding="utf-8")
    for app, box in navigation.SWITCH_BOX.items():
        assert box in boxes or box in source, app
    for label in howto_apps.CHOICES.split("|"):
        assert f'"{label}' in source
    assert "Change my choices" in " ".join(s["text"] for s in app_pages.page("desktop_gui", "home")["steps"])


def test_both_update_scripts_copy_the_package_list():
    """package_check compares the packages with requirements.txt: an old list there would miss a new one."""
    for bat in ("update_install.bat", "update_install_server.bat"):
        files = re.search(r"(?m)^set FILES=(.+)$", (ROOT / bat).read_text(encoding="utf-8", errors="replace"))[1].split()
        assert {"requirements.txt", "package_check.py"} <= set(files), bat
