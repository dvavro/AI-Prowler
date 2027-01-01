"""After an answer from the guide, "Take me there" goes to what was asked about (2026-12-28).

Asked beside the AI-Prowler window what the Links and Analysis page is for, she offered "Take me there" and "Open Lexi", and both opened her own
web page in the browser: the tabs of the window were unknown there, and her page was the way out for everything unknown. HR questions offered
/hr/, an address that is gone since October. No AI, no network: the model and the guide search are stand-ins."""
import datetime
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_lexi_go_anywhere import at  # noqa: E402,F401
from test_lexi_howto import CREW, HR_OWNER, OWNER, STAFF, lexi, say  # noqa: E402,F401
from test_lexi_surface_help import _FakeExecutor, _FakeOperate  # noqa: E402

from lexi import actions, app_pages, gui_bridge, manual, navigation, server_limits  # noqa: E402

ASKED = "Can you tell me what the links and analysis pages for?"          # as it was heard
FOUND = ("[1] COMPLETE_USER_GUIDE.md chunk 3/158 similarity: 0.6\n[SOURCE: AI-Prowler/COMPLETE_USER_GUIDE.md | chunk 3/158 | modified 2026-12-13]\n"
         "AI-Prowler Complete User Guide Version 9.7.1\n## Links and Analysis, jobs, employee, estimate, settings, schedule tab page\n"
         "The links and analysis tab opens your AI chats. Create a job, edit an employee, send the estimate, the settings tab, the schedule page, "
         "a learning, the smart scan tab, proactive alerts. How the AI works, what AI-Prowler is for, set up Lexi, add a customer.\n")


def answer(s, tmp_path, text=ASKED):
    """(her words, the offers by id, the card) for an answer from the guide."""
    guide = tmp_path / "COMPLETE_USER_GUIDE.md"
    guide.write_text("# Guide\n## Version 9.7.1\n", encoding="utf-8")
    old = datetime.datetime(2026, 12, 13, 12).timestamp()
    os.utime(guide, (old, old))
    s.manual_engine = manual.ManualEngine(_FakeOperate(_FakeExecutor(FOUND), lambda *a: {"text": "It opens your AI chats.", "tool_calls": []}),
                                          guide_path=str(guide))
    ev = s._howto_reply(text, "en", s.sid)
    card = next(e["card"] for e in ev if e.get("card"))
    return s.turns[-1]["text"], {o["id"]: o for o in card["offers"]}, card


def test_the_tab_asked_about_is_where_she_takes_them(at, tmp_path):      # noqa: F811
    s = at("desktop_gui")
    words, offers, card = answer(s, tmp_path)
    assert "Want me to take you there, or do it for you?" in words and "open Lexi" not in words
    assert sorted(offers) == ["do_it", "take_me_there"] and "route" not in offers["take_me_there"]
    gui_bridge.claim()
    said, _ = say(s, offers["take_me_there"]["prompt"])                   # what the button sends
    got = gui_bridge.claim()
    assert "Links & Analysis" in said and [c["tab"] for c in got] == ["links & analysis"]


def test_nothing_in_the_answer_leads_to_her_own_web_page(at, tmp_path):  # noqa: F811
    for app, text in (("desktop_gui", ASKED), ("desktop_gui", "what is AI-Prowler for"), ("jobs", "how does the AI work"), ("crm", "how do I set up Lexi")):
        words, offers, card = answer(at(app), tmp_path, text)
        assert "/lexi/" not in str(card) and "Open Lexi" not in str(card) and "open Lexi" not in words, (app, text)


def test_no_place_no_offer(at, tmp_path):      # noqa: F811
    words, offers, _ = answer(at("desktop_gui"), tmp_path, "how does the AI work")
    assert list(offers) == ["do_it"] and "Want me to do it for you?" in words and "take you there" not in words


@pytest.mark.parametrize("text", ["take me there", "Yes, take me there please.", "Lexi, take me there"])
def test_said_instead_of_pressed(at, tmp_path, text):      # noqa: F811
    s = at("desktop_gui")
    answer(s, tmp_path)
    gui_bridge.claim()
    say(s, text)
    assert [c["tab"] for c in gui_bridge.claim()] == ["links & analysis"]
    s = at("desktop_gui")
    answer(s, tmp_path, "how do I create a job")
    assert say(s, text)[1]["intent"]["route"] == "/jobs/"
    assert s.there == ("", 0)                                             # once


def test_in_the_setup_it_means_the_setup(at, tmp_path, monkeypatch):                  # noqa: F811
    for first, tabs in (("setup", ["links & analysis"]), ("answer", [])):
        s = at("desktop_gui")
        monkeypatch.setattr(s.setup_engine, "running", lambda uid: True)      # not this PC's own setup, which may be finished (2026-12-31)
        flow = {"active": True, "paused": False, "review": False, "current_id": "learnings", "awaiting_confirm": "", "skipped_extra": []}
        if first == "setup":                                              # left open long ago; the answer came after it
            s.setup_engine._save_flow(s.user_id, dict(flow, updated_at=1))
            time.sleep(0.01)
        answer(s, tmp_path)
        if first == "answer":
            time.sleep(0.01)
            s.setup_engine._save_flow(s.user_id, dict(flow))
        gui_bridge.claim()
        assert [c["tab"] for c in gui_bridge.claim()] == []
        got = s._howto("take me there", s.sid)
        assert [c["tab"] for c in gui_bridge.claim()] == tabs and (got is None) == (first == "answer")


def test_said_long_after_is_something_else(at, tmp_path, monkeypatch):   # noqa: F811
    s = at("desktop_gui")
    answer(s, tmp_path)
    s.there = (s.there[0], time.time() - 601)
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: {"text": "Where to?"})
    gui_bridge.claim()
    say(s, "take me there")
    assert gui_bridge.claim() == []


@pytest.mark.parametrize("text,here,tab", [
    (ASKED, "desktop_gui", "links & analysis"), ("what is the Links & Analysis tab", "jobs", "links & analysis"), ("the links tab", "jobs", "links & analysis"),
    ("what is links and analysis for", "crm", "links & analysis"), ("how do I use the smart scan page", "jobs", "smart scan"),
    ("what is the small business tab", "jobs", "small business"), ("tips for a small business", "desktop_gui", ""),
    ("what is the settings page for", "desktop_gui", "settings"), ("what is the settings page for", "jobs", ""), ("what is the settings tab for", "jobs", "settings"),
    ("how do I schedule a job", "desktop_gui", ""), ("who links to analysis", "desktop_gui", ""), ("", "desktop_gui", "")])
def test_which_tab(text, here, tab):
    assert manual._tab_offer(text, here) == tab


def test_every_tab_of_the_window_can_be_reached(at, tmp_path):           # noqa: F811
    for key, p in app_pages.DESKTOP.items():
        if key in ("server", "admin"):
            continue                                                      # only on a company server's window
        words, offers, _ = answer(at("desktop_gui"), tmp_path, f"what is the {key} tab for")
        s = at("desktop_gui")
        gui_bridge.claim()
        say(s, offers["take_me_there"]["prompt"])
        assert [c["tab"] for c in gui_bridge.claim()] == [key], (key, offers)


def test_the_window_is_only_for_who_may_use_it(at, tmp_path):            # noqa: F811
    for who in (CREW, STAFF):
        _, offers, _ = answer(at("jobs", who), tmp_path)
        assert list(offers) == ["do_it"]


def test_apps_only_where_they_are(at, tmp_path, monkeypatch):            # noqa: F811
    q = "how do I edit an employee"
    assert "take_me_there" not in answer(at("jobs"), tmp_path, q)[1]      # a personal AI-Prowler has no HR apps
    assert answer(at("jobs", HR_OWNER), tmp_path, q)[1]["open_app"]["route"] == "/hr_admin/"
    assert answer(at("jobs", CREW), tmp_path, q)[1]["open_app"]["route"] == "/hr_portal/"
    _, offers, _ = answer(at("desktop_gui"), tmp_path, "how do I create a job")
    assert offers["take_me_there"]["route"] == offers["open_app"]["route"] == "/jobs/" and offers["open_app"]["label"] == "Open Jobs"
    monkeypatch.setattr(server_limits, "app_block", lambda who, app: "switched off" if app == "crm" else "")
    assert list(answer(at("jobs"), tmp_path, "how do I add a customer")[1]) == ["do_it"]


def test_every_offered_app_has_a_real_address():
    known = set(navigation.APP_ROUTES.values())
    assert {r for _w, r, _l in manual.APP_ROUTES} <= known
    assert set(actions.CATEGORY_ROUTE.values()) <= known


def test_what_she_checked_never_opens_her_own_page(at):                  # noqa: F811
    eng = actions.OperateEngine()
    for cat in ("core_kb", "self_learning", "status_system", "hr", "crm", None):
        got = eng._source("x", {}, {"category": cat}, "", at("jobs", HR_OWNER))
        assert not got["route"].startswith(("/lexi", "/hr/")), (cat, got)
    assert eng._source("x", {}, {"category": "hr"}, "", at("jobs", CREW))["route"] == "/hr_portal/"
