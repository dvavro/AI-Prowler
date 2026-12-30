"""\"What do I do next?\" on every page of every app (2026-12-25, David). A page added to an app without a guide fails here. That each step's
button is really on its page is checked on the running apps: tests/e2e/desk/test_lexi_every_page_e2e.py and tests/gui/test_lexi_tab_help.py."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from lexi import actions, app_pages, page_help, panel, summaries  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.session import LexiSession  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "ownerP", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crewP", "name": "Cris", "role": "field_crew", "mode": "server"}
EVERY = [(a, k) for a, ps in app_pages.PAGES.items() for k in ps]


def _html(app):
    return (ROOT / app / "index.html").read_text(encoding="utf-8")


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    for k in ("LEXI_DEBUG_PATH", "LEXI_AUDIT_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_JOBS_DB", "LEXI_ESTIMATOR_DB", "LEXI_HR_DB",
              "LEXI_SETUP_PROGRESS_PATH", "LEXI_BRIEFING_STATE_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(lexi_session._audit_store, "path", tmp_path / "audit.jsonl")
    monkeypatch.setattr(actions.OperateEngine, "run", lambda *a, **k: pytest.fail("no AI for this"))
    monkeypatch.setattr("lexi.server_limits.app_on", lambda app: True)
    store = SettingsStore(tmp_path / "s.json")

    def make(app, screen, who=OWNER, items=()):
        s = LexiSession(who, store=store)
        store.update(s.user_id, s.device_class, {"mode": "both", "enabled": True})
        s.location = {"app": app, "route": f"/{app}/", "screen": screen, "record": None}
        s.asked = []
        monkeypatch.setattr(s.summary_engine, "build", lambda **k: s.asked.append(k["kind"]) or {
            "kind": k["kind"], "items": [dict(i) for i in items], "spoken": "waiting", "total_items": len(items)})
        monkeypatch.setattr(s.setup_engine, "status", lambda uid: {"modules": [
            {"id": "index", "title": "Index your first folder", "tab": "Index Docs", "minutes": 3, "state": "done"},
            {"id": "email", "title": "Email", "tab": "Settings", "minutes": 3, "state": "not_started"},
            {"id": "jobs", "title": "Jobs app", "tab": "Small Business", "minutes": 10, "state": "skipped"}]})
        return s
    return make


def said(s, text="What do I do next?"):
    s.message(text)
    return s.turns[-1]


# ---- no page without a guide ----
PAGES_IN = {
    "jobs": lambda h: {re.sub("^-", "", x).lower() for x in re.findall(r'<div id="screen(-?\w+)" class="screen', h)},
    "crm": lambda h: set(re.findall(r"\['(\w+)', '[^']+'\]", h[h.index("var tabs = [['home'"):h.index("var wizHelp")])) - {"filter"},
    "desk": lambda h: set(re.findall(r'class="tab[^"]*" data-filter="(\w+)"', h)),
    "hr_admin": lambda h: set(re.findall(r'class="sidebar-item[^"]*" data-tab="([\w-]+)"', h)),
    "hr_portal": lambda h: set(re.findall(r'class="page(?: active)?" id="page-([\w-]+)"', h)),
    "remote": lambda h: {x.lower() for x in re.findall(r'<div class="screen[^>]*id="screen(\w+)"', h)},
}
EXTRA = {"jobs": {"jobform"}, "crm": {"customer"}, "desk": {"ticket", "new", "call"}}       # opened from a page, not tabs of their own


@pytest.mark.parametrize("app", sorted(PAGES_IN))
def test_every_page_has_a_guide_and_every_guide_a_page(app):
    there = PAGES_IN[app](_html(app)) | EXTRA.get(app, set())
    assert len(there) >= 7 and there == set(app_pages.PAGES[app])


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "hr_admin", "hr_portal", "remote", "estimator/ui/web"])
def test_every_app_loads_lexi_under_its_own_name(app):
    name = "estimator" if "/" in app else app
    assert f'data-lexi-app="{name}"' in _html(app)
    w = (ROOT / "lexi" / "web" / "widget.js").read_text(encoding="utf-8")
    assert name == "estimator" or f'APP === "{name}"' in w[w.index("function screenName"):w.index("function routeLocation")]


@pytest.mark.parametrize("app,key", EVERY)
def test_the_words_are_plain_and_complete(app, key):
    p = app_pages.PAGES[app][key]
    assert key == key.lower() and p["about"].endswith(".") and 1 <= len(p["steps"]) <= 5 and p["who"] in ("",) + app_pages.ROLES
    for s in p["steps"]:
        assert s["text"].rstrip(")")[-1] in ".?" and len(s["text"]) < 170 and s["who"] in ("",) + app_pages.ROLES, s
        assert "—" not in s["text"] + s["how"] and not re.search(r"\b(API call|endpoint|payload|ChromaDB|MCP server)\b", s["text"] + s["how"])


@pytest.mark.parametrize("app,key", EVERY)
def test_asked_on_the_page_she_answers_about_that_page(lexi, app, key):
    s = lexi(app, key)
    t = said(s)
    p = app_pages.PAGES[app][key]
    assert t["text"].startswith(f"You're on {p['label']}. {p['about']}") and "What to do here:" in t["text"]
    assert p["steps"][0]["text"] in t["text"]
    assert len(t["spoken_text"]) < 420 and not re.search("[📋🧭➕▶📍⏰]", t["spoken_text"])
    card = page_help.page_words(page_help.page_guide(s, app, key))["card"]
    assert [x["target"] for x in card["steps"] if x["here"]] == [x["show"] for x in p["steps"]]


@pytest.mark.parametrize("text", ["I'm lost", "what do I do on this tab", "help me with this tab", "what is this tab for", "explain this page",
                                  "what's next", "I don't know what to do", "how do I use this page", "what should I do in this app"])
def test_the_ways_a_lost_person_asks(lexi, text):
    assert said(lexi("desk", "board"), text)["text"].startswith("You're on the ticket Board.")


# ---- what is waiting there comes first ----
ITEMS = [{"kind": "job_overdue", "title": "Smith job is 2 days overdue", "reason": "overdue", "priority": 90, "route": "/jobs/?lexi_open=job:7"},
         {"kind": "job_unscheduled", "title": "Garcia job has no service date", "reason": "waiting", "priority": 50, "route": ""},
         {"kind": "job_upcoming", "title": "Lee on 2026-12-30", "reason": "soon", "priority": 30, "route": ""}]


def test_waiting_work_is_said_first_and_only_where_it_belongs(lexi):
    s = lexi("jobs", "board", items=ITEMS)
    t = said(s)
    assert t["text"].index("Smith job is 2 days overdue") < t["text"].index("Garcia job") < t["text"].index("What to do here:")
    assert "Lee" not in t["text"] and "2 things are waiting. First: Smith job is 2 days overdue." in t["spoken_text"]
    card = page_help.page_words(page_help.page_guide(s, "jobs", "board"))["card"]
    assert card["steps"][0]["route"] == "/jobs/?lexi_open=job:7" and not card["steps"][0]["here"] and card["steps"][-1]["here"]
    assert "waiting" not in said(lexi("jobs", "photos", items=ITEMS))["text"].lower()


def test_unreadable_data_still_gives_the_steps(lexi, monkeypatch):
    s = lexi("jobs", "jobs")
    monkeypatch.setattr(s.summary_engine, "build", lambda **k: 1 / 0)
    assert "What to do here:" in said(s)["text"]


def test_the_waiting_kinds_are_real_ones():
    src = Path(summaries.__file__).read_text(encoding="utf-8")
    used = {k for ps in app_pages.PAGES.values() for p in ps.values() for k in p["live"]}
    assert used and [k for k in used if f'"{k}"' not in src] == []


# ---- a team member hears only what is theirs ----
def test_the_crew_gets_no_office_steps(lexi):
    t = said(lexi("jobs", "jobs", who=CREW))["text"]
    assert "Tap a job to open it" in t and "+ Add" not in t and "owes you" not in t
    s = lexi("jobs", "jobs", who=CREW)
    said(s)
    assert "money" not in s.asked
    assert "This page is for the office" in said(lexi("jobs", "reports", who=CREW))["text"]
    assert "isn't part of the field crew role" in said(lexi("crm", "sales", who=CREW))["text"]
    assert "for the owner and managers" in said(lexi("hr_admin", "employees", who=CREW))["text"]
    assert "What to do here:" in said(lexi("hr_portal", "pto", who=CREW))["text"]


# ---- the AI-Prowler window ----
def test_the_window_names_the_open_setup_step(lexi):
    assert "Set up: Email" in said(lexi("desktop_gui", "home"))["text"]                   # the next step, wherever it is
    assert "Set up: Email" in said(lexi("desktop_gui", "settings"))["text"]
    assert "Set up:" not in said(lexi("desktop_gui", "index docs"))["text"]                # done
    assert "Set up:" not in said(lexi("desktop_gui", "small business"))["text"]            # skipped


def test_tab_names_are_read_without_their_pictures():
    assert app_pages.tab_key("🏢 Small Business") == "small business" and app_pages.tab_key("⚙️ Settings") == "settings"
    assert app_pages.tab_key("🔗 Links & Analysis") == "links & analysis"


# ---- which page ----
def test_first_question_ever_is_answered_for_the_page_open_right_now(lexi, tmp_path, monkeypatch):
    who = {**OWNER, "id": "ownerLoc"}
    store = SettingsStore(tmp_path / "loc.json")

    def call(path, **body):
        import json
        code, out = panel.api_response(path, "POST", json.dumps({"device_class": "browser", **body}).encode(), who, store)[:2]
        assert code == 200, out
        return out
    sid = call("/lexi-api/surface", action="register", kind="widget", app="jobs", client_surface_id="x1",
               location={"app": "jobs", "screen": "jobs"})["surface_id"]
    out = call("/lexi-api/message", surface_id=sid, text="what now", location={"app": "jobs", "screen": "photos"})
    assert "You're on Job Photos." in str(out["events"]), out["events"]


def test_where_am_i_uses_the_pages_name(lexi):
    assert "on the Route page" in said(lexi("jobs", "route"), "where am I?")["text"]


def test_an_unknown_page_still_gets_what_is_waiting(lexi, monkeypatch):
    asked = []
    monkeypatch.setattr(LexiSession, "summary_action", lambda self, kind="pending", **k: asked.append(kind) or [])
    for app in ("jobs", "crm", "desk", "hr_admin", "lexi_panel", ""):
        lexi(app, "something new").message("what do I do next?")
    assert asked == ["jobs", "crm", "desk", "hr", "pending", "pending"]


# ---- the HR Portal hands Lexi its sign-in, and takes it back ----
def test_the_portal_signs_lexi_in_and_out():
    h = _html("hr_portal")
    login, out = h[h.index("async function doLogin"):h.index("function doLogout")], h[h.index("function doLogout"):][:900]
    assert "/lexi-login" in login and "hr_portal_lexi" in login
    assert "removeItem('hr_portal_lexi')" in out and "/lexi-logout" in out
    w = (ROOT / "lexi" / "web" / "widget.js").read_text(encoding="utf-8")
    assert w.index('"hr_portal_lexi"') < w.index('"lexi_auth", lexiPersonal')                # the portal's own sign-in comes first
