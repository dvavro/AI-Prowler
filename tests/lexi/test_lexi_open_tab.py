"""Back to the app page that is open already (lexi/open_tab.py, 2026-12-27: "it should always just go back to the already open estimator app"), and
Lexi lying over AI-Prowler as soon as it comes to the front."""
import time

import pytest

from lexi import gui_lexi, open_tab, panel
from lexi import session as ls
from test_lexi_in_the_window import CREW, OWNER, _sandbox, call, overlay  # noqa: F401

EST = "AI-Prowler Estimator"


class Browser:
    def __init__(self, *windows):
        self.windows, self.fronted = list(windows), []

    def browsers(self): return list(self.windows)
    def front(self, h): self.fronted.append(h); return True


def none(handles, name): return 0


# ---- finding it ----
@pytest.mark.parametrize("title,yes", [
    (EST, True), (EST + " and 7 more pages - Personal - Microsoft\u200b Edge", True), (EST + " - Google Chrome", True), (EST + " \u2014 Mozilla Firefox", True),
    ("AI-Prowler Jobs - Google Chrome", False), ("How to use AI-Prowler Estimator - Google Chrome", False), (EST + "s - Google Chrome", False)])
def test_whose_title_it_is(title, yes):
    assert open_tab.is_on(title, EST) is yes


def test_the_open_page_comes_to_the_front():
    b = Browser((1, "Mail - Edge"), (2, EST + " and 3 more pages - Personal - Edge"))
    assert open_tab.bring("estimator", beside=True, screen=b, find=lambda *a: pytest.fail("not needed")) == "front" and b.fronted == [2]


def test_behind_another_tab():
    b, asked = Browser((1, "Mail - Edge"), (2, "News - Edge")), []
    assert open_tab.bring("estimator", beside=True, screen=b, find=lambda hs, n: asked.append((hs, n)) or 2) == "front"
    assert asked == [([1, 2], EST)] and b.fronted == [2]


def test_none_open_and_what_goes_wrong_opens_a_new_one():
    b = Browser((1, "Mail - Edge"))
    assert open_tab.bring("estimator", beside=True, screen=b, find=none) == "" and not b.fronted
    assert open_tab.bring("estimator", beside=True, screen=b, find=lambda *a: 1 / 0) == ""
    assert open_tab.bring("bank", beside=True, screen=b, find=none) == ""


def test_someone_at_another_pc_moves_nothing_here(monkeypatch):
    monkeypatch.setattr(open_tab, "MARK_SEC", 0.1)
    b = Browser((1, "Mail - Edge"), (2, EST))
    assert open_tab.bring("estimator", mark="Lexi abcdefgh12", screen=b, find=none) == "elsewhere" and not b.fronted
    for bad in ("", "Mail", "Lexi", "Lexi a", "Lexi " + "x" * 40, EST):                       # a word that others may have in their title is no proof
        assert open_tab.bring("estimator", mark=bad, screen=b, find=none) == "elsewhere" and not b.fronted
    b.windows.append((3, "Lexi abcdefgh12 and 2 more pages - Edge"))
    assert open_tab.bring("estimator", mark="Lexi abcdefgh12", screen=b, find=none) == "front" and b.fronted == [2]


def test_tests_never_touch_the_real_browser(monkeypatch):
    monkeypatch.setattr(open_tab.sys, "platform", "win32")
    monkeypatch.setenv("AIPROWLER_LEXI_TABS", "0")
    assert not open_tab.allowed() and open_tab.bring("estimator", beside=True) == "" and not open_tab.open_new("estimator", "/estimator/", 8000)
    monkeypatch.delenv("AIPROWLER_LEXI_TABS")
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", "x")
    assert not open_tab.allowed()


@pytest.mark.parametrize("route,good", [("/estimator/", 1), ("/estimator/?lexi_show=add&lexi_then=a-_B", 1), ("/estimator/?lexi_open=job:42&lexi_highlight=1", 1),
                                        ("/estimator/#/bids", 1), ("//evil.example/", 0), ("https://evil.example/estimator/", 0), ("/jobs/", 0), ("/estimator/\"><x", 0), ("", 0)])
def test_only_the_apps_own_addresses(route, good):
    assert open_tab.good_route("estimator", route) == (route if good else "/estimator/")


def test_a_new_page_when_the_browser_blocks_it(monkeypatch):
    import webbrowser

    from lexi import app_address
    opened = []
    monkeypatch.setattr(webbrowser, "open", lambda u: opened.append(u) or True)
    monkeypatch.setattr(open_tab, "allowed", lambda: True)
    monkeypatch.setattr(app_address, "base", lambda: "")
    assert not open_tab.open_new("estimator", "/estimator/") and open_tab.open_new("estimator", "/estimator/", 8000)
    monkeypatch.setattr(app_address, "base", lambda: "https://shop.example.com")
    assert call("desktop", app="estimator", route="/estimator/?lexi_pop=1", here=True, open=True, port=8000)[1] == {"ok": True}
    assert opened == ["http://127.0.0.1:8000/estimator/", "https://shop.example.com/estimator/?lexi_pop=1"]
    assert call("desktop", CREW, app="jobs", route="/jobs/", here=True, open=True)[1]["ok"] is False and len(opened) == 2
    # asked in an app (2026-12-28): only when that page shows on this PC's own screen
    ask = dict(app="jobs", route="/jobs/", open=True, mark="Lexi abcdefgh12340000", host="127.0.0.1", port=8000)
    monkeypatch.setattr(open_tab, "is_here", lambda mark: None)
    assert call("desktop", **ask)[1] == {"ok": False, "error": "elsewhere"} and len(opened) == 2
    monkeypatch.setattr(open_tab, "is_here", lambda mark: 7)
    assert call("desktop", **ask)[1] == {"ok": True} and opened[2:] == ["http://127.0.0.1:8000/jobs/"]


# ---- what she still has to do there ----
def register(app, cid, who=OWNER, kind="widget"):
    return call("surface", who, action="register", kind=kind, app=app, client_surface_id=cid, visible=True)[1]["surface_id"]


def events(sid, focused, who=OWNER):
    return call("events", who, surface_id=sid, since=0, focused=focused)[1].get("arrive")


def test_the_page_that_came_to_the_front_is_told_once(monkeypatch):
    got = []
    monkeypatch.setattr(open_tab, "bring", lambda app, mark, beside: got.append((app, mark, beside)) or "front")
    me, est, est2, jobs = register("desktop_gui", "w"), register("estimator", "a"), register("estimator", "b"), register("jobs", "c")
    st, r = call("desktop", surface_id=me, app="estimator", route="/estimator/?lexi_then=abc", here=True, popup=True)
    assert st == 200 and r["ok"] and got == [("estimator", "", True)]
    assert events(jobs, True) is None and events(est2, False) is None and events(me, True) is None
    assert events(est, True) == {"route": "/estimator/?lexi_then=abc", "popup": True}
    assert events(est, True) is None and events(est2, True) is None


def test_not_for_long(monkeypatch):
    monkeypatch.setattr(open_tab, "bring", lambda *a: "front")
    est = register("estimator", "a")
    call("desktop", app="estimator", route="/estimator/", here=True)
    ls.get_or_create_session(OWNER).arrival["at"] -= 31
    assert events(est, True) is None


def test_none_open_is_said_and_nothing_waits(monkeypatch):
    monkeypatch.setattr(open_tab, "bring", lambda *a: "")
    est = register("estimator", "a")
    assert call("desktop", app="estimator", route="/estimator/", here=True)[1] == {"ok": False, "error": "none_open"} and events(est, True) is None


def test_an_app_that_is_not_here_and_a_crew_member(monkeypatch):
    seen = []
    monkeypatch.setattr(open_tab, "bring", lambda app, mark, beside: seen.append(beside) or "elsewhere")
    assert call("desktop", app="hr_admin", route="/hr_admin/", here=True)[1]["error"] == "not_here" and not seen          # personal has no HR
    assert call("desktop", CREW, app="jobs", route="/jobs/", here=True, mark="Lexi abcdefgh12")[1]["error"] == "elsewhere" and seen == [False]
    assert call("desktop", app="bank")[0] == 400


# ---- she lies over AI-Prowler at once ----
def test_brought_to_the_front_without_a_click_she_is_there():
    s, o = overlay()
    s.fg = "browser"
    o.step(1)
    s.did.clear()
    s.below = True                                                                 # "Go back to AI-Prowler": the window came up, nobody clicked it
    o.step(2)
    assert s.did == [("over", False)]
    s.below = False
    o.step(3)
    assert s.did == [("over", False)]


def test_after_the_moment_on_top_she_does_not_stay_over_other_programs():
    s, o = overlay()
    s.fg = "browser"
    o.step(1)
    s.kept = True
    s.did.clear()
    o.step(2)
    s.kept = False
    o.step(3)
    assert s.did == [("over", False), ("over", False)]
