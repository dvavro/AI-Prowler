"""Lexi beside the AI-Prowler window (2026-12-25): what her small window and the program tell each other. The window itself: tests/gui."""
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import app_pages, gui_bridge, gui_lexi, navigation, page_help, panel  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402
from lexi.targets import SETUP_TARGETS  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "sam", "name": "Sam", "role": "field_crew", "mode": "server", "account": {"id": "sam", "role": "field_crew"}}


@pytest.fixture(autouse=True)
def _sandbox(tmp_path, monkeypatch):
    for k in ("LEXI_SETTINGS_PATH", "LEXI_AUDIT_PATH", "LEXI_DEBUG_PATH", "LEXI_SETUP_FLOW_PATH", "LEXI_GUI_QUEUE_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setattr(ls.LexiSession, "prewarm_manual", lambda self, reason="": None)
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    for who in ("owner", "sam"):
        SettingsStore().update(who, "browser", {"mode": "printed"})
    yield
    ls.reset_sessions_for_tests()


def call(path, who=OWNER, **body):
    return panel.api_response("/lexi-api/" + path, "POST", json.dumps({"device_class": "browser", **body}).encode(), who)


def beside(tab="home", who=OWNER):
    """Her small window: it says it follows the AI-Prowler window."""
    st, r = call("session", who, surface={"kind": "panel", "app": "lexi_panel", "client_surface_id": "desk",
                                          "location": {"app": "desktop_gui", "screen": tab, "follow": True}})
    assert st == 200
    return r["surface_id"]


def said(r):
    return " ".join(e.get("text") or "" for e in r["events"] if e.get("type") == "transcript" and e.get("role") == "lexi")


def test_she_knows_the_tab_that_is_open_now():
    gui_bridge.report_tab("home")
    sid = beside()
    for tab in ("settings", "index docs", "links & analysis"):
        gui_bridge.report_tab(tab)                                       # another tab is clicked; her window does nothing
        st, r = call("message", text="What do I do next?", surface_id=sid,
                     location={"app": "desktop_gui", "screen": "home", "follow": True})
        assert app_pages.label("desktop_gui", tab) in said(r), (tab, said(r))


def test_an_ai_prowler_window_that_is_closed_is_not_believed():
    gui_bridge.report_tab("settings", now=1000)
    assert gui_bridge.open_tab(now=1010) == "settings" and gui_bridge.open_tab(now=2000) == "" == gui_bridge.open_tab()
    gui_bridge.tab_path().write_text("not json")
    assert gui_bridge.open_tab() == ""


@pytest.mark.parametrize("words,tab", [("Go to the Settings tab", "settings"), ("open the estimator tab", "estimator"),
                                       ("Lexi, take me to index docs please", "index docs"), ("show me links and analysis", "links & analysis")])
def test_say_a_tab_and_the_window_goes_there(words, tab):
    gui_bridge.report_tab("home")
    sid = beside()
    _, r = call("message", text=words, surface_id=sid)
    assert app_pages.label("desktop_gui", tab) in said(r)
    assert [(c["kind"], c["tab"], c["show"]) for c in gui_bridge.claim()] == [("show", tab, "")]


def test_tab_words_mean_the_window_only_beside_the_window():
    gui_bridge.report_tab("home")
    st, r = call("session", surface={"kind": "panel", "app": "lexi_panel", "client_surface_id": "web", "location": {"app": "lexi_panel"}})
    call("message", text="open the settings tab", surface_id=r["surface_id"])
    assert gui_bridge.claim() == []


def test_apps_still_open_and_the_other_installs_tabs_are_not_offered():
    assert navigation.parse_tab_command("open estimator") == "" and navigation.parse_open_command("open estimator")["app"] == "estimator"
    assert navigation.parse_tab_command("open the jobs app") == "" == navigation.parse_tab_command("open job 42")
    assert navigation.parse_tab_command("go to admin") == "" and navigation.parse_tab_command("go to admin", server=True) == "admin"
    assert navigation.parse_tab_command("go home", server=True) == ""


def test_every_show_me_on_the_card_can_be_shown(monkeypatch):
    """What the card's buttons send is exactly what the window accepts, for every tab and every set-up step."""
    gui_bridge.report_tab("home")
    for tab in app_pages.DESKTOP:
        s = ls.LexiSession(dict(OWNER))
        monkeypatch.setattr(s.setup_engine, "status", lambda uid: {"modules": [
            {"id": m, "title": t[0], "tab": t[1], "minutes": 1, "state": "not_started"} for m, t in SETUP_TARGETS.items()]})
        steps = page_help.page_words(page_help.page_guide(s, "desktop_gui", tab))["card"]["steps"]
        assert all("desk" in x for x in steps if x["target"])
        for x in steps:
            if "desk" in x:
                assert call("desktop", **x["desk"])[0] == 200, x
                got = gui_bridge.claim()
                assert [(c["tab"], c["show"]) for c in got] == [(x["desk"]["tab"], x["desk"]["show"])]
        panel.reset_rate_limits_for_tests()


def test_nothing_else_can_be_sent_to_the_window():
    gui_bridge.report_tab("home")
    for bad in ({"tab": "settings", "show": "Delete everything"}, {"tab": "nowhere"}, {"tab": "settings", "show": "@nope"}, {}):
        st, r = call("desktop", **bad)
        assert st == 409 and not r["ok"], bad
    assert call("desktop", CREW, tab="settings")[0] == 403                # the server's window belongs to the owner
    q = gui_bridge.queue_path()
    q.write_text(json.dumps([{"kind": "show", "tab": "settings", "show": "rm", "expires_at": 9e12}]))
    assert gui_bridge.claim() == []


def test_a_crew_member_cannot_move_the_servers_window():
    gui_bridge.report_tab("server")
    sid = beside("server", CREW)
    call("message", CREW, text="go to the admin tab", surface_id=sid)
    assert gui_bridge.claim() == []


def test_when_the_window_is_closed_she_says_so():
    st, r = call("desktop", tab="settings", show="@email")
    assert st == 409 and "isn't open" in r["message"]
    sid = beside("home")
    _, r = call("message", text="go to the settings tab", surface_id=sid)
    assert "can't reach the AI-Prowler window" in said(r)


def test_her_still_picture_is_where_and_as_large_as_in_the_apps():
    """The same sums as widget.js homePos, clampPos and sizePx."""
    assert gui_lexi.bubble_px(1, 1000, 720) == 64 and gui_lexi.bubble_px(3, 1000, 720) == 192
    assert gui_lexi.bubble_px(4, 1000, 400) == 200 and gui_lexi.bubble_px(4, 300, 60) == 64      # only as large as fits
    assert gui_lexi.still_place(None, 64, 1000, 720) == (924, 60)                          # upper right
    assert gui_lexi.still_place((300, 200), 64, 1000, 720) == (300, 200)                   # where she was left
    assert gui_lexi.still_place((950, 900), 64, 800, 600) == (728, 528)                    # the window got smaller: still in sight
    assert gui_lexi.still_place((-50, -50), 64, 800, 600) == (4, 4)


def test_her_page_says_where_she_is():
    """window.html reports through its title; anything else in a title is not hers and never breaks the window."""
    t = "Lexi for AI-Prowler|abc|open|1.5|1000|720|456,411|2|458,413,128,128,64;8,8,660,399,14|"
    got = gui_lexi.read_title(t, "abc")
    assert got == {"state": "open", "dpr": 1.5, "inner": (1000, 720), "at": (456.0, 411.0), "size": 2,
                   "boxes": [(458, 413, 128, 128, 64), (8, 8, 660, 399, 14)]}
    assert gui_lexi.read_title("Lexi for AI-Prowler|abc|wait|", "abc")["state"] == "wait"
    assert gui_lexi.read_title("Lexi for AI-Prowler|abc|small|1|900|600|-|1|1,2,64,64,32|", "abc")["at"] is None
    assert gui_lexi.read_title("Lexi for AI-Prowler|abc|open|x|1|1|-|1||", "abc")["boxes"] == []
    assert gui_lexi.read_title("Lexi for AI-Prowler|abc|open|1|1|1|-|1|1,2,3|", "abc")["boxes"] == []
    for other in ("", "Lexi for AI-Prowler", "Lexi for AI-Prowler|abd|open|", "Inbox"):
        assert gui_lexi.read_title(other, "abc") is None


def test_the_pieces_that_stay_are_in_screen_pixels():
    assert gui_lexi.cut([(458, 413, 64, 64, 32), (8, 8, 660, 399, 14)], 1.5, 11, 45) == [(698, 664, 794, 760, 96), (23, 57, 1013, 656, 42)]


class Screen:
    """Stands in for Windows: AI-Prowler's inside at `inner`, her page's window at `page_box` with an 11/45/11/11 frame."""
    def __init__(self):
        self.inner, self.page_box, self.did, self.fg, self.gone, self.min = (100, 100, 1600, 1180), (0, 0, 900, 700), [], "main", False, False
        self.kept = self.below = False
        self.words, self.dpr = "Lexi for AI-Prowler|w|open|{d}|{w}|{h}|-|1|926,62,64,64,32;332,132,660,481,14|", 1.5

    def title(self, h):
        b = self.page_box
        return self.words.format(d=self.dpr, w=round((b[2] - b[0] - 22) / self.dpr), h=round((b[3] - b[1] - 56) / self.dpr))

    def box(self, h): return self.inner if h == "inner" else self.page_box
    def inside(self, h, wide, high): b = self.page_box; return b[0] + 11, b[1] + 45, b[2] - 11, b[3] - 11
    def away(self, h): return self.min
    def there(self, h): return not self.gone
    def order(self, h, top): return self.fg in (h, top)
    def on_top(self, top): return self.kept
    def under(self, h, top): return self.below
    def move(self, h, x, y, w, t): self.page_box = (x, y, x + w, y + t); self.did.append("move")
    def pieces(self, h, p): self.did.append(("pieces", p))
    def over(self, h, top, near): self.did.append(("over", near))
    def show(self, h, yes): self.did.append(("show", yes))
    def front(self, h): self.did.append("front")
    def find(self, w): return "page"
    def no_button(self, h): self.did.append("no button")
    def close(self, h): self.did.append("close"); self.gone = True
    def aware(self): pass
    def claim(self, h, top): self.owner = (h, top)


def overlay():
    s = Screen()
    o = gui_lexi.Overlay(s, "top", "inner", "w")
    o.page = "page"
    return s, o


def test_her_page_lies_exactly_over_the_window_and_follows_it():
    s, o = overlay()
    o.step(1)
    assert s.page_box == (89, 55, 1611, 1191) and s.inside(None, 0, 0) == s.inner
    assert ("pieces", [(1400, 138, 1496, 234, 96), (509, 243, 1499, 964, 42)]) in s.did and o.live and "front" in s.did
    s.did.clear()
    assert o.step(2) is False and s.did == []                                      # nothing happens: nothing is done
    s.inner = (300, 50, 1500, 850)                                                 # moved and made smaller
    o.step(3)
    assert s.inside(None, 0, 0) == s.inner and s.did == ["move"]
    s.words = s.words.replace("926,62,64,64,32;332,132,660,481,14", "10,20,64,64,32")   # popup closed, dragged away
    o.step(4)
    assert s.did[-1] == ("pieces", [(26, 75, 122, 171, 96)])


def test_a_browser_that_does_not_obey_is_not_fought_for_ever():
    s, o = overlay()
    s.move = lambda *a: s.did.append("move")
    for i in range(50):
        o.step(i)
    assert s.did.count("move") == 5


def test_other_programs_come_in_front_of_her_and_minimizing_hides_her():
    s, o = overlay()
    s.fg = "top"
    o.step(1)
    assert ("over", True) in s.did
    s.did.clear()
    s.fg = "mail"
    o.step(2)
    o.step(3)
    assert s.did == [("over", False)]
    s.did.clear()
    s.min = True
    o.step(4)
    o.step(5)
    assert s.did == [("show", False)]
    s.min = False
    o.step(6)
    assert s.did[1:3] == [("show", True), ("over", False)] or s.did[1] == ("show", True)


def test_minimized_since_when_and_gone():
    s, o = overlay()
    o.step(1)
    assert o.small_since is None
    s.words = s.words.replace("|open|", "|small|")
    o.step(5)
    o.step(9)
    assert o.small_since == 5
    s.words = s.words.replace("|small|", "|gone|")
    o.step(10)
    assert o.quit


@pytest.mark.parametrize("ends", ["ai-prowler closes", "her page is closed", "she is put away"])
def test_the_page_never_stays_behind(ends):
    s = Screen()
    o = gui_lexi.Overlay(s, "top", "inner", "w")
    o.start()
    end = time.time() + 5
    while not o.live and time.time() < end:
        time.sleep(0.01)
    assert o.live and s.did[:2] == [("pieces", []), "no button"]                    # nothing of it shows before it is ready
    if ends == "she is put away":
        o.quit = True
    elif ends == "her page is closed":
        s.gone = True
    else:
        real = s.there
        s.there = lambda h: False if h == "top" else real(h)
    o.join(3)
    assert o.over and (s.gone and ("close" in s.did or ends == "her page is closed")) and s.owner == ("page", "top")
    if ends != "her page is closed":                                                # closed before anything else: there may be no time left
        assert s.did.index("close") == len(s.did) - 2 and s.did[-1] == ("pieces", [])


def test_closing_ai_prowler_closes_her_page_first():
    """The server, 2026-12-26: a shadow of the size of the AI-Prowler window stayed on the screen. Her page, all of it cut away."""
    src = (Path(__file__).resolve().parents[2] / "rag_gui.py").read_text(encoding="utf-8")
    body = src[src.index("def _on_window_close(self"):]
    body = body[:body.index("_os._exit(0)")]
    assert 0 < body.index("_lexi.leave()") < body.index("Stopping Ollama") < body.index("self.root.destroy()")


def test_a_page_left_behind_is_closed_and_a_new_one_is_not():
    from types import SimpleNamespace
    f, closed = gui_lexi.FloatingLexi.__new__(gui_lexi.FloatingLexi), []
    now = [("old", True), ("no name", False)]
    f.windows, f.unnamed = SimpleNamespace(strays=lambda: list(now), close=closed.append), set()
    f._sweep()
    assert closed == ["old"]                                                        # its AI-Prowler is gone
    now[:] = [("no name", False), ("just opening", False)]
    f._sweep()
    assert closed == ["old", "no name"]                                             # still nobody's: from an older AI-Prowler
    now[:] = []                                                                     # the new one has its owner by now
    f._sweep()
    now[:] = [("just opening", False)]
    f._sweep()
    assert closed == ["old", "no name"]


def test_her_address(here, monkeypatch):
    from lexi import gui_card
    monkeypatch.setattr(gui_card, "lexi_url", lambda *a: pytest.fail("the tunnel address"))
    monkeypatch.setattr(gui_lexi, "on_server", lambda: False)
    u = gui_lexi.page_url(8771, "abc", "links & analysis", (456.4, 411), 2, "dcdad5", "next")
    assert u.startswith("http://127.0.0.1:8771/lexi/window.html?w=abc&tab=links%20%26%20analysis&size=2&bg=dcdad5&x=456&y=411&intent=next&own=1#k=")
    assert here.redeem(u.split("#k=")[1])                                          # never the internet, no sign-in
    f = gui_lexi.full_url(8771, "home", "setup")
    assert f.startswith("http://127.0.0.1:8771/lexi/?desk=1&tab=home&intent=setup#k=")
    monkeypatch.setattr(gui_lexi, "on_server", lambda: True)                       # a company server: each person signs in
    assert gui_lexi.page_url(8000, "abc", "server") == "http://127.0.0.1:8000/lexi/window.html?w=abc&tab=server&size=1&bg="
    monkeypatch.setattr(gui_card, "lexi_url", lambda *a: "https://x/lexi/")
    assert gui_lexi.page_url(0, "abc", "server").startswith("https://x/lexi/window.html?w=abc") and gui_lexi.full_url(0, "server") == "https://x/lexi/"


def test_where_the_button_is_reaches_her_page():
    gui_bridge.report_tab("settings")
    st, r = call("desktop", tab="settings", show="@email")
    assert st == 200 and r["at"] > 0
    assert call("desktop", spot_since=r["at"])[1] == {"ok": True, "spot": None}
    gui_bridge.report_spot([10.4, 20, 30, 40], now=r["at"] + 1)
    assert call("desktop", spot_since=r["at"])[1]["spot"] == [10, 20, 30, 40]
    assert call("desktop", spot_since=r["at"] + 2)[1]["spot"] is None and call("desktop", spot_since="x")[1]["spot"] is None      # an older one
    gui_bridge.report_spot([1, 2])
    assert gui_bridge.shown_spot(0) is None
    st, r = call("desktop", CREW, spot_since=0)
    assert st == 403


# ---- on this PC: no internet, no subscription, no password (2026-12-25) ---------------------------------------------------
def scope(host="127.0.0.1:8771", client="127.0.0.1", **headers):
    h = [(b"host", host.encode())] + [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
    return {"type": "http", "method": "POST", "headers": h, "client": (client, 5)}


@pytest.fixture()
def here(tmp_path, monkeypatch):
    from lexi import local_sign_in
    monkeypatch.setenv("LEXI_LOCAL_CODES", str(tmp_path / "codes.json"))
    local_sign_in.reset_for_tests()
    yield local_sign_in
    local_sign_in.reset_for_tests()


def test_a_code_works_once_and_not_for_long(here):
    code = here.make_code()
    assert code not in Path(here._file()).read_text()                            # only its hash is kept
    key = here.redeem(code)
    assert key.startswith("lxl_") and here.redeem(code) == "" and here.redeem("guess") == "" == here.redeem("")
    old = here.make_code(now=1000)
    assert here.redeem(old, now=1000 + here.CODE_SEC + 1) == ""
    a, b = here.make_code(), here.make_code()                                    # two windows opened quickly
    assert here.redeem(a) and here.redeem(b)


def test_the_key_is_good_only_from_this_pc(here):
    key = "Bearer " + here.redeem(here.make_code())
    assert here.identity(scope(authorization=key)) == OWNER
    assert here.identity(scope(authorization=key, host="localhost:8000", origin="http://localhost:8000")) == OWNER
    for bad in (dict(cf_connecting_ip="1.2.3.4"), dict(x_forwarded_for="1.2.3.4"), dict(client="192.168.1.9"),
                dict(host="evil.example:8771"), dict(host="ap-x.ai-prowler.com"), dict(origin="https://evil.example"),
                dict(origin="http://127.0.0.1:9999")):
        assert here.identity(scope(authorization=key, **bad)) is None, bad
    assert here.identity(scope(authorization="Bearer lxl_wrong")) is None and here.identity(scope()) is None
    import time
    assert here.identity(scope(authorization=key), now=time.time() + here.KEY_SEC * 2) is None


class Proc:
    def __init__(self, code=None): self.code, self.killed, self.stdin = code, False, self
    def poll(self): return self.code
    def close(self): self.code = 0
    def wait(self, t): return 0
    def kill(self): self.killed, self.code = True, 1


def server(monkeypatch, up=(), main=None, comes_up=True):
    up = set(up)
    s = gui_lexi.LocalServer(lambda: main)
    monkeypatch.setattr(s, "answers", lambda p, timeout=2: p in up)
    s.started = 0

    def start():
        s.started += 1
        s.proc = Proc(None if comes_up else 1)
        if comes_up:
            up.add(8771)
    monkeypatch.setattr(s, "start", start)
    monkeypatch.setattr("time.sleep", lambda t: None)
    return s, up


def test_ai_prowlers_own_server_is_used_when_it_runs(monkeypatch):
    s, _ = server(monkeypatch, up=[8000])
    assert s.ensure() == 8000 and s.started == 0


def test_without_remote_access_she_gets_her_helper_once(monkeypatch):
    s, _ = server(monkeypatch)
    assert s.ensure() == 8771 and s.ensure() == 8771 and s.started == 1


def test_a_helper_that_cannot_start_is_not_tried_for_ever(monkeypatch):
    s, _ = server(monkeypatch, comes_up=False)
    assert s.ensure() == 0 and s.started == 2


def test_while_ai_prowlers_server_is_still_starting_she_waits_for_it(monkeypatch):
    s, up = server(monkeypatch, main=Proc())
    n = []
    monkeypatch.setattr("time.sleep", lambda t: (n.append(1), up.add(8000) if len(n) == 4 else None))
    assert s.ensure() == 8000 and s.started == 0


def test_the_helper_rests_ten_minutes_after_her_window_closed(monkeypatch):
    s, _ = server(monkeypatch)
    s.ensure()
    p = s.proc
    assert not s.rest(True, 0) and not s.rest(False, 100) and not s.rest(False, 600)
    assert not s.rest(True, 650) and not s.rest(False, 700) and not s.rest(False, 1200) and p.poll() is None
    assert s.rest(False, 1301) and p.poll() == 0 and s.proc is None
    assert not s.rest(False, 9999)
