"""Lexi in the real AI-Prowler window, personal and server (2026-12-25, David: "treat Lexi in the AI-Prowler GUI just like in the estimator App").
Her popup is the apps' own page (tests/lexi/browser/test_lexi_window_page_browser.py, and the same look everywhere:
tests/e2e/desk/test_lexi_every_page_e2e.py). Here: her still picture, a click, changing places with the real one, and what the window does for her."""
import os
import sys
import time
from types import SimpleNamespace

import pytest

from lexi import app_pages, gui_bridge, gui_lexi
from lexi.settings import SettingsStore

REAL_BROWSER = gui_lexi.browser


class Windows:
    """Stands in for Windows."""
    def __init__(self): self.did = []
    def scale(self, h): return 1.0
    def top(self, root): return "main"
    def round(self, h, side): self.did.append(("round", side))
    def front(self, h): self.did.append(("front", h))


class Overlay:
    """Stands in for her page over the window (tests/lexi/test_lexi_in_the_window.py has the real one)."""
    made = []

    def __init__(self, windows, top, inner, w):
        self.w, self.page, self.told, self.live, self.over, self.quit, self.small_since = w, "page", None, False, False, False, None
        Overlay.made.append(self)

    def start(self): pass
    def is_alive(self): return False
    def comes(self, state="open", at=None, size=1): self.told, self.live = {"state": state, "at": at, "size": size}, True


@pytest.fixture(params=["personal", "server"])
def lexi(request, sandbox_state, tmp_path, monkeypatch):
    for k in ("LEXI_SETUP_FLOW_PATH", "LEXI_GUI_QUEUE_PATH", "LEXI_SETTINGS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    monkeypatch.setenv("LEXI_LOCAL_CODES", str(tmp_path / "codes.json"))
    if request.param == "server":
        sandbox_state.set_config(edition="business", mode="server")
    import desk_gui_links                      # in a full run it reads that run's own empty state folder, not this test's
    monkeypatch.setattr(desk_gui_links, "_config", sandbox_state.read_config)
    monkeypatch.setattr(gui_lexi, "browser", lambda: "browser.exe")
    monkeypatch.setattr(gui_lexi.webbrowser, "open", lambda u: pytest.fail("the ordinary browser opened"))
    gui = request.getfixturevalue("gui")
    gui.root.geometry("1150x800")
    f = gui_lexi.attach(gui.app)
    assert f is not None and gui_lexi.attach(gui.app) is f                       # once
    Overlay.made, started, stopped = [], [], []
    f.local = SimpleNamespace(ensure=lambda: 8771, answers=lambda p: True, ports=(8000, 8771), proc=None, stop=lambda: stopped.append(1))
    f.windows, f.start, f.make_overlay, f.drawn = Windows(), started.append, Overlay, None
    gui.root.geometry("1150x800-4000+0")                                         # laid out only when shown: far off the screen
    gui.root.deiconify()
    gui.pump(30)
    f._tick()                                                                    # the fixture stopped the window's timers
    gui.pump(10)
    yield SimpleNamespace(gui=gui, f=f, w=f.windows, started=started, stopped=stopped, mode=request.param)
    f._shut()
    gui.root.withdraw()


def _go(x, tab):
    x.gui.app.notebook.select(tab)
    x.gui.pump(15)


def _click(f, dx=0, dy=0):
    at = SimpleNamespace(x_root=500, y_root=500)
    f._press(at)
    if dx or dy:
        f._move(SimpleNamespace(x_root=500 + dx, y_root=500 + dy))
    f._release(at)


def _live(x, n=1, **kw):
    x.gui.wait_until(lambda: len(x.started) == n)
    Overlay.made[-1].comes(**kw)
    x.gui.wait_until(lambda: not x.f.shown and not x.f.busy)
    return Overlay.made[-1]


def _spot(f):
    i = f.face.place_info()
    return int(i["x"]), int(i["y"])


def test_she_is_there_on_every_tab_and_says_which_one_is_open(lexi):
    nb = lexi.gui.app.notebook
    for t in nb.tabs():
        _go(lexi, t)
        assert lexi.f.face.winfo_manager() == "place" and lexi.f.shown
        key = app_pages.tab_key(nb.tab(t, "text"))
        lexi.gui.wait_until(lambda: gui_bridge.open_tab() == key)
    assert lexi.started == []                                                     # quiet until she's clicked


def test_she_starts_where_she_does_in_the_apps(lexi):
    assert _spot(lexi.f) == (lexi.gui.root.winfo_width() - 64 - 2 - 8, 62)        # widget.js: 8 from the right, 60 from the top, and her rim
    assert lexi.f.face.winfo_width() == 64 and ("round", 64) in lexi.w.did        # the same size, and truly round


def test_use_lexi_shows_and_hides_her(lexi):
    s = SettingsStore()
    s.update("owner", "desktop", {"enabled": False})
    lexi.gui.wait_until(lambda: not lexi.f.shown)
    assert lexi.f.face.winfo_manager() == "" and gui_bridge.open_tab() == ""
    s.update("owner", "desktop", {"enabled": True})
    lexi.gui.wait_until(lambda: lexi.f.shown)
    lexi.f.open()
    o = _live(lexi)
    s.update("owner", "desktop", {"enabled": False})                              # also while her popup is open
    lexi.gui.wait_until(lambda: o.quit)
    assert lexi.f.overlay is None and not lexi.f.shown


def test_a_click_opens_her_popup_in_the_window(lexi):
    nb = lexi.gui.app.notebook
    _go(lexi, next(t for t in nb.tabs() if "Settings" in nb.tab(t, "text")))
    _click(lexi.f)
    assert "I'm coming" in lexi.f.note.words.cget("text")                         # at once, in the place of her popup
    lexi.gui.wait_until(lambda: lexi.started)
    exe, app = lexi.started[0][:2]
    assert exe == "browser.exe" and "tab=settings" in app and "w=" + Overlay.made[0].w in app and "/lexi/window.html?" in app
    if lexi.mode == "personal":                                                   # this PC itself: no internet, no sign-in
        assert app.startswith("--app=http://127.0.0.1:8771/") and "own=1#k=" in app
    else:                                                                         # a company server: each person signs in
        assert app.startswith("--app=http://127.0.0.1:8000/") and "#k=" not in app and "own=" not in app
    o = _live(lexi)
    assert lexi.f.note is None and lexi.f.face.winfo_manager() == ""              # one Lexi, not two
    assert lexi.f.open() == "front" and lexi.w.did[-1] == ("front", "page") and len(lexi.started) == 1
    o.told, o.over = {"state": "gone", "at": (300.0, 200.0), "size": 2}, True     # her page went away
    lexi.gui.wait_until(lambda: lexi.f.shown)
    assert _spot(lexi.f) == (302, 202) and lexi.f.face.place_info()["width"] == "128"      # the still picture, where and as large as she was
    assert lexi.f._read_place() == ((300.0, 200.0), 2)                            # also after a restart


def test_help_me_set_up_starts_on_that(lexi):
    lexi.f.open()
    o = _live(lexi)
    lexi.f.open("setup")
    assert o.quit
    lexi.gui.wait_until(lambda: len(lexi.started) == 2)
    assert "intent=setup" in lexi.started[1][1]


def test_unused_she_becomes_a_picture_again_and_the_helper_stops(lexi, monkeypatch):
    lexi.f.open()
    o = _live(lexi)
    o.told, o.small_since = {"state": "small", "at": None, "size": 1}, time.time() - gui_lexi.IDLE_SEC + 60
    lexi.gui.pump(30)
    assert not o.quit
    o.small_since -= 120
    lexi.gui.wait_until(lambda: o.quit and lexi.stopped)
    o.over = True
    lexi.gui.wait_until(lambda: lexi.f.shown)


def test_without_edge_or_chrome_the_ordinary_browser_is_used(lexi, monkeypatch):
    opened = []
    monkeypatch.setattr(gui_lexi, "browser", lambda: "")
    monkeypatch.setattr(gui_lexi.webbrowser, "open", opened.append)
    lexi.f.open()
    lexi.gui.wait_until(lambda: opened)
    assert "/lexi/" in opened[0] and "window.html" not in opened[0] and lexi.f.shown and lexi.f.note is None


def test_when_she_cannot_start_she_says_so(lexi):
    if lexi.mode == "server":
        pytest.skip("personal only")
    lexi.f.local.ensure = lambda: 0
    lexi.f.open()
    lexi.gui.wait_until(lambda: lexi.f.note is not None and "couldn't start" in lexi.f.note.words.cget("text"))
    assert lexi.started == [] and not lexi.f.busy


def test_when_her_page_does_not_open_she_says_so(lexi):
    lexi.f.open()
    lexi.gui.wait_until(lambda: lexi.started)
    Overlay.made[-1].over = True
    lexi.gui.wait_until(lambda: lexi.f.note is not None and "didn't open" in lexi.f.note.words.cget("text"))
    assert lexi.f.shown and not lexi.f.busy


def test_clicking_twice_while_she_starts_opens_one(lexi):
    slow = lambda *a: (time.sleep(0.6), 8771)[1]  # noqa: E731
    lexi.f.local.ensure = lexi.f.local.answers = slow
    assert lexi.f.open() == "starting" == lexi.f.open()
    lexi.gui.wait_until(lambda: lexi.started)
    lexi.gui.pump(30)
    assert len(lexi.started) == 1


def test_open_lexi_on_the_home_tab_works_without_remote_access(lexi, monkeypatch):
    if lexi.mode == "server":
        pytest.skip("personal only")
    from lexi import gui_card
    monkeypatch.setattr(gui_card, "phone_url", lambda: "")

    def all_(w):
        yield w
        for c in w.winfo_children():
            yield from all_(c)
    b = next(w for w in all_(lexi.gui.root) if w.winfo_class() == "TButton" and w.cget("text") == "Open Lexi")
    b.invoke()
    lexi.gui.wait_until(lambda: lexi.started)
    assert "http://127.0.0.1:" in lexi.started[0][1]


def test_dragged_out_of_the_way_she_stays_there(lexi):
    f = lexi.f
    x, y = _spot(f)
    _click(f, -300, 200)
    assert lexi.started == [] and _spot(f) == (x - 300, y + 200) and f._read_place() == ((x - 302.0, y + 198.0), 1)
    f._tick()
    assert _spot(f) == (x - 300, y + 200)
    _click(f, -5000, -5000)
    assert _spot(f) == (6, 6)                                                     # never off the window
    f.open()
    lexi.gui.wait_until(lambda: lexi.started)
    assert "&x=4&y=4" in lexi.started[0][1]                                      # the real one appears in the same place


def test_show_me_lights_the_button_and_tells_her_where_it_is(lexi):
    """The whole way: what her popup sends, through the queue, to the tab and the orange frame, and back."""
    nb = lexi.gui.app.notebook
    lexi.f.open()
    _live(lexi)
    _go(lexi, nb.tabs()[0])
    gui_bridge.report_tab("home")
    asked = gui_bridge.enqueue_show("owner", "small business", "🎫 Service Desk")
    assert asked["ok"]
    page = lexi.gui.root.nametowidget(next(t for t in nb.tabs() if "Small Business" in nb.tab(t, "text")))

    def all_(w):
        yield w
        for c in w.winfo_children():
            yield from all_(c)
    before = {str(w) for w in all_(page)}
    for c in gui_bridge.claim():
        got = gui_bridge.apply_show(lexi.gui.app, c)
    assert got["tab_selected"]
    lexi.gui.wait_until(lambda: got["found"] is True)                 # her cursor goes to the tab first (2026-12-26)
    assert "Small Business" in nb.tab(nb.select(), "text")
    lexi.gui.wait_until(lambda: len([w for w in all_(page) if str(w) not in before]) == 4)
    spot = gui_bridge.shown_spot(asked["at"])
    root = lexi.gui.root
    assert spot and 0 <= spot[0] < root.winfo_width() and 0 <= spot[1] < root.winfo_height() and spot[2] > 10 and spot[3] > 10


def test_trouble_never_stops_the_window():
    class Broken:
        root = notebook = None
    assert gui_lexi.attach(Broken()) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_this_pc_has_a_browser_for_her():
    p = REAL_BROWSER()
    assert p == "" or os.path.isfile(p)


def test_picture_when_asked(lexi):
    """LEXI_SHOT=folder: what every tab looks like with her still picture in it."""
    folder = os.environ.get("LEXI_SHOT")
    if not folder:
        pytest.skip("only when a picture is wanted")
    from PIL import ImageGrab
    root, nb = lexi.gui.root, lexi.gui.app.notebook
    lexi.f.windows = gui_lexi.Windows()
    lexi.f.drawn = None
    root.geometry("1500x1000")
    root.attributes("-topmost", True)
    lexi.gui.pump(20)
    lexi.f.windows.u.SetWindowPos(lexi.f.windows.top(root), None, 40, 40, 0, 0, 0x1 | 0x4)
    lexi.gui.pump(40)
    for i, t in enumerate(nb.tabs()):
        _go(lexi, t)
        lexi.f._tick()
        lexi.gui.pump(40)
        whole = ImageGrab.grab()
        k = whole.size[0] / root.winfo_screenwidth()
        im = whole.crop([int(v * k) for v in (root.winfo_rootx(), root.winfo_rooty(), root.winfo_rootx() + root.winfo_width(), root.winfo_rooty() + root.winfo_height())]).convert("RGB")
        im.thumbnail((900, 700))
        im.save(os.path.join(folder, f"{lexi.mode}_{i}.jpg"), quality=65)
    root.attributes("-topmost", False)


def test_home_ends_with_ai_can_make_mistakes(lexi):
    """The owner, 2026-12-27: on the homepage, at the very bottom. Personal Home and the server's first tab."""
    def all_(w):
        yield w
        for c in w.winfo_children():
            yield from all_(c)
    tab = lexi.gui.root.nametowidget(lexi.gui.app.notebook.tabs()[0])
    line = [w for w in all_(tab) if w.winfo_class() == "TLabel" and str(w.cget("text")).startswith("AI can make mistakes")]
    assert len(line) == 1 and line[0].master.pack_slaves()[-1] == line[0]
