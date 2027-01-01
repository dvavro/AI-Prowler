"""\"Show me" in the real AI-Prowler window (lexi/gui_tour.py, 2026-12-26): Lexi's cursor walks every guide of howto_apps.WINDOW, personal and
server, finds every button, and presses nothing but the tabs."""
import json
import os
import time

import pytest

from lexi import gui_bridge, gui_tour, howto, howto_apps


@pytest.fixture(params=["personal", "server"])
def window(request, sandbox_state, tmp_path, monkeypatch):
    for k in ("LEXI_SETUP_FLOW_PATH", "LEXI_GUI_QUEUE_PATH", "LEXI_SETTINGS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    if request.param == "server":
        sandbox_state.set_config(edition="business", mode="server")
    return request.getfixturevalue("gui"), request.param


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(gui_tour, "SPEED", 0.02)
    yield
    if gui_tour._now is not None:
        gui_tour._now.end("test over")


def _walk(gui, gid):
    """(the steps she said, how it ended, was she stuck?)"""
    t = gui_tour.start(gui.app, gid)
    assert t is not None
    said = []
    end = time.time() + 40
    while time.time() < end:
        gui.root.update()
        time.sleep(0.004)
        words = t.over or t.words.cget("text")
        if t.over:
            break
        if words and (not said or said[-1] != words):
            said.append(words)
        if t.stop_b.cget("text") == "Close":
            t.end("stuck")
            return said, "stuck"
        if t.at == len(t.steps) - 1 and words == t.steps[-1]["say"]:
            t.next_b.invoke()
    return said, t.over


@pytest.fixture
def pressed(window, monkeypatch):
    """Every button of the window that is pressed is written down."""
    import tkinter as tk
    from tkinter import ttk
    gui, mode = window
    log, mine = [], (tk.Button.invoke, ttk.Button.invoke)

    def note(real):
        def invoke(self):
            if gui_tour._now is None or not str(self).startswith(str(gui_tour._now.bar)):
                log.append(str(self.cget("text")))
                return None
            return real(self)
        return invoke
    monkeypatch.setattr(tk.Button, "invoke", note(mine[0]))
    monkeypatch.setattr(ttk.Button, "invoke", note(mine[1]))
    return gui, mode, log


def test_every_guide_of_the_window(pressed):
    gui, mode, log = pressed
    wrong = []
    for gid, g in howto_apps.WINDOW.items():
        if g["server"] is not None and g["server"] != (mode == "server"):
            continue
        said, how = _walk(gui, gid)
        missing = [s["say"] for s in g["steps"] if s["say"] not in said]
        if how != "done" or missing:
            wrong.append((gid, how, missing, said[-1:]))
        state = json.loads(gui_bridge.tour_path().read_text(encoding="utf-8"))
        if state["over"] != "done" or state["id"] != gid:
            wrong.append((gid, state))
    assert wrong == [] and log == []


def test_pause_back_stop_and_the_persons_own_hand(window, monkeypatch):
    gui, _ = window
    monkeypatch.setattr(gui_tour, "SPEED", 0.15)
    t = gui_tour.start(gui.app, "win_index")
    gui.wait_until(lambda: t.at == 1 and t.words.cget("text") == t.steps[1]["say"])
    t.pause_b.invoke()
    assert t.paused and t.pause_b.cget("text") == "Go on"
    gui.pump(60)
    assert t.at == 1
    t.back_b.invoke()
    assert t.at == 0 and not t.paused
    gui.wait_until(lambda: t.at == 1)
    gui.app.notebook.event_generate("<ButtonPress-1>", x=600, y=400)
    gui.pump(3)
    assert t.paused
    t.stop_b.invoke()
    assert t.over == "stopped" and gui_tour._now is None and not t.bar.winfo_exists() and not t.cursor.winfo_exists()


def test_it_comes_through_the_queue(window):
    gui, _ = window
    gui_bridge.report_tab("home")
    at = gui_bridge.enqueue_tour("owner", "win_email", voice=True)
    assert at["ok"]
    assert gui_bridge.run_commands(gui.app) == 1
    assert gui_tour._now.voice and gui_tour._now.g["id"] == "win_email"
    gui.wait_until(lambda: (gui_bridge.tour_state(at["at"]) or {}).get("say", "").startswith("On the Settings tab"))


def test_she_goes_to_every_tab_from_any_app(window):
    """"Go to the ... tab in the AI-Prowler window", asked in an app: every tab of the real window, with her cursor, and the window in front."""
    from lexi import app_pages, gui_help
    gui, mode = window
    nb = gui.app.notebook
    gui_bridge.report_tab("home")
    real = [app_pages.tab_key(nb.tab(t, "text")) for t in nb.tabs() if nb.tab(t, "state") != "hidden"]
    known = [k for k in app_pages.DESKTOP if k not in (("home",) if mode == "server" else ("server", "admin"))]
    assert sorted(real) == sorted(known)                             # every tab there is has its name, and the other way round
    for key in [*known, known[0]]:
        assert gui_bridge.enqueue_show("owner", key, front=True)["ok"] and gui_bridge.run_commands(gui.app) == 1
        assert gui_tour._now.quiet and not gui_tour._now.bar.winfo_ismapped()
        gui.wait_until(lambda: gui_tour._now is None)
        assert gui_help.current_tab(nb) == key


def test_the_window_comes_to_the_front_with_her_popup_as_it_was(window, monkeypatch):
    gui, _ = window
    r, asked = gui.root, []

    class Lexi:
        def popup(self, want):
            asked.append(want)
    monkeypatch.setattr(gui.app, "_lexi_floating", Lexi(), raising=False)
    gui_bridge.report_tab("home")
    r.iconify()
    gui.pump(5)
    for popup in (True, False, None):
        gui_bridge.enqueue_show("owner", "", front=True, popup=popup)
        assert gui_bridge.run_commands(gui.app) == 1
    assert r.state() != "iconic" and asked == [True, False]
    gui.wait_until(lambda: not r.attributes("-topmost"))              # only for a moment, never kept over everything
    gui_bridge.enqueue_show("owner", "settings")                      # asked beside the window itself: it stays where it is
    monkeypatch.setattr(gui_bridge, "to_front", lambda *a: pytest.fail("not asked for"))
    gui_bridge.run_commands(gui.app)


def test_the_tab_is_lit(window, monkeypatch):
    gui, _ = window
    monkeypatch.setattr(gui_tour, "SPEED", 0.3)
    t = gui_tour.walk(gui.app, {"id": "tab", "title": "x", "app": "desktop_gui", "steps": [{"tab": "settings", "at": "", "say": ""}]}, quiet=True)
    frames = lambda: [w for w in gui.root.winfo_children() if w.winfo_class() == "Frame" and str(w.cget("bg")) == gui_tour.ORANGE]      # noqa: E731
    gui.wait_until(lambda: len(frames()) == 4)
    gui.wait_until(lambda: t.over == "done")
    assert frames() == []


def test_a_guide_of_an_app_is_not_for_the_window(window):
    assert gui_tour.start(window[0].app, "add_customer") is None and howto.GUIDES["add_customer"]["app"] == "jobs"


def test_how_it_looks(window, monkeypatch):
    """A picture of AI-Prowler's own window only (LEXI_SHOT); her cursor is a little window of its own and isn't on it."""
    if not os.environ.get("LEXI_SHOT"):
        pytest.skip("pictures only")
    from PIL import ImageGrab
    gui, mode = window
    monkeypatch.setattr(gui_tour, "SPEED", 0.3)
    r = gui.root
    r.deiconify()
    from ctypes import windll
    h = windll.user32.GetAncestor(r.winfo_id(), 2)
    for gid in ("win_index", "win_key", "win_learn"):
        t = gui_tour.start(gui.app, gid)
        for n in range(len(t.steps)):
            gui.wait_until(lambda: t.at >= n and t.words.cget("text") == t.steps[t.at]["say"])
            gui.wait_until(lambda: t.unlight.__name__ == "off")                        # her cursor got there and it is lit
            gui.pump(30)
            ImageGrab.grab(window=h).convert("RGB").save(                        # that window's own picture, never the screen behind it
                os.path.join(os.environ["LEXI_SHOT"], f"win_{mode}_{gid}_{n + 1}.jpg"), quality=70)
        t.end("stopped")


def test_change_my_choices_open_or_closed(window):
    """One button with two names (2026-12-30): she finds it either way, also when the list is drawn again meanwhile."""
    from lexi import gui_help, howto_apps
    gui, mode = window
    gid = "win_apps_server" if mode == "server" else "win_apps"
    said, how = _walk(gui, gid)
    assert how == "done" and any("Change my choices" in x for x in said)
    names, page = set(), gui.root.nametowidget(gui.app.notebook.select())

    def buttons(w):
        for c in w.winfo_children():
            if str(c.winfo_class()) in ("Button", "TButton") and "Set up AI-Prowler" in str(c.cget("text")):
                return c
            got = buttons(c)
            if got is not None:
                return got
    for _ in range(2):
        gui.pump(5)
        names.add(gui_help.find(page, howto_apps.CHOICES).cget("text").split("  ")[0])
        t = gui_tour.start(gui.app, gid)
        gui.wait_until(lambda: t.at == 1 and t.words.cget("text") == t.steps[1]["say"])
        buttons(page).invoke()                                   # opened or closed while she points at it
        gui.pump(5)
        if t.at == 1:                                            # on a slow PC she went on by herself meanwhile: Next would be Done
            t.next_b.invoke()
        gui.wait_until(lambda: t.words.cget("text") == t.steps[2]["say"])
        t.end("done")
    assert "➕ Add a service" in names
