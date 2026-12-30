"""The Server tab has 🧭 Set up AI-Prowler and ➕ Add a service, limited to what a server has (David, 2026-12-23)."""
import json
import os
from pathlib import Path

import pytest

import setup_wizard as sw
import tool_config_store as tcs

SHOTS = os.environ.get("SERVER_SETUP_SHOTS", "")


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


def texts(w):
    out = []
    for c in walk(w):
        try:
            out.append(str(c.cget("text")))
        except Exception:
            pass
    return " | ".join(out)


@pytest.fixture
def server(gui, sandbox_state, tmp_path, monkeypatch):
    """The real window as a business server, in the sandbox."""
    import tkinter.messagebox as mb
    import urllib.request

    import rag_gui

    def offline(*a, **k):
        raise OSError("no network in GUI tests")
    monkeypatch.setattr(urllib.request, "urlopen", offline)
    for n in ("askyesno",):
        monkeypatch.setattr(mb, n, lambda *a, **k: True)
    monkeypatch.setattr(mb, "showinfo", lambda *a, **k: None)
    cfg = tmp_path / "srv"
    cfg.mkdir()
    values = {"edition": "business", "mode": "server", "tunnel_domain": "ap-test.ai-prowler.com"}
    sandbox_state.set_config(**values)
    (cfg / "config.json").write_text(json.dumps(values), encoding="utf-8")
    (cfg / "users.json").write_text(json.dumps({"users": {
        "t1": {"name": "Olive Owner", "role": "owner"}, "t2": {"name": "Cal Crew", "role": "field_crew"}}}), encoding="utf-8")
    monkeypatch.setattr(sw, "CONFIG_PATH", cfg / "config.json")
    monkeypatch.setattr(sw, "PROGRESS_PATH", cfg / "p.json")
    monkeypatch.setattr(sw.Progress.load.__func__, "__defaults__", (cfg / "p.json",))
    monkeypatch.setattr(sw, "AI_SEEN_PATH", cfg / "ai_connected.json")
    monkeypatch.setattr(sw, "_tracked_paths", lambda: ["C:\\Docs"])          # an install in use: no first-run pop-up
    monkeypatch.setattr(sw, "watchdog_running", lambda: True)
    monkeypatch.setattr(sw, "link_reachable", lambda d, timeout=15: True)
    monkeypatch.setattr(tcs, "_state_dir", lambda: cfg)
    monkeypatch.setattr(sw, "EMAIL_CONFIG_PATH", cfg / "email_config.json")
    for n, v in (("detect_links", False), ("detect_estimator", False), ("customer_count", 0)):
        monkeypatch.setattr(sw, n, lambda v=v: v)
    for _ in range(20):                                  # Tk: "can't delete Tcl command" part-way through a big window
        for child in list(gui.root.winfo_children()):
            try:
                child.destroy()
            except Exception:
                pass
    gui.app = rag_gui.RAGGui(gui.root)
    gui.pump()
    panel = gui.app._setup_center
    assert panel is not None, "no Setup Center on the Server tab"
    panel.restarted = []
    panel.offer_tool_restart = lambda: panel.restarted.append(True)
    yield gui, panel
    for w in [w for w in walk(panel.frame) if w.winfo_class() == "Toplevel"]:
        w.destroy()


def shot(widget, name):
    """A picture of our own window only (PrintWindow), never of the screen."""
    if not SHOTS:
        return
    import win32gui
    import win32ui
    from PIL import Image
    top = widget.winfo_toplevel()
    root = top.nametowidget(".")
    root.deiconify()
    if top is root:
        top.geometry("1250x1000+20+20")
    for _ in range(8):
        top.update()
        top.after(40)
    hwnd = win32gui.GetAncestor(top.winfo_id(), 2)
    x0, y0, x1, y1 = win32gui.GetWindowRect(hwnd)
    dc = win32gui.GetWindowDC(hwnd)
    src = win32ui.CreateDCFromHandle(dc)
    mem, bmp = src.CreateCompatibleDC(), win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(src, x1 - x0, y1 - y0)
    mem.SelectObject(bmp)
    import ctypes
    ctypes.windll.user32.PrintWindow(hwnd, mem.GetSafeHdc(), 2)
    Image.frombuffer("RGB", (x1 - x0, y1 - y0), bmp.GetBitmapBits(True), "raw", "BGRX", 0, 1).save(Path(SHOTS) / f"{name}.png")
    win32gui.DeleteObject(bmp.GetHandle())
    mem.DeleteDC()
    src.DeleteDC()
    win32gui.ReleaseDC(hwnd, dc)


def picker(panel):
    panel.open_picker()
    win = [w for w in walk(panel.frame) if w.winfo_class() == "Toplevel"][-1]
    boxes = {w.cget("text"): w for w in walk(win) if w.winfo_class() == "TCheckbutton"}
    buttons = {w.cget("text"): w for w in walk(win) if w.winfo_class() == "TButton"}
    return win, boxes, buttons


def box(boxes, word):
    return next(b for t, b in boxes.items() if word in t)


def test_the_panel_is_on_the_server_tab_with_the_server_steps(server):
    gui, panel = server
    nb = gui.app.notebook
    first = nb.nametowidget(nb.tabs()[0])
    assert "Server" in nb.tab(0, "text") and str(panel.frame).startswith(str(first))
    panel.progress.set_collapsed(False)
    panel.render()
    gui.pump()
    shot(panel.frame, "server_tab")
    width = panel.frame.winfo_width()
    adds = [w for w in walk(panel.frame) if w.winfo_class() == "TButton" and w.cget("text") in [s[1] for s in sw.SERVER_SERVICES]]
    in_plan = [s[1] for s in sw.SERVER_SERVICES if s[0] in panel.progress.services]
    assert "files" in panel.progress.services and not {w.cget("text") for w in adds} & set(in_plan)
    assert len(adds) == len(sw.SERVER_SERVICES) - len(in_plan), "a choice that's already in the plan is offered again, or one is missing"
    assert all(w.winfo_rootx() + w.winfo_width() <= panel.frame.winfo_rootx() + width for w in adds), width
    seen = texts(panel.frame)
    for want in ("Set up AI-Prowler", "Server link", "Add your team", "Connect your team's AI", "HR apps"):
        assert want in seen, want
    for never in ("Remote Access", "Remote app", "About AI-Prowler Server", "from my phone"):
        assert never not in seen, never
    assert "Server Status" in texts(first), "the status is still on the tab"


def test_the_picker_offers_only_server_services(server):
    gui, panel = server
    personal = tcs.saved_group_choice("personal", "service_desk")
    win, boxes, buttons = picker(panel)
    gui.pump()
    shot(win, "server_picker")
    assert len(boxes) == len(sw.SERVER_SERVICES) and not [t for t in boxes if "phone" in t or sw.NEEDS_REMOTE_MARK in t]
    assert "should this server do" in texts(win)
    box(boxes, "HR apps").invoke()
    box(boxes, "tickets").invoke()
    buttons["Save"].invoke()
    gui.pump()
    assert tcs.hr_apps_enabled() and tcs.group_enabled("server", "service_desk")
    assert tcs.saved_group_choice("personal", "service_desk") is not True and not personal, "the personal switch was touched"
    assert {"hr", "desk"} <= set(panel.progress.services) and panel.restarted
    win, boxes, buttons = picker(panel)
    assert box(boxes, "HR apps").instate(["selected"])
    box(boxes, "HR apps").invoke()
    buttons["Save"].invoke()
    gui.pump()
    assert not tcs.hr_apps_enabled() and "hr" not in panel.progress.services


def test_add_a_service_button(server):
    gui, panel = server
    panel._add("hr")
    gui.pump()
    assert tcs.hr_apps_enabled() and "hr" in panel.progress.services and panel.restarted


def test_every_step_finds_its_place_on_its_tab(server):
    gui, panel = server
    nb, missing = gui.app.notebook, []
    gui.root.deiconify()
    try:
        for m in sw.SERVER_MODULES:
            tab = next((t for t in nb.tabs() if nb.tab(t, "text").strip() == m.tab), None)
            if not tab:
                missing.append(f"no {m.tab} tab for {m.id}")
                continue
            nb.select(tab)
            gui.pump()
            if sw.find_section(nb.nametowidget(tab), m.id) is None:
                missing.append(f"{m.id}: its place isn't on {m.tab}")
    finally:
        gui.root.withdraw()
    assert not missing, missing


def test_the_step_windows_open_in_the_servers_words(server):
    gui, panel = server
    for mid, say in (("connect_ai", "Each person does this once"), ("server_link", "ap-test.ai-prowler.com"),
                     ("users", "2 active people: 1 field crew, 1 owner"), ("hr", "HR apps are OFF"),
                     ("email", "company's address"), ("desk", "for this server AI-Prowler"),
                     ("routes", "each person's home address"), ("jobs", "your AI-Prowler name and token"),
                     ("learnings", "your team's AI"), ("payments", "Stripe"), ("links", "Agent API Key"),
                     ("auto_index", "Nightly catch-up"), ("crm", "for this server AI-Prowler")):
        panel.start(sw.SERVER_BY_ID[mid])
        gui.pump()
        win = [w for w in walk(panel.frame) if w.winfo_class() == "Toplevel"][-1]
        shot(win, f"step_{mid}")
        seen = texts(win)
        assert say in seen, (mid, seen)
        for never in ("$10", "Copy Bearer Token", "your Bearer Token.", "Remote Access first"):
            assert never not in seen, (mid, never)
        win.destroy()


def test_a_server_already_in_use_is_all_set(server, monkeypatch):
    """David's server: email, jobs and an AI long in use, and nobody ever answered the picker."""
    gui, panel = server
    (sw.EMAIL_CONFIG_PATH).write_text('{"smtp_host": "smtp.example.com"}')
    monkeypatch.setattr(sw, "customer_count", lambda: 12)
    monkeypatch.setattr(sw, "read_settings", lambda keys: {k: "Acme" for k in keys})
    # the step holds the function itself (a frozen record), so change what it looks at
    import self_learning
    monkeypatch.setattr(self_learning, "get_learning_stats", lambda *a, **k: {"active": 3})
    panel.progress.set_collapsed(False)
    panel.render()
    gui.pump()
    shot(panel.frame, "server_in_use")
    adds = {w.cget("text") for w in walk(panel.frame) if w.winfo_class() == "TButton"}
    label = {s[0]: s[1] for s in sw.SERVER_SERVICES}
    assert label["email"] not in adds and label["business"] not in adds
    unfinished = {m.id for m in panel.progress.plan() if not m.info_only and panel.progress.state(m) != sw.DONE}
    assert unfinished <= {"payments", "routes"}, unfinished
    how = [w for w in walk(panel.frame) if w.winfo_class() == "TButton" and w.cget("text") == "Show how"]
    how[0].invoke()
    gui.pump()
    win = [w for w in walk(panel.frame) if w.winfo_class() == "Toplevel"][-1]
    assert "/mcp" in "".join(w.get() for w in walk(win) if w.winfo_class() == "TEntry")
    assert "connect_ai" not in panel.progress.states, "opening the help started a step"


def test_a_personal_home_page_keeps_its_own_list(gui):
    assert not sw.on_server()
    seen = texts(gui.app._setup_center.frame)
    assert "Add your team" not in seen and "HR apps" not in seen


def test_a_page_shorter_than_the_window_has_no_white_end(server):
    """David 2026-12-23: with setup folded up, the bottom of the Server tab was white."""
    from tkinter import ttk
    gui, panel = server
    style = ttk.Style()
    was = style.theme_use()
    panel.progress.set_collapsed(True)
    panel.render()
    try:
        for theme in ("clam", was):                       # the server PC's look has its own grey
            style.theme_use(theme)
            gui.pump()
            page = [w for w in walk(gui.app.notebook) if w.winfo_class() == "Canvas" and w.winfo_children()
                    and str(panel.frame).startswith(str(w))]
            assert len(page) == 1
            want = style.lookup("TFrame", "background")
            assert gui.root.winfo_rgb(page[0].cget("background")) == gui.root.winfo_rgb(want), theme
            if theme == "clam":
                shot(panel.frame, "server_folded")
    finally:
        style.theme_use(was)
