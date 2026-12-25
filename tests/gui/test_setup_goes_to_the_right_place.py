"""David 4 Nov: every Setup step goes to the right tab and the right place on it, on the real pages."""
from tkinter import ttk

import pytest

import setup_wizard as sw

STEPS = [m for m in sw.MODULES if not m.info_only]


def _arrive(p, gui, m):
    """Open the step's tab and wait until the page has stopped moving (a busy PC takes longer)."""
    p.open_tab(m)
    gui.wait_until(lambda: not p.scrolling)


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


def _view(w):
    """(where the widget sits on its page, top of the view, bottom of the view), as fractions. None if it doesn't scroll."""
    inner, cv = w, w
    while cv is not None and cv.winfo_class() != "Canvas":
        inner, cv = cv, cv.master
    if cv is None:
        return None
    return (w.winfo_rooty() - inner.winfo_rooty()) / inner.winfo_height(), *cv.yview()


@pytest.fixture
def panel(gui, tmp_path, monkeypatch):
    monkeypatch.setattr(sw, "SYNC_SWITCHES", False)
    nb = gui.app.notebook

    class App:
        notebook = nb
    prog = sw.Progress(path=tmp_path / "p.json", picked=True)
    prog.choose(["files"])
    return sw.SetupCenterPanel(ttk.Frame(gui.root), App(), progress=prog), nb, gui


def test_the_page_has_the_whole_window(panel):
    """Nothing of the tests before is left in the window to squeeze it."""
    p, nb, gui = panel
    gui.pump(10)
    assert gui.root.nametowidget(nb.select()).winfo_height() > 500
    assert len([c for c in gui.root.winfo_children() if c.winfo_class() == "TNotebook"]) == 1


def test_every_step_has_a_place_and_a_guided_window():
    server = {m.id for m in sw.SERVER_MODULES if not m.info_only}   # 2026-12-23: a server has steps of its own
    assert {m.id for m in STEPS} | server | {"agent_key"} == set(sw.SECTIONS)
    assert server <= set(sw.GUIDED) | set(sw.SERVER_GUIDED)
    assert {m.id for m in STEPS} == set(sw.GUIDED)


@pytest.mark.parametrize("mid", [m.id for m in STEPS])
def test_step_opens_its_tab_with_its_section_in_view(panel, mid):
    p, nb, gui = panel
    m = sw.BY_ID[mid]
    for other in nb.tabs():                             # start from somewhere else, scrolled to the end
        if nb.tab(other, "text").strip() != m.tab:
            nb.select(other)
            break
    gui.pump(20)
    trace = []
    p.open_tab(m)
    trace.append(nb.tab(nb.select(), "text").strip())
    gui.wait_until(lambda: not p.scrolling)
    trace.append(nb.tab(nb.select(), "text").strip())
    assert nb.tab(nb.select(), "text").strip() == m.tab, (trace, [nb.tab(t, "text") for t in nb.tabs()])
    page = gui.root.nametowidget(nb.select())
    w = sw.find_section(page, mid)
    assert w is not None, f"{mid}: nothing on {m.tab} starts with {sw.SECTIONS[mid]}"
    view = _view(w)
    if view is not None:                                # the tests' window is hidden, so read the scroll, not the screen
        where, top, bottom = view
        inner = w
        while inner.master.winfo_class() != "Canvas":
            inner = inner.master
        below_the_top = (where - top) * inner.winfo_height()   # pixels; the hidden test window's view can be tiny
        assert 0 <= below_the_top <= 14 or bottom >= 0.999, (mid, below_the_top, top, bottom)


@pytest.mark.parametrize("mid", ["email", "remote", "remote_pwa", "payments", "desk"])
def test_scrolling_really_moves_a_long_page(panel, mid):
    p, nb, gui = panel
    _arrive(p, gui, sw.BY_ID[mid])
    where, top, _bottom = _view(sw.find_section(gui.root.nametowidget(nb.select()), mid))
    assert top > 0 and top <= where, (mid, where, top)


def test_going_back_up_the_same_page(panel):
    p, nb, gui = panel
    _arrive(p, gui, sw.BY_ID["remote_pwa"])
    far = _view(sw.find_section(gui.root.nametowidget(nb.select()), "remote_pwa"))[1]
    _arrive(p, gui, sw.BY_ID["email"])
    w = sw.find_section(gui.root.nametowidget(nb.select()), "email")
    where, top, bottom = _view(w)
    inner = w
    while inner.master.winfo_class() != "Canvas":
        inner = inner.master
    below_the_top = (where - top) * inner.winfo_height()   # pixels: the hidden test window's view is only a few pixels tall
    assert top < far and (0 <= below_the_top <= 14 or bottom >= 0.999), (top, far, below_the_top, bottom)


def test_change_my_key_goes_to_the_top_of_small_business(panel):
    p, nb, gui = panel
    nb.select(nb.tabs()[0])
    gui.pump(20)
    _arrive(p, gui, sw.AGENT_KEY_TARGET)
    assert nb.tab(nb.select(), "text").strip() == "🏢 Small Business"
    assert sw.find_section(gui.root.nametowidget(nb.select()), "agent_key") is not None
    assert _view(sw.find_section(gui.root.nametowidget(nb.select()), "agent_key"))[1] == 0


def _long_page(root):
    """(page, canvas, inner, the email section's heading) on a page of its own."""
    import tkinter as tk
    page = tk.Toplevel(root)
    page.attributes("-alpha", 0.0)
    page.geometry("300x200+6000+6000")
    cv = tk.Canvas(page, width=200, height=100)
    cv.pack()
    inner = tk.Frame(cv)
    cv.create_window(0, 0, window=inner, anchor="nw")
    inner.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
    above = tk.Frame(inner, height=300, width=50)
    above.pack()
    head = tk.Label(inner, text=sw.SECTIONS["email"][0])
    head.pack()
    tk.Frame(inner, height=2000, width=50).pack()
    return page, cv, inner, above, head


def test_a_page_laid_out_late_still_ends_at_its_section(gui, monkeypatch):
    """2026-12-24: on a busy PC the page was still being laid out when it was scrolled, once, and it was left in the wrong place."""
    page, cv, inner, above, head = _long_page(gui.root)
    monkeypatch.setattr(sw, "find_section", lambda p, i: head)
    done = []
    page.after(30, lambda: above.configure(height=900))                       # the part above it grows after the first scroll
    sw.scroll_when_drawn(page, "email", lambda: done.append(1))
    gui.wait_until(lambda: done)
    top = cv.yview()[0] * inner.winfo_height()
    assert head.winfo_y() >= 900 and 0 <= head.winfo_y() - top <= 14, (head.winfo_y(), top)
    page.destroy()


def test_it_lets_go_when_the_person_scrolls(gui, monkeypatch):
    page, cv, inner, above, head = _long_page(gui.root)
    monkeypatch.setattr(sw, "find_section", lambda p, i: head)
    done = []
    gui.pump(10)                                                             # drawn first
    sw.scroll_when_drawn(page, "email", lambda: done.append(1))
    cv.yview_moveto(0.8)
    gui.wait_until(lambda: done)
    assert cv.yview()[0] > 0.7
    page.destroy()
    sw.scroll_when_drawn(page, "email", lambda: done.append(2))              # a page that's gone is not an error
    assert done == [1, 2]


def test_the_real_key_rows_have_lights(panel):
    p, nb, gui = panel
    keys = gui.app._agent_key_panel
    for prov in ("anthropic", "grok"):
        assert keys[prov]["light"].winfo_exists() and keys[prov]["light"].cget("text") == "●"


def test_a_missing_section_is_not_an_error(panel):
    p, nb, gui = panel
    nb.select(nb.tabs()[0])
    gui.pump(20)
    assert sw.scroll_to_section(gui.root.nametowidget(nb.tabs()[0]), "payments") is False


@pytest.mark.parametrize("mid", [m.id for m in STEPS if m.id != "connect_ai"])
def test_check_again_opens_that_steps_own_window(panel, mid, monkeypatch):
    p, nb, gui = panel
    opened = []
    monkeypatch.setitem(sw.GUIDED, mid, lambda pnl: opened.append(mid))
    p.start(sw.BY_ID[mid])
    assert opened == [mid]
