"""\"What do I do next?\" for every tab of the real AI-Prowler window, personal and server (2026-12-25, David: "including AI Prowler GUI"). The
button itself is in Lexi's popup, as in the apps; here: every tab has its words, and every "Show me" finds and frames its button."""
import pytest

from lexi import app_pages, gui_bridge, gui_help


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


@pytest.fixture(params=["personal", "server"])
def window(request, sandbox_state, tmp_path, monkeypatch):
    for k in ("LEXI_SETUP_FLOW_PATH", "LEXI_GUI_QUEUE_PATH", "LEXI_SETTINGS_PATH"):
        monkeypatch.setenv(k, str(tmp_path / k.lower()))
    if request.param == "server":
        sandbox_state.set_config(edition="business", mode="server")
    return request.getfixturevalue("gui"), request.param


def _go(gui, tab_id):
    gui.app.notebook.select(tab_id)
    gui.pump(15)


def test_every_tab_has_its_own_help_and_every_button_is_found(window):
    gui, mode = window
    nb = gui.app.notebook
    seen, wrong = set(), []
    for t in nb.tabs():
        _go(gui, t)
        key = app_pages.tab_key(nb.tab(t, "text"))
        assert gui_help.current_tab(nb) == key
        seen.add(key)
        p = app_pages.page("desktop_gui", key)
        if p is None:
            wrong.append((key, "no guide"))
            continue
        page = gui.root.nametowidget(t)
        wrong += [(key, s["show"]) for s in p["steps"] if s["show"] and gui_help.find(page, s["show"]) is None]
    assert wrong == []
    assert seen == set(app_pages.DESKTOP) - ({"server", "admin"} if mode == "personal" else {"home"})


def test_the_button_is_only_in_her_popup(window):
    """2026-12-25, David: "remove the What do I do next button in the AI-Prowler GUI lower left"."""
    gui, _ = window
    for w in _walk(gui.root):
        try:
            words = str(w.cget("text"))
        except Exception:
            continue
        assert "What do I do next" not in words, str(w)
    assert gui.app.notebook.master.pack_slaves()[-1] is not None and not hasattr(gui_help, "TabHelp")


def test_take_me_there_goes_to_the_steps_tab(window):
    gui, _ = window
    nb = gui.app.notebook
    _go(gui, nb.tabs()[0])
    got = gui_bridge.apply_show(gui.app, {"tab": "settings", "show": "@email"})
    assert got["tab_selected"]
    gui.wait_until(lambda: got["found"] is True)                     # her cursor goes to the tab first (2026-12-26)
    assert "Settings" in nb.tab(nb.select(), "text")


def test_words_that_are_not_there(window):
    gui, _ = window
    page = gui.root.nametowidget(gui.app.notebook.tabs()[0])
    assert gui_help.find(page, "no such words here") is None and gui_help.find(page, "") is None


def test_trouble_never_stops_the_window():
    class App:
        class root:
            after = staticmethod(lambda *a: None)
    assert gui_bridge.start_polling(App()) is True
