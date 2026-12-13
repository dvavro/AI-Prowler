"""
tests/gui/test_tool_config_group_popups.py
==========================================
Settings tab -> MCP Tool Configuration, compact layout (2026-09-24).

Each catalog category collapses to ONE row on the Settings page:
    [group checkbox or 🔒 label]  "N of M enabled"  [Configure… / Details…]
and all per-tool content (descriptions, locked reasons, individual
checkboxes, Enable all / Disable all) lives in a popup Toplevel.

Run with:
    run_tests.bat tests\\gui\\test_tool_config_group_popups.py -v
"""
from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk

import pytest

import mcp_tool_catalog as tc

PANEL_TITLE = "🧩 MCP Tool Configuration"


@pytest.fixture
def state_dir(monkeypatch, tmp_path):
    """Must be requested BEFORE `gui` so the panel reads/writes here.

    2026-10-12: Job Tracker and SMS start OFF on a new install (Service Desk
    too, since 2026-10-27); these tests exercise the panel on an install that
    uses them, so all three are recorded on
    (the default-off behaviour is tested in tests/unit/test_default_off_groups.py)."""
    import json
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    (tmp_path / "tool_config.json").write_text(json.dumps({
        "schema_version": 1,
        "optional_groups": {m: {"job_tracker": True, "sms_whatsapp": True,
                                "service_desk": True, "crm": True}      # + the CRM (2026-12-10)
                            for m in ("personal", "server")}}), encoding="utf-8")
    return tmp_path


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


def _fold_button(gui):
    """The panel's ▸/▾ header button (2026-10-01: the panel is collapsible, like
    the Home page's Set up AI-Prowler panel — the title moved onto this button)."""
    for w in _walk(gui.root):
        if isinstance(w, ttk.Button) and str(w.cget("text")).endswith(PANEL_TITLE):
            return w
    pytest.fail("MCP Tool Configuration panel not found")


def _panel(gui):
    """The panel's outer frame, unfolded so its rows are on screen."""
    btn = _fold_button(gui)
    if str(btn.cget("text")).startswith("▸"):     # folded (the default) — open it
        btn.invoke()
        gui.pump()
    w = btn
    while w is not None and not isinstance(w, ttk.Labelframe):
        w = w.master
    if w is None:
        pytest.fail("MCP Tool Configuration panel frame not found")
    return w


def _mode(panel):
    for w in _walk(panel):
        if isinstance(w, ttk.Label):
            t = str(w.cget("text"))
            if "applies to this install's server mode" in t:
                return "server"
    return "personal"


def _categories(mode):
    out = []
    for c in tc.CATEGORY_ORDER:
        tools = [n for n in tc.tools_in_category(c.key) if mode in tc.modes_of(n)]
        if tools:
            out.append((c, tools))
    return out


def _toggleable(tools):
    return [n for n in tools if not tc.is_locked(n)
            and not tc.category_is_locked(tc.category_of(n))]


def _buttons(root, *texts):
    return [w for w in _walk(root) if isinstance(w, ttk.Button)
            and w.cget("text") in texts]


def _row_widgets(panel, cat_label):
    """(group checkbutton or None, count label, configure button) for a category row."""
    for w in _walk(panel):
        if w.winfo_manager() != "grid":
            continue
        txt = str(w.cget("text")) if "text" in w.keys() else ""
        if txt in (cat_label, f"🔒 {cat_label}"):
            row = int(w.grid_info()["row"])
            parent = w.master
            cells = {int(c.grid_info()["column"]): c for c in parent.grid_slaves(row=row)}
            cb = cells[0] if isinstance(cells[0], ttk.Checkbutton) else None
            return cb, cells[1], cells[2]
    pytest.fail(f"row for {cat_label!r} not found")


def _open_popup(gui, btn):
    before = {str(w) for w in gui.root.winfo_children()}
    btn.invoke()
    gui.pump()
    new = [w for w in gui.root.winfo_children()
           if isinstance(w, tk.Toplevel) and str(w) not in before]
    assert len(new) == 1, "Configure… should open exactly one popup"
    return new[0]


def _first_toggleable_category(mode):
    for c, tools in _categories(mode):
        if _toggleable(tools):
            return c, tools
    pytest.skip("catalog has no toggleable category in this mode")


# ─────────────────────────────────────────────────────────────────────────────

def test_one_row_per_category_and_no_per_tool_widgets_on_page(state_dir, gui):
    panel = _panel(gui)
    cats = _categories(_mode(panel))
    assert len(_buttons(panel, "Configure…", "Details…")) == len(cats)
    # No info buttons, and no per-tool checkboxes on the page itself —
    # only group checkboxes (one per toggleable category).
    assert not _buttons(panel, "ⓘ")
    cbs = [w for w in _walk(panel) if isinstance(w, ttk.Checkbutton)]
    assert len(cbs) == sum(1 for _c, t in cats if _toggleable(t))
    for w in _walk(panel):
        if isinstance(w, ttk.Label):
            assert str(w.cget("text")) not in {tc.TOOL_CATALOG[n].label
                                               for _c, t in cats for n in t}


def test_locked_category_popup_has_descriptions_and_no_checkboxes(state_dir, gui):
    panel = _panel(gui)
    locked = [(c, t) for c, t in _categories(_mode(panel)) if not _toggleable(t)]
    if not locked:
        pytest.skip("no locked category in this mode")
    cat, tools = locked[0]
    cb, count, btn = _row_widgets(panel, cat.label)
    assert cb is None and btn.cget("text") == "Details…"
    assert "always on" in str(count.cget("text"))
    pop = _open_popup(gui, btn)
    texts = " ".join(str(w.cget("text")) for w in _walk(pop) if isinstance(w, ttk.Label))
    assert cat.description in texts
    for n in tools:
        assert tc.TOOL_CATALOG[n].description in texts
    assert not [w for w in _walk(pop) if isinstance(w, ttk.Checkbutton)]
    assert not _buttons(pop, "Enable all", "Disable all")
    _buttons(pop, "Close")[0].invoke()
    gui.pump()
    assert not pop.winfo_exists()


def test_popup_toggle_updates_group_row_tristate_and_save(state_dir, gui, dialogs, monkeypatch):
    dialogs.set_response("askyesno", True)   # accept any live-feature warning
    panel = _panel(gui)
    mode = _mode(panel)
    cat, tools = _first_toggleable_category(mode)
    toggle = _toggleable(tools)
    cb, count, btn = _row_widgets(panel, cat.label)
    assert btn.cget("text") == "Configure…"
    assert count.cget("text") == f"{len(tools)} of {len(tools)} enabled"
    assert not cb.instate(["alternate"])

    pop = _open_popup(gui, btn)
    pop_cbs = {w.cget("text"): w for w in _walk(pop) if isinstance(w, ttk.Checkbutton)}
    assert set(pop_cbs) == {tc.TOOL_CATALOG[n].label for n in toggle}

    if len(toggle) > 1:
        pop_cbs[tc.TOOL_CATALOG[toggle[0]].label].invoke()   # one tool off
        gui.pump()
        assert count.cget("text") == f"{len(tools) - 1} of {len(tools)} enabled"
        assert cb.instate(["alternate"]), "partly-on group should show the dash"

    _buttons(pop, "Disable all")[0].invoke()
    gui.pump()
    assert count.cget("text") == f"{len(tools) - len(toggle)} of {len(tools)} enabled"
    assert not cb.instate(["alternate"])
    _buttons(pop, "Close")[0].invoke()
    gui.pump()

    import rag_gui
    restarts = []
    monkeypatch.setattr(rag_gui.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(rag_gui.RAGGui, "_on_window_close", lambda self, relaunch=None: restarts.append(relaunch))
    _buttons(panel, "💾 Save and restart")[0].invoke()
    assert len(restarts) == 1 and "RAG_RUN.bat" in restarts[0]
    data = json.loads((state_dir / "tool_config.json").read_text(encoding="utf-8"))
    assert set(data[mode]["disabled_tools"]) == set(toggle)

    # Group checkbox on the page re-enables the whole group
    cb.invoke()
    gui.pump()
    assert count.cget("text") == f"{len(tools)} of {len(tools)} enabled"


def test_popup_text_rewraps_when_window_resized(state_dir, gui):
    panel = _panel(gui)
    cat, tools = _categories(_mode(panel))[0]
    _cb, _count, btn = _row_widgets(panel, cat.label)
    pop = _open_popup(gui, btn)
    pop.deiconify()
    notes = [w for w in _walk(pop) if isinstance(w, ttk.Label)
             and str(w.cget("text")) in {tc.TOOL_CATALOG[n].description for n in tools}
             or (isinstance(w, ttk.Label) and any(
                 str(w.cget("text")).startswith(tc.TOOL_CATALOG[n].description)
                 for n in tools))]
    hdr = next(w for w in _walk(pop) if isinstance(w, ttk.Label)
               and w.cget("text") == cat.description)
    assert notes

    def _wraps():
        return (int(str(hdr.cget("wraplength"))),
                [int(str(n.cget("wraplength"))) for n in notes])

    # The session root is withdrawn, so a transient popup is never mapped and
    # the window manager sends no real resize events — fire the same
    # <Configure> events a user drag would produce on the header and list.
    canvas = next(w for w in _walk(pop) if isinstance(w, tk.Canvas))

    def _resize(width):
        hdr.master.event_generate("<Configure>", width=width, height=120)
        canvas.event_generate("<Configure>", width=width - 30, height=400)
        gui.pump()

    _resize(600)
    h_small, n_small = _wraps()
    _resize(1200)
    h_big, n_big = _wraps()
    assert h_big > h_small + 400, "header description should widen with the window"
    assert all(b > s + 400 for s, b in zip(n_small, n_big)), \
        "tool notes should widen with the window"
    _resize(600)
    assert _wraps()[1] == n_small, "and narrow again when shrunk"


def test_declining_live_feature_warning_keeps_tool_enabled(state_dir, gui, dialogs):
    dialogs.set_response("askyesno", False)
    panel = _panel(gui)
    mode = _mode(panel)
    for cat, tools in _categories(mode):
        deps = [n for n in _toggleable(tools) if tc.TOOL_CATALOG[n].pwa_dependency]
        if deps:
            break
    else:
        pytest.skip("no toggleable live-feature tool in this mode")
    _cb, count, btn = _row_widgets(panel, cat.label)
    pop = _open_popup(gui, btn)
    target = next(w for w in _walk(pop) if isinstance(w, ttk.Checkbutton)
                  and w.cget("text") == tc.TOOL_CATALOG[deps[0]].label)
    target.invoke()
    gui.pump()
    assert dialogs.last_call("askyesno") is not None
    assert target.instate(["selected"]), "cancelled warning must re-check the tool"
    assert count.cget("text") == f"{len(tools)} of {len(tools)} enabled"


def test_panel_folds_like_setup_center_and_remembers(state_dir, gui):
    """2026-10-01 (Vicki): collapsible like the Home page's Set up AI-Prowler
    panel — folded by default, ▸/▾ toggles the body, the tool count stays in
    the header, and the choice is saved to gui_sections.json."""
    btn = _fold_button(gui)
    assert str(btn.cget("text")).startswith("▸"), "should start folded"
    head = btn.master
    counter = [w for w in head.winfo_children() if isinstance(w, ttk.Label)
               and "tools" in str(w.cget("text")) and "enabled" in str(w.cget("text"))]
    assert counter, "the N of M tools enabled count belongs in the always-visible header"
    body = [w for w in head.master.winfo_children() if w is not head][0]
    assert not body.winfo_manager(), "folded body must not be packed"

    btn.invoke()
    gui.pump()
    assert str(btn.cget("text")).startswith("▾") and body.winfo_manager() == "pack"
    saved = json.loads((state_dir / "gui_sections.json").read_text(encoding="utf-8"))
    assert saved["mcp_tool_config"] is False            # remembered as open

    btn.invoke()
    gui.pump()
    assert str(btn.cget("text")).startswith("▸") and not body.winfo_manager()
    saved = json.loads((state_dir / "gui_sections.json").read_text(encoding="utf-8"))
    assert saved["mcp_tool_config"] is True


def _first_group_tool(panel, gui):
    """A toggleable Service Desk tool, for the Save tests below."""
    mode = _mode(panel)
    return mode, [n for n in tc.tools_in_category("service_desk") if mode in tc.modes_of(n) and not tc.is_locked(n)]


def test_save_no_saves_nothing_and_stays_open(state_dir, gui, monkeypatch):
    import rag_gui
    panel = _panel(gui)
    cat = next(c for c, _t in _categories(_mode(panel)) if c.key == "service_desk")
    cb, _c, _b = _row_widgets(panel, cat.label)
    before = (state_dir / "tool_config.json").read_text(encoding="utf-8")
    restarts = []
    monkeypatch.setattr(rag_gui.messagebox, "askyesno", lambda *a, **k: False)
    monkeypatch.setattr(rag_gui.RAGGui, "_on_window_close", lambda self, relaunch=None: restarts.append(relaunch))
    cb.invoke()
    gui.pump()
    _buttons(panel, "💾 Save and restart")[0].invoke()
    assert not restarts
    assert (state_dir / "tool_config.json").read_text(encoding="utf-8") == before


def test_save_with_nothing_changed_does_not_restart(state_dir, gui, monkeypatch):
    import rag_gui
    panel = _panel(gui)
    asked, restarts = [], []
    monkeypatch.setattr(rag_gui.messagebox, "askyesno", lambda *a, **k: asked.append(1) or True)
    monkeypatch.setattr(rag_gui.RAGGui, "_on_window_close", lambda self, relaunch=None: restarts.append(relaunch))
    _buttons(panel, "💾 Save and restart")[0].invoke()
    assert not asked and not restarts


def test_setup_center_change_shows_here_and_save_keeps_it(state_dir, gui, monkeypatch):
    """David 4 Nov: Setup Center and this panel are one switch. A Save here must not undo a change made there."""
    import rag_gui
    import tool_config_store as tcs
    panel = _panel(gui)
    mode = _mode(panel)
    tcs.set_group_enabled(mode, "service_desk", False)          # what the Setup Center does
    monkeypatch.setattr(rag_gui.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(rag_gui.RAGGui, "_on_window_close", lambda self, relaunch=None: None)
    _buttons(panel, "💾 Save and restart")[0].invoke()          # with no other change: no Save needed, and no undo
    assert tcs.group_enabled(mode, "service_desk") is False
    cat = next(c for c, _t in _categories(mode) if c.key == "job_tracker")
    cb, _c, _b = _row_widgets(panel, cat.label)
    cb.invoke()                                                 # a real change elsewhere, then Save
    gui.pump()
    _buttons(panel, "💾 Save and restart")[0].invoke()
    assert tcs.group_enabled(mode, "service_desk") is False


def test_estimator_group_row_popup_and_save(state_dir, gui, dialogs, monkeypatch):
    """2026-11-12 (David): the Estimator group shows in the panel with all
    121 tools (108 before est_project_trades, 2026-11-14; +est_bom and est_inspection_review, 2026-11-18;
    +est_tax_review, 2026-12-06; +3 change-order tools, 2026-12-06 — the same
    count as tests/unit/test_estimator_tool_catalog.py), one tool can be switched off from its popup, and Save writes
    exactly that tool to tool_config.json (merge: nothing else touched)."""
    dialogs.set_response("askyesno", True)   # accept any live-feature warning
    panel = _panel(gui)
    mode = _mode(panel)
    tools = [n for n in tc.tools_in_category("estimator") if mode in tc.modes_of(n)]
    assert len(tools) == 134          # -1 plan_rebuild_view (2026-12-12), +1 plan_rebuild_view (2026-12-11), +1 plan_find_views (2026-12-11), +10 bid package tools (2026-12-09), +1 est_compliance_action, +1 est_compliance_review (2026-12-09), -1 est_ai_privacy (2026-12-07), +3 change-order tools (2026-12-06), +1 est_tax_review (2026-12-06), +3 takeoff parity tools, +4 company assemblies (2026-12-03)
    cat = next(c for c, _t in _categories(mode) if c.key == "estimator")
    cb, count, btn = _row_widgets(panel, cat.label)
    assert btn.cget("text") == "Configure\u2026"
    n = len(tools)
    assert count.cget("text") == f"{n} of {n} enabled"
    assert not cb.instate(["alternate"])

    pop = _open_popup(gui, btn)
    pop_cbs = {w.cget("text"): w for w in _walk(pop) if isinstance(w, ttk.Checkbutton)}
    assert set(pop_cbs) == {tc.TOOL_CATALOG[n].label for n in tools}

    target = tc.TOOL_CATALOG[tools[0]].label
    pop_cbs[target].invoke()   # one Estimator tool off
    gui.pump()
    assert count.cget("text") == f"{n - 1} of {n} enabled"
    assert cb.instate(["alternate"]), "partly-on group should show the dash"
    _buttons(pop, "Close")[0].invoke()
    gui.pump()

    import rag_gui
    restarts = []
    monkeypatch.setattr(rag_gui.messagebox, "askyesno", lambda *a, **k: True)
    monkeypatch.setattr(rag_gui.RAGGui, "_on_window_close", lambda self, relaunch=None: restarts.append(relaunch))
    _buttons(panel, "\U0001f4be Save and restart")[0].invoke()
    assert len(restarts) == 1 and "RAG_RUN.bat" in restarts[0]
    data = json.loads((state_dir / "tool_config.json").read_text(encoding="utf-8"))
    assert set(data[mode]["disabled_tools"]) == {tools[0]}

    # Group checkbox on the page re-enables the whole group
    cb.invoke()
    gui.pump()
    assert count.cget("text") == f"{n} of {n} enabled"
