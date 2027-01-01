"""Small Business tab: save as you go (2026-12-02, David: "many save buttons that get confusing … make typed or
selected entries also save when made (Except for the API Key entry box)")."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import gui_autosave as gas  # noqa: E402


def test_which_buttons_save_by_themselves():
    for t in ("Save", "💾 Save phone settings", "Save page choices", "💾 Save routing", "Save approval settings",
              "Save alert contacts", "💾 Save Jobs agent settings", "Save backup settings"):
        assert gas.eligible(t), t
    for t in ("💾 Save Key", "💾 Save Token", "Save a copy…", "Save queue", "Save rule", "Save type",
              "💾 Save and restart", "💾 Save Payment Links", "Test", "Saved", "Close"):
        assert not gas.eligible(t), t


@pytest.fixture
def tk_root():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    # 2026-12-03 (full regression): an earlier test can leave a Tk root alive, and tk.StringVar() / BooleanVar()
    # without a master (here and in desk_gui_phone) then attach to that other root's interpreter - the box and
    # the saved value read two different variables. Make this root the default for the test.
    old_default = tk._default_root
    tk._default_root = root
    yield root
    tk._default_root = old_default
    root.destroy()


def test_a_closed_test_window_cant_stop_the_run_from_another_thread():
    """tests/conftest.py keeps each window's Tcl: collected in a background thread it ended the whole run (0x80000003)."""
    import gc
    import threading
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    kept = tk.Tk._kept_list
    assert any(x is root.tk for x in kept)               # checked first: without it the lines below end the run
    root.myself = root                                   # only the garbage collector can free it
    root.boxes = [tk.StringVar(root) for _ in range(20)]   # each one waited a second in the other thread
    root.destroy()
    del root
    t = threading.Thread(target=gc.collect)
    t.start()
    t.join(10)
    assert not t.is_alive()


def _pump(root, n=20):
    import time
    for _ in range(n):
        root.update()
        time.sleep(0.01)


def test_sections_save_as_you_go(tk_root):
    import tkinter as tk
    from tkinter import messagebox, ttk
    root = tk_root
    tab = ttk.Frame(root); tab.pack()
    saves, popups = [], []
    real_info = messagebox.showinfo
    messagebox.showinfo = lambda *a, **k: popups.append(a)
    status = tk.StringVar()
    try:
        # a section: two boxes and a Save button in its own row (like the Phone tab)
        a = ttk.LabelFrame(tab, text="A"); a.pack()
        name = tk.StringVar(value="x")
        e = ttk.Entry(a, textvariable=name); e.pack()
        on = tk.BooleanVar(value=False)
        cb = ttk.Checkbutton(a, variable=on); cb.pack()
        combo = ttk.Combobox(a, values=["one", "two"], state="readonly"); combo.pack()
        row = ttk.Frame(a); row.pack()
        sa = ttk.Button(row, text="💾 Save A", command=lambda: (saves.append(("A", name.get(), on.get())),
                                                                messagebox.showinfo("A", "Saved A.")))
        sa.pack(side="left")
        # an API key row: keeps its button
        k = ttk.LabelFrame(tab, text="Key"); k.pack()
        key = ttk.Entry(k, show="*"); key.pack()
        sk = ttk.Button(k, text="Save", command=lambda: saves.append(("KEY",))); sk.pack()
        # two Save buttons in one box: left alone
        q = ttk.LabelFrame(tab, text="Q"); q.pack()
        ttk.Entry(q).pack()
        sq1 = ttk.Button(q, text="Save", command=lambda: saves.append(("Q1",))); sq1.pack()
        sq2 = ttk.Button(q, text="Save", command=lambda: saves.append(("Q2",))); sq2.pack()

        auto = gas.AutoSave(root, tab, status)
        assert auto.scan() == 1
        _pump(root)
        assert sa.winfo_manager() == "" and sk.winfo_manager() == "pack" and sq1.winfo_manager() == "pack"
        assert any(isinstance(w, ttk.Label) and w.cget("text") == gas.SAVED_NOTE for w in row.winfo_children())

        cb.event_generate("<ButtonRelease-1>"); on.set(True)            # a tick saves at once
        _pump(root)
        assert saves == [("A", "x", True)]
        assert popups == [] and "Saved A." in status.get()             # its pop-up went to the status bar
        combo.event_generate("<<ComboboxSelected>>")
        _pump(root)
        assert len(saves) == 2
        e.event_generate("<FocusIn>"); e.event_generate("<FocusOut>")   # left unchanged: no save
        _pump(root)
        assert len(saves) == 2
        e.event_generate("<FocusIn>"); name.set("typed"); e.event_generate("<FocusOut>")   # typed, then left
        _pump(root)
        assert saves[-1] == ("A", "typed", True)
        key.event_generate("<FocusIn>"); key.insert(0, "sk-123"); key.event_generate("<FocusOut>")
        _pump(root)
        assert ("KEY",) not in saves and ("Q1",) not in saves           # the key box never saves by itself
        assert auto.scan() == 0                                         # nothing new, nothing doubled
    finally:
        messagebox.showinfo = real_info


def test_phone_tab_saves_as_you_go(tk_root, tmp_path, monkeypatch):
    """The real Phone tab: its one Save button is found, and changing a tick box saves the tab."""
    import tkinter as tk
    from tkinter import ttk
    import desk_db
    import desk_gui_phone as gp
    import desk_rules as r
    db = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(db)
    monkeypatch.setattr(gp, "team_people", lambda: [])

    class App:
        root = tk_root
        status_var = tk.StringVar(master=tk_root)
    f = ttk.Frame(tk_root); f.pack()
    gp.build_phone_tab(App(), f, db, r.SOLO)
    auto = gas.AutoSave(tk_root, f, App.status_var)
    assert auto.scan() == 1
    boxes = [w for w in gas._walk(f) if w.winfo_class() == "TCheckbutton"
             and "Greet everyone the same" in str(w.cget("text"))]
    assert len(boxes) == 1
    boxes[0].invoke()                                       # ticks it
    boxes[0].event_generate("<ButtonRelease-1>")
    _pump(tk_root)
    assert desk_db.get_settings(db)["voice_same_for_all"] is True
