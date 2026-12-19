"""Service Desk → 🌐 Web forms → Embed in your website: 'Preview in browser' (2026-12-16, David: "the preview in
browser is not working, can you check and make a test for that").

Builds the real section in a Tk window, picks None / a service / a product in the Pre-select dropdown, clicks
the Preview button and checks the address it opens (the browser itself is replaced by a recorder)."""
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import ttk

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import desk_db  # noqa: E402
import desk_gui_settings as g  # noqa: E402

BASE = "https://bw.ai-prowler.com"
ROWS = [{"code": "GUT", "name": "Gutter cleaning", "mode": "instant"},
        {"code": "Prod-0001", "name": "Mini Server", "mode": "request"}]


class _App:
    def __init__(self, root):
        self.root = root
        self.status_var = tk.StringVar(master=root, value="Ready")


@pytest.fixture(scope="module")
def tk_root():
    """One Tk for the module: making a second tk.Tk() on Windows sometimes fails, which would skip a test."""
    try:
        root = tk.Tk()
    except tk.TclError as e:                      # no display
        pytest.skip(f"Tk not available: {e}")
    root.withdraw()
    # 2026-12-18: the settings sections make tk.StringVar() without a master, so they join tkinter's default root.
    # In a full run an earlier test file can leave its own Tk as that default; the dropdown's value then lives in
    # another interpreter and never changes (every preview opened the plain page). Make this module's Tk the default.
    old_default = tk._default_root
    tk._default_root = root
    yield root
    tk._default_root = old_default
    root.destroy()


@pytest.fixture
def section(tk_root, tmp_path, monkeypatch):
    root = tk.Toplevel(tk_root)
    root.withdraw()
    db = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(db)
    desk_db.set_setting(db, "booking_paths", ["book", "buy", "problem"], edition="solo")
    import booking_db
    monkeypatch.setattr(booking_db, "list_services", lambda _db, online_only=False: ROWS)
    monkeypatch.setattr(g, "base_url", lambda: BASE)
    opened, warned = [], []
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: opened.append(url) or True)
    from tkinter import messagebox
    monkeypatch.setattr(messagebox, "showwarning", lambda title, msg, **k: warned.append(msg))
    app = _App(root)
    frame = ttk.Frame(root); frame.pack()
    g._build_embed(app, frame, db, "solo")
    root.update_idletasks()
    yield {"root": root, "frame": frame, "app": app, "db": db, "opened": opened, "warned": warned}
    root.destroy()


def _all(w):
    yield w
    for c in w.winfo_children():
        yield from _all(c)


def _button(frame, text):
    return next(w for w in _all(frame) if isinstance(w, ttk.Button) and text in str(w.cget("text")))


def _dropdown(frame):
    return next(w for w in _all(frame) if isinstance(w, ttk.Combobox) and g.PRESELECT_NONE in w.cget("values"))


def _pick(frame, code):
    dd = _dropdown(frame)
    dd.set(next(v for v in dd.cget("values") if (f"({code})" in v if code else v == g.PRESELECT_NONE)))


def test_preview_opens_the_page_for_none_a_service_and_a_product(section):
    f, opened = section["frame"], section["opened"]
    preview = _button(f, "Preview in browser")
    _pick(f, "")
    preview.invoke()
    _pick(f, "GUT")
    preview.invoke()
    _pick(f, "Prod-0001")
    preview.invoke()
    assert section["warned"] == []
    assert opened == [f"{BASE}/book", f"{BASE}/book?service=GUT", f"{BASE}/book?service=Prod-0001"]
    assert "Opening" in section["app"].status_var.get()


def test_preview_says_why_when_it_cant(section, monkeypatch):
    f = section["frame"]
    desk_db.set_setting(section["db"], "booking_paths", ["book", "problem"], edition="solo")   # Shop is off
    _pick(f, "Prod-0001")
    _button(f, "Preview in browser").invoke()
    assert section["opened"] == [] and any("Shop products" in m for m in section["warned"])
