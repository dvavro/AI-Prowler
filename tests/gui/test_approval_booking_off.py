"""Service Desk → 🌐 Web forms → Approving bookings says when booking is off (2026-12-16, David: "I don't see a way to
turn off booking, what if a company does not book services?").

Booking is turned off with 'Book a service' in Choices on the page. Then the section shows a note at the top; when
staff booking in the app is off too, nothing can book, so its controls go grey. Builds the real section in Tk."""
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import desk_db  # noqa: E402
import desk_gui_settings as g  # noqa: E402


def test_booking_use():
    assert g.booking_use({"booking_paths": ["book", "problem"], "staff_booking": False}) == "web"
    assert g.booking_use({"booking_paths": ["buy", "problem"], "staff_booking": True}) == "staff"
    assert g.booking_use({"booking_paths": ["buy", "problem"], "staff_booking": False}) == "off"
    assert g.booking_use({"booking_paths": [], "staff_booking": False}) == "off"


class _App:
    def __init__(self, root):
        self.root = root
        self.status_var = tk.StringVar(master=root, value="Ready")


@pytest.fixture(scope="module")
def tk_root():
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"Tk not available: {e}")
    root.withdraw()
    # 2026-12-18: the section's tk.StringVar()s have no master, so they join tkinter's default root; in a full run
    # an earlier test file can leave its own Tk as the default and the note's text then never shows. Use this one.
    old_default = tk._default_root
    tk._default_root = root
    yield root
    tk._default_root = old_default
    root.destroy()


def _all(w):
    for c in w.winfo_children():
        yield c
        yield from _all(c)


def test_the_section_follows_the_booking_switches(tk_root, tmp_path, monkeypatch):
    db = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(db)
    S = "solo"
    desk_db.set_setting(db, "booking_paths", ["book", "problem"], edition=S)
    desk_db.set_setting(db, "staff_booking", True, edition=S)
    monkeypatch.setattr(g, "base_url", lambda: "")
    top = tk.Toplevel(tk_root); top.withdraw()
    frame = ttk.Frame(top); frame.pack()
    g._build_approval(_App(top), frame, db, S)
    ap = next(w for w in frame.winfo_children()
              if isinstance(w, ttk.LabelFrame) and "Approving bookings" in str(w.cget("text")))
    combo = next(w for w in _all(ap) if isinstance(w, ttk.Combobox))
    note = next(w for w in _all(ap) if isinstance(w, ttk.Label) and str(w.cget("foreground")) == "#b45309")

    def state():
        ap.show_use()
        top.update_idletasks()
        shown = bool(note.winfo_manager())
        return shown, (str(note.cget("text")) if shown else ""), combo.instate(["disabled"])

    shown, text, grey = state()                                     # booking on the page: nothing to say
    assert not shown and not grey

    desk_db.set_setting(db, "booking_paths", ["buy", "problem"], edition=S)
    shown, text, grey = state()                                     # only staff can book
    assert shown and "Online booking is off" in text and "still apply" in text and not grey
    assert ap.pack_slaves()[0] is note                              # the note is at the top

    desk_db.set_setting(db, "staff_booking", False, edition=S)
    shown, text, grey = state()                                     # nobody can book: greyed out
    assert shown and text.startswith("Booking is off") and grey

    desk_db.set_setting(db, "booking_paths", ["book", "problem"], edition=S)
    shown, text, grey = state()                                     # back on: note gone, usable again
    assert not shown and not grey and combo.instate(["readonly"])
    top.destroy()
