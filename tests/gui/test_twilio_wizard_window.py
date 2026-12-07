"""The Twilio setup wizard window opens, switches to practice and draws every step's panel without an error
(2026-12-03). The steps themselves are tested in tests/unit/test_twilio_wizard.py."""
from __future__ import annotations

import desk_gui_twilio_wizard as gw
import desk_twilio_wizard as tw


def _all(widget):
    yield widget
    for c in widget.winfo_children():
        yield from _all(c)


def _button(win, starts):
    return next(w for w in _all(win) if w.winfo_class() in ("TButton", "TCheckbutton")
                and str(w.cget("text")).replace("✅", "").replace("▶", "").replace("○", "").strip().startswith(starts))


def test_wizard_window_draws_every_step_in_practice(gui, tmp_path, monkeypatch):
    errors = []
    monkeypatch.setattr(gui.root, "report_callback_exception", lambda *exc: errors.append(exc), raising=False)
    win = gw.open_wizard(gui.root, str(tmp_path / "desk.db"), "personal", business="Vavro Field Services")
    try:
        gui.pump()
        _button(win, "Practice").invoke()
        gui.pump()
        assert "PRACTICE" in win.title()
        for _sid, title in tw.STEPS:
            _button(win, title).invoke()
            gui.pump()
        assert not errors, errors
    finally:
        win.destroy()


def test_the_wizard_opens_from_settings_sms_section(gui, monkeypatch):
    """2026-12-03 (David): the wizard moved to Settings → 📱 SMS / Text Messaging. Its button sits inside that
    section and opens the wizard with the Service Desk database, reloading the SMS boxes when it closes."""
    gui.pump()
    sms = next(w for w in _all(gui.root) if w.winfo_class() == "TLabelframe"
               and str(w.cget("text")) == "📱 SMS / Text Messaging")
    btn = next(w for w in _all(sms) if w.winfo_class() == "TButton"
               and str(w.cget("text")).startswith("🧙 Twilio setup wizard"))
    opened = {}
    monkeypatch.setattr(gw, "open_wizard", lambda parent, db, edition, **kw: opened.update(db=db, **kw))
    btn.invoke()
    assert opened["db"] and callable(opened["on_close"])
    opened["on_close"]()                      # the SMS boxes reload without an error


def test_the_phone_tab_no_longer_has_the_wizard_button():
    import inspect

    import desk_gui_phone
    src = inspect.getsource(desk_gui_phone.build_phone_tab)
    assert "open_wizard" not in src and "Settings → " in src
