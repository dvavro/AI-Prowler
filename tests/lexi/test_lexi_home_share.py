"""Home tab Lexi card: 📋 Copy · 📧 Email · 📱 QR next to Open Lexi (2026-12-21).

David: "add a copy, email, QR buttons next to Open Lexi ... so I can add the PWA app to
my phone". Builds the real card against fake Tk and presses each button. The phone link
is the Remote Access address only (never 127.0.0.1), and no token is ever copied,
emailed or put in the QR code. Nothing is really emailed or shown.
"""
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import gui_card  # noqa: E402

TUNNEL = "ap-example.ai-prowler.com"
PHONE = f"https://{TUNNEL}/lexi/"


class _Var:
    def __init__(self, value=None):
        self.v = value

    def get(self):
        return self.v

    def set(self, v):
        self.v = v


class _W:
    def __init__(self, parent=None, **kw):
        self.kw, self.text, self.command = kw, kw.get("text", ""), kw.get("command")

    def pack(self, **kw):
        return self


class _Root:
    def __init__(self):
        self.clip = None

    def clipboard_clear(self):
        self.clip = ""

    def clipboard_append(self, s):
        self.clip += s

    def update(self):
        pass

    def after(self, ms, fn):
        pass


@pytest.fixture
def card(monkeypatch):
    def build(tunnel=TUNNEL, mode="personal"):
        buttons, calls = [], {"warn": [], "error": [], "info": [], "qr": [], "mail": []}

        class _Button(_W):
            def __init__(self, parent=None, **kw):
                super().__init__(parent, **kw)
                buttons.append(self)

        ttk = types.SimpleNamespace(LabelFrame=_W, Frame=_W, Label=_W, Checkbutton=_W,
                                    Radiobutton=_W, Button=_Button)
        mb = types.SimpleNamespace(
            showwarning=lambda *a, **k: calls["warn"].append(a),
            showerror=lambda *a, **k: calls["error"].append(a),
            showinfo=lambda *a, **k: calls["info"].append(a))
        tk = types.SimpleNamespace(StringVar=lambda value=None: _Var(value),
                                   BooleanVar=lambda value=None: _Var(value),
                                   ttk=ttk, messagebox=mb)
        monkeypatch.setitem(sys.modules, "tkinter", tk)
        monkeypatch.setitem(sys.modules, "tkinter.ttk", ttk)
        monkeypatch.setitem(sys.modules, "tkinter.messagebox", mb)
        monkeypatch.setitem(sys.modules, "setup_wizard", types.SimpleNamespace(
            tunnel_domain=lambda: tunnel,
            PHONE_INSTALL_STEPS="iPhone: Safari -> Share -> Add to Home Screen.",
            show_qr_window=lambda master, title, url, caption="": calls["qr"].append(
                (title, url, caption)) or True))
        monkeypatch.setitem(sys.modules, "desk_gui_links", types.SimpleNamespace(
            mode_of=lambda: mode,
            email_link=lambda to, subject, body: calls["mail"].append((subject, body))
            or "david@example.com"))

        class _Store:
            def get(self, *a):
                return {"enabled": True, "mode": "both"}

            def update(self, *a):
                return {}

        monkeypatch.setattr(gui_card, "SettingsStore", lambda *a, **k: _Store())
        monkeypatch.setattr(gui_card, "setup_status", lambda: {"available": False})
        monkeypatch.setattr(gui_card, "provider_status", lambda: {"ready": True})
        app = types.SimpleNamespace(root=_Root(), status_var=_Var("Ready"))
        assert gui_card.build_lexi_card(object(), app) is not None
        press = {b.text: b.command for b in buttons}
        return app, press, [b.text for b in buttons], calls
    return build


def test_buttons_sit_right_after_open_lexi(card):
    _app, _press, labels, _calls = card()
    i = labels.index("Open Lexi")
    assert labels[i:i + 4] == ["Open Lexi", "📋 Copy", "📧 Email", "📱 QR"], labels


def test_copy_puts_the_phone_link_on_the_clipboard(card):
    app, press, _l, _c = card()
    press["📋 Copy"]()
    assert app.root.clip == PHONE
    assert PHONE in app.status_var.get()


def test_qr_shows_the_phone_link(card):
    _app, press, _l, calls = card()
    press["📱 QR"]()
    assert calls["qr"] and calls["qr"][0][1] == PHONE


@pytest.mark.parametrize("mode,signin", [("personal", "Bearer Token"),
                                         ("server", "name and token")])
def test_email_sends_link_and_install_steps_never_a_token(card, mode, signin):
    _app, press, _l, calls = card(mode=mode)
    press["📧 Email"]()
    subject, body = calls["mail"][0]
    assert "Lexi" in subject and PHONE in body and signin in body
    assert "Add to Home Screen" in body and "Hey Siri, Ask Lexi" in body
    assert "lxa_" not in body and "token:" not in body.lower()
    assert calls["info"]                                   # "Email Sent"


def test_no_remote_access_warns_and_never_uses_this_pcs_address(card):
    app, press, _l, calls = card(tunnel="")
    press["📋 Copy"]()
    press["📧 Email"]()
    assert app.root.clip is None and calls["mail"] == []
    assert len(calls["warn"]) == 2 and "Configure Mobile Access" in calls["warn"][0][1]
    press["📱 QR"]()
    assert calls["qr"][0][1] == ""        # the shared QR window explains "No link yet"
    assert gui_card.phone_url() == ""
    assert gui_card.lexi_url() == "http://127.0.0.1:8000/lexi/"   # Open Lexi on this PC still works


def test_email_failure_is_reported_plainly(card, monkeypatch):
    _app, press, _l, calls = card()

    def boom(*a):
        raise RuntimeError("Configure your email in Settings → Email first.")
    monkeypatch.setattr(sys.modules["desk_gui_links"], "email_link", boom)
    press["📧 Email"]()
    assert calls["error"] and "Settings → Email" in calls["error"][0][1]
