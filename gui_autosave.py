"""Save-as-you-go for the Small Business tab, and since 2026-12-31 the Estimator tab (2026-12-02, David: "in the small business there are many save buttons
that get confusing which one save what, can you make typed or selected entries also save when made (Except for the
API Key entry box)?").

Rather than re-plumb every section, this looks at the tab as it's built (and again as sub-tabs open): each section's
Save button is found, and every box in that section runs that button when it changes -

  • a tick box, option button or drop-down  — saves the moment it's changed
  • a typed box or text area               — saves on Enter or when you leave the box (not on every key, so a
                                              half-typed value isn't checked), and only if it really changed
  • a number box's arrows                  — saves a moment after the last click

The button is then hidden and "✓ Saves as you go" shown in its place. Its own success pop-up (if it has one) goes to
the status bar instead - a pop-up on every change would be worse than the buttons. A refusal still shows its warning.

Left alone (the button stays):
  • API keys and any hidden-text box (show="*") - typed once, saved on purpose
  • buttons that make something new from the boxes (Save queue / rule / type), Save a copy…, Save and restart …
  • a section with two or more Save buttons (which box belongs to which isn't clear)
"""
from __future__ import annotations

import re

SAVED_NOTE = "✓ Saves as you go"

# Buttons that are never run automatically (they create records, export, restart, or carry a secret).
_SKIP = re.compile(r"key|token|payment|copy|queue|rule|type|restart|answer|file|address|changes|& ▶", re.I)
_SAVE = re.compile(r"^\W*save\b", re.I)


def eligible(text: str) -> bool:
    """Is this a section's Save button that may run by itself?"""
    t = (text or "").strip()
    return bool(_SAVE.match(t)) and not _SKIP.search(t)


def _cls(w) -> str:
    try:
        return w.winfo_class()
    except Exception:  # noqa: BLE001
        return ""


INPUTS = {"TEntry", "Entry", "TSpinbox", "Spinbox", "TCombobox", "Text", "TCheckbutton", "Checkbutton",
          "TRadiobutton", "Radiobutton"}


def _secret(w) -> bool:
    if _cls(w) not in ("TEntry", "Entry"):
        return False
    try:
        return bool(str(w.cget("show") or ""))
    except Exception:  # noqa: BLE001
        return False


def _readonly_entry(w) -> bool:
    if _cls(w) not in ("TEntry", "Entry", "Text"):
        return False
    try:
        return str(w.cget("state")) in ("readonly", "disabled")
    except Exception:  # noqa: BLE001
        return False


def _walk(w):
    yield w
    try:
        kids = w.winfo_children()
    except Exception:  # noqa: BLE001
        kids = []
    for k in kids:
        yield from _walk(k)


def _inputs_in(w) -> tuple[list, bool]:
    """(the boxes under w that can save, whether a hidden-text box is there too)"""
    found, secret = [], False
    for x in _walk(w):
        c = _cls(x)
        if c not in INPUTS:
            continue
        if _secret(x):
            secret = True
        elif not _readonly_entry(x):
            found.append(x)
    return found, secret


class AutoSave:
    """One per tab: scan() wires what's there now; start() keeps scanning while the tab is on screen."""

    def __init__(self, root, container, status_var=None, interval_ms: int = 2000):
        self.root, self.container, self.status_var, self.interval = root, container, status_var, interval_ms
        self.done_buttons: set[str] = set()       # every button looked at (wired or left alone)
        self.wired_inputs: set[str] = set()
        self.sections: dict[str, object] = {}     # section path -> its Save button (None = two buttons: left alone)
        self._pending: dict[str, str] = {}
        self.decisions: dict[str, str] = {}       # button path -> what was done and why (for the inventory / tests)

    # ── finding sections ────────────────────────────────────────────────────────
    def _section_of(self, button):
        """The smallest box around the button that holds something to save - or None when a hidden-text box
        (an API key) comes first, or the climb leaves the tab."""
        w = button.master
        top = str(self.container)
        while w is not None:
            found, secret = _inputs_in(w)
            if secret and not found:
                return None
            if secret:
                return None
            if found:
                return w
            if str(w) == top:
                return None
            w = w.master
        return None

    def scan(self) -> int:
        """Wire anything new. Returns how many Save buttons were switched to save-as-you-go this time."""
        new_buttons = []
        for w in _walk(self.container):
            if _cls(w) != "TButton" and _cls(w) != "Button":
                continue
            name = str(w)
            if name in self.done_buttons:
                continue
            try:
                text = str(w.cget("text"))
            except Exception:  # noqa: BLE001
                continue
            if not _SAVE.match(text.strip()):
                continue
            self.done_buttons.add(name)
            if eligible(text):
                new_buttons.append(w)
            else:
                self.decisions[name] = "KEPT: makes a record, exports, restarts or holds a key"
        by_section: dict[str, list] = {}
        for b in new_buttons:
            s = self._section_of(b)
            if s is not None:
                by_section.setdefault(str(s), []).append((s, b))
            else:
                self.decisions[str(b)] = "KEPT: an API key / hidden box is in its section, or nothing to save"
        n = 0
        for key, pairs in by_section.items():
            if key in self.sections or len(pairs) > 1:
                self.sections[key] = None             # two Save buttons in one box: left as they are
                for _s, b in pairs:
                    self.decisions[str(b)] = "KEPT: two Save buttons in one box"
                continue
            s, b = pairs[0]
            self.sections[key] = b
            self.decisions[str(b)] = "AUTO: hidden, saves as you go"
            self._hide(b)
            n += 1
        self._wire_inputs()
        return n

    def _owner(self, w):
        """The Save button for this box: the nearest section around it (None if that section is left alone)."""
        x = w.master
        while x is not None:
            k = str(x)
            if k in self.sections:
                return self.sections[k]
            if k == str(self.container):
                return None
            x = x.master
        return None

    def _wire_inputs(self):
        for w in _walk(self.container):
            c = _cls(w)
            if c not in INPUTS or str(w) in self.wired_inputs or _secret(w) or _readonly_entry(w):
                continue
            b = self._owner(w)
            if b is None:
                continue
            self.wired_inputs.add(str(w))
            self._wire(w, c, b)

    def _wire(self, w, c, b):
        fire = lambda _e=None, d=50: self.later(b, d)  # noqa: E731
        if c in ("TCheckbutton", "Checkbutton", "TRadiobutton", "Radiobutton"):
            w.bind("<ButtonRelease-1>", fire, add="+")
            w.bind("<KeyRelease-space>", fire, add="+")
            return
        if c == "TCombobox":
            w.bind("<<ComboboxSelected>>", fire, add="+")
        if c in ("TSpinbox", "Spinbox"):
            w.bind("<<Increment>>", lambda _e=None: self.later(b, 700), add="+")
            w.bind("<<Decrement>>", lambda _e=None: self.later(b, 700), add="+")
        before = {"v": None}

        def value():
            try:
                return w.get("1.0", "end") if c == "Text" else w.get()
            except Exception:  # noqa: BLE001
                return None

        def focus_in(_e=None):
            before["v"] = value()

        def leave(_e=None):
            v = value()
            if before["v"] is None or v != before["v"]:
                before["v"] = v
                self.later(b, 50)
        w.bind("<FocusIn>", focus_in, add="+")
        w.bind("<FocusOut>", leave, add="+")
        if c != "Text":
            w.bind("<Return>", leave, add="+")
            w.bind("<KP_Enter>", leave, add="+")

    # ── running the Save ────────────────────────────────────────────────────────
    def later(self, b, delay_ms: int = 50):
        key = str(b)
        old = self._pending.pop(key, None)
        if old:
            try:
                self.root.after_cancel(old)
            except Exception:  # noqa: BLE001
                pass
        self._pending[key] = self.root.after(delay_ms, lambda: self.run(b))

    def run(self, b):
        self._pending.pop(str(b), None)
        try:
            if not b.winfo_exists():
                return
        except Exception:  # noqa: BLE001
            return
        from tkinter import messagebox
        real = messagebox.showinfo

        def to_status(title=None, message=None, **_kw):     # "Saved." pop-ups go to the status bar
            if self.status_var is not None:
                try:
                    self.status_var.set(f"✓ {message or title or 'Saved.'}")
                except Exception:  # noqa: BLE001
                    pass
            return "ok"
        messagebox.showinfo = to_status
        try:
            b.invoke()
        finally:
            messagebox.showinfo = real

    def _hide(self, b):
        """Hide the Save button; '✓ Saves as you go' takes its place."""
        from tkinter import ttk
        try:
            mgr = b.winfo_manager()
            note = ttk.Label(b.master, text=SAVED_NOTE, font=("Arial", 8), foreground="#2e7d32")
            if mgr == "pack":
                info = {k: v for k, v in b.pack_info().items() if k != "in"}
                note.pack(before=b, **info)
                b.pack_forget()
            elif mgr == "grid":
                info = {k: v for k, v in b.grid_info().items() if k != "in"}
                b.grid_remove()
                note.grid(**info)
            else:
                note.destroy()
        except Exception:  # noqa: BLE001 — never break the tab over the note
            pass

    def start(self):
        def tick():
            try:
                if not self.container.winfo_exists():
                    return                             # its tab is gone
                if self.container.winfo_viewable():
                    self.scan()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.root.after(self.interval, tick)
            except Exception:  # noqa: BLE001
                pass
        self.root.after(500, tick)
        return self


def start(root, container, status_var=None) -> AutoSave:
    return AutoSave(root, container, status_var).start()
