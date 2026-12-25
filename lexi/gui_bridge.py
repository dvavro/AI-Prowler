"""Lexi GUI bridge (Sprint 2): navigation intents -> desktop GUI.

The web panel/widget and the Tk GUI may be different processes, so
commands travel through a small user-bound, expiring queue file in
~/.ai-prowler. The GUI polls it (rag_gui after-loop), selects the tab,
scrolls the section into view (setup_wizard.scroll_to_section),
highlights the section heading, and focuses it where safe. Every
failure is silent in the GUI and the manual fallback in the Lexi card
always works. Commands carry only target ids - never secrets, never
record data.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from .targets import SETUP_TARGETS

TTL_SEC = 600
MAX_QUEUED = 20


def queue_path() -> Path:
    env = os.environ.get("LEXI_GUI_QUEUE_PATH")
    if env:
        return Path(env)
    return Path.home() / ".ai-prowler" / "lexi_gui_commands.json"


def _load(path: Path) -> list:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _save(path: Path, items: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def enqueue(intent, path=None, now=None) -> dict:
    """Queue a NavigationIntent for the desktop GUI. Validates target."""
    now = time.time() if now is None else now
    module_id = str(intent.target_id).removeprefix("setup.")
    if module_id not in SETUP_TARGETS:
        return {"ok": False, "error": "unknown_target"}
    if not intent.valid_for(intent.user_id, now):
        return {"ok": False, "error": "intent_expired"}
    label, tab, section = SETUP_TARGETS[module_id]
    cmd = {"intent_id": intent.intent_id, "user_id": intent.user_id,
           "target_id": intent.target_id, "module_id": module_id,
           "tab": tab, "section": section, "label": label,
           "created_at": now, "expires_at": intent.expires_at}
    p = Path(path) if path else queue_path()
    items = [c for c in _load(p) if c.get("expires_at", 0) >= now]
    items.append(cmd)
    _save(p, items[-MAX_QUEUED:])
    return {"ok": True, "command": cmd}


def claim(path=None, now=None, user_id=None) -> list:
    """GUI side: pop valid commands (expired/other-user dropped)."""
    now = time.time() if now is None else now
    p = Path(path) if path else queue_path()
    items = _load(p)
    if not items:
        return []
    _save(p, [])
    out = []
    for c in items:
        if c.get("expires_at", 0) < now:
            continue
        if user_id is not None and c.get("user_id") not in (user_id, "owner"):
            continue
        if c.get("module_id") not in SETUP_TARGETS:
            continue
        out.append(c)
    return out


def _norm_tab(text: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", str(text or "").lower()).strip()


def find_tab_index(notebook, tab_label: str):
    """Index of the notebook tab whose label matches, or None."""
    want = _norm_tab(tab_label)
    try:
        tabs = notebook.tabs()
    except Exception:
        return None
    for i, tab_id in enumerate(tabs):
        try:
            text = notebook.tab(tab_id, "text")
        except Exception:
            continue
        if _norm_tab(text) == want or want in _norm_tab(text):
            return i
    return None


def apply_command(app, cmd: dict) -> dict:
    """Tk side: select tab, scroll, highlight, focus. Never raises."""
    result = {"ok": False, "tab_selected": False, "scrolled": False,
              "highlighted": False, "focused": False}
    try:
        notebook = app.notebook
        idx = find_tab_index(notebook, cmd.get("tab", ""))
        if idx is None:
            result["error"] = "tab_not_found"
            return result
        notebook.select(idx)
        result["tab_selected"] = True
        page = notebook.nametowidget(notebook.tabs()[idx])

        def _land():
            try:
                import setup_wizard as sw
                result["scrolled"] = bool(
                    sw.scroll_to_section(page, cmd["module_id"]))
                heading = sw.find_section(page, cmd["module_id"])
                if heading is not None:
                    _highlight(app, heading)
                    result["highlighted"] = True
                    try:
                        heading.focus_set()
                        result["focused"] = True
                    except Exception:
                        pass
            except Exception:
                pass

        # Let the tab switch paint before measuring scroll geometry.
        try:
            app.root.after(120, _land)
        except Exception:
            _land()
        result["ok"] = True
        return result
    except Exception as e:
        result["error"] = str(e)
        return result


def _highlight(app, widget) -> None:
    """Flash the section heading; restore original colors after."""
    try:
        old_bg = widget.cget("background")
        old_fg = widget.cget("foreground")
    except Exception:
        old_bg = old_fg = None
    try:
        widget.configure(background="#fff3b0", foreground="#1a1a1a")
    except Exception:
        return

    def _restore():
        try:
            if old_bg is not None:
                widget.configure(background=old_bg, foreground=old_fg)
        except Exception:
            pass

    try:
        app.root.after(3000, _restore)
    except Exception:
        pass


def start_polling(app, interval_ms: int = 1000) -> bool:
    """rag_gui hook: poll the queue from the Tk after-loop."""
    if getattr(app, "_lexi_bridge_polling", False):
        return True
    app._lexi_bridge_polling = True

    def _poll():
        try:
            for cmd in claim():
                apply_command(app, cmd)
        except Exception:
            pass
        try:
            app.root.after(interval_ms, _poll)
        except Exception:
            app._lexi_bridge_polling = False

    try:
        app.root.after(interval_ms, _poll)
        return True
    except Exception:
        app._lexi_bridge_polling = False
        return False
