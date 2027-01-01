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
import threading
import time
from pathlib import Path

from .settings import replace_file
from .targets import SETUP_TARGETS

TTL_SEC = 600
MAX_QUEUED = 20
TAB_FRESH_SEC = 60
_queue_lock = threading.Lock()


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
    replace_file(tmp, path)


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
    with _queue_lock:                 # two people's "Take me there" at once
        items = [c for c in _load(p) if c.get("expires_at", 0) >= now]
        items.append(cmd)
        _save(p, items[-MAX_QUEUED:])
    return {"ok": True, "command": cmd}


def tab_path() -> Path:
    return queue_path().with_name("lexi_gui_tab.json")


def report_tab(tab: str, now=None) -> None:
    """The AI-Prowler window says which tab is open (gui_lexi.py), so Lexi beside it knows. Never raises."""
    try:
        p = tab_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"tab": str(tab)[:60], "at": time.time() if now is None else now}), encoding="utf-8")
        replace_file(tmp, p, tries=3)
    except OSError:
        pass


def open_tab(now=None) -> str:
    """The tab open in the AI-Prowler window right now; '' when the window isn't open."""
    try:
        d = json.loads(tab_path().read_text(encoding="utf-8"))
        fresh = (time.time() if now is None else now) - float(d["at"]) < TAB_FRESH_SEC
        return str(d["tab"]) if fresh else ""
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def known_show(tab: str, show: str) -> bool:
    """Only what the tab's own guide or a walk-through points at, or a set-up section: never words from outside."""
    from . import app_pages, howto
    p = app_pages.page("desktop_gui", tab)
    if show.startswith("@"):
        return show[1:] in SETUP_TARGETS
    return p is not None and (not show or show in [s["show"] for s in p["steps"]] or
                              any(s["tab"] == tab and s["at"] == show for g in howto.APPS["desktop_gui"].values() for s in g["steps"]))


def enqueue_show(user_id: str, tab: str, show: str = "", path=None, now=None, front=False, popup=None) -> dict:
    """Ask the AI-Prowler window to open a tab and light up a button there. front: asked for in an app, so the window comes to the front, with
    her popup as it was there (popup: open, closed, or None: leave it). No tab: the one that's open."""
    if not (front and not tab and not show) and not known_show(tab, show):
        return {"ok": False, "error": "unknown_target"}
    now = time.time() if now is None else now
    if not open_tab(now):
        return {"ok": False, "error": "window_closed"}
    p = Path(path) if path else queue_path()
    with _queue_lock:
        items = [c for c in _load(p) if c.get("expires_at", 0) >= now]
        items.append({"kind": "show", "user_id": str(user_id), "tab": tab, "show": show, "front": bool(front), "popup": popup,
                      "created_at": now, "expires_at": now + 30})
        _save(p, items[-MAX_QUEUED:])
    return {"ok": True, "at": now}


def enqueue_tour(user_id: str, tour_id: str, voice: bool = False, path=None, now=None, front=False, popup=None) -> dict:
    """Ask the AI-Prowler window to walk one of its own guides with Lexi's cursor (gui_tour.py, 2026-12-26)."""
    from . import howto
    if (howto.GUIDES.get(tour_id) or {}).get("app") != "desktop_gui":
        return {"ok": False, "error": "unknown_target"}
    now = time.time() if now is None else now
    if not open_tab(now):
        return {"ok": False, "error": "window_closed"}
    p = Path(path) if path else queue_path()
    with _queue_lock:
        items = [c for c in _load(p) if c.get("expires_at", 0) >= now]
        items.append({"kind": "tour", "user_id": str(user_id), "id": tour_id, "voice": bool(voice), "front": bool(front), "popup": popup, "created_at": now, "expires_at": now + 30})
        _save(p, items[-MAX_QUEUED:])
    return {"ok": True, "at": now}


def tour_path() -> Path:
    return queue_path().with_name("lexi_gui_tour.json")


def report_tour(tour_id: str, step: int, say: str, over="", now=None, box=None, bar=None) -> None:
    """The AI-Prowler window says where its walk-through is, so her popup can speak along, come back after, and not lie over the button (box:
    left, top, width, height in her page; bar: that of the words). over: "" while it goes on, then how it ended. Never raises."""
    try:
        p = tour_path()
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"id": tour_id, "step": step, "say": say, "over": over, "box": [round(float(v)) for v in box] if box else None,
                                   "bar": [round(float(v)) for v in bar] if bar else None, "at": time.time() if now is None else now}), encoding="utf-8")
        replace_file(tmp, p, tries=3)
    except (OSError, ValueError, TypeError):
        pass


def tour_state(since) -> dict | None:
    """The walk-through that started since then, or None (yet)."""
    try:
        d = json.loads(tour_path().read_text(encoding="utf-8"))
        return {k: d[k] for k in ("id", "step", "say", "over", "box", "bar")} if float(d["at"]) >= float(since) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def spot_path() -> Path:
    return queue_path().with_name("lexi_gui_spot.json")


def report_spot(box, now=None) -> None:
    """The AI-Prowler window says where the button is that it just framed: left, top, width, height in Lexi's page. Never raises."""
    try:
        p = spot_path()
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"box": [round(float(v)) for v in box], "at": time.time() if now is None else now}), encoding="utf-8")
        replace_file(tmp, p, tries=3)
    except (OSError, ValueError, TypeError):
        pass


def shown_spot(since) -> list | None:
    """The button framed since then, or None (yet)."""
    try:
        d = json.loads(spot_path().read_text(encoding="utf-8"))
        return [int(v) for v in d["box"]][:4] if float(d["at"]) >= float(since) and len(d["box"]) == 4 else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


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
        if c.get("kind") == "show":
            if known_show(str(c.get("tab") or ""), str(c.get("show") or "")) or c.get("front") is True and not c.get("tab") and not c.get("show"):
                out.append(c)
            continue
        if c.get("kind") == "tour":
            from . import howto
            if (howto.GUIDES.get(str(c.get("id") or "")) or {}).get("app") == "desktop_gui":
                out.append(c)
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


def to_front(app, popup=None) -> None:
    """The window over the others, and her popup as it was where this was asked. Never raises."""
    try:
        r = app.root
        if r.state() in ("iconic", "withdrawn"):
            r.deiconify()
        r.lift()
        # Windows doesn't let a program in the back take the front; being "always on top" for a moment it allows. Asked twice in that moment,
        # it still goes back to what it was before the first.
        waiting = getattr(r, "_lexi_front", None)
        was = waiting[1] if waiting else bool(r.attributes("-topmost"))
        if waiting:
            r.after_cancel(waiting[0])

        def back():
            r._lexi_front = None
            r.attributes("-topmost", was)
        r.attributes("-topmost", True)
        r._lexi_front = (r.after(400, back), was)
        r.focus_force()
        from . import open_tab
        if open_tab.allowed():                                    # and really the one in use, so typing goes there (2026-12-27)
            s = open_tab.Screen()
            s.front(s.w.top(r))
    except Exception:  # noqa: BLE001
        pass
    lexi = getattr(app, "_lexi_floating", None)
    if lexi is not None and popup is not None:
        try:
            lexi.popup(bool(popup))
        except Exception:  # noqa: BLE001
            pass


def apply_show(app, cmd: dict) -> dict:
    """Tk side of enqueue_show: her cursor goes to the tab, opens it, then to the button with the orange frame (gui_tour.py)."""
    from . import app_pages, gui_tour
    result = {"ok": False, "tab_selected": False, "found": None}
    try:
        if not cmd.get("tab"):                               # just the window
            return {"ok": True, "tab_selected": False}
        if find_tab_index(app.notebook, cmd["tab"]) is None:
            result["error"] = "tab_not_found"
            return result
        show, page = cmd.get("show") or "", app_pages.page("desktop_gui", cmd["tab"]) or {"steps": [], "label": cmd["tab"]}
        s = next((s for s in page["steps"] if s["show"] == show), None) if show else None
        say = f"{s['text']} {s['how']}".strip() if s else SETUP_TARGETS[show[1:]][0] + " is here." if show else ""
        gui_tour.walk(app, {"id": "show" if show else "tab", "title": "Here it is" if show else page["label"], "app": "desktop_gui",
                            "steps": [{"tab": cmd["tab"], "at": show, "say": say}]}, quiet=not show, found=lambda yes: result.update(found=yes))
        result.update(ok=True, tab_selected=True)
    except Exception as e:  # noqa: BLE001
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


def run_commands(app) -> int:
    """Does what is waiting in the queue; how many it were."""
    cmds = claim()
    for cmd in cmds:
        if cmd.get("front") is True:
            to_front(app, cmd.get("popup"))
        if cmd.get("kind") == "tour":
            from . import gui_tour
            gui_tour.start(app, cmd["id"], voice=bool(cmd.get("voice")))
        elif cmd.get("kind") == "show":
            apply_show(app, cmd)
        else:                                                # a set-up step's "Take me there": her cursor too (2026-12-26)
            from .app_pages import tab_key
            if not apply_show(app, {"tab": tab_key(cmd["tab"]), "show": "@" + cmd["module_id"]})["ok"]:
                apply_command(app, cmd)
    return len(cmds)


def start_polling(app, interval_ms: int = 1000) -> bool:
    """rag_gui hook: poll the queue from the Tk after-loop."""
    if getattr(app, "_lexi_bridge_polling", False):
        return True
    app._lexi_bridge_polling = True
    from . import gui_lexi
    gui_lexi.attach(app)             # the same floating Lexi as in the apps (2026-12-25)

    def _poll():
        try:
            run_commands(app)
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
