"""Finding and framing a button in the AI-Prowler window, for "What do I do next?" in Lexi's popup (2026-12-25, David: "including AI Prowler
GUI ... on each page"). The words come from app_pages.py / page_help.py, the same as in the apps; the popup is the apps' own (gui_lexi.py).
"""
from __future__ import annotations


def current_tab(notebook) -> str:
    from . import app_pages
    try:
        return app_pages.tab_key(notebook.tab(notebook.select(), "text"))
    except Exception:  # noqa: BLE001 - no tab yet
        return ""


def find(page, show: str):
    """The showing widget a step points at: '@email' is a set-up section, anything else the start of its words ("a|b": either)."""
    if not show:
        return None
    if show.startswith("@"):
        import setup_wizard as sw
        return sw.find_section(page, show[1:])
    want, todo = tuple(" ".join(s.split()) for s in show.split("|")), [page]
    while todo:
        w = todo.pop(0)
        try:
            words = " ".join(str(w.cget("text")).split())
        except Exception:  # noqa: BLE001 - a frame has no words
            words = ""
        if words and (words.startswith(want) or words.lstrip("▼▶▾▸ ").startswith(want)) and w.winfo_ismapped():
            return w
        todo = list(w.winfo_children()) + todo
    return None


def _scroll_to(w) -> None:
    inner, box = w, w.master
    while box is not None and box.winfo_class() != "Canvas":
        inner, box = box, box.master
    if box is None:
        return
    box.update_idletasks()
    if inner.winfo_height() > 1:
        box.yview_moveto(max(0.0, (w.winfo_rooty() - inner.winfo_rooty() - 60) / inner.winfo_height()))


def _light(root, w, ms: int = 6000):
    """A thick orange frame around the button for a few seconds (0: until the function it gives back is called). Drawn beside it, so its own looks and layout don't change."""
    import tkinter as tk
    parent, edges = w.master, []
    try:
        wide, high = w.winfo_width(), w.winfo_height()

        def at():
            return w.winfo_rootx() - parent.winfo_rootx(), w.winfo_rooty() - parent.winfo_rooty()
        x, y = at()
        # a row as low as the button itself would cut the frame off: draw it on what the row stands on
        while (min(x, y) < 4 or x + wide + 4 > parent.winfo_width() or y + high + 4 > parent.winfo_height()) and \
                parent.master is not None and parent.master.winfo_class() not in ("Canvas", "TNotebook"):
            parent = parent.master
            x, y = at()
        for box in ((x - 4, y - 4, wide + 8, 4), (x - 4, y + high, wide + 8, 4), (x - 4, y - 4, 4, high + 8), (x + wide, y - 4, 4, high + 8)):
            f = tk.Frame(parent, bg="#e08a00")
            f.place(x=box[0], y=box[1], width=box[2], height=box[3], bordermode="outside")
            f.lift()
            edges.append(f)
    except Exception:  # noqa: BLE001
        pass

    def off():
        for f in edges:
            try:
                f.destroy()
            except Exception:  # noqa: BLE001 - the page is gone
                pass
    if ms:
        root.after(ms, off)
    return off
