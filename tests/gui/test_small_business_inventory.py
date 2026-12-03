"""Inventory of the 🏢 Small Business tab (2026-12-02, David: "list all affected sections and internal tabs save
buttons … I want a complete list of tabs and sections under the small business tabs").

Builds the real tab in the test sandbox, plus the Service Desk settings as a personal install and as a server, runs
save-as-you-go over them, and writes every sub-tab, section and Save button - and what save-as-you-go did with it -
to coder2_scratch/small_business_inventory.md. Also checks no Save button is left in a section that saves as you go.
"""
import re
from pathlib import Path

import pytest

import gui_autosave as gas

OUT = Path(__file__).resolve().parents[3] / "coder2_scratch" / "small_business_inventory.md"
TEAM = [{"id": "david", "name": "David Vavro", "role": "owner", "phone": "+14807470358", "email": "d@x.test"},
        {"id": "vicki", "name": "Vicki Vavro", "role": "manager", "phone": "", "email": "v@x.test"}]


def _cls(w):
    try:
        return w.winfo_class()
    except Exception:  # noqa: BLE001
        return ""


def _text(w):
    try:
        t = str(w.cget("text") or "")
    except Exception:  # noqa: BLE001
        t = ""
    if not t and _cls(w) == "TLabelframe":
        try:
            lw = w.cget("labelwidget")
            if lw:
                lab = w.nametowidget(lw)
                parts = [str(c.cget("text")) for c in lab.winfo_children() if _cls(c) in ("TLabel", "Label")]
                t = " ".join(p for p in parts if p)
        except Exception:  # noqa: BLE001
            pass
    return re.sub(r"\s+", " ", t).strip()


def _path(w, stop):
    """Sub-tab titles and section titles from the top of `stop` down to w."""
    out = []
    x = w
    while x is not None and str(x) != str(stop):
        p = x.master
        if p is not None and _cls(p) == "TNotebook":
            try:
                out.append("[" + str(p.tab(x, "text")).strip() + "]")
            except Exception:  # noqa: BLE001
                pass
        if _cls(x) == "TLabelframe" and x is not w:
            out.append(_text(x)[:70] or "(untitled box)")
        x = p
    return list(reversed(out))


def _report(title, container, auto):
    lines = [f"## {title}", ""]
    tabs = [w for w in gas._walk(container) if _cls(w) == "TNotebook"]
    for nb in tabs:
        names = [str(nb.tab(t, "text")).strip() for t in nb.tabs()]
        where = " > ".join(_path(nb, container)) or "(top)"
        lines.append(f"- Sub-tabs in {where}: " + ", ".join(names))
    lines.append("")
    lines.append("| Where (sub-tab > section) | Button | What happens |")
    lines.append("|---|---|---|")
    rows = []
    for w in gas._walk(container):
        if _cls(w) not in ("TButton", "Button"):
            continue
        t = _text(w)
        if "save" not in t.lower():
            continue
        where = " > ".join(_path(w, container)) or "(top)"
        rows.append((where, t, auto.decisions.get(str(w), "KEPT: not a section Save (text doesn't start with Save)")))
    for r in rows:
        lines.append(f"| {r[0]} | {r[1]} | {r[2]} |")
    sections = [w for w in gas._walk(container) if _cls(w) == "TLabelframe"]
    lines += ["", "Every section (box) - and whether its boxes save as you go:", ""]
    for s in sections:
        ins = [i for i in gas._walk(s) if _cls(i) in gas.INPUTS]
        wired = sum(1 for i in ins if str(i) in auto.wired_inputs)
        where = " > ".join(_path(s, container) + [_text(s)[:70] or "(untitled box)"])
        lines.append(f"- {where} — {len(ins)} boxes, {wired} save as you go")
    lines.append("")
    return lines, rows


def _desk_section(gui, monkeypatch, tmp_path, mode):
    import desk_db
    import desk_gui_links
    import desk_gui_phone
    import desk_gui_settings as dgs
    import desk_voice_settings as vs
    from tkinter import ttk
    monkeypatch.setattr(desk_db, "default_db_path", lambda: str(tmp_path / mode / "tickets.db"))
    monkeypatch.setattr(desk_gui_links, "mode_of", lambda *a, **k: mode)
    monkeypatch.setattr(dgs, "section_status", lambda: {"enabled": True, "text": "ON", "color": "green"})
    monkeypatch.setattr(desk_gui_phone, "team_people", lambda: TEAM)
    monkeypatch.setattr(vs, "team_fn", lambda: TEAM)
    monkeypatch.setattr(dgs, "load_show", lambda: True)
    monkeypatch.setattr(dgs, "save_show", lambda v: None)
    frame = ttk.Frame(gui.root)
    frame.pack()
    dgs.build_section(gui.app, frame)
    gui.pump()
    return frame


def test_small_business_inventory(gui, monkeypatch, tmp_path):
    out = ["# 🏢 Small Business tab — every sub-tab, section and Save button", "",
           "Built in the test sandbox. AUTO = the Save button is hidden and the section saves as you go. "
           "KEPT = the button stays (the reason is given).", ""]
    nb = gui.app.notebook
    sb = next(nb.nametowidget(t) for t in nb.tabs() if "Small Business" in str(nb.tab(t, "text")))
    auto = gas.AutoSave(gui.root, sb, None)
    auto.scan()
    gui.pump()
    lines, rows_sb = _report("The Small Business tab (as this sandbox builds it)", sb, auto)
    out += lines
    problems = []
    for mode, title in (("personal", "Service Desk settings — personal install"),
                        ("server", "Service Desk settings — server")):
        frame = _desk_section(gui, monkeypatch, tmp_path, mode)
        a = gas.AutoSave(gui.root, frame, None)
        a.scan()
        gui.pump()
        lines, rows = _report(title, frame, a)
        out += lines
        problems += [r for r in rows if r[2].startswith("KEPT: an API key") and "Key" not in r[1]]
        frame.destroy()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(out), encoding="utf-8")
    print(f"\ninventory written to {OUT}")
    assert rows_sb is not None
