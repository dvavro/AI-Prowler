"""The "Lexi by person" window, beside Cost analysis on the Small Business tab (2026-12-25, David: show the owner what each person has used, and one
monthly limit per person, the same for everyone). It only reads and writes Lexi's own records on this PC; no AI call."""
from __future__ import annotations

from . import spending

COLS = ("Person", "Role", "Questions", "Cost this month")


def rows(now=None, members=None) -> list:
    out = []
    for r in spending.overview(now, members):
        out.append((r["id"], (r["name"], r["role"].replace("_", " "), r["questions"], f"${r['cost']:.2f}")))
    return out


def open_people(parent, on_close=None, members=None) -> dict:
    import tkinter as tk
    from tkinter import ttk
    win = tk.Toplevel(parent)
    win.title("Lexi by person")
    win.geometry("760x500")
    small = ("Arial", 9)
    head, status = tk.StringVar(), tk.StringVar()
    ttk.Label(win, textvariable=head, font=("Arial", 10, "bold"), wraplength=720, justify="left").pack(anchor="w", padx=10, pady=(10, 4))
    ttk.Label(win, font=small, foreground="gray", wraplength=720, justify="left", text=(
        "What Lexi's AI answers cost, for each person. They count in the monthly budget. Someone who reaches the limit still gets her free help "
        "(what to do next, what's pending, set-up) until next month. An empty limit means no limit; the monthly budget still applies. What people "
        "ask her is not shown or kept here.")).pack(anchor="w", padx=10)
    tv = ttk.Treeview(win, columns=COLS, show="headings", height=10, selectmode="none")
    for c, w in zip(COLS, (280, 150, 130, 150)):
        tv.heading(c, text=c)
        tv.column(c, width=w, anchor="w" if c in COLS[:2] else "e")
    tv.pack(fill="both", expand=True, padx=10, pady=8)

    def fill():
        tv.delete(*tv.get_children())
        try:
            data = rows(members=members)
        except Exception as e:  # noqa: BLE001
            head.set(f"Lexi's costs couldn't be read: {e}")
            return
        for i, vals in data:
            tv.insert("", "end", iid=i, values=vals)
        total = sum(r["cost"] for r in spending.people())
        head.set(f"Lexi this month: ${total:.2f} for {sum(v[2] for _, v in data)} questions" if total or data else
                 "Nobody has asked Lexi a question that used the AI this month.")

    now = spending.limit()
    var = tk.StringVar(value="" if now is None else f"{now:g}")
    r = ttk.Frame(win)
    r.pack(fill="x", padx=10, pady=2)
    ttk.Label(r, text="Monthly limit per person, the same for everyone   $", font=small).pack(side="left")
    ttk.Entry(r, textvariable=var, width=9).pack(side="left", padx=(2, 8))

    def save():
        try:
            got = spending.set_limit(var.get())
        except ValueError as e:
            status.set(str(e))
            return
        except Exception as e:  # noqa: BLE001
            status.set(f"That wasn't saved: {e}")
            return
        status.set("Saved: no limit per person." if got is None else f"Saved: ${got:.2f} a month for each person.")
    ttk.Button(r, text="Save", width=6, command=save).pack(side="left")

    def close():
        if on_close:
            try:
                on_close()
            except Exception:  # noqa: BLE001
                pass
        win.destroy()
    foot = ttk.Frame(win)
    foot.pack(fill="x", padx=10, pady=8)
    ttk.Button(foot, text="Refresh", command=fill).pack(side="left")
    ttk.Label(foot, textvariable=status, font=small, wraplength=480).pack(side="left", padx=10)
    ttk.Button(foot, text="Close", command=close).pack(side="right")
    win.protocol("WM_DELETE_WINDOW", close)
    fill()
    return {"win": win, "table": tv, "fill": fill, "head": head, "status": status, "limit": var, "save": save}
