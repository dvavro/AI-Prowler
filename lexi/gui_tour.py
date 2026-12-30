"""\"Show me" in the AI-Prowler window itself (2026-12-26): Lexi's cursor goes from tab to tab at a person's speed and points at each button while
the words stand on her bar. The same as web/tour.js does in the apps. She opens tabs and points; she never presses a button in the window.

The guides are howto_apps.WINDOW, their places the words of app_pages.DESKTOP (gui_help.find). Everything runs on Tk's own clock."""
from __future__ import annotations

import logging
import math
import time

from . import gui_bridge, gui_help, howto

log = logging.getLogger("lexi")
SPEED = 1.0                       # tests make it smaller
KEY = "#ff00fe"                   # this colour is see-through in the cursor's little window
TEAL, ORANGE = "#0b6871", "#e08a00"
_now = None


def start(app, guide_id: str, voice: bool = False):
    """Walk one guide of the window. A walk that is still going ends first."""
    g = howto.GUIDES.get(guide_id)
    return walk(app, g, voice) if g and g["app"] == "desktop_gui" else None


def walk(app, g, voice: bool = False, quiet: bool = False, found=None):
    """The same for steps that are no guide: going to one tab (quiet: her cursor only, no bar), or pointing at one button. found(yes): was it there?"""
    global _now
    if _now is not None:
        _now.end("again")
    guide_id = g["id"]
    try:
        _now = WindowTour(app, g, voice, quiet, found)
        return _now
    except Exception as e:  # noqa: BLE001
        log.warning("Lexi: couldn't show that in the window -- %s", e)
        gui_bridge.report_tour(guide_id, 0, "", over="stopped")
        return None


class WindowTour:
    def __init__(self, app, guide, voice, quiet=False, found=None):
        import tkinter as tk
        self.tk, self.app, self.root, self.nb, self.g, self.voice = tk, app, app.root, app.notebook, guide, voice
        self.steps, self.at, self.run, self.paused, self.over = guide["steps"], -1, 0, False, ""
        self.quiet, self.found = quiet, found or (lambda yes: None)
        self.unlight = lambda: None
        self.k = self.root.winfo_fpixels("1i") / 96.0
        r = self.root
        self.x, self.y = r.winfo_rootx() + r.winfo_width() * 0.75, r.winfo_rooty() + r.winfo_height() * 0.3
        self._bar()
        self._cursor()
        if not getattr(r, "_lexi_touch", None):                  # once for this window
            r._lexi_touch = r.bind_all("<ButtonPress>", lambda e: _now and _now._touched(e), add="+")
        self.step(0)

    # ---- what she shows herself with
    def _bar(self):
        tk, k = self.tk, self.k
        b = self.bar = tk.Frame(self.root, bg="#f7fafa", highlightbackground=TEAL, highlightthickness=max(2, round(2 * k)), padx=round(14 * k), pady=round(9 * k))
        head = tk.Frame(b, bg="#f7fafa")
        head.pack(fill="x")
        tk.Label(head, text=self.g["title"][0].upper() + self.g["title"][1:], bg="#f7fafa", fg="#0b5d66", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.count = tk.Label(head, bg="#f7fafa", fg="#4a5d64", font=("Segoe UI", 10))
        self.count.pack(side="right")
        self.words = tk.Label(b, bg="#f7fafa", fg="#16262c", font=("Segoe UI", 12), justify="left", anchor="w", wraplength=round(440 * k))
        self.words.pack(fill="x", pady=(round(3 * k), round(7 * k)))
        row = tk.Frame(b, bg="#f7fafa")
        row.pack(fill="x")

        def button(text, press, main=False, side="left"):
            w = tk.Button(row, text=text, command=press, font=("Segoe UI", 11, "bold" if main else "normal"), relief="solid", bd=1, padx=round(12 * k), pady=round(3 * k),
                          cursor="hand2", bg=TEAL if main else "white", fg="white" if main else "#123c4a", activebackground="#d7e7ea", activeforeground="#123c4a")
            w.pack(side=side, padx=(0, round(7 * k)) if side == "left" else 0)
            return w
        self.back_b, self.pause_b = button("Back", self.back), button("Pause", self.pause)
        self.next_b, self.stop_b = button("Next", self.next, True), button("Stop", lambda: self.end("stopped"), side="right")

    def _cursor(self):
        tk, k = self.tk, self.k
        c = self.cursor = tk.Toplevel(self.root, bg=KEY)
        c.withdraw()
        c.overrideredirect(True)
        c.transient(self.root)
        try:
            c.attributes("-transparentcolor", KEY)
        except tk.TclError:                                      # not Windows
            pass
        v = tk.Canvas(c, width=round(84 * k), height=round(60 * k), bg=KEY, highlightthickness=0, bd=0)
        v.pack()
        v.create_polygon(*[p * 1.15 * k + 2 for p in (0, 0, 0, 26, 7, 19.5, 11.5, 30, 16.5, 28, 12, 17.5, 22, 17.5)], fill=TEAL, outline="white", width=round(2 * k))
        t = v.create_text(round(51 * k), round(41 * k), text="Lexi", fill="white", font=("Segoe UI", 9, "bold"))
        x0, y0, x1, y1 = v.bbox(t)
        v.create_rectangle(x0 - 5 * k, y0 - 2 * k, x1 + 5 * k, y1 + 2 * k, fill=TEAL, outline="white", width=round(2 * k))
        v.tag_raise(t)
        self._put()
        c.deiconify()

    def _put(self):
        self.cursor.geometry(f"+{round(self.x)}+{round(self.y)}")

    # ---- time: a pause holds everything, a new step drops what the old one was waiting for
    def _after(self, ms, then):
        mine, left, last = self.run, [ms * SPEED], [time.monotonic()]

        def tick():
            if self.over or mine != self.run:
                return
            t = time.monotonic()
            if not self.paused:
                left[0] -= (t - last[0]) * 1000
            last[0] = t
            if left[0] <= 0 and not self.paused:
                self._safe(then)
            else:
                self.root.after(30, tick)
        self.root.after(1, tick)

    def _safe(self, what):
        try:
            what()
        except Exception as e:  # noqa: BLE001 - the page changed under her
            log.info("Lexi: walk-through stopped -- %s", e)
            self.end("stopped")

    def _move(self, x1, y1, then):
        x0, y0, mine = self.x, self.y, self.run
        far = math.hypot(x1 - x0, y1 - y0)
        ms = max(1.0, min(1300, 420 + far * 0.95 / self.k) * SPEED)
        bend, done, last = min(70, far * 0.13) * (-1 if x1 > x0 else 1), [0.0], [time.monotonic()]

        def frame():
            if self.over or mine != self.run:
                return
            t = time.monotonic()
            if not self.paused:
                done[0] += (t - last[0]) * 1000
            last[0] = t
            p = min(1.0, done[0] / ms)
            e = 4 * p ** 3 if p < 0.5 else 1 - (-2 * p + 2) ** 3 / 2
            self.x, self.y = x0 + (x1 - x0) * e, y0 + (y1 - y0) * e + math.sin(math.pi * e) * bend
            self._put()
            if p < 1:
                self.root.after(15, frame)
            else:
                self._safe(then)
        frame()

    # ---- one step
    def _light_tab(self, i):
        """The orange frame around the tab itself, as in the apps."""
        nb, r = self.nb, self.root
        ys = range(0, 60, 3)
        hits = [(x, y) for y in ys for x in range(0, nb.winfo_width(), 4) if self._tab_at(x, y) == i]
        if not hits:
            return lambda: None
        x0, x1 = min(h[0] for h in hits), max(h[0] for h in hits) + 4
        y0, y1 = min(h[1] for h in hits), max(h[1] for h in hits) + 3
        dx, dy = nb.winfo_rootx() - r.winfo_rootx(), nb.winfo_rooty() - r.winfo_rooty()
        edges = []
        for x, y, wide, high in ((x0, y0, x1 - x0, 3), (x0, y1 - 3, x1 - x0, 3), (x0, y0, 3, y1 - y0), (x1 - 3, y0, 3, y1 - y0)):
            f = self.tk.Frame(r, bg=ORANGE)
            f.place(x=dx + x, y=dy + y, width=wide, height=high)
            f.lift()
            edges.append(f)
        return lambda: [f.destroy() for f in edges]

    def _tab_at(self, x, y):
        try:
            return self.nb.index(f"@{x},{y}")
        except Exception:  # noqa: BLE001 - no tab there
            return None

    def _tab_spot(self, i):
        """Where the name of a tab is on the screen."""
        xs = []
        for y in (8, 14, 22, 30):
            xs = [x for x in range(2, self.nb.winfo_width(), 6) if self._tab_at(x, y) == i]
            if xs:
                return self.nb.winfo_rootx() + sum(xs) / len(xs), self.nb.winfo_rooty() + y
        return self.nb.winfo_rootx() + 40, self.nb.winfo_rooty() + 12

    def _dark(self):
        """The orange frame goes. The button may be gone already: the set-up list is drawn again when it's opened or saved (2026-12-30)."""
        off, self.unlight = self.unlight, lambda: None
        try:
            off()
        except Exception:  # noqa: BLE001
            pass

    def step(self, i):
        self.run += 1
        self._dark()
        self.at, self.paused = i, False
        if i >= len(self.steps):
            self.end("done")
            return
        s = self.steps[i]
        self._keys()
        idx = gui_bridge.find_tab_index(self.nb, s["tab"])
        if idx is None:
            self._stuck(f"The {s['tab'].title()} tab isn't in this window.")
            return
        if self.nb.index(self.nb.select()) == idx and not self.quiet:
            self._after(60, lambda: self._point(s))
            return
        self._say(s["say"] if not s["at"] else f"The {s['tab'].title()} tab.", low=True, tell=not s["at"])
        x, y = self._tab_spot(idx)

        def open_it():
            self.nb.select(idx)
            self._after(1100 if self.quiet else 350, then)

        def then():
            self._dark()
            if self.quiet:
                self.end("done")
            else:
                self._point(s)

        def there():
            self.unlight = self._light_tab(idx)
            self._after(300, open_it)
        self._move(x, y, there)

    def _point(self, s):
        if not s["at"]:
            self._say(s["say"], low=True)
            self._after(self._reading(s["say"]), self._on)
            return
        w = gui_help.find(self.root.nametowidget(self.nb.select()), s["at"])
        self.found(w is not None)
        if w is None:
            self._stuck("I can't see that button right now, so I'll stop here. It may be switched off on this PC.")
            return
        gui_help._scroll_to(w)

        def go():
            self.root.update_idletasks()
            y = w.winfo_rooty() - self.root.winfo_rooty() + w.winfo_height() / 2
            self._say(s["say"], low=y < self.root.winfo_height() * 0.52)
            self._move(w.winfo_rootx() + min(w.winfo_width() / 2, 120 * self.k), w.winfo_rooty() + min(w.winfo_height() * 0.6, 34 * self.k), lambda: self._there(w, s))
        self._after(80, go)

    def _there(self, w, s):
        if not w.winfo_exists():                                  # drawn again while her cursor was on its way: the new one
            w = gui_help.find(self.root.nametowidget(self.nb.select()), s["at"])
            if w is None:
                self._stuck("That button is gone right now, so I'll stop here.")
                return
        r, lexi, b = self.root, getattr(self.app, "_lexi_floating", None), self.bar
        if lexi is not None and self.g["id"] == "show":
            lexi.not_in_the_way(w)
        k = lexi._k() if lexi is not None else self.k             # her page's pixels
        gui_bridge.report_tour(self.g["id"], self.at, s["say"], box=[(w.winfo_rootx() - r.winfo_rootx()) / k, (w.winfo_rooty() - r.winfo_rooty()) / k,
                                                                     min(w.winfo_width() / k, 260), min(w.winfo_height() / k, 60)],
                               bar=[(b.winfo_rootx() - r.winfo_rootx()) / k, (b.winfo_rooty() - r.winfo_rooty()) / k, b.winfo_width() / k, b.winfo_height() / k])
        self.unlight = gui_help._light(self.root, w, 0) or (lambda: None)
        self._after(self._reading(s["say"]), self._on)

    def _reading(self, text):
        return max(2600, 1300 + len(text) * (85 if self.voice else 55))

    def _on(self):
        if self.at < len(self.steps) - 1:                         # the last one stays until Done
            self.step(self.at + 1)

    def _say(self, text, low=True, tell=True):
        if self.quiet:                                            # no words of her own here: they are in the popup
            self.cursor.lift()
            return
        self.words.configure(text=text)
        self.bar.place(relx=0.5, rely=1.0 if low else 0.0, y=-round(12 * self.k) if low else round(12 * self.k), anchor="s" if low else "n")
        self.bar.lift()
        self.cursor.lift()
        if tell:
            gui_bridge.report_tour(self.g["id"], self.at, text)

    def _stuck(self, text):
        self.run += 1
        if self.quiet:
            self.end("stopped")
            return
        self._say(text)
        self.pause_b.pack_forget()
        self.next_b.pack_forget()
        self.stop_b.configure(text="Close")

    # ---- the bar
    def _keys(self):
        last = self.at == len(self.steps) - 1
        self.count.configure(text=f"{self.at + 1} of {len(self.steps)}")
        self.back_b.configure(state="normal" if self.at else "disabled")
        self.pause_b.configure(text="Go on" if self.paused else "Pause")
        self.next_b.configure(text="Done" if last else "Next")

    def pause(self):
        self.paused = not self.paused
        self._keys()

    def back(self):
        if self.at > 0:
            if self.stop_b.cget("text") == "Close":
                self.stop_b.configure(text="Stop")
                self.pause_b.pack(side="left", padx=(0, round(7 * self.k)))
                self.next_b.pack(side="left")
            self.step(self.at - 1)

    def next(self):
        self.step(self.at + 1)

    def _touched(self, e):
        """The person's own hand comes first."""
        if self.over or self.quiet or self.paused or self.at >= len(self.steps) - 1:
            return
        w = str(getattr(e, "widget", ""))
        if not w.startswith((str(self.bar), str(self.cursor))):
            self.paused = True
            self._keys()

    def end(self, how):
        global _now
        if self.over:
            return
        self.over = how
        self.run += 1
        for f in (self.unlight, self.bar.destroy, self.cursor.destroy):
            try:
                f()
            except Exception:  # noqa: BLE001 - AI-Prowler is closing
                pass
        if not self.quiet:
            gui_bridge.report_tour(self.g["id"], self.at, "", over=how)
        if _now is self:
            _now = None
