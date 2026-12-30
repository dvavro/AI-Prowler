"""Lexi in the AI-Prowler window (2026-12-25, David: "treat Lexi in the AI-Prowler GUI just like in the estimator App ... keep the lexi
popup inside the AI-Prowler GUI window and connected to the floating lexi").

It IS the same floating Lexi as in the apps: web/widget.js, shown by the PC's own browser (Edge or Chrome) without tabs or address bar.
That page (web/window.html) lies exactly over the inside of the AI-Prowler window, and Windows cuts away all of it but her round picture and
her popup: the rest of AI-Prowler stays in sight and gets its own clicks. So her look, her popup, dragging, sizes, voice and moving face are
the apps' own and can't drift apart. `Overlay` keeps the page in place while the window moves, changes size or is minimized.

Until she's clicked there is no browser and no voice: a still picture of the same size, in the same place, stands in for her. When she has been
minimized and unused for ten minutes the still picture takes over again. "Use Lexi" on the first tab shows and hides her.
Started by gui_bridge.start_polling. A problem here never stops AI-Prowler from opening.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import quote, urlencode

from . import gui_bridge

log = logging.getLogger("lexi.gui_lexi")
TITLE = "Lexi for AI-Prowler|"           # window.html's title starts with this; it is how the page is found, and what it reports with
BUBBLE = 64                              # widget.js: her size at 1X, in web pixels, and where she starts
MARGIN, TOP = 8, 60
RIM = 2                                  # widget.js: the space around her round button; a "place" is that of the button with its rim
TICK_MS = 700
PHOTO = Path(__file__).with_name("web") / "media" / "lexi-home-pose.jpg"
OPEN_SEC = 45

PORTS = (8000, 8771)                     # AI-Prowler's own server when it runs; else Lexi's helper, on this PC only
START_SEC = 150
IDLE_SEC = 600
OWNER = "AIProwlerLexiFor"               # on her page's window: the AI-Prowler window it belongs to


def on_server() -> bool:
    from .gui_card import _install_mode
    return _install_mode() == "server"


def page_url(port: int, w: str, tab: str, spot=None, size: int = 1, bg: str = "", intent: str = "") -> str:
    """Her page over the AI-Prowler window (web/window.html). Personal: this PC itself, with a one-time code instead of a sign-in; never
    the internet (David, 2026-12-25). A company server: this PC's own server when it answers (port), else its address; each person signs in."""
    personal = not on_server()
    if port:
        base = f"http://127.0.0.1:{port}/lexi/"
    else:
        from .gui_card import lexi_url
        base = lexi_url()
    q = {"w": w, "tab": tab, "size": size, "bg": bg}
    if spot:
        q.update(x=round(spot[0]), y=round(spot[1]))
    if intent:
        q["intent"] = intent
    if personal:
        q["own"] = 1
        from .local_sign_in import make_code
        return base + "window.html?" + urlencode(q, quote_via=quote) + "#k=" + make_code()
    return base + "window.html?" + urlencode(q, quote_via=quote)


def full_url(port: int, tab: str, intent: str = "") -> str:
    """Her full page, for a PC with neither Edge nor Chrome."""
    from .gui_card import lexi_url
    if on_server() or not port:
        return lexi_url(intent)
    from .local_sign_in import make_code
    return f"http://127.0.0.1:{port}/lexi/?" + urlencode({"desk": 1, "tab": tab, **({"intent": intent} if intent else {})}, quote_via=quote) + \
        "#k=" + make_code()


class LocalServer:
    """Where Lexi answers on this PC. AI-Prowler's server only runs with a Bearer Token and a subscription that isn't blocked, because phones
    reach it. When it isn't running she gets a helper of her own: the same program, `--local-only`, on another port that the tunnel
    never reaches and that refuses everything but this PC. It is started by a click on her, and stops when AI-Prowler closes or when
    she hasn't been used for ten minutes."""

    def __init__(self, main_proc=lambda: None, ports=PORTS):
        self.main_proc, self.ports, self.proc, self.closed_since = main_proc, ports, None, None

    def answers(self, port: int, timeout: float = 2.0) -> bool:
        """An AI-Prowler that knows her way in runs there."""
        import urllib.request
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f"http://127.0.0.1:{port}/lexi-local", timeout=timeout) as r:
                return json.loads(r.read(500)).get("lexi_local") == 1
        except Exception:  # noqa: BLE001 - nothing there
            return False

    def _alive(self, p) -> bool:
        return p is not None and p.poll() is None

    def port(self) -> int:
        return next((p for p in self.ports if self.answers(p)), 0)

    def start(self):
        script = Path(__file__).resolve().parent.parent / "ai_prowler_mcp.py"
        logf = gui_bridge.queue_path().with_name("lexi_local_server.log")
        with open(logf, "w", encoding="utf-8") as out:
            # stdin stays open as long as this window lives: when it closes, the helper stops by itself
            self.proc = subprocess.Popen([sys.executable, "-u", str(script), "--transport", "http", "--port", str(self.ports[1]), "--local-only"],
                                         stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT,
                                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                                         env=dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8"))

    def ensure(self, wait: float = START_SEC) -> int:
        """The port she answers on, starting what is needed. 0: it didn't work. Slow: never on the window's own thread."""
        import time
        got, end, tries = self.port(), time.time() + wait, 0
        while not got and time.time() < end:
            if not self._alive(self.main_proc()) and not self._alive(self.proc):
                if tries == 2:
                    log.warning("Lexi's helper stopped twice: see lexi_local_server.log")
                    return 0
                tries += 1
                self.start()
            time.sleep(0.5)
            got = self.port()
        return got

    def stop(self):
        p, self.proc = self.proc, None
        if self._alive(p):
            try:
                p.stdin.close()              # it unloads her voice and ends
                p.wait(8)
            except Exception:  # noqa: BLE001
                p.kill()

    def rest(self, window_open: bool, now: float) -> bool:
        """Called now and then: stop the helper when she has been a still picture for a while. True when it stopped."""
        if window_open or not self._alive(self.proc):
            self.closed_since = None
            return False
        self.closed_since = self.closed_since or now
        if now - self.closed_since < IDLE_SEC:
            return False
        self.closed_since = None
        self.stop()
        return True


# ---- her page over the window -----------------------------------------------------------------------------------------
def browser() -> str:
    """The .exe of the PC's default browser when it can open a plain window (Chrome, Edge), else Edge, else ''."""
    if sys.platform != "win32":
        return ""
    import winreg

    def read(root, key, name=None):
        try:
            with winreg.OpenKey(root, key) as k:
                return str(winreg.QueryValueEx(k, name)[0])
        except OSError:
            return ""
    mine = read(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice", "ProgId")
    for exe in (["chrome.exe"] if mine.startswith("ChromeHTML") else []) + ["msedge.exe", "chrome.exe"]:
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            p = read(root, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + exe).strip('"')
            if p and os.path.isfile(p):
                return p
    return ""


def bubble_px(size: int, wide: float, high: float) -> float:
    """How large she is, in web pixels, in a window of this size (widget.js sizePx). Pure."""
    return max(BUBBLE, min(BUBBLE * size, wide * 0.7, high * 0.5))


def still_place(at, side: float, wide: float, high: float) -> tuple:
    """Her place, in web pixels: where she was dragged, else upper right, as in every app (widget.js homePos, clampPos). Pure."""
    whole = side + 2 * RIM
    x, y = at if at else (wide - whole - MARGIN, TOP)
    return max(4, min(x, wide - whole - 4)), max(4, min(y, high - whole - 4))


def read_title(title: str, w: str) -> dict | None:
    """What her page says about itself; None when it isn't her page (yet). Pure."""
    start = TITLE + w + "|"
    if not title.startswith(start):
        return None
    out = {"state": "wait", "dpr": 1.0, "inner": (0, 0), "at": None, "size": 1, "boxes": []}
    p = title[len(start):].split("|")
    try:
        out["state"] = p[0]
        if len(p) >= 7:
            out.update(dpr=float(p[1]), inner=(int(p[2]), int(p[3])), size=int(p[5]),
                       at=None if p[4] == "-" else tuple(float(v) for v in p[4].split(",")),
                       boxes=[tuple(float(v) for v in b.split(",")) for b in p[6].split(";") if b])
            if out["at"] and len(out["at"]) != 2 or any(len(b) != 5 for b in out["boxes"]):
                raise ValueError(title)
    except ValueError:
        return {**out, "state": "wait", "at": None, "boxes": []}
    return out


def cut(boxes, dpr: float, dx: int, dy: int) -> list:
    """The pieces of her page that stay: (left, top, right, bottom, corner) in screen pixels from the page window's own corner. Pure."""
    return [(round(dx + x * dpr), round(dy + y * dpr), round(dx + (x + wide) * dpr), round(dy + (y + high) * dpr), round(2 * r * dpr))
            for x, y, wide, high, r in boxes]


class Windows:
    """The few Windows calls that hold her page in place. Everything is in real screen pixels: `aware` first, once in each thread."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes as t
        self.c, self.w = ctypes, t
        u, g = self.u, self.g = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("gdi32")
        self.dwm = ctypes.WinDLL("dwmapi")
        self.proc = ctypes.WINFUNCTYPE(t.BOOL, t.HWND, t.LPARAM)
        i, p = ctypes.c_int, ctypes.c_void_p
        for name, args, back in (
                ("EnumWindows", [self.proc, t.LPARAM], t.BOOL), ("GetWindowTextW", [t.HWND, t.LPWSTR, i], i), ("GetClassNameW", [t.HWND, t.LPWSTR, i], i),
                ("IsWindow", [t.HWND], t.BOOL), ("IsWindowVisible", [t.HWND], t.BOOL), ("IsIconic", [t.HWND], t.BOOL), ("IsZoomed", [t.HWND], t.BOOL),
                ("GetWindowRect", [t.HWND, ctypes.POINTER(t.RECT)], t.BOOL), ("ShowWindow", [t.HWND, i], t.BOOL),
                ("PostMessageW", [t.HWND, t.UINT, t.WPARAM, t.LPARAM], t.BOOL), ("SetWindowPos", [t.HWND, t.HWND, i, i, i, i, t.UINT], t.BOOL),
                ("GetAncestor", [t.HWND, t.UINT], t.HWND), ("GetWindow", [t.HWND, t.UINT], t.HWND), ("GetForegroundWindow", [], t.HWND),
                ("SetForegroundWindow", [t.HWND], t.BOOL), ("FindWindowExW", [t.HWND, t.HWND, t.LPCWSTR, t.LPCWSTR], t.HWND),
                ("SetWindowRgn", [t.HWND, p, t.BOOL], i), ("GetWindowLongW", [t.HWND, i], t.LONG), ("SetWindowLongW", [t.HWND, i, t.LONG], t.LONG),
                ("SetPropW", [t.HWND, t.LPCWSTR, t.HANDLE], t.BOOL), ("GetPropW", [t.HWND, t.LPCWSTR], t.HANDLE)):
            f = getattr(u, name)
            f.argtypes, f.restype = args, back
        for name, args in (("CreateRoundRectRgn", [i] * 6), ("CreateRectRgn", [i] * 4), ("CreateEllipticRgn", [i] * 4)):
            f = getattr(g, name)
            f.argtypes, f.restype = args, p
        g.CombineRgn.argtypes, g.DeleteObject.argtypes = [p, p, p, i], [p]

    def aware(self):
        try:
            f = self.u.SetThreadDpiAwarenessContext
            f.argtypes, f.restype = [self.c.c_void_p], self.c.c_void_p
            f(-4)
        except Exception:  # noqa: BLE001 - before Windows 10
            pass

    def scale(self, h) -> float:
        try:
            return self.u.GetDpiForWindow(self.w.HWND(h)) / 96 or 1.0
        except Exception:  # noqa: BLE001 - before Windows 10
            return 1.0

    def title(self, h) -> str:
        b = self.c.create_unicode_buffer(600)
        self.u.GetWindowTextW(h, b, 600)
        return b.value

    def find(self, w: str):
        """Her page: by its title, or by its address while it is still loading."""
        found = []

        def look(h, _):
            if self.u.IsWindowVisible(h):
                t = self.title(h)
                if t.startswith(TITLE + w + "|") or ("w=" + w) in t:
                    found.append(h)
            return True
        self.u.EnumWindows(self.proc(look), 0)
        return found[0] if found else None

    def claim(self, h, top):
        self.u.SetPropW(h, OWNER, top)

    def strays(self) -> list:
        """[(window, does it say whose it was?)]: her pages whose AI-Prowler is gone. They show nothing and can't be clicked, but Windows
        draws a shadow and a line around each (the server, 2026-12-26)."""
        found = []

        def look(h, _):
            t = self.title(h)                                        # also the hidden ones, and one that lost its connection
            if t.startswith(TITLE) or "/lexi/window.html?w=" in t:
                name = self.c.create_unicode_buffer(40)
                self.u.GetClassNameW(h, name, 40)
                owner = self.u.GetPropW(h, OWNER)
                if name.value.startswith("Chrome_WidgetWin") and not (owner and self.u.IsWindow(owner)):
                    found.append((h, bool(owner)))
            return True
        self.u.EnumWindows(self.proc(look), 0)
        return found

    def there(self, h) -> bool:
        return bool(self.u.IsWindow(h))

    def away(self, h) -> bool:
        """AI-Prowler is minimized or hidden."""
        return bool(self.u.IsIconic(h)) or not self.u.IsWindowVisible(h)

    def box(self, h) -> tuple:
        r = self.w.RECT()
        self.u.GetWindowRect(h, self.c.byref(r))
        return r.left, r.top, r.right, r.bottom

    def inside(self, h, wide: float, high: float) -> tuple:
        """Where the page itself is in its window: (left, top, right, bottom) on the screen."""
        k = self.u.FindWindowExW(h, None, "Chrome_RenderWidgetHostHWND", None)
        if k:
            b = self.box(k)
            if b[2] > b[0] and b[3] > b[1]:
                return b
        o = self.box(h)
        side = max(0, round((o[2] - o[0] - wide) / 2))
        return o[0] + side, o[3] - side - round(high), o[0] + side + round(wide), o[3] - side

    def top(self, root):
        return self.u.GetAncestor(root.winfo_id(), 2)

    def move(self, h, x, y, wide, high):
        if self.u.IsZoomed(h):
            self.u.ShowWindow(h, 4)
        self.u.SetWindowPos(h, None, x, y, wide, high, 0x4 | 0x10)

    def pieces(self, h, pieces):
        """Cut the window down to these pieces; none: nothing of it shows and nothing of it can be clicked."""
        whole = self.g.CreateRectRgn(0, 0, 0, 0)
        for x, y, r, b, corner in pieces:
            one = self.g.CreateRoundRectRgn(x, y, r + 1, b + 1, corner, corner)
            self.g.CombineRgn(whole, whole, one, 2)
            self.g.DeleteObject(one)
        self.u.SetWindowRgn(h, whole, True)                         # Windows owns it from here
        self.bare(h)

    def bare(self, h):
        """Windows 11 paints the browser's coloured frame even where the page is cut away, over AI-Prowler. Not for this one. (Windows 10
        doesn't have these settings and doesn't paint it.) Its shadow stays: it lies on AI-Prowler's own, and without it (setting 2) the
        browser's title bar comes out over AI-Prowler."""
        for what, value in ((38, 1), (1029, 0), (34, 0xFFFFFFFE), (33, 1)):        # backdrop, the same before 22H2, border, corners
            try:
                v = self.c.c_uint(value)
                self.dwm.DwmSetWindowAttribute(self.w.HWND(h), what, self.c.byref(v), 4)
            except Exception:  # noqa: BLE001
                return

    def round(self, h, side: int):
        self.u.SetWindowRgn(h, self.g.CreateEllipticRgn(0, 0, side + 1, side + 1), True)

    def no_button(self, h):
        """No button of its own on the taskbar: it is a part of the AI-Prowler window."""
        style = self.u.GetWindowLongW(h, -20)
        self.u.ShowWindow(h, 0)
        self.u.SetWindowLongW(h, -20, style & ~0x40000 | 0x80)
        look = self.u.GetWindowLongW(h, -16)                          # nor its own close button, which Windows paints over AI-Prowler's
        self.u.SetWindowLongW(h, -16, self.c.c_long(look & ~0xB0000).value)
        self.u.SetWindowPos(h, None, 0, 0, 0, 0, 0x37)
        self.u.ShowWindow(h, 8)

    def show(self, h, yes: bool):
        self.u.ShowWindow(h, 8 if yes else 0)

    def order(self, h, top) -> bool:
        """Is one of the two being used? Then she lies over AI-Prowler."""
        return self.u.GetForegroundWindow() in (h, top)

    def on_top(self, top) -> bool:
        """AI-Prowler itself is kept over everything: by the person, or for the moment in which Lexi brings it to the front."""
        return bool(self.u.GetWindowLongW(top, -20) & 0x8)

    def under(self, h, top) -> bool:
        """Does AI-Prowler lie over her? (It came to the front without being clicked: "Go back to AI-Prowler", 2026-12-27.)"""
        up = top
        for _ in range(2000):
            up = self.u.GetWindow(up, 3)
            if up == h:
                return False
            if not up:
                return True
        return False

    def over(self, h, top, near: bool):
        """Being used: over everything, so a click on AI-Prowler never hides her for a moment. Else right over AI-Prowler and under
        whatever else is in front of it. (Making her page belong to the AI-Prowler window would tie the whole browser to it: a busy
        AI-Prowler would freeze every browser window.)"""
        flags = 0x1 | 0x2 | 0x10
        always = self.on_top(top)
        self.u.SetWindowPos(h, -1 if near or always else -2, 0, 0, 0, 0, flags)
        if not near:
            up = self.u.GetWindow(top, 3)
            while up and (up == h or not self.u.IsWindowVisible(up)):
                up = self.u.GetWindow(up, 3)
            if up and not always and self.u.GetWindowLongW(up, -20) & 0x8:
                up = None                                          # only always-on-top windows are over it
            self.u.SetWindowPos(h, up or 0, 0, 0, 0, 0, flags)
            if not always and self.under(h, top):                      # Windows refuses a place next to a program that runs as administrator
                self.u.SetWindowPos(h, top, 0, 0, 0, 0, flags)         # (Task Manager): she goes right under AI-Prowler, and it under her
                self.u.SetWindowPos(top, h, 0, 0, 0, 0, flags | 0x4000)

    def front(self, h):
        self.u.SetForegroundWindow(h)

    def close(self, h):
        self.u.PostMessageW(h, 0x10, 0, 0)


class Overlay(threading.Thread):
    """Holds her page over the inside of the AI-Prowler window. A thread of its own: it also runs while the window is being dragged or is busy."""

    def __init__(self, windows, top, inner, w):
        super().__init__(daemon=True, name="lexi-overlay")
        self.win, self.top, self.inner, self.w = windows, top, inner, w
        self.page, self.told, self.live, self.over, self.quit = None, None, False, False, False
        self.small_since = None
        self._edge = self._asked = self._cut = self._near = None
        self._tries, self._hidden, self._lifted = 0, False, 0

    def run(self):
        try:
            self.win.aware()
            end = time.time() + OPEN_SEC
            while not self.quit and self.page is None and time.time() < end:
                self.page = self.win.find(self.w)
                if self.page is None:
                    time.sleep(0.015)
            if self.page is None:
                return
            self.win.claim(self.page, self.top)
            self.win.pieces(self.page, [])
            self.win.no_button(self.page)
            moved = time.time()
            while not self.quit and self.win.there(self.page) and self.win.there(self.top):
                if self.step(time.time()):
                    moved = time.time()
                time.sleep(0.01 if time.time() - moved < 2 else 0.03)
        except Exception as e:  # noqa: BLE001
            log.warning("Lexi: her page lost its place -- %s", e)
        finally:
            try:
                if self.page is not None and self.win.there(self.page):
                    self.win.close(self.page)                        # first: when AI-Prowler closes there may be no time for more
                    self.win.pieces(self.page, [])
            except Exception:  # noqa: BLE001
                pass
            self.over = True

    def step(self, now: float) -> bool:
        """One look. True when something changed."""
        w, h = self.win, self.page
        told = read_title(w.title(h), self.w)
        if told is not None:
            self.told = told
        t = self.told
        if t is None:
            return True
        if t["state"] == "gone":
            self.quit = True
            return True
        if t["state"] != "small":
            self.small_since = None
        elif self.small_since is None:
            self.small_since = now
        if w.away(self.top):
            if not self._hidden:
                self._hidden = True
                w.show(h, False)
            return False
        if self._hidden:
            self._hidden, self._near = False, None
            w.show(h, True)
        changed = False
        o, wide, high = w.box(h), t["inner"][0] * t["dpr"], t["inner"][1] * t["dpr"]
        page = w.inside(h, wide, high)
        if abs(page[2] - page[0] - wide) <= 2 and abs(page[3] - page[1] - high) <= 2:       # not while it is changing size
            self._edge = (page[0] - o[0], page[1] - o[1], o[2] - page[2], o[3] - page[3])    # its title bar and borders
        if self._edge is None:
            return True
        el, et, er, eb = self._edge
        i = w.box(self.inner)
        want = (i[0] - el, i[1] - et, i[2] + er, i[3] + eb)
        if want != self._asked:
            self._asked, self._tries = want, 0
        if o != want and self._tries < 5:
            self._tries += 1
            w.move(h, want[0], want[1], want[2] - want[0], want[3] - want[1])
            changed = True
        pieces = cut(t["boxes"], t["dpr"], el, et)
        if pieces != self._cut:
            self._cut = pieces
            w.pieces(h, pieces)
            changed = True
        near = (w.order(h, self.top), w.on_top(self.top))
        if near != self._near or (now - self._lifted > 0.1 and w.under(h, self.top)):
            self._near, self._lifted = near, now
            w.over(h, self.top, near[0])
        if pieces and not self.live:
            self.live = True
            w.front(h)                                             # she was clicked: Esc, Tab and typing are hers
        return changed


# ---- her still picture ---------------------------------------------------------------------------------------------------
def _where_file() -> Path:
    return gui_bridge.queue_path().with_name("lexi_gui_place.json")


def round_photo(side: int, behind: str, k: float = 1.0):
    """The apps' round button as a picture (widget.js .lx-bubble): the photo, the green dot, the teal ring. `k`: screen pixels for one web pixel."""
    from PIL import Image, ImageDraw
    n = 4
    big, ring = side * n, round(3 * k * n)
    inner = big - 2 * ring
    im = Image.open(PHOTO).convert("RGB")
    top = round((im.height - im.width) / 2)                        # the middle, as her live picture shows it (stage.js)
    face = im.crop((0, top, im.width, top + im.width)).resize((inner, inner), Image.LANCZOS)
    away, dot, edge = max(2, 0.15 * inner / n / k - 7) * k * n, 14 * k * n, 2 * k * n
    a = inner - away - dot - 2 * edge
    d = ImageDraw.Draw(face)
    d.ellipse((a, a, a + dot + 2 * edge, a + dot + 2 * edge), fill="white")
    d.ellipse((a + edge, a + edge, a + edge + dot, a + edge + dot), fill="#7fb069")
    mask = Image.new("L", (inner, inner), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, inner - 1, inner - 1), fill=255)
    out = Image.new("RGB", (big, big), behind)
    ImageDraw.Draw(out).ellipse((0, 0, big - 1, big - 1), fill="#0e7c86")
    out.paste(face, (ring, ring), mask)
    return out.resize((side, side), Image.LANCZOS)


class FloatingLexi:
    def __init__(self, app, windows=None, start=None, local=None, overlay=Overlay):
        import tkinter as tk
        self.tk, self.app, self.root, self.notebook = tk, app, app.root, app.notebook
        self.windows, self.make_overlay = windows, overlay
        self.start = start or (lambda args: subprocess.Popen(args, close_fds=True))
        self.local = local or LocalServer(lambda: getattr(app, "_http_server_proc", None))
        self.busy, self.overlay, self.note = False, None, None
        self.shown, self.told, self.count, self.drag, self.drawn = False, ("", 0), 0, None, None
        self.at, self.size = self._read_place()
        self.unnamed = set()
        self.face = tk.Label(self.root, bd=0, highlightthickness=0, padx=0, pady=0, cursor="hand2")
        self.face.bind("<ButtonPress-1>", self._press)
        self.face.bind("<B1-Motion>", self._move)
        self.face.bind("<ButtonRelease-1>", self._release)
        self.root.bind("<Configure>", self._resized, add="+")
        import atexit
        atexit.register(self.close)
        self._tick()

    # -- showing, hiding, where. Places are in web pixels from the upper left of the window's inside, as the page keeps them.
    def _read_place(self):
        try:
            d = json.loads(_where_file().read_text(encoding="utf-8"))
            size = int(d.get("size", 1))
            at = (float(d["left"]), float(d["top"])) if d.get("left") is not None else None
            return at, size if 1 <= size <= 4 else 1
        except Exception:  # noqa: BLE001 - never moved
            return None, 1

    def _keep_place(self, at, size):
        if (at, size) == (self.at, self.size):
            return
        self.at, self.size = at, size
        try:
            _where_file().parent.mkdir(parents=True, exist_ok=True)
            _where_file().write_text(json.dumps({"left": at[0] if at else None, "top": at[1] if at else None, "size": size}), encoding="utf-8")
        except OSError:
            pass

    def _k(self) -> float:
        w = self._win()
        return w.scale(self.root.winfo_id()) if w else 1.0

    def _behind(self) -> str:
        from tkinter import ttk
        c = ttk.Style(self.root).lookup("TFrame", "background") or self.root.cget("background")
        return "#%02x%02x%02x" % tuple(v // 256 for v in self.root.winfo_rgb(c))

    def _put(self):
        k = self._k()
        wide, high = self.root.winfo_width() / k, self.root.winfo_height() / k
        side = bubble_px(self.size, wide, high)
        px, behind = round(side * k), self._behind()
        if self.drawn != (px, behind):
            self.drawn = (px, behind)
            self.face.configure(bg=behind)
            try:
                from PIL import ImageTk
                self.photo = ImageTk.PhotoImage(round_photo(px, behind, k), master=self.root)
                self.face.configure(image=self.photo)
                if self._win():
                    self._win().round(self.face.winfo_id(), px)
            except Exception as e:  # noqa: BLE001 - no picture: a plain button does the same
                log.info("Lexi: no picture in the window -- %s", e)
                self.face.configure(text="Lexi", bg="#0e7c86", fg="white", font=("Segoe UI", 12, "bold"))
        x, y = still_place(self.at, side, wide, high)
        self.face.place(x=round((x + RIM) * k), y=round((y + RIM) * k), width=px, height=px)
        self.face.lift()
        self.shown = True

    def _hide(self):
        self.face.place_forget()
        self._say("")
        self.shown = False

    def _resized(self, e):
        if e.widget is self.root and self.shown and self.drag is None:
            try:
                self._put()
            except Exception:  # noqa: BLE001 - AI-Prowler is closing
                self.shown = False

    def _say(self, words, state="Starting"):
        """Her popup, before the real one is there: same place, same look."""
        if self.note is not None:
            self.note.destroy()
            self.note = None
        if not words:
            return
        k = self._k()
        n = self.note = self.tk.Frame(self.root, bg="white", highlightbackground="#d7e2e6", highlightthickness=1, padx=round(12 * k), pady=round(10 * k))
        head = self.tk.Frame(n, bg="white")
        head.pack(fill="x")
        self.tk.Label(head, text="Lexi", bg="white", fg="#16262c", font=("Segoe UI", 11, "bold")).pack(side="left")
        self.tk.Label(head, text=state, bg="white", fg="#0e7c86", font=("Segoe UI", 10, "bold")).pack(side="right")
        n.words = self.tk.Label(n, text=words, bg="white", fg="#16262c", font=("Segoe UI", 11), justify="left", anchor="w", wraplength=round(300 * k))
        n.words.pack(fill="x", pady=(round(6 * k), 0))
        n.update_idletasks()
        side = self.drawn[0] if self.drawn else round(BUBBLE * k)
        wide, high = round(330 * k), n.winfo_reqheight()
        info = self.face.place_info()
        fx, fy = int(float(info.get("x", 0))), int(float(info.get("y", 0)))
        below = fy + side / 2 < self.root.winfo_height() / 2
        rim = round(RIM * k)
        n.place(x=max(round(8 * k), fx + side + rim - wide), y=fy - rim + side + round(8 * k) if below else fy + side + rim - round(72 * k) - high, width=wide)
        n.lift()

    def _press(self, e):
        info = self.face.place_info()
        self.drag = (e.x_root, e.y_root, int(float(info["x"])), int(float(info["y"])), False)

    def _move(self, e):
        if self.drag is None or self.busy:
            return
        x0, y0, fx, fy, moved = self.drag
        dx, dy = e.x_root - x0, e.y_root - y0
        if not moved and abs(dx) + abs(dy) < 7:
            return
        self.drag = (x0, y0, fx, fy, True)
        self._say("")
        k = self._k()
        wide, high = self.root.winfo_width() / k, self.root.winfo_height() / k
        x, y = still_place(((fx + dx) / k - RIM, (fy + dy) / k - RIM), bubble_px(self.size, wide, high), wide, high)
        self.dragged = (round(x), round(y))
        self.face.place(x=round((x + RIM) * k), y=round((y + RIM) * k))

    def _release(self, e):
        d, self.drag = self.drag, None
        if d is None:
            return
        if d[4]:
            self._keep_place(self.dragged, self.size)
        else:
            self.open()

    def wanted(self) -> bool:
        from .settings import SettingsStore
        return bool(SettingsStore().get("owner", "desktop").get("enabled", True))

    def tab(self) -> str:
        from .gui_help import current_tab
        return current_tab(self.notebook)

    def _tick(self):
        """Which tab is open (for Lexi), and is she still wanted?"""
        try:
            want = self.wanted()
            if not want and self.overlay is not None:
                self._shut()
            if want and not self.shown and self.overlay is None:
                self._put()
            elif not want and self.shown:
                self._hide()
            elif self.shown and self.drag is None:
                self._put()                                          # another theme, another screen
            self.count += 1
            tab = self.tab() if want else ""
            if want and (tab != self.told[0] or self.count - self.told[1] > 20):
                gui_bridge.report_tab(tab)
                self.told = (tab, self.count)
            elif not want and self.told[0]:
                gui_bridge.report_tab("")
                self.told = ("", self.count)
            if self.count in (2, 8) or self.count % 80 == 0:
                self._sweep()
            if self.count % 40 == 0 and self.local.proc is not None and not self.busy:
                self._aside(self.local.rest, self.overlay is not None, time.time())
        except Exception as e:  # noqa: BLE001
            log.info("Lexi: %s", e)
        try:
            self.root.after(TICK_MS, self._tick)
        except Exception:  # noqa: BLE001 - AI-Prowler is closing
            pass

    def _sweep(self):
        """Closes a page that an AI-Prowler left behind (it was stopped, or an older one closed). One that doesn't say whose it is may
        belong to another AI-Prowler that is just opening it: only when it is still so the next time."""
        if self._win() is None:
            return
        nameless = set()
        for h, named in self.windows.strays():
            if named or h in self.unnamed:
                self.windows.close(h)
            else:
                nameless.add(h)
        self.unnamed = nameless

    @staticmethod
    def _aside(what, *args):
        threading.Thread(target=what, args=args, daemon=True).start()

    # -- the real one
    def _win(self):
        if self.windows is None and sys.platform == "win32":
            self.windows = Windows()
        return self.windows

    def open(self, intent: str = "") -> str:
        """She was clicked: the real Lexi, popup open. With an intent ("next", "setup") she starts on that right away."""
        if self.busy:
            return "starting"
        o = self.overlay
        if o is not None:
            told = o.told or {}
            if not intent and told.get("state") == "open":
                self.windows.front(o.page)
                return "front"
            self._shut()                                             # the conversation is kept; the new page opens with the popup
        gui_bridge.report_tab(self.tab())
        self.busy = True
        self._put()
        self._say("One moment, I'm coming…")
        box = []
        threading.Thread(target=lambda: box.append(self._ensure()), daemon=True).start()

        def wait(n=0):
            if not box:
                if n == 25:                         # five seconds: the first start loads all of AI-Prowler
                    self._say("One moment, I'm coming. The first time takes up to a minute…")
                self.root.after(200, lambda: wait(n + 1))
                return
            if box[0] or on_server():
                self._launch(intent, box[0])
            else:
                self._sorry("I couldn't start. Close AI-Prowler, open it again, and click me once more.")
        self.root.after(50, wait)
        return "starting"

    def popup(self, want: bool):
        """Her popup as it was in the app they came from: open stays open, closed stays closed (2026-12-26)."""
        o = self.overlay
        if want:
            if not self.busy and not (o is not None and (o.told or {}).get("state") == "open"):
                self.open("here")                                    # no greeting: they were talking already
        elif o is not None:
            self._shut()

    def _sorry(self, words):
        self.busy = False
        self._say(words, "Offline")
        self.root.after(12000, lambda: self.busy or self._say(""))

    def _ensure(self) -> int:
        try:
            if on_server():
                return next((p for p in self.local.ports[:1] if self.local.answers(p)), 0)
            return self.local.ensure()
        except Exception as e:  # noqa: BLE001
            log.warning("Lexi: she couldn't be started on this PC -- %s", e)
            return 0

    def _launch(self, intent, port) -> str:
        tab = self.tab()
        try:
            exe = browser() if self._win() else ""
            if exe:
                name = secrets.token_hex(8)
                k, wide, high = self._k(), self.root.winfo_width(), self.root.winfo_height()
                self.overlay = self.make_overlay(self.windows, self.windows.top(self.root), self.root.winfo_id(), name)
                self.overlay.start()
                self.start([exe, "--app=" + page_url(port, name, tab, self.at, self.size, self._behind()[1:], intent),
                            f"--window-size={round(wide / k)},{round(high / k)}", "--window-position=-32000,-32000"])
                self._watch(time.time() + OPEN_SEC)
                return "window"
        except Exception as e:  # noqa: BLE001
            log.warning("Lexi: couldn't open her page -- %s", e)
            self._shut()
        self.busy = False
        self._say("")
        webbrowser.open(full_url(port, tab, intent))
        return "browser"

    def _watch(self, end):
        """Changes places with the real one when it's there, and back when it's gone."""
        o = self.overlay
        if o is None:
            return
        try:
            if o.told and o.live:
                if self.shown:
                    self._hide()
                self.busy = False
                self._keep_place(o.told["at"], o.told["size"])
                if o.small_since and time.time() - o.small_since > IDLE_SEC:
                    o.quit = True                                    # unused: the still picture again, and the helper stops
                    self._aside(self.local.stop)
            if o.over:
                was = o.live
                self.overlay = None
                self._put()
                if was:
                    self.busy = False
                    self._say("")
                else:
                    self._sorry("My page didn't open. Please click me once more.")
                return
            if not o.live and time.time() > end:
                o.quit = True
            self.root.after(100, lambda: self._watch(end))
        except Exception as e:  # noqa: BLE001 - AI-Prowler is closing
            log.info("Lexi: %s", e)

    def _shut(self):
        """The real one goes, the still picture stays or comes back."""
        o, self.overlay = self.overlay, None
        self.busy = False
        if o is not None:
            if o.told and o.live:
                self._keep_place(o.told["at"], o.told["size"])
            o.quit = True
            if o.is_alive():
                o.join(1)

    def leave(self):
        """AI-Prowler is closing: her page goes first. It ends itself so abruptly (os._exit) that nothing after it is certain to run."""
        o = self.overlay
        if o is not None:
            o.quit = True
            if o.is_alive():
                o.join(1)

    def close(self):
        """AI-Prowler closes."""
        self.leave()
        self.local.stop()

    def not_in_the_way(self, widget):
        """Lexi is pointing at something: her page learns where it is, and she moves aside when she covers it."""
        try:
            if self.overlay is None or not self.overlay.live:
                return
            k = self._k()
            gui_bridge.report_spot([(widget.winfo_rootx() - self.root.winfo_rootx()) / k, (widget.winfo_rooty() - self.root.winfo_rooty()) / k,
                                    widget.winfo_width() / k, widget.winfo_height() / k])
        except Exception as e:  # noqa: BLE001
            log.info("Lexi: %s", e)


def attach(app):
    """Put Lexi in the AI-Prowler window, once."""
    try:
        have = getattr(app, "_lexi_floating", None)
        if have is None:
            if not app.notebook.winfo_manager():
                app.root.after(500, lambda: attach(app))
                return None
            have = app._lexi_floating = FloatingLexi(app)
        return have
    except Exception as e:  # noqa: BLE001
        log.warning("Lexi: she isn't in the window -- %s", e)
        return None
