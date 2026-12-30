"""Back to the app page that is open already, instead of a second one beside it (2026-12-27: "it should always just go back to the already
open estimator app if one is opened because the user may want to proceed with what he was already doing in that app").

A web page can't bring another browser tab to the front, Windows can: this looks through the browser windows of this PC for a tab with the
app's name, opens that tab and puts its window in front. Only the names of the tabs are looked at, and nothing is kept.

Someone may be using the app from another PC; then the browser windows here are not theirs. A page therefore puts a word of its own into its
title for a moment (`mark`), and only when that word is seen here is anything done. Her page in the AI-Prowler window is always on this PC."""
import logging
import os
import re
import subprocess
import sys
import time

log = logging.getLogger("ai_prowler.lexi")
TITLES = {"jobs": "AI-Prowler Jobs", "crm": "AI-Prowler CRM", "desk": "AI-Prowler Service Desk", "estimator": "AI-Prowler Estimator",
          "hr_admin": "AI-Prowler HR Admin", "hr_portal": "AI-Prowler HR Portal", "remote": "AI-Prowler Remote"}
MARK_SEC, LOOK_SEC = 0.8, 6

# The tabs of these windows through Windows' own accessibility: down the browser's frame, never into a page.
_FIND = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]; $T = [System.Windows.Automation.ControlType]
$all = [System.Windows.Automation.Condition]::TrueCondition; $kids = [System.Windows.Automation.TreeScope]::Children
$name = $env:LEXI_TAB_NAME
foreach ($h in $env:LEXI_TAB_WINDOWS.Split(',')) {
  try {
    $next = New-Object System.Collections.Queue; $next.Enqueue(@($A::FromHandle([IntPtr][long]$h), 0)); $n = 0
    while ($next.Count -and $n -lt 1500) {
      $e, $deep = $next.Dequeue(); $n++
      foreach ($c in $e.FindAll($kids, $all)) {
        $i = $c.Current
        if ($i.ControlType -eq $T::TabItem) {
          if ($i.Name -eq $name -or $i.Name.StartsWith($name + ' - ')) {
            if ($env:LEXI_TAB_LOOK -ne '1') {
              $p = $null
              if ($c.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select() }
              elseif ($c.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke() }
              else { continue }
            }
            Write-Output ('tab ' + $h); exit 0
          }
        } elseif ($deep -lt 14 -and $i.ControlType -ne $T::Document -and $i.ClassName -ne 'Chrome_RenderWidgetHostHWND') { $next.Enqueue(@($c, ($deep + 1))) }
      }
    }
  } catch { }
}
Write-Output 'none'
"""


def allowed() -> bool:
    return sys.platform == "win32" and os.environ.get("AIPROWLER_LEXI_TABS") != "0" and not os.environ.get("AIPROWLER_TEST_STATE_DIR")


def is_on(title: str, name: str) -> bool:
    """Is this the title of a browser window whose open tab has this name? Edge adds "and 7 more pages - Personal - Microsoft Edge"."""
    return title == name or title.startswith((name + " - ", name + " and ", name + " \u2014 "))


def find_tab(handles, name, look=False, timeout=LOOK_SEC) -> int:
    """Opens the tab with this name in one of these windows (look: only finds it); its window, or 0."""
    if not handles:
        return 0
    env = dict(os.environ, LEXI_TAB_NAME=name, LEXI_TAB_WINDOWS=",".join(str(int(h)) for h in handles), LEXI_TAB_LOOK="1" if look else "0")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _FIND], env=env, stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    line = next((x for x in r.stdout.splitlines() if x.startswith("tab ")), "")
    return int(line[4:]) if line else 0


class Screen:
    """The browser windows of this PC."""

    def __init__(self):
        from .gui_lexi import Windows
        self.w = w = Windows()
        w.u.SwitchToThisWindow.argtypes, w.u.SwitchToThisWindow.restype = [w.w.HWND, w.w.BOOL], None

    def browsers(self) -> list:
        """[(window, title)], the one used last first. Not her own page in the AI-Prowler window."""
        w, found = self.w, []

        def look(h, _):
            if w.u.IsWindowVisible(h):
                b = w.c.create_unicode_buffer(60)
                w.u.GetClassNameW(h, b, 60)
                t = w.title(h)
                if t and b.value.startswith(("Chrome_WidgetWin_1", "MozillaWindowClass")) and not t.startswith("Lexi for AI-Prowler"):
                    found.append((h, t))
            return True
        w.u.EnumWindows(w.proc(look), 0)
        return found

    def front(self, h) -> bool:
        """Windows lets only the program that is being used put a window in front, so this one first does something: a key that no keyboard has."""
        u, c = self.w.u, self.w.c
        if u.IsIconic(h):
            u.ShowWindow(h, 9)
        if u.GetForegroundWindow() == h:
            return True
        u.keybd_event(0xE8, 0, 0, 0)
        u.keybd_event(0xE8, 0, 2, 0)
        u.SetForegroundWindow(h)
        if u.GetForegroundWindow() != h:
            u.SwitchToThisWindow(h, True)                            # as Alt+Tab does
        if u.GetForegroundWindow() != h:                             # a program that runs as administrator is in use: at least over the others
            on_top = u.GetWindowLongW(h, -20) & 0x8
            u.SetWindowPos(h, -1, 0, 0, 0, 0, 0x13)
            if not on_top:
                u.SetWindowPos(h, -2, 0, 0, 0, 0, 0x13)
        return u.GetForegroundWindow() == h


def is_here(mark: str, s=None):
    """The browser window on this PC whose title has the page's word in it for a moment; None: the page is open on another device."""
    if not re.fullmatch(r"Lexi [a-z0-9]{8,20}", mark) or (s is None and not allowed()):
        return None
    s, end = s or Screen(), time.time() + MARK_SEC
    while True:
        h = next((h for h, t in s.browsers() if mark in t), None)
        if h is not None or time.time() > end:
            return h
        time.sleep(0.05)


def bring(app: str, mark: str = "", beside: bool = False, screen=None, find=find_tab) -> str:
    """The app's open page in front of everything: "front". "": none is open. "elsewhere": the one who asks isn't at this PC."""
    name = TITLES.get(app)
    if not name or (screen is None and not allowed()):
        return ""
    if not beside and not re.fullmatch(r"Lexi [a-z0-9]{8,20}", mark):
        return "elsewhere"
    try:
        s = screen or Screen()
        mine = None
        if not beside:
            mine = is_here(mark, s)
            if mine is None:
                return "elsewhere"
        there = s.browsers()
        h = next((h for h, t in there if h != mine and is_on(t, name)), None)
        if h is None:                                               # behind another tab: the window it is in first, when it's the same browser
            h = find([x for x, _ in there], name)
        if not h:
            return ""
        s.front(h)
        return "front"
    except Exception as e:  # noqa: BLE001 - a new page opens instead
        log.info("Lexi: couldn't look for the open page -- %s", e)
        return ""


def good_route(app: str, route: str) -> str:
    """The route if it is one of this app's own addresses, else the app's front page."""
    front = f"/{app}/"
    return route if re.fullmatch(re.escape(front) + r"(\?[\w=&%.:@~+-]*)?(#[\w=&%.:@~+/?-]*)?", route or "") else front


def open_new(app: str, route: str, port=0, host="") -> bool:
    """The browser wouldn't let her page open the app (too long since the last click): AI-Prowler opens it itself.
    host: the page that asks is at this PC's own address, so the app opens there too, where they are signed in."""
    if app not in TITLES or not allowed():
        return False
    from . import app_address
    base = f"http://{host}:{int(port)}" if port and host in ("127.0.0.1", "localhost") else app_address.base() or (f"http://127.0.0.1:{int(port)}" if port else "")
    if not base:
        return False
    import webbrowser
    return bool(webbrowser.open(base + good_route(app, route)))
