"""AI-Prowler comes to the front without being clicked: Lexi's page lies over it again (lexi/gui_lexi.py, 2026-12-27). Real windows, small and empty."""
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


def test_real_windows_order():
    import tkinter as tk

    from lexi import gui_lexi
    root = tk.Tk()
    try:
        root.geometry("300x200+40+40")
        page = tk.Toplevel(root)
        page.geometry("300x200+60+60")
        root.update()
        w = gui_lexi.Windows()
        top, h = w.top(root), w.top(page)
        w.over(h, top, False)
        assert not w.under(h, top)
        root.attributes("-topmost", True)                          # as gui_bridge.to_front does for a moment
        root.update()
        assert w.on_top(top) and w.under(h, top)
        w.over(h, top, False)
        assert not w.under(h, top)
        root.attributes("-topmost", False)
        root.update()
        assert not w.on_top(top)
        w.over(h, top, False)                                      # over AI-Prowler, but not over everything any more
        assert not w.under(h, top) and not w.on_top(h)
        w.u.SetWindowPos(top, 0, 0, 0, 0, 0, 0x13)
        assert w.under(h, top)
    finally:
        root.destroy()
