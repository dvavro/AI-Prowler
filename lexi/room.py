"""Is there room for Lexi's own voice? (2026-12-31, the owner: under high memory use "we could also disable voice and tell the user why".)

While she is open, the free memory of the graphics card and of the PC is looked at every few seconds. When either stays nearly full, or her voice
falls far behind, she uses the device's voice, her own voice program is closed (about 3.5 GB on the card), and she says why in the chat, once. When
there has been room for a few minutes her own voice comes back. If it then runs short again soon, she waits twice as long the next time.

Measured on a 12 GB card with Qwen4 and her voice both at work: 310 to 730 MB of the card and 1 to 3.7 GB of memory stay free. In the state where
nothing worked any more it was 109 to 250 MB and 0.4 GB. Closing her voice frees 4 GB on the card, but often little memory.

The web apps and the AI-Prowler window are separate programs that share the one voice program, so what was decided is in a small file.
"""
from __future__ import annotations

import json
import os
import sys
import time

from . import voice_pack

CARD_LOW, RAM_LOW = 200, 400               # MB free: less than this, for LOW_SEC, is too little
CARD_BACK, RAM_BACK = 3900, 1500           # MB free before her own voice comes back (with Qwen4 loaded, main memory rarely gets back to 2,500)
EVERY, LOW_SEC = 10.0, 30.0
BACK_SEC, LONGEST, SOON = 180.0, 1800.0, 600.0
STALE = 300.0                              # nobody looked for so long (Lexi was closed): try again
SLOW_LINES = 2

_LEAD = "I'm using your device's voice for now, because "
_END = " My own voice comes back by itself when there's room."
WHY = {"card": _LEAD + "the AI-Prowler PC is low on graphics memory." + _END,
       "ram": _LEAD + "the AI-Prowler PC is low on memory. Closing programs you don't need helps." + _END,
       "slow": _LEAD + "the AI-Prowler PC is too busy to make my own voice in time." + _END}
BACK = "There's room on the AI-Prowler PC again, so my own voice is coming back."


def _file():
    return voice_pack.config_path().parent / "lexi_voice_aside.json"


def _read() -> dict:
    try:
        d = json.loads(_file().read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(d: dict):
    p = _file()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(f"{p.name}.{os.getpid()}")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        os.replace(tmp, p)
    except OSError:                        # the other program is reading it: written again at the next look
        pass


def aside(now: float | None = None) -> dict:
    """{"why", "since", ...} while her own voice is put aside, else {}."""
    d, now = _read(), time.time() if now is None else now
    try:
        return d if d.get("why") in WHY and 0 <= now - float(d["looked"]) < STALE else {}
    except (KeyError, TypeError, ValueError):
        return {}


def step_aside(why: str, now: float | None = None) -> dict:
    now, was = time.time() if now is None else now, _read()
    try:
        soon = 0 <= now - float(was.get("back") or 0) < SOON
        wait = min(LONGEST, float(was.get("wait") or BACK_SEC) * 2) if soon else BACK_SEC
    except (TypeError, ValueError):
        wait = BACK_SEC
    d = {"why": why, "since": now, "looked": now, "wait": wait}
    _write(d)
    return d


def free_ram_mb() -> int | None:
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        class Status(ctypes.Structure):
            _fields_ = [("size", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in (
                "total", "free", "total_page", "free_page", "total_virtual", "free_virtual", "extended")]
        s = Status(size=ctypes.sizeof(Status))
        return int(s.free >> 20) if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)) else None
    except Exception:  # noqa: BLE001 - can't be told: never a reason to change her voice
        return None


def measure() -> tuple:
    """(free on the card, free memory) in MB, None for what can't be told."""
    from . import face_pack
    return face_pack.gpu_info(fresh=True).get("free_mb"), free_ram_mb()


def on_card() -> bool:
    return "cpu" not in voice_pack._server_args()


class Room:
    def __init__(self):
        self.next, self.low_since, self.good_since, self.slow = 0.0, None, None, 0

    def spoke(self, took: float, duration: float):
        """How long one line took to make. The first after a pause may take 8 seconds; two in a row far behind is too slow to listen to."""
        self.slow = self.slow + 1 if took > 2 * duration + 6 and on_card() else 0

    def look(self, ready: bool, now: float | None = None) -> str:
        """What just changed: "aside", "back" or "". ready: her voice program is loaded."""
        now = time.time() if now is None else now
        if now < self.next <= now + EVERY:
            return ""
        self.next = now + EVERY
        d = aside(now)
        if not d and not ready:
            self.low_since = self.good_since = None
            return ""
        card, ram = measure()
        card = card if on_card() else None
        if d:
            self.low_since, self.slow = None, 0
            if (card is None or card >= CARD_BACK) and (ram is None or ram >= RAM_BACK):
                self.good_since = now if self.good_since is None else self.good_since
                if now - self.good_since >= float(d.get("wait") or BACK_SEC):
                    self.good_since = None
                    _write({"back": now, "wait": d.get("wait") or BACK_SEC})
                    return "back"
            else:
                self.good_since = None
            _write({**d, "looked": now})
            return ""
        self.good_since = None
        why = "card" if card is not None and card < CARD_LOW else "ram" if ram is not None and ram < RAM_LOW else ""
        self.low_since = (now if self.low_since is None else self.low_since) if why else None
        if self.slow >= SLOW_LINES:
            why = why or "slow"
        elif not why or now - self.low_since < LOW_SEC:
            return ""
        self.low_since, self.slow = None, 0
        step_aside(why, now)
        return "aside"


ROOM = Room()


def note() -> tuple:
    """(what it is about, the words) while she can't use her own voice, else ("", "")."""
    if voice_pack.no_room():
        return ("chosen", voice_pack.CHOSEN) if voice_pack.faster_chosen() else ("small", voice_pack.NO_ROOM)
    d = aside()
    return (f"aside {d['since']}", WHY[d["why"]]) if d else ("", "")
