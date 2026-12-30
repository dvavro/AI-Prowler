"""Is Lexi open anywhere? Her voice and Live Lexi are in memory only while she is (2026-12-27, the owner: "just un click the Lexi
pop-up and the memory frees up for other programs").

Before, they were loaded as soon as her small picture showed in any app, and closing her never unloaded them (about 8 GB of
graphics memory). Now a page says with every sign of life whether her popup is open:

- popup or page open and in view: in use
- popup closed: free after KEEP_CLOSED seconds (going from one app to the next must not reload her)
- open, but behind another window or tab: free after KEEP_HIDDEN seconds
- page closed: free when its signs of life stop (KEEP_GONE)
- speaking without her popup (a walk-through): in use while she speaks

The web apps and the AI-Prowler window are separate programs that share the one voice program, so each leaves a small file
while Lexi is open in it, and nobody unloads her while another file is fresh.
"""
from __future__ import annotations

import json
import os
import time

from . import voice_pack

KEEP_CLOSED, KEEP_HIDDEN, KEEP_GONE = 30.0, 300.0, 45.0
FRESH = 20.0              # another program's file: rewritten every few seconds while Lexi is open there


def mark(entry: dict, is_open, now: float | None = None) -> bool:
    """What a page said about itself. True when Lexi just came into view there (load her)."""
    was = showing(entry) and entry.get("marked_visible") is True
    entry["open"] = bool(is_open)
    entry["marked_visible"] = bool(entry.get("visible"))
    if showing(entry):
        entry["open_seen"] = time.time() if now is None else now
    return showing(entry) and not was


def showing(entry: dict) -> bool:
    return entry.get("open") is True and bool(entry.get("visible"))


def until(entry: dict) -> float:
    """The time up to which this page counts as using her."""
    seen, last = float(entry.get("last_seen") or 0), float(entry.get("open_seen") or 0)
    if "open" not in entry or showing(entry):          # (without "open": a page from before this, or just registered again)
        t = seen + KEEP_GONE
    else:
        t = last + (KEEP_HIDDEN if entry["open"] else KEEP_CLOSED) if last else 0.0
    return max(t, float(entry.get("busy_until") or 0) if entry.get("open", True) else 0.0)


def _folder():
    return voice_pack.config_path().parent / "lexi_in_use"


def tell(voice: bool, face: bool):
    """Leave (or take away) this program's file. Never raises."""
    p = _folder() / f"{os.getpid()}.json"
    try:
        if not (voice or face):
            p.unlink(missing_ok=True)
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"t": time.time(), "voice": voice, "face": face}), encoding="utf-8")
    except OSError:
        pass


def elsewhere(what: str) -> bool:
    """Is she open in another AI-Prowler program on this PC? what: "voice" or "face"."""
    try:
        files = list(_folder().glob("*.json"))
    except OSError:
        return False
    for p in files:
        if p.stem == str(os.getpid()):
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if 0 <= time.time() - float(d["t"]) < FRESH:
                if d.get(what):
                    return True
            elif time.time() - float(d["t"]) > 3600:
                p.unlink(missing_ok=True)              # its program ended without tidying up
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return False
