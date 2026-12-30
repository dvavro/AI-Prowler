"""The address of this AI-Prowler that people use: the Remote Access one on the 🏢 Small Business tab (2026-12-26).

Beside the AI-Prowler window Lexi herself runs at 127.0.0.1 (no sign-in, no internet needed), so an app she opened went to
http://127.0.0.1:8000/desk/ - not the address people copy, share and are signed in at. base() is that address; '' = there
is none, or it doesn't answer just now (no internet), and the app opens on this PC as before.
"""
from __future__ import annotations

import re
import threading
import time
import urllib.error
import urllib.request

CHECK_EVERY = 300
_lock = threading.Lock()
_state = {"domain": "", "ok": True, "at": 0.0}


def domain() -> str:
    try:
        import setup_wizard
        d = setup_wizard.tunnel_domain()
    except Exception:  # noqa: BLE001
        return ""
    return d if re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z0-9-]+(:\d+)?", d or "") else ""


def answers(d: str) -> bool:
    try:
        req = urllib.request.Request(f"https://{d}/health", headers={"User-Agent": "AI-Prowler"})
        with urllib.request.urlopen(req, timeout=6):
            return True
    except urllib.error.HTTPError as e:
        return e.code < 500                              # 502 / 530 = the secure link is down
    except Exception:  # noqa: BLE001
        return False


def _check(d: str) -> None:
    ok = answers(d)
    with _lock:
        if _state["domain"] == d:
            _state["ok"] = ok


def base() -> str:
    """'https://…' (no / at the end) or ''. Never waits: the address is looked at in the background now and then."""
    d = domain()
    if not d:
        return ""
    now, look = time.monotonic(), False
    with _lock:
        if _state["domain"] != d:
            _state.update(domain=d, ok=True, at=0.0)
            look = True
        elif now - _state["at"] > CHECK_EVERY:
            look = True
        if look:
            _state["at"] = now
        ok = _state["ok"]
    if look:
        threading.Thread(target=_check, args=(d,), name="lexi-app-address", daemon=True).start()
    return f"https://{d}" if ok else ""
