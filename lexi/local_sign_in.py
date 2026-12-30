"""Lexi on this PC without the internet, a subscription or a password (2026-12-25, David: "a user that doesn't have remote subscription
can still use Lexi locally on their PC").

The AI-Prowler window opens her at http://127.0.0.1 with a one-time code; the page swaps it here for a key that opens /lexi-api only, only
from this PC, until AI-Prowler stops. No login at all wouldn't do: any web page open in the browser could then talk to her through the
PC's own address. The window and the server share the code through a file in the user's own folder (only its hash is stored).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

PREFIX = "lxl_"
CODE_SEC = 120
KEY_SEC = 24 * 3600
PATH = "/lexi-local"
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
_LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"}
_NAMES = {"127.0.0.1", "localhost", "[::1]"}
# A tunnel (Remote Access) connects from this PC too; these headers give it away.
_PROXY = {"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "forwarded", "cf-connecting-ip", "cf-ray", "cf-visitor",
          "true-client-ip"}
_lock = threading.Lock()
_keys = {}             # hash -> good until


def _file() -> Path:
    env = os.environ.get("LEXI_LOCAL_CODES")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_local.json"


def _hash(s: str) -> str:
    return hashlib.sha256(str(s).encode("utf-8")).hexdigest()


def _codes(now) -> dict:
    try:
        d = json.loads(_file().read_text(encoding="utf-8"))
        return {str(k): float(v) for k, v in d.items() if float(v) > now}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def _save(codes):
    p = _file()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(codes), encoding="utf-8")
    from .settings import replace_file
    replace_file(tmp, p)


def make_code(now=None) -> str:
    """The AI-Prowler window: a code for one opening of her page."""
    now = time.time() if now is None else now
    code = secrets.token_urlsafe(32)
    with _lock:
        _save({**_codes(now), _hash(code): now + CODE_SEC})
    return code


def redeem(code: str, now=None) -> str:
    """The server: the code, once, for a key. '' when it isn't good (any more)."""
    now = time.time() if now is None else now
    with _lock:
        codes = _codes(now)
        if not code or codes.pop(_hash(code), None) is None:
            return ""
        _save(codes)
        key = PREFIX + secrets.token_urlsafe(32)
        for k in [k for k, t in _keys.items() if t < now]:
            del _keys[k]
        _keys[_hash(key)] = now + KEY_SEC
        return key


def _headers(scope) -> dict:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}


def same_pc(scope) -> bool:
    """This PC's own browser, on this PC's own address: not the tunnel, not another web site."""
    h = _headers(scope)
    if (scope.get("client") or ("",))[0] not in _LOOPBACK or _PROXY & set(h):
        return False
    host = h.get("host", "")
    name = host.split("]")[0] + "]" if host.startswith("[") else host.rsplit(":", 1)[0]
    if name not in _NAMES:
        return False
    origin = h.get("origin", "")
    return not origin or origin == "http://" + host


def identity(scope, now=None) -> dict | None:
    """The owner, when the request carries a good key from this PC."""
    a = _headers(scope).get("authorization", "")
    key = a[7:].strip() if a.lower().startswith("bearer ") else ""
    if not key.startswith(PREFIX) or not same_pc(scope):
        return None
    now = time.time() if now is None else now
    with _lock:
        if _keys.get(_hash(key), 0) < now:
            return None
        _keys[_hash(key)] = now + KEY_SEC
    return dict(OWNER)


async def asgi(scope, receive, send):
    """GET: is this the AI-Prowler that knows this way in? POST {"code"}: the key."""
    status, out = 403, {"ok": False, "error": "this_pc_only"}
    if same_pc(scope):
        if scope.get("method") == "POST":
            body = b""
            while True:
                m = await receive()
                body += m.get("body", b"")
                if not m.get("more_body") or len(body) > 4096:
                    break
            try:
                key = redeem(str(json.loads(body[:4096] or b"{}").get("code") or ""))
            except (ValueError, AttributeError):
                key = ""
            status, out = (200, {"ok": True, "key": key}) if key else (401, {"ok": False, "error": "code_used"})
        else:
            status, out = 200, {"ok": True, "lexi_local": 1}
    b = json.dumps(out).encode()
    await send({"type": "http.response.start", "status": status, "headers": [
        [b"content-type", b"application/json"], [b"content-length", str(len(b)).encode()], [b"cache-control", b"no-store"]]})
    await send({"type": "http.response.body", "body": b})


def reset_for_tests():
    with _lock:
        _keys.clear()
