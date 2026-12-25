"""Phone voice-assistant keys for "Ask Lexi" (2026-12-21).

An iPhone Siri Shortcut or the Android HTTP Shortcuts app calls /lexi-api/ask with one of
these keys instead of the app's normal sign-in. Each key:
  - belongs to one AI-Prowler user and can only ask Lexi questions as that user
    (it opens no other /lexi-api route, app, or file);
  - is shown ONCE when created; only its SHA-256 hash is stored here;
  - can be revoked at any time from Lexi settings (up to MAX_KEYS_PER_USER per user).
In server mode the router re-checks the owner in users.json on every call, so a suspended
or removed user's keys stop working at once.

Stored at ~/.ai-prowler/lexi_assistant_keys.json (LEXI_ASSISTANT_KEYS overrides, tests).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

PREFIX = "lxa_"
MAX_KEYS_PER_USER = 5
LAST_USED_EVERY_SEC = 60          # don't rewrite the file on every question
_lock = threading.Lock()
_KEY_RE = re.compile(r"^lxa_[A-Za-z0-9_-]{30,80}$")


def store_path() -> Path:
    env = os.environ.get("LEXI_ASSISTANT_KEYS")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_assistant_keys.json"


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _load() -> dict:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("keys"), list):
            return data
    except (OSError, ValueError):
        pass
    return {"schema_version": 1, "keys": []}


def _save(data: dict):
    p = store_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, p)


def _public(rec: dict) -> dict:
    return {k: rec.get(k) for k in ("id", "label", "created", "last_used", "user_name")}


def list_for(user_id: str) -> list:
    """This user's live keys (never the secret or its hash)."""
    uid = str(user_id)
    return [_public(r) for r in _load()["keys"] if r.get("user_id") == uid and not r.get("revoked")]


def create(user_id: str, user_name: str = "", label: str = "") -> tuple:
    """(record, secret). The secret is returned this once and never stored.
    Raises ValueError when the user already has MAX_KEYS_PER_USER keys."""
    uid = str(user_id)
    label = re.sub(r"[^\w .'-]", "", str(label or "")).strip()[:40] or "Phone"
    with _lock:
        data = _load()
        live = [r for r in data["keys"] if r.get("user_id") == uid and not r.get("revoked")]
        if len(live) >= MAX_KEYS_PER_USER:
            raise ValueError(f"You already have {MAX_KEYS_PER_USER} voice assistant keys. "
                             "Revoke one first.")
        secret = PREFIX + secrets.token_urlsafe(32)
        rec = {"id": "k_" + secrets.token_hex(6), "user_id": uid,
               "user_name": str(user_name or "")[:80], "label": label,
               "hash": _hash(secret), "created": int(time.time()), "last_used": None,
               "revoked": False}
        data["keys"].append(rec)
        _save(data)
    return _public(rec), secret


def revoke(user_id: str, key_id: str) -> bool:
    uid, kid = str(user_id), str(key_id)
    with _lock:
        data = _load()
        hit = False
        for r in data["keys"]:
            if r.get("id") == kid and r.get("user_id") == uid and not r.get("revoked"):
                r["revoked"] = True
                r["revoked_at"] = int(time.time())
                hit = True
        if hit:
            _save(data)
    return hit


def verify(secret: str):
    """The key's record ({"id", "user_id", "user_name", ...}) or None. Constant-time
    compare; malformed values are rejected before touching the store."""
    secret = str(secret or "").strip()
    if not _KEY_RE.match(secret):
        return None
    h = _hash(secret)
    with _lock:
        data = _load()
        found = None
        for r in data["keys"]:
            if hmac.compare_digest(str(r.get("hash", "")), h):
                found = r
        if not found or found.get("revoked"):
            return None
        now = int(time.time())
        if not found.get("last_used") or now - int(found["last_used"]) >= LAST_USED_EVERY_SEC:
            found["last_used"] = now
            try:
                _save(data)
            except OSError:
                pass
        return {k: found.get(k) for k in ("id", "user_id", "user_name", "label")}
