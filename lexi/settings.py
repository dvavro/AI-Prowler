"""Lexi settings/state schema (Sprint 0/1, spec 13.3).

Stored per user + device class in ~/.ai-prowler/lexi_settings.json.
Saves MERGE, never replace: unrelated users/devices/keys survive.
Defaults: mode unset (Lexi asks in printed text, highlights Text+Voice,
no silent preselect), push-to-talk only, summaries opt-in, transcript
retention off, captions on.
"""
from __future__ import annotations

import copy
import json
import os
import threading
import time
from pathlib import Path

SCHEMA_VERSION = 1
MODES = ("printed", "voice", "both")
DEVICE_CLASSES = ("desktop", "phone", "browser")

DEFAULTS = {
    "enabled": True,
    "mode": None,                    # None = ask at first start
    "avatar_on": True,
    "reduced_motion": False,
    "captions_on": True,
    "caption_size": "normal",
    "voice_input": "push_to_talk",   # hands-free is not built (Sprint 1)
    "voice_preset": "default",       # curated local voice (Sprint 1.5)
    "voice_name": "",                # chosen OS voice name; "" = curated pick
    "lexi_voice": True,              # her cloned voice when the voice pack is installed (2026-12-21)
    "speech_rate": 1.0,
    "speech_pitch": 1.0,
    "volume": 1.0,
    "briefing_opt_in": False,        # summaries opt-in (Sprint 3)
    "briefing_morning_time": "07:00",
    "briefing_evening_time": "18:00",
    "quiet_hours": None,             # {"start": "22:00", "end": "07:00"}
    "transcript_retention": False,   # off by default
    "transcript_retention_days": 0,
    "confirmation_tap_above_usd": 500,
    "operate_budget_usd": 0.50,      # per-request Lexi reasoning ceiling
    "task_budget_usd": 2.00,         # per-task ceiling across steps (Sprint 5)
    "widget_collapsed": False,       # floating widget bubble vs expanded
}
_lock = threading.Lock()
_read = {}     # path -> ((mtime_ns, size), data): 50 open Lexis ask for their settings all the time


def replace_file(tmp, path, tries: int = 40):
    """os.replace that waits while someone is reading the file: Windows refuses to replace an open file."""
    for i in range(tries):
        try:
            return os.replace(tmp, path)
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.025)


def default_path() -> Path:
    # LEXI_SETTINGS_PATH overrides (tests/sandbox): without this, tests
    # that set the env var silently touched the real settings file.
    env = os.environ.get("LEXI_SETTINGS_PATH")
    if env:
        return Path(env)
    return Path.home() / ".ai-prowler" / "lexi_settings.json"


def validate(patch: dict) -> dict:
    """Return a cleaned patch or raise ValueError. Users cannot weaken
    server confirmation minimums through settings."""
    out = {}
    for k, v in (patch or {}).items():
        if k not in DEFAULTS:
            raise ValueError(f"unknown Lexi setting {k!r}")
        if k == "mode" and v is not None and v not in MODES:
            raise ValueError("mode must be printed, voice, or both")
        if k == "voice_input" and v != "push_to_talk":
            raise ValueError("only push-to-talk voice input is available")
        if k in ("enabled", "avatar_on", "reduced_motion", "captions_on",
                 "briefing_opt_in", "transcript_retention",
                 "widget_collapsed", "lexi_voice"):
            v = bool(v)
        if k == "confirmation_tap_above_usd":
            v = float(v)
            if v < 0 or v > 500:
                raise ValueError(
                    "tap threshold may only be tightened (0-500), never weakened")
        if k == "operate_budget_usd":
            v = float(v)
            if v < 0 or v > 5:
                raise ValueError("operate budget must be 0-5 USD per request")
        if k == "task_budget_usd":
            v = float(v)
            if v < 0 or v > 20:
                raise ValueError("task budget must be 0-20 USD per task")
        if k in ("briefing_morning_time", "briefing_evening_time"):
            v = str(v or "")
            parts = v.split(":")
            if len(parts) != 2 or not all(p.isdigit() for p in parts) \
                    or int(parts[0]) > 23 or int(parts[1]) > 59:
                raise ValueError("briefing time must be HH:MM")
            v = f"{int(parts[0]):02d}:{int(parts[1]):02d}"
        if k == "quiet_hours":
            if v is not None:
                if not isinstance(v, dict):
                    raise ValueError("quiet_hours must be {start, end}")
                clean_q = {}
                for side in ("start", "end"):
                    raw = str(v.get(side) or "")
                    parts = raw.split(":")
                    if len(parts) != 2 or not all(
                            p.isdigit() for p in parts) \
                            or int(parts[0]) > 23 or int(parts[1]) > 59:
                        raise ValueError("quiet hours must be HH:MM")
                    clean_q[side] = (f"{int(parts[0]):02d}:"
                                     f"{int(parts[1]):02d}")
                v = clean_q
        if k in ("speech_rate", "volume", "speech_pitch"):
            v = max(0.5, min(2.0, float(v)))
        if k == "voice_name":
            v = str(v or "")[:120]
        if k == "voice_preset" and v not in ("default", "warm", "bright",
                                             "calm"):
            raise ValueError("unknown voice preset")
        out[k] = v
    return out


class SettingsStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else default_path()

    def _load(self, for_update: bool = False) -> dict:
        for i in range(20):
            try:
                st = self.path.stat()
                stamp, hit = (st.st_mtime_ns, st.st_size), _read.get(str(self.path))
                if hit and hit[0] == stamp:
                    return copy.deepcopy(hit[1]) if for_update else hit[1]
                data = json.loads(self.path.read_text(encoding="utf-8"))
                break
            except (FileNotFoundError, ValueError):
                stamp, data = None, {}
                break
            except OSError:              # being replaced this very moment: never "no settings"
                if i == 19:
                    if for_update:
                        raise            # saving over a file that can't be read would lose everyone else's
                    stamp, data = None, {}
                    break
                time.sleep(0.025)
        if not isinstance(data, dict):
            data = {}
        data.setdefault("schema_version", SCHEMA_VERSION)
        data.setdefault("users", {})
        if stamp and not for_update:
            _read[str(self.path)] = (stamp, data)
        return data

    def get(self, user_id: str, device_class: str = "desktop") -> dict:
        if device_class not in DEVICE_CLASSES:
            device_class = "browser"
        data = self._load()
        devices = data["users"].get(str(user_id), {}) or {}
        saved = devices.get(device_class, {})
        merged = dict(DEFAULTS)
        merged.update({k: v for k, v in saved.items() if k in DEFAULTS})
        if "enabled" not in saved:
            # Off switch is per user, not per device (Sprint 6): turning
            # Lexi off on the Home card also turns her off in the panel,
            # widget, and phone until turned back on anywhere.
            for other in devices.values():
                if isinstance(other, dict) and "enabled" in other:
                    merged["enabled"] = bool(other["enabled"])
                    break
        return merged

    def update(self, user_id: str, device_class: str, patch: dict) -> dict:
        if device_class not in DEVICE_CLASSES:
            device_class = "browser"
        clean = validate(patch)
        with _lock:
            data = self._load(for_update=True)    # merge: keep everyone else
            user = data["users"].setdefault(str(user_id), {})
            current = dict(user.get(device_class, {}))
            current.update(clean)
            user[device_class] = current
            if "enabled" in clean:
                for dc in DEVICE_CLASSES:
                    entry = dict(user.get(dc, {}))
                    entry["enabled"] = clean["enabled"]
                    user[dc] = entry
            data["schema_version"] = SCHEMA_VERSION
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            replace_file(tmp, self.path)
            _read.pop(str(self.path), None)
        return self.get(user_id, device_class)
