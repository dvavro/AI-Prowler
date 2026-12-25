"""Reduced motion on, then off, without reopening Lexi (David, 2026-12-22)."""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from lexi import face_pack, panel, voice_pack  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


class Pack:
    """A voice/face program that takes a moment to stop, as the real ones do."""
    def __init__(self, log, name):
        self.log, self.name, self.up = log, name, True

    def status(self):
        return {"installed": True, "enabled": True, "ready": self.up, "starting": False}

    def ensure_started(self):
        if not self.up:
            self.log.append(f"{self.name} start")
            self.up = True
        return True

    def stop_unless(self, wanted):
        if wanted():
            return False
        time.sleep(0.3)                 # still says "ready" while it is going away
        self.up = False
        self.log.append(f"{self.name} stop")
        return True


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    store = SettingsStore(tmp_path / "lexi.json")
    store.update("owner", "browser", {"mode": "both", "enabled": True})
    log = []
    monkeypatch.setattr(voice_pack, "PACK", Pack(log, "voice"))
    monkeypatch.setattr(face_pack, "PACK", Pack(log, "face"))
    sess = ls.get_or_create_session(OWNER, "browser", store)
    sess.register_surface(kind="panel", client_surface_id="aaa")

    def change(**patch):
        st, obj = panel.api_response("/lexi-api/settings", "POST", json.dumps(
            {"device_class": "browser", "surface_id": "me", "patch": patch}).encode(), OWNER, store=store)
        assert st == 200
        return obj
    yield change, log, sess
    ls.reset_sessions_for_tests()


def _settle():
    end = time.time() + 5
    while time.time() < end and any(t.name in ("lexi-voice-unload", "lexi-face-warm") for t in threading.enumerate()):
        time.sleep(0.02)


def test_live_lexi_loads_again_when_reduced_motion_is_switched_off(lexi):
    change, log, _ = lexi
    change(reduced_motion=True)
    _settle()
    assert log == ["face stop"] and voice_pack.PACK.up            # her voice stays
    change(reduced_motion=False)
    _settle()
    assert log == ["face stop", "face start"] and face_pack.PACK.up


@pytest.mark.parametrize("final", [False, True])
def test_quick_switching_ends_as_the_last_setting_says(lexi, final):
    change, log, _ = lexi
    for v in (True, False, True, False, True)[: 5 if final else 4]:
        change(reduced_motion=v)
        time.sleep(0.05)
    _settle()
    assert face_pack.PACK.up is (not final), log


def test_every_window_hears_about_the_new_setting(lexi):
    change, _, sess = lexi
    seq = sess.seq
    change(reduced_motion=True)
    ev = [e for e in sess.events_since(seq)["events"] if e.get("settings")]
    assert len(ev) == 1 and ev[0]["type"] == "state" and ev[0]["settings"]["reduced_motion"] is True
    assert ev[0]["settings_for"] == "browser" and ev[0]["surface_id"] == "me"
