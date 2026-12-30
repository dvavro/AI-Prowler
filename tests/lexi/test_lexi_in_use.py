"""Close Lexi and her voice and Live Lexi leave this PC's memory; open her and they load again (2026-12-27)."""
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from lexi import face_pack, in_use, panel, voice_pack  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crew1", "name": "Crew", "role": "crew", "mode": "personal"}


class Pack:
    def __init__(self):
        self.up, self.log = False, []

    def status(self):
        return {"installed": True, "enabled": True, "ready": self.up, "starting": False}

    def ensure_started(self):
        if not self.up:
            self.up = True
            self.log.append("load")
        return True

    def stop_unless(self, wanted):
        if wanted() or not self.up:
            return False
        self.up = False
        self.log.append("unload")
        return True


class Lexi:
    def __init__(self, store, clock):
        self.store, self.clock, self.voice, self.face = store, clock, voice_pack.PACK, face_pack.PACK

    def page(self, action="heartbeat", who=OWNER, name="w1", app="crm", device="browser", **more):
        body = {"action": action, "kind": "widget", "app": app, "client_surface_id": name, "device_class": device,
                "surface_id": f"widget:{app}:{name}", "visible": True, **more}
        st, obj = panel.api_response("/lexi-api/surface", "POST", json.dumps(body).encode(), who, store=self.store)
        assert st == 200, obj
        _settle()
        return obj

    def later(self, sec, *alive):
        """sec seconds go by, looked at every 5; alive: the pages that keep giving signs of life."""
        for _ in range(int(sec / 5)):
            self.clock[0] += 5
            for a in alive:
                a()
            panel._look()

    @property
    def loaded(self):
        return self.voice.up, self.face.up


def _settle():
    end = time.time() + 5
    while time.time() < end and any(t.name in ("lexi-face-warm", "lexi-voice-load", "lexi-voice-unload") for t in threading.enumerate()):
        time.sleep(0.01)


@pytest.fixture
def lexi(tmp_path, monkeypatch):
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    monkeypatch.setattr(panel, "_rate_ok", lambda *a, **k: True)
    store = SettingsStore(tmp_path / "lexi.json")
    for who in ("owner", "crew1"):
        for device in ("browser", "phone"):
            store.update(who, device, {"mode": "both", "enabled": True})
    monkeypatch.setattr(voice_pack, "PACK", Pack())
    monkeypatch.setattr(face_pack, "PACK", Pack())
    real, clock = time.time, [0.0]
    monkeypatch.setattr(time, "time", lambda: real() + clock[0])
    yield Lexi(store, clock)
    _settle()
    ls.reset_sessions_for_tests()


def test_only_her_small_picture_loads_nothing(lexi):
    lexi.page("register", open=False)
    lexi.later(60, lambda: lexi.page(open=False))
    assert lexi.loaded == (False, False) and lexi.voice.log == lexi.face.log == []


def test_opening_loads_and_closing_frees(lexi):
    lexi.page("register", open=False)
    lexi.page(open=True)
    assert lexi.loaded == (True, True)
    lexi.later(600, lambda: lexi.page(open=True))
    assert lexi.voice.log == lexi.face.log == ["load"]                  # stays while she is open
    lexi.page(open=False)
    lexi.later(20, lambda: lexi.page(open=False))
    assert lexi.loaded == (True, True)                                  # a quick look away costs nothing
    lexi.later(20, lambda: lexi.page(open=False))
    assert lexi.loaded == (False, False)
    lexi.page(open=True)
    assert lexi.loaded == (True, True)                                  # and back


def test_closed_right_after_a_question_is_freed_too(lexi):
    lexi.page("register", open=True)
    lexi.page(open=True, busy=True)                                     # keeps the page known for 3 minutes
    lexi.page(open=False)
    lexi.later(40, lambda: lexi.page(open=False))
    assert lexi.loaded == (False, False)


def test_open_behind_another_window_is_freed_after_five_minutes(lexi):
    lexi.page("register", open=True)
    behind = lambda: lexi.page(open=True, visible=False)
    behind()
    lexi.later(270, behind)
    assert lexi.loaded == (True, True)
    lexi.later(60, behind)
    assert lexi.loaded == (False, False)
    lexi.page(open=True)
    assert lexi.loaded == (True, True)


def test_page_closed_or_crashed_is_freed(lexi):
    lexi.page("register", open=True)
    lexi.later(40)
    assert lexi.loaded == (True, True)
    lexi.later(15)
    assert lexi.loaded == (False, False)


def test_going_from_one_app_to_the_next_does_not_reload(lexi):
    lexi.page("register", open=True, app="crm")
    lexi.later(10)                                                      # the next app is loading
    lexi.page("register", open=True, app="jobs", name="w2")
    lexi.later(120, lambda: lexi.page(open=True, app="jobs", name="w2"))
    assert lexi.voice.log == lexi.face.log == ["load"]


def test_stays_while_someone_else_has_her_open(lexi):
    lexi.page("register", open=True)
    lexi.page("register", who=CREW, name="c", open=True)
    crew = lambda: lexi.page(who=CREW, name="c", open=True)
    lexi.page(open=False)
    lexi.later(120, crew)
    assert lexi.loaded == (True, True)
    lexi.page(who=CREW, name="c", open=False)
    lexi.later(40)
    assert lexi.loaded == (False, False)


def test_a_phone_alone_keeps_her_voice_but_not_live_lexi(lexi):
    lexi.page("register", open=True)
    lexi.page("register", name="p", device="phone", open=True)
    lexi.page(open=False)
    lexi.later(60, lambda: lexi.page(name="p", device="phone", open=True))
    assert lexi.loaded == (True, False)


def test_speaking_without_her_popup_keeps_her(lexi):
    lexi.page("register", open=True)
    lexi.page(open=False)
    sess = ls.get_or_create_session(OWNER, "browser", lexi.store)
    lexi.later(60, lambda: setattr(sess, "spoke", (time.time(), "browser")))
    assert lexi.loaded == (True, True)
    lexi.later(40)
    assert lexi.loaded == (False, False)


def test_an_older_page_that_does_not_say_still_works(lexi):
    lexi.page("register")
    lexi.later(120, lexi.page)
    assert lexi.loaded == (True, True)
    lexi.later(60)
    assert lexi.loaded == (False, False)


def test_text_only_never_loads(lexi):
    lexi.store.update("owner", "browser", {"mode": "printed"})
    lexi.page("register", open=True)
    lexi.page(open=False)
    lexi.page(open=True)
    assert lexi.loaded == (False, False)


def test_open_in_another_ai_prowler_program_keeps_her(lexi):
    """The AI-Prowler window and the web apps are two programs with one voice program."""
    lexi.page("register", open=True)
    other = in_use._folder() / "1.json"

    def open_there():
        other.write_text(json.dumps({"t": time.time(), "voice": True, "face": False}), encoding="utf-8")
    lexi.page(open=False)
    lexi.later(60, open_there)
    assert lexi.loaded == (True, False)
    lexi.later(30)                                                      # that one stopped saying so
    assert lexi.loaded == (False, False)
    assert not (in_use._folder() / f"{os.getpid()}.json").exists()


def test_left_over_and_broken_files_do_not_keep_her(lexi):
    in_use._folder().mkdir(parents=True, exist_ok=True)
    old, bad = in_use._folder() / "2.json", in_use._folder() / "3.json"
    old.write_text(json.dumps({"t": time.time() - 9000, "voice": True, "face": True}), encoding="utf-8")
    bad.write_text("{", encoding="utf-8")
    assert not in_use.elsewhere("voice") and not old.exists()


def test_the_watcher_runs_only_while_needed(lexi, monkeypatch):
    monkeypatch.setattr(panel, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(voice_pack, "installed", lambda *a: True)
    lexi.page("register", open=True)
    first = panel._watcher
    assert first.is_alive()
    lexi.page(open=False)
    lexi.clock[0] += 60
    first.join(5)
    assert not first.is_alive() and lexi.loaded == (False, False)
    lexi.page(open=True)
    assert panel._watcher.is_alive() and lexi.loaded == (True, True)
    lexi.page(open=False)
    lexi.clock[0] += 60
    panel._watcher and panel._watcher.join(5)


def test_the_popup_says_open_or_closed_at_once_and_the_words_are_true():
    js = (REPO / "lexi/web/widget.js").read_text(encoding="utf-8")
    assert js.count("open: inUse()") == 2
    body = js[js.index("function expand(open, save)"):js.index("function minimize()")]
    assert re.search(r"if \(changed\) heartbeat\(false\)", body)
    assert "about half a minute" in (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    assert "about half a minute" in (REPO / "COMPLETE_USER_GUIDE.md").read_text(encoding="utf-8")      # not on the Home card: short there (2026-12-30)
    assert in_use.KEEP_CLOSED == 30
    for f in ("AI-Prowler-Setup.iss", "scripts/release.py"):
        assert re.search(r"lexi[\\/]in_use\.py", (REPO / f).read_text(encoding="utf-8")), f
