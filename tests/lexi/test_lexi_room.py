"""Memory runs short: Lexi uses the device's voice, says why once, and gets her own voice back when there's room (2026-12-31, the owner: "under high
memory issues ... we could also disable voice and tell the user why"). And his choice of faster answers instead of her voice.
No real card, voice or AI here."""
import json
import time
import types

import pytest

from lexi import face_pack, panel, room, voice_pack
from lexi import session as ls
from lexi.settings import SettingsStore

open_model = pytest.importorskip("open_model")
oms = pytest.importorskip("open_model_setup")
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
FINE = (4500, 2100)                        # what was really free after her voice was closed


class Pack:
    def __init__(self):
        self.up, self.log, self.talks = True, [], 0

    def status(self): return {"installed": True, "enabled": True, "ready": self.up, "starting": False}

    def speaking(self):
        self.talks = max(0, self.talks - 1)
        return self.talks > 0

    def ensure_started(self):
        if room.aside():
            return False
        if not self.up:
            self.log.append("load")
        self.up = True
        return True

    def stop(self):
        if self.up:
            self.log.append("unload")
        self.up = False

    def stop_unless(self, wanted): return False


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """Lexi is open in the CRM; free is (card, memory) in MB; later() lets time go by, looked at every 5 seconds."""
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    monkeypatch.setattr(panel, "_rate_ok", lambda *a, **k: True)
    out = types.SimpleNamespace(free=(730, 3700), voice=Pack(), face=Pack(), store=SettingsStore(tmp_path / "s.json"))
    for d in ("browser", "phone"):
        out.store.update("owner", d, {"mode": "both", "enabled": True})
    monkeypatch.setattr(voice_pack, "PACK", out.voice)
    monkeypatch.setattr(face_pack, "PACK", out.face)
    monkeypatch.setattr(voice_pack, "no_room", lambda: False)
    monkeypatch.setattr(room, "ROOM", room.Room())
    monkeypatch.setattr(room, "measure", lambda: out.free)
    real, clock = time.time, [0.0]
    monkeypatch.setattr(time, "time", lambda: real() + clock[0])
    monkeypatch.setattr(panel.time, "sleep", lambda s: None)

    def page(action="heartbeat", device="browser", **more):
        body = {"action": action, "kind": "widget", "app": "crm", "client_surface_id": "w1", "device_class": device, "surface_id": "widget:crm:w1",
                "visible": True, "open": True, **more}
        st, obj = panel.api_response("/lexi-api/surface", "POST", json.dumps(body).encode(), OWNER, store=out.store)
        assert st == 200, obj
        return obj

    def later(sec):
        for _ in range(int(sec / 5)):
            clock[0] += 5
            page()
            panel._look()
    out.page, out.later = page, later
    page("register")
    out.s = ls.get_or_create_session(OWNER, "browser", out.store)
    yield out
    ls.reset_sessions_for_tests()


def said(pc):
    return [t["text"] for t in pc.s.turns if t.get("notice")]


# ---- when she steps aside ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("free", [(310, 1861), (730, 3700), (None, None), (440, None), (None, 700)])
def test_normal_work_changes_nothing(pc, free):
    pc.free = free
    pc.later(600)
    assert pc.voice.log == [] and said(pc) == [] and room.aside() == {}


@pytest.mark.parametrize("free,why", [((109, 3000), "graphics memory"), ((730, 300), "low on memory")])
def test_short_of_memory_she_steps_aside_and_says_why_once(pc, free, why):
    pc.free = free
    pc.later(20)
    assert pc.voice.up                                                                   # a moment is no reason
    pc.later(30)
    assert not pc.voice.up and not pc.face.up and pc.voice.log == ["unload"]
    pc.later(300)
    assert len(said(pc)) == 1 and why in said(pc)[0] and "your device's voice" in said(pc)[0] and "comes back by itself" in said(pc)[0]


def test_a_dip_that_passes_is_forgotten(pc):
    for _ in range(6):
        pc.free = (100, 3000)
        pc.later(20)
        pc.free = (700, 3000)
        pc.later(10)
    assert pc.voice.up and said(pc) == []


def test_the_line_she_is_on_is_finished_first(pc):
    pc.voice.talks, pc.free = 5, (100, 3000)
    pc.later(45)
    assert pc.voice.talks == 0 and not pc.voice.up


def test_two_lines_far_behind_are_too_slow(pc):
    room.ROOM.spoke(8.2, 2.0)                                                            # the first one after a pause: normal
    room.ROOM.spoke(5.1, 7.0)
    room.ROOM.spoke(15.2, 2.0)
    pc.later(15)
    assert pc.voice.up
    room.ROOM.spoke(18.0, 2.0)
    pc.later(15)
    assert not pc.voice.up and "too busy" in said(pc)[0]


def test_a_voice_on_the_processor_isnt_judged_by_the_card(pc, monkeypatch):
    monkeypatch.setattr(voice_pack, "_server_args", lambda: ["--device", "cpu"])
    room.ROOM.spoke(40, 2)
    room.ROOM.spoke(40, 2)
    pc.free = (50, 3000)
    pc.later(120)
    assert pc.voice.up and said(pc) == []


# ---- and comes back ------------------------------------------------------------------------------------------------------

def test_with_room_again_her_voice_comes_back(pc):
    pc.free = (100, 3000)
    pc.later(45)
    pc.free = (3000, 5000)                                                               # not enough for her
    pc.later(400)
    assert not pc.voice.up
    pc.free = FINE
    pc.later(150)
    assert not pc.voice.up                                                               # not at the first free moment
    pc.later(60)
    assert pc.voice.log == ["unload", "load"] and room.aside() == {}
    assert said(pc)[1:] == [room.BACK]


def test_short_again_soon_waits_twice_as_long(pc):
    waits = []
    for _ in range(6):
        pc.free = (100, 3000)
        pc.later(60)
        waits.append(room.aside()["wait"])
        pc.free = FINE
        pc.later(waits[-1] + 30)
        assert pc.voice.up
    assert waits == [180, 360, 720, 1440, 1800, 1800]
    pc.later(900)
    pc.free = (100, 3000)
    pc.later(60)
    assert room.aside()["wait"] == 180                                                   # it went well for a while


def test_closed_for_a_while_she_tries_again(pc):
    room.step_aside("card")
    assert room.aside() and not room.aside(time.time() + room.STALE + 1)


def test_a_broken_file_never_silences_her():
    for bad in ("{", "[]", '{"why": "card"}', '{"why": "other", "looked": 9e99}', '{"why": "card", "looked": "x"}'):
        room._file().parent.mkdir(parents=True, exist_ok=True)
        room._file().write_text(bad, encoding="utf-8")
        assert room.aside() == {} and room.step_aside("card")["wait"] == 180


# ---- the voice program itself ----------------------------------------------------------------------------------------------

def test_the_other_ai_prowler_program_doesnt_load_her_either(monkeypatch, tmp_path):
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(voice_pack.subprocess, "Popen", lambda *a, **k: pytest.fail("not while there's no room"))
    monkeypatch.setattr(voice_pack, "no_room", lambda: False)
    p = voice_pack.VoicePack()
    monkeypatch.setattr(p, "health", lambda fresh=False: {"ok": True, "ready": True, "pitch": True})
    room.step_aside("card")
    assert p.ensure_started() is False and "graphics memory" in p.last_error and "graphics memory" in p.status()["note"]


def test_how_long_a_line_took_is_told(monkeypatch):
    got = []
    monkeypatch.setattr(room.ROOM, "spoke", lambda took, duration: got.append((took >= 0, duration)))
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(voice_pack, "_http", lambda url, *a, **k: (200, {"X-Lexi-Duration": "2.5"}, b"RIFFx"))
    p = voice_pack.VoicePack()
    monkeypatch.setattr(p, "health", lambda fresh=False: {"ok": True, "ready": True, "pitch": True})
    p.synthesize("One line.")
    assert got == [(True, 2.5)] and p.speaking() is False


def test_the_real_numbers_can_be_read():
    ram = room.free_ram_mb()
    assert ram is None or 0 <= ram < 4_000_000


# ---- what is said ----------------------------------------------------------------------------------------------------------

def test_the_notice_leaves_an_answer_alone(pc):
    pc.s.avatar_state = "thinking"
    since = pc.s.seq
    pc.s.turns = [{"role": "user", "text": "who owes me money"}, {"role": "lexi", "text": "Nobody."}, {"role": "user", "text": "say that again"}]
    pc.s.notice("Something about her voice.")
    ev, = pc.s.events_since(since)["events"]
    assert ev["type"] == "transcript" and ev["quiet"] is True and pc.s.avatar_state == "thinking"
    pc.s.turns.append({"role": "user", "text": "say that again"})
    assert "Nobody." in pc.s._repeat_last_reply()[1]["text"]


def test_who_doesnt_hear_her_is_told_nothing(pc):
    pc.store.update("owner", "browser", {"lexi_voice": False})
    ls.tell_about_voice("aside 1", "words", "back", panel.voice_wanted)
    assert said(pc) == []


def test_pages_show_the_notice_and_dont_speak_it():
    from pathlib import Path
    web = Path(panel.__file__).parent / "web"
    for name in ("index.html", "widget.js"):
        t = (web / name).read_text(encoding="utf-8")
        assert t.index("if (ev.quiet)") < t.index("ev.speech_chunks && ev.speech_chunks.length")
    assert "if (vp.note) return vp.note;" in (web / "index.html").read_text(encoding="utf-8")


# ---- a small card, and the owner's choice ----------------------------------------------------------------------------------

def test_a_small_card_is_explained_once(pc, monkeypatch):
    monkeypatch.setattr(voice_pack, "no_room", lambda: True)
    monkeypatch.setattr(voice_pack, "faster_chosen", lambda: False)
    pc.later(60)
    assert not pc.voice.up and said(pc) == [voice_pack.NO_ROOM]


def test_faster_answers_needs_no_explaining(pc, monkeypatch):
    monkeypatch.setattr(voice_pack, "no_room", lambda: True)
    monkeypatch.setattr(voice_pack, "faster_chosen", lambda: True)
    pc.later(60)
    assert not pc.voice.up and said(pc) == [] and room.note() == ("chosen", voice_pack.CHOSEN)
    monkeypatch.setattr(voice_pack, "no_room", lambda: False)
    pc.later(30)
    assert said(pc) == [] and room.note() == ("", "")


@pytest.mark.parametrize("mb", [12227, 24564])
def test_faster_answers_gives_qwen4_the_whole_card(monkeypatch, mb):
    monkeypatch.setattr(oms, "card", lambda: {"mb": mb})
    monkeypatch.setattr(oms, "_seen", {"mb": 0})
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    open_model.save(on=True, model="Qwen4", managed=True)
    before = oms.command(8080)
    assert not voice_pack.no_room() and oms.leave_free() >= oms.MARGIN_MB + oms.VOICE_MB
    open_model.save(fast_lexi=True)
    assert voice_pack.no_room() and face_pack.no_room() and oms.leave_free() == oms.MARGIN_MB and oms.command(8080) != before
    open_model.save(on=False)
    assert not voice_pack.no_room() and not voice_pack.faster_chosen()                   # with Qwen4 off she has her own voice
