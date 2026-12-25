"""Clear transcript, video caching and the Live Lexi warm-up (David, 2026-12-22)."""
import asyncio
import io
import json
import sys
import threading
import wave
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from lexi import panel  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


@pytest.fixture
def store(tmp_path):
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    s = SettingsStore(tmp_path / "lexi.json")
    s.update("owner", "browser", {"mode": "both", "enabled": True})
    yield s
    ls.reset_sessions_for_tests()


def _clear(store, sess=None, identity=OWNER, **body):
    st, obj = panel.api_response("/lexi-api/clear", "POST", json.dumps(body).encode(), identity, store=store)
    return st, obj


def test_clear_empties_the_conversation_for_every_window(store):
    sess = ls.get_or_create_session(OWNER, "browser", store)
    a = sess.register_surface(kind="panel", app="", client_surface_id="aaa")["surface_id"]
    b = sess.register_surface(kind="widget", app="crm", client_surface_id="bbb")["surface_id"]
    sess.message("where are you", surface_id=a)
    seen = sess.seq
    assert sess.turns
    st, obj = _clear(store, surface_id=a)
    assert st == 200 and obj["ok"] and [e["type"] for e in obj["events"]] == ["cleared"]
    assert sess.turns == [] and obj["snapshot"]["turns"] == []
    later = sess.events_since(seen)["events"]                      # what the other window polls
    assert [e["type"] for e in later if e["type"] in ("cleared", "transcript")] == ["cleared"]
    assert not any(e["type"] == "transcript" for e in sess.events_since(0)["events"])
    assert b in sess.surfaces
    # the next question works and is the only thing there
    sess.message("where are you", surface_id=b)
    assert [t["role"] for t in sess.turns] == ["user", "lexi"]


def test_clear_keeps_a_card_waiting_for_approval(store):
    sess = ls.get_or_create_session(OWNER, "browser", store)
    card = sess.create_pending(tool="send_email", summary="Email Ana the invoice")
    st, obj = _clear(store)
    assert st == 200 and obj["snapshot"]["pending_card"]["action_id"] == card["action_id"]


def test_clear_waits_while_lexi_is_answering(store):
    sess = ls.get_or_create_session(OWNER, "browser", store)
    sess.message("where are you")
    held, go = threading.Event(), threading.Event()

    def answering():
        with sess._message_lock:
            held.set()
            go.wait(5)
    t = threading.Thread(target=answering)
    t.start()
    held.wait(5)
    st, obj = _clear(store)
    go.set()
    t.join()
    assert st == 409 and obj["error"] == "busy" and obj["message"] and sess.turns
    assert _clear(store)[0] == 200


def test_clear_needs_a_sign_in_and_a_phone_key_cannot_clear(store):
    assert _clear(store, identity=None)[0] == 401
    assert _clear(store, identity={**OWNER, "assistant_key_id": "k1"})[0] == 401


def _headers(path):
    sent = []

    async def send(m):
        sent.append(m)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}
    asyncio.run(panel.asgi({"type": "http", "path": path, "method": "GET", "headers": []}, receive, send, None))
    return sent[0]["status"], {k.decode().lower(): v.decode() for k, v in sent[0]["headers"]}


def test_only_her_video_clips_are_kept_by_the_browser():
    st, h = _headers("/lexi/media/lexi-greeting.mp4")
    assert st == 200 and h["cache-control"] == "private, max-age=3600"
    for path in ("/lexi/", "/lexi/stage.js", "/lexi/sw.js", "/lexi/media/lexi-home-pose.jpg"):
        assert _headers(path)[1]["cache-control"] == "no-cache", path
    assert "max-age" not in _headers("/lexi/media/lexi-nothing.mp4")[1]["cache-control"]


def test_tests_can_never_reach_the_running_voice_or_face_program(monkeypatch):
    from lexi import face_pack, voice_pack
    asked = []
    monkeypatch.setattr(voice_pack, "_http", lambda url, *a, **k: (asked.append(url), (200, {}, b"{}"))[1])
    for pack in (voice_pack.PACK, face_pack.PACK):
        monkeypatch.setattr(pack, "proc", None)
        pack.stop()
    assert asked and all("127.0.0.1:1/" in u for u in asked), asked


def test_face_program_warms_up_like_a_real_line():
    """The first line loaded the sound library: 12 s on David's first greeting."""
    from lexi.face import face_server as fs
    with wave.open(io.BytesIO(fs.quiet_wav(2.0))) as w:
        assert (w.getframerate(), w.getnchannels(), w.getsampwidth(), w.getnframes()) == (24000, 1, 2, 48000)
    src = (REPO / "lexi" / "face" / "face_server.py").read_text(encoding="utf-8")
    warm = src[src.index('say("warming up")'):src.index("self._mb = max(")]
    assert "self.stream(quiet_wav(" in warm
