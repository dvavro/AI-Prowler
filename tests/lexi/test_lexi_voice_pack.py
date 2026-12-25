"""Lexi voice pack (2026-12-21): her cloned voice for live answers.

David's choice: E35 (her greeting as the voice sample, 1.5 semitones lower,
exaggeration 0.35, cfg 0.2, 10% slower) and her REAL "Hi" spliced in front of
any line that starts with "Hi". The voice runs in a separate local program;
these tests use fakes only -- no model, no GPU, no real voice server.
"""
import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402
from lexi import voice_pack  # noqa: E402
from lexi.settings import SettingsStore, validate  # noqa: E402
from lexi.voice import voice_server  # noqa: E402  (pure helpers; torch only loads in Voice())

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "ownerVP", "name": "Owner", "role": "owner", "mode": "personal"}
WAV = b"RIFF" + b"\x00" * 40


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    voice_pack.PACK._health = {"t": 0.0, "value": {}}
    web.reset_rate_limits_for_tests()
    yield


def _install(tmp_path, monkeypatch, **extra):
    cfg = {"python": sys.executable, "port": 8799, **extra}
    p = Path(__import__("os").environ["LEXI_VOICE_PACK_CONFIG"])
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return p


# ---- the "Hi" rule -----------------------------------------------------
@pytest.mark.parametrize("text,has,rest", [
    ("Hi David, you have three jobs today.", True, "David, you have three jobs today."),
    ("Hi! Ready when you are.", True, "Ready when you are."),
    ("hi. ", True, ""),
    ("Hi", True, ""),
    ("  Hi \u2014 one thing first.", True, "one thing first."),
    ("Hiking is on Saturday.", False, "Hiking is on Saturday."),
    ("hi-res photos are attached.", False, "hi-res photos are attached."),
    ("Here's how to create a job.", False, "Here's how to create a job."),
    ("High tide at noon.", False, "High tide at noon."),
])
def test_hi_split(text, has, rest):
    assert voice_server.hi_split(text) == (has, rest)


def test_split_sentences_keeps_short_answers_whole_and_splits_long():
    assert voice_server.split_sentences("One. Two.") == ["One. Two."]
    long = " ".join(f"Sentence number {i} is here." for i in range(40))
    parts = voice_server.split_sentences(long, limit=120)
    assert len(parts) > 5 and all(len(p) <= 120 for p in parts)
    assert " ".join(parts) == long


def test_chosen_voice_settings_are_e35():
    s = voice_server.SETTINGS
    assert (s["exaggeration"], s["cfg_weight"], s["slow"], s["pitch_drop_semitones"]) == \
        (0.35, 0.2, 1.10, 1.5)
    for a in voice_pack.ASSETS:
        assert (voice_pack.VOICE_DIR / a).is_file(), a
    assert json.loads((voice_pack.VOICE_DIR / "lexi_hi.json").read_text())["soft"] > 0


# ---- install detection / process --------------------------------------
def test_not_installed_without_config():
    assert voice_pack.installed() is False
    assert voice_pack.PACK.status()["installed"] is False
    assert voice_pack.PACK.ensure_started() is False


def test_installed_and_disabled(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)
    assert voice_pack.installed() is True
    _install(tmp_path, monkeypatch, enabled=False)
    assert voice_pack.installed() is False


def test_start_writes_output_to_a_log_never_a_pipe(tmp_path, monkeypatch):
    """A pipe nobody reads filled with progress bars and froze the server."""
    _install(tmp_path, monkeypatch)
    monkeypatch.setattr(voice_pack, "log_path", lambda: tmp_path / "logs" / "lexi_voice.log")
    monkeypatch.setattr(voice_pack, "_http", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    seen = {}

    class FakeProc:
        def __init__(self, args, **kw):
            seen["args"], seen["kw"] = args, kw

        def poll(self):
            return None

    monkeypatch.setattr(voice_pack.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(voice_pack.PACK, "proc", None)
    assert voice_pack.PACK.ensure_started() is True
    assert seen["kw"]["stdout"] not in (subprocess.PIPE, None)
    assert seen["args"][2].endswith("voice_server.py") and "8799" in seen["args"]
    assert voice_pack.PACK.status()["starting"] is True
    monkeypatch.setattr(voice_pack.PACK, "proc", None)


# ---- synthesis + cache --------------------------------------------------
def test_synthesize_calls_server_once_then_cache(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)
    calls = []

    def fake_http(url, data=None, timeout=5.0):
        calls.append(url)
        if url.endswith("/health"):
            return 200, {}, json.dumps({"ok": True, "ready": True}).encode()
        assert json.loads(data)["text"] == "Hi David, you have three jobs today."
        return 200, {"X-Lexi-Duration": "4.912",
                     "X-Lexi-Words": json.dumps([["Hi", 0.05, 0.7], ["David,", 1.1, 1.5],
                                                 ["bad"], ["x", "y", 1]])}, WAV

    monkeypatch.setattr(voice_pack, "_http", fake_http)
    body, dur, words = voice_pack.PACK.synthesize("  Hi David,   you have three jobs today. ")
    assert body == WAV and dur == pytest.approx(4.912)
    assert words == [["Hi", 0.05, 0.7], ["David,", 1.1, 1.5]]     # malformed rows dropped
    speaks = [c for c in calls if c.endswith("/speak")]
    assert len(speaks) == 1
    body2, dur2, words2 = voice_pack.PACK.synthesize("Hi David, you have three jobs today.")
    assert (body2, dur2, words2) == (WAV, pytest.approx(4.912), words)   # word times cached too
    assert len([c for c in calls if c.endswith("/speak")]) == 1   # second from cache


def test_clean_words_bounds_and_types():
    rows = [["ok", 0.1, 0.2], ["neg", -1, 0.2], ["backwards", 0.5, 0.4], ["long" * 30, 1, 2],
            "junk", None, ["n", "1.5", "2"]]
    out = voice_pack.clean_words(rows)
    assert out[0] == ["ok", 0.1, 0.2]
    assert ["n", 1.5, 2.0] in out and len(out) == 3
    assert all(len(w[0]) <= 40 for w in out)
    assert voice_pack.clean_words("not a list") == []


@pytest.mark.parametrize("text,said", [
    ("say 'help me set up' and I'll walk you through (next/skip/back/done).",
     "say help me set up and I'll walk you through, next, skip, back, done."),
    ('Ask "what\'s pending" or \u201cCRM pending\u201d.', "Ask what's pending or CRM pending."),
    ("Jobs & estimates \u2014 both work.", "Jobs and estimates, both work."),
    ("don't, won't, it's fine", "don't, won't, it's fine"),
    ("say 'open CRM' / 'open job 42'.", "say open CRM or open job 42."),
])
def test_speakable_reads_symbols_naturally(text, said):
    assert voice_server.speakable(text) == said


def test_tidy_silence_trims_and_shortens_long_pauses():
    np = pytest.importorskip("numpy")
    sr = 1000
    tone = lambda s: (0.5 * np.sin(np.arange(int(s * sr)) * 0.3)).astype("float32")
    quiet = lambda s: np.zeros(int(s * sr), "float32")
    y = np.concatenate([quiet(0.7), tone(0.5), quiet(1.0), tone(0.4), quiet(0.2), tone(0.3),
                        quiet(0.9)])
    out = voice_server.tidy_silence(y, sr, lead=0.06, tail=0.15, max_gap=0.38)
    voiced = np.abs(out) > 0.01
    first, last = np.argmax(voiced), len(out) - 1 - np.argmax(voiced[::-1])
    assert first / sr <= 0.08 + 0.02                     # 0.7 s lead -> ~0.06 s
    assert (len(out) - 1 - last) / sr <= 0.15 + 0.03     # 0.9 s tail -> ~0.15 s
    assert abs(len(out) / sr - (0.06 + 0.5 + 0.38 + 0.4 + 0.2 + 0.3 + 0.15)) < 0.06
    assert voice_server.tidy_silence(quiet(1.0), sr).size == 0


_ALIGN_JS = r"""
const S = require(process.argv[2]);
const text = "Phase 1, setup: say 'help me set up' and I'll walk you through AI-Prowler.";
const built = S.visemesForText(text, {rate: 1});
// what the recognizer heard (times in s); "one" for 1, joined AI-Prowler, one miss
const words = [["Phase",0.06,0.5],["one,",0.55,0.8],["setup:",1.4,1.9],["say",2.3,2.5],
  ["help",2.55,2.8],["me",2.85,2.95],["set",3.0,3.2],["up",3.25,3.4],["and",3.9,4.05],
  ["I'll",4.1,4.3],["walk",4.35,4.6],["ya",4.65,4.8],["through",4.85,5.1],
  ["AI-Prowler.",5.2,6.0]];
const tr = S.alignTrackToWords(built.track, words, 6.3);
const at = t => (tr.find(e => t >= e.start && t < e.end) || {viseme: "none"});
const firstOf = w => tr.find(e => e.word === w && e.viseme !== "sil");
const spoken = tr.filter(e => e.viseme !== "sil");
console.log(JSON.stringify({
  n: tr.length, end: tr[tr.length - 1].end,
  ordered: tr.every((e, i) => i === 0 || e.start >= tr[i - 1].end - 1e-9),
  phase: firstOf("Phase").start, setup: firstOf("setup").start, prowler: firstOf("Prowler").start,
  you: [firstOf("you").start, tr.filter(e => e.word === "you").pop().end],
  gap1: at(1.1).viseme, gap1pause: !!at(1.1).pause, gap2: at(3.6).viseme,
  inWord: at(2.6).viseme !== "sil",
  noneNull: S.alignTrackToWords(built.track, [["zzz",0,1]], 2) === null,
  emptyNull: S.alignTrackToWords(built.track, [], 2) === null,
  spokenInside: spoken.every(e => e.end <= 6.3 + 1e-9)
}));
"""


def test_mouth_follows_real_word_times(tmp_path):
    """Her mouth must open on her real words and be closed in her real pauses."""
    import shutil
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = tmp_path / "align.js"
    js.write_text(_ALIGN_JS, encoding="utf-8")
    r = subprocess.run([node, str(js), str(REPO / "lexi" / "web" / "stage.js")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    o = json.loads(r.stdout.strip().splitlines()[-1])
    assert o["ordered"] and o["spokenInside"]
    assert o["phase"] == pytest.approx(0.06) and o["setup"] == pytest.approx(1.4)
    assert o["prowler"] > 5.2 and o["prowler"] < 6.0          # split word shares its span
    assert 4.6 <= o["you"][0] and o["you"][1] <= 4.86        # misheard "ya": placed in its gap
    assert o["gap1"] == "sil" and o["gap1pause"]            # 0.8-1.4 s: mouth closed
    assert o["gap2"] == "sil" and o["inWord"]
    assert o["end"] == pytest.approx(6.3)
    assert o["noneNull"] and o["emptyNull"]                  # nothing matched: old guess used


def test_cache_key_changes_with_voice_version(monkeypatch):
    k1 = voice_pack.cache_key("Hello.")
    monkeypatch.setattr(voice_pack, "VOICE_VERSION", "something-else")
    assert voice_pack.cache_key("Hello.") != k1


@pytest.mark.parametrize("pitch,semis", [
    (1.0, 0.0), (1.05, 1.0), (1.1, 1.5), (0.9, -2.0), (1.5, 6.0), (2.0, 6.0), (0.5, -6.0),
    ("1.2", 3.0), (None, 0.0), ("abc", 0.0), (0, 0.0), (-1, 0.0), (float("nan"), 0.0),
    (float("inf"), 0.0)])
def test_pitch_setting_becomes_half_semitone_steps(pitch, semis):
    """David, 2026-12-22: the pitch control did nothing on her own voice."""
    assert voice_pack.pitch_semitones(pitch) == semis


def test_cache_key_keeps_normal_pitch_and_separates_others():
    assert voice_pack.cache_key("Hello.", 0.0) == voice_pack.cache_key("Hello.")
    assert voice_pack.cache_key("Hello.", 1.5) != voice_pack.cache_key("Hello.")
    assert voice_pack.cache_key("Hello.", 1.5) != voice_pack.cache_key("Hello.", -1.5)


@pytest.mark.parametrize("v,out", [(0, 0.0), (2.5, 2.5), (-9, -6.0), (99, 6.0), ("x", 0.0),
                                   (None, 0.0), (float("nan"), 0.0)])
def test_voice_server_clamps_pitch(v, out):
    assert voice_server.clamp_semitones(v) == out


def test_synthesize_sends_pitch_and_caches_each_pitch(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)
    sent = []

    def fake_http(url, data=None, timeout=5.0):
        if url.endswith("/health"):
            return 200, {}, json.dumps({"ok": True, "ready": True, "pitch": True}).encode()
        sent.append(json.loads(data)["pitch_semitones"])
        return 200, {"X-Lexi-Duration": "1.0", "X-Lexi-Words": "[]"}, WAV

    monkeypatch.setattr(voice_pack, "_http", fake_http)
    voice_pack.PACK.synthesize("Pitch test.", 60.0, 1.5)
    voice_pack.PACK.synthesize("Pitch test.", 60.0, 1.5)      # cached
    voice_pack.PACK.synthesize("Pitch test.")                 # normal pitch: its own file
    assert sent == [1.5, 0.0]


def test_old_voice_program_never_caches_a_wrong_pitch(tmp_path, monkeypatch):
    """A voice program from before pitch support would answer at her normal pitch."""
    _install(tmp_path, monkeypatch)
    speaks = []

    def fake_http(url, data=None, timeout=5.0):
        if url.endswith("/health"):
            return 200, {}, json.dumps({"ok": True, "ready": True, "aligner": True,
                                        "memory": {}}).encode()
        speaks.append(url)
        return 200, {"X-Lexi-Duration": "1.0"}, WAV

    monkeypatch.setattr(voice_pack, "_http", fake_http)
    started = []
    monkeypatch.setattr(voice_pack.PACK, "ensure_started", lambda: started.append(1) or True)
    with pytest.raises(voice_pack.VoicePackUnavailable):
        voice_pack.PACK.synthesize("Old program.", 60.0, 2.0)
    assert started == [1] and speaks == []
    assert voice_pack.is_outdated({"ok": True, "aligner": True, "memory": {}}) is True
    assert voice_pack.is_outdated({"ok": True, "pitch": True}) is False


@pytest.mark.parametrize("body_pitch,saved,expect", [
    (1.1, 1.0, 1.5),        # the page's current value wins (Test voice right after +)
    (None, 0.9, -2.0),      # no value sent: the saved setting
    (7, 1.05, 1.0),         # out of range: the saved setting
    ("x", 1.0, 0.0)])
def test_tts_endpoint_uses_the_pitch_setting(tmp_path, monkeypatch, body_pitch, saved, expect):
    got = []
    monkeypatch.setattr(voice_pack.PACK, "synthesize",
                        lambda text, timeout=60.0, semis=0.0: got.append(semis) or (WAV, 1.0, []))
    body = {"text": "Hello."}
    if body_pitch is not None:
        body["pitch"] = body_pitch
    status, *_ = _tts(body, store=_store(tmp_path, speech_pitch=saved))
    assert status == 200 and got == [expect]


def test_pitch_control_is_plainly_labelled_and_sent_by_page_and_widget():
    page = (REPO / "lexi" / "web" / "index.html").read_text(encoding="utf-8")
    assert "device voice only" not in page and "pitch is for the device voice" not in page
    assert ">Voice pitch<" in page
    for rel in ("lexi/web/index.html", "lexi/web/widget.js"):
        src = (REPO / rel).read_text(encoding="utf-8")
        assert "pitch: pitch || lexiPitch()" in src, rel
        assert "voicePrefetch[key]" in src, rel


def test_not_ready_starts_pack_and_falls_back(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)
    monkeypatch.setattr(voice_pack, "_http",
                        lambda url, data=None, timeout=5.0: (200, {}, b'{"ok": true, "ready": false}'))
    started = []
    monkeypatch.setattr(voice_pack.PACK, "ensure_started", lambda: started.append(1) or True)
    with pytest.raises(voice_pack.VoicePackUnavailable):
        voice_pack.PACK.synthesize("Hello there.")
    assert started == [1]


def test_bad_server_answer_is_unavailable(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)

    def fake_http(url, data=None, timeout=5.0):
        if url.endswith("/health"):
            return 200, {}, b'{"ok": true, "ready": true}'
        return 500, {}, b'{"ok": false}'

    monkeypatch.setattr(voice_pack, "_http", fake_http)
    with pytest.raises(voice_pack.VoicePackUnavailable):
        voice_pack.PACK.synthesize("Hello there.")


# ---- API -----------------------------------------------------------------
def _tts(body, identity=OWNER, store=None):
    return asyncio.run(web.tts_response(json.dumps(body).encode(), identity, store=store))


def _store(tmp_path, **settings):
    st = SettingsStore(tmp_path / "s.json")
    st.update(OWNER["id"], "browser", {"mode": "both", "enabled": True, **settings})
    return st


def test_tts_endpoint_returns_her_audio(tmp_path, monkeypatch):
    monkeypatch.setattr(voice_pack.PACK, "synthesize",
                        lambda text, *a: (WAV, 2.5, [["Here's", 0.06, 0.4], ["how", 0.45, 0.6]]))
    status, ctype, body, extra = _tts({"text": "Here's how to create a job."}, store=_store(tmp_path))
    assert (status, ctype, body) == (200, "audio/wav", WAV)
    assert ("X-Lexi-Duration", "2.500") in extra
    words = json.loads(dict(extra)["X-Lexi-Words"])
    assert words == [["Here's", 0.06, 0.4], ["how", 0.45, 0.6]]
    dict(extra)["X-Lexi-Words"].encode("ascii")          # HTTP header safe


@pytest.mark.parametrize("case", ["unauthorized", "printed", "voice_off", "too_long", "unavailable"])
def test_tts_endpoint_refusals_always_say_fallback(tmp_path, monkeypatch, case):
    def boom(text, *a):
        raise voice_pack.VoicePackUnavailable("voice pack is starting")

    monkeypatch.setattr(voice_pack.PACK, "synthesize",
                        boom if case == "unavailable" else (lambda t, *a: (WAV, 1.0, [])))
    text = "x" * (voice_pack.MAX_TEXT + 1) if case == "too_long" else "Hello."
    store = _store(tmp_path, **({"mode": "printed"} if case == "printed" else
                                {"lexi_voice": False} if case == "voice_off" else {}))
    status, ctype, body, _ = _tts({"text": text}, identity=None if case == "unauthorized" else OWNER,
                                  store=store)
    assert ctype.startswith("application/json")
    obj = json.loads(body)
    assert obj["ok"] is False
    assert status == {"unauthorized": 401, "printed": 403, "voice_off": 403,
                      "too_long": 400, "unavailable": 503}[case]
    if case != "unauthorized":
        assert obj["fallback"] is True


def test_session_reports_voice_pack_and_warms_it(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(voice_pack.PACK, "ensure_started", lambda: started.append(1) or True)
    monkeypatch.setattr(voice_pack.PACK, "status",
                        lambda: {"installed": True, "ready": False, "starting": True})
    store = _store(tmp_path)
    status, obj = web.api_response("/lexi-api/session", "POST",
                                   json.dumps({"device_class": "browser"}).encode(), OWNER, store=store)
    assert status == 200 and obj["voice_pack"]["installed"] is True
    assert started == [1]
    store.update(OWNER["id"], "browser", {"lexi_voice": False})
    started.clear()
    web.api_response("/lexi-api/session", "POST",
                     json.dumps({"device_class": "browser"}).encode(), OWNER, store=store)
    assert started == []          # her voice turned off: never started


@pytest.mark.parametrize("settings,loads", [
    ({"mode": "printed"}, False),            # text only: no GPU memory, no 17 s load
    ({"enabled": False}, False),             # Lexi off
    ({"lexi_voice": False}, False),          # her voice off
    ({"mode": "both"}, True),
])
def test_voice_pack_loads_only_when_she_will_speak(tmp_path, monkeypatch, settings, loads):
    started = []
    monkeypatch.setattr(voice_pack.PACK, "ensure_started", lambda: started.append(1) or True)
    store = _store(tmp_path, **settings)
    for path, body in (("/lexi-api/session", {"device_class": "browser"}),
                       ("/lexi-api/surface", {"device_class": "browser", "app": "crm",
                                              "kind": "widget", "client_surface_id": "w1"})):
        status, _obj = web.api_response(path, "POST", json.dumps(body).encode(), OWNER,
                                        store=store)
        assert status == 200, (path, _obj)
    assert bool(started) is loads, settings
    assert web.voice_wanted({"enabled": True, "lexi_voice": True, "mode": "both",
                             **settings}) is loads


# ---- unload when no one has voice on (David, 2026-12-21) -------------------
def test_stop_asks_a_leftover_voice_program_to_exit(tmp_path, monkeypatch):
    """A voice program from an earlier AI-Prowler (no proc handle) is still unloaded."""
    _install(tmp_path, monkeypatch)
    calls = []

    def fake_http(url, data=None, timeout=5.0):
        calls.append(url)       # a current voice program (has /shutdown)
        return 200, {}, b'{"ok": true, "ready": true, "aligner": true, "memory": {}}'

    monkeypatch.setattr(voice_pack, "_http", fake_http)
    monkeypatch.setattr(voice_pack.PACK, "proc", None)
    voice_pack.PACK.stop()
    assert any(u.endswith("/shutdown") for u in calls), calls


def test_stop_unless_keeps_voice_while_anyone_wants_it(monkeypatch):
    stopped = []
    monkeypatch.setattr(voice_pack.PACK, "stop", lambda: stopped.append(1))
    monkeypatch.setattr(voice_pack, "_http",
                        lambda *a, **k: (200, {}, b'{"ok": true, "ready": true}'))
    assert voice_pack.PACK.stop_unless(lambda: True) is False and stopped == []
    assert voice_pack.PACK.stop_unless(lambda: False) is True and stopped == [1]
    monkeypatch.setattr(voice_pack, "_http",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("not running")))
    monkeypatch.setattr(voice_pack.PACK, "proc", None)
    voice_pack.PACK._health = {"t": 0.0, "value": {}}
    assert voice_pack.PACK.stop_unless(lambda: False) is False   # nothing to unload


def _register(store, uid, device="browser"):
    ident = {**OWNER, "id": uid, "name": uid}
    return web.api_response("/lexi-api/session", "POST",
                            json.dumps({"device_class": device}).encode(), ident, store=store)


def test_switching_to_text_only_unloads_when_no_one_else_has_voice(tmp_path, monkeypatch):
    from lexi import session as lexi_session
    lexi_session.reset_sessions_for_tests()
    monkeypatch.setattr(voice_pack.PACK, "ensure_started", lambda: True)
    unloads = []
    monkeypatch.setattr(web, "_unload_voice_if_unused", lambda: unloads.append(
        lexi_session.anyone_wants(web.voice_wanted)))

    class SyncThread:                              # run the background unload inline
        def __init__(self, target, **kw):
            self.t = target

        def start(self):
            self.t()

    monkeypatch.setattr(web.threading, "Thread", SyncThread)
    store = SettingsStore(tmp_path / "s.json")
    for uid in ("ownerVP", "crew2"):
        store.update(uid, "browser", {"mode": "both", "enabled": True})
        assert _register(store, uid)[0] == 200
    def settings_post(uid, patch):
        ident = {**OWNER, "id": uid, "name": uid}
        st, obj = web.api_response("/lexi-api/settings", "POST", json.dumps(
            {"device_class": "browser", "patch": patch}).encode(), ident, store=store)
        assert st == 200 and "voice_pack" in obj, obj
    settings_post("ownerVP", {"mode": "printed"})
    assert unloads == [True]                       # crew2 still has voice: stays loaded
    settings_post("crew2", {"lexi_voice": False})
    assert unloads == [True, False]                # no one has voice: unloaded
    lexi_session.reset_sessions_for_tests()


def test_status_reports_memory_only_while_loaded(tmp_path, monkeypatch):
    _install(tmp_path, monkeypatch)
    monkeypatch.setattr(voice_pack, "_http", lambda *a, **k: (200, {}, json.dumps(
        {"ok": True, "ready": True, "device": "cuda",
         "memory": {"gpu_mb": 3412, "ram_mb": 1840, "gpu_exact": False}}).encode()))
    st = voice_pack.PACK.status()
    assert st["memory"] == {"gpu_mb": 3412, "ram_mb": 1840, "gpu_exact": False}
    voice_pack.PACK._health = {"t": 0.0, "value": {}}
    monkeypatch.setattr(voice_pack, "_http",
                        lambda *a, **k: (200, {}, b'{"ok": true, "ready": false}'))
    assert voice_pack.PACK.status()["memory"] == {}


def test_process_ram_is_measured():
    assert voice_server.process_ram_mb() > 1          # this test process itself


def test_setting_lexi_voice_is_a_switch():
    assert validate({"lexi_voice": 0}) == {"lexi_voice": False}
    assert validate({"lexi_voice": "yes"}) == {"lexi_voice": True}


# ---- page + widget wiring (static) -----------------------------------
@pytest.mark.parametrize("rel", ["lexi/web/index.html", "lexi/web/widget.js"])
def test_page_and_widget_use_her_voice_with_browser_fallback(rel):
    src = (REPO / rel).read_text(encoding="utf-8")
    assert "/lexi-api/tts" in src
    assert "useLexiVoice()" in src and "playLexiVoice(item, st, done)" in src
    assert "_browser: true" in src              # rest of the line falls back to browser voice
    assert "voicePackBackoffUntil" in src       # unavailable -> browser voice for a while
    assert "setExternalTrack" in src and "scaleTrackToDuration" in src   # mouth follows audio
    assert "currentAudio.pause()" in src        # Stop silences her audio
    assert "r.voice_pack" in src                # learns availability from the server


def test_release_lists_ship_the_voice_files():
    release = (REPO / "scripts" / "release.py").read_text(encoding="utf-8")
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(encoding="utf-8")
    for name in ("lexi/voice_pack.py", "lexi/voice/voice_server.py", "lexi/voice/lexi_ref.wav",
                 "lexi/voice/lexi_hi.wav", "lexi/voice/lexi_hi.json"):
        assert name in release, name
        assert name.replace("/", "\\") in iss, name
