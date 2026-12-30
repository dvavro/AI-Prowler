"""Live Lexi (2026-12-22): her face moving while she talks -- optional download from the Home tab.

No GPU, no network, no real download: the face program, nvidia-smi and the web are faked.
"""
import asyncio
import hashlib
import io
import json
import os
import struct
import sys
import time
import types
import urllib.request
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from lexi import face_pack, gui_card, panel, voice_pack  # noqa: E402
from lexi.face import face_server, install_face  # noqa: E402  (torch only loads in Face())

GPU12 = {"name": "RTX", "total_mb": 12227, "free_mb": 9000}


def stream(n=3, body=b"\xff\xd8jpeg"):
    return face_server.pack_header(n, 0, 10, 540, 600, 960) + face_server.pack_frame(body) * n


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(face_pack, "PACK", face_pack.FacePack())
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: dict(GPU12))
    monkeypatch.setattr(face_pack, "ram_gb", lambda: 31.4)
    monkeypatch.setattr(face_pack, "free_disk_gb", lambda: 500.0)
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(face_pack.voice_pack, "_http",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    panel.reset_rate_limits_for_tests()


def install():
    root = face_pack.root_dir()
    py = face_pack.python_path(root)
    py.parent.mkdir(parents=True)
    py.write_bytes(b"")
    (root / "installed.json").write_text("{}")
    return root


# ---- not shipped, licences ------------------------------------------------------
def test_installer_ships_only_the_small_programs_never_ditto():
    iss = (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    rel = (ROOT / "scripts" / "release.py").read_text(encoding="utf-8")
    for f in ("face_pack.py", "face/face_server.py", "face/install_face.py", "face/home_points.json"):
        assert (ROOT / "lexi" / f).is_file()
        assert f"lexi/{f}" in rel and "lexi\\" + f.replace("/", "\\") in iss
    sources = [ln for ln in iss.splitlines() if ln.startswith("Source:")]
    assert not any("ditto" in ln.lower() or "lexi_face_pack" in ln for ln in sources)
    assert sum(p.stat().st_size for p in (ROOT / "lexi" / "face").glob("*") if p.is_file()) < 200_000


def test_insightface_files_are_never_downloaded():
    names = " ".join(install_face.MODELS)
    assert "det_10g" not in names and "2d106det" not in names and "insightface" not in names
    assert all(len(sha) == 64 and size > 0 for size, sha in install_face.MODELS.values())


def test_stored_face_points_belong_to_the_shipped_photo():
    pts = face_server.load_points(face_server.PHOTO.read_bytes())
    assert len(pts) == 68
    with pytest.raises(RuntimeError):
        face_server.load_points(b"another photo")


# ---- the face program's pure parts --------------------------------------------------
def test_each_line_starts_and_ends_exactly_on_her_photo():
    a = [face_server.ease(i, 100) for i in range(100)]
    assert a[0] == 0 and a[-1] == 0 and a[50] == 1
    assert all(abs(x - y) < 0.3 for x, y in zip(a, a[1:]))       # no jump
    assert max(face_server.ease(i, 5) for i in range(5)) < 1     # very short line stays calm


def _face(drawn):
    """A Face without torch: `drawn` replaces the GPU part, pictures are plain values."""
    import queue
    import threading
    f = object.__new__(face_server.Face)
    f.jobs, f._drawn = queue.Queue(), drawn
    f._paste = lambda img, a: img
    f._between = lambda a, b, gap: [a + (b - a) * i / gap for i in range(1, gap)]
    f._jpeg = lambda v: v
    threading.Thread(target=f._draw_loop, daemon=True).start()
    return f


def test_every_line_is_drawn_by_the_same_thread():
    """Real check, 2026-12-22: a new thread per line re-tuned the card for 11 s each time."""
    import threading
    who = []

    def drawn(audio, n, stop):
        who.append(threading.get_ident())
        for i in [*range(0, n, 2), *([n - 1] if n % 2 == 0 else [])]:
            yield i, float(i), 1
    f = _face(drawn)
    for samples in (16000, 16640, 1):                    # 25, 26 and the minimum 2 frames
        n = max(2, -(-samples * 25 // 16000))
        assert list(f.draw_audio([0] * samples)) == [float(i) for i in range(n)]
    assert len(who) == 3 and len(set(who)) == 1


def test_leaving_a_line_frees_the_next_and_errors_do_not_kill_the_thread():
    def drawn(audio, n, stop):
        if len(audio) == 3:
            raise ValueError("bad")
        for i in range(0, 10_000, 2):
            if stop.is_set():
                return
            time.sleep(0.002)
            yield i, float(i), 1
    f = _face(drawn)
    g = f.draw_audio([0] * 16000 * 60)
    next(g)
    g.close()
    with pytest.raises(ValueError):
        list(f.draw_audio([0] * 3))
    t = time.time()
    assert next(f.draw_audio([0] * 16000)) == 0.0 and time.time() - t < 2


def test_behind_her_voice_every_third_frame_is_drawn():
    """2026-12-28: a laptop card needs 0.84 s per second of talk, and 1.2 or more while her voice is being made too."""
    step = face_server.next_step
    assert step(0, 0.3, False) == 2 and step(25, 1.2, False) == 2                 # alone on that card: as always
    assert step(25, 1.6, False) == 3 and step(0, 1.0, False) == 3                 # behind, or it had to wait for another line
    assert step(25, 1.2, True) == 3 and step(50, 1.0, True) == 2                  # another line waits: hurry, unless the card is fast anyway


@pytest.mark.parametrize("steps", [[2] * 30, [3] * 30, [2, 3, 3, 2, 3, 2, 2, 3] * 5])
def test_every_frame_is_there_whatever_was_skipped(steps):
    def drawn(audio, n, stop):
        i, s = 0, iter(steps)
        while i < n - 1:
            yield i, float(i), 1
            i += next(s)
        yield n - 1, float(n - 1), 1
    for samples in (16000, 16640, 17280, 1):
        n = max(2, -(-samples * 25 // 16000))
        assert list(_face(drawn).draw_audio([0] * samples)) == pytest.approx([float(i) for i in range(n)])


def test_the_real_frames_between_two_drawn_ones():
    """The picture between is a mix that goes from the first to the second, one for each frame left out."""
    cv2, np = pytest.importorskip("cv2"), pytest.importorskip("numpy")
    f = object.__new__(face_server.Face)
    f.cv2 = cv2
    f.gy, f.gx = np.mgrid[0:40, 0:40].astype(np.float32)
    f.dis = cv2.DISOpticalFlow_create(cv2.DISOPTICAL_FLOW_PRESET_FAST)
    a, b = np.full((40, 40, 3), 30, np.uint8), np.full((40, 40, 3), 120, np.uint8)
    assert [round(float(p.mean())) for p in f._between(a, b, 3)] == [60, 90] and [round(float(p.mean())) for p in f._between(a, b, 2)] == [75]
    assert list(f._between(a, b, 1)) == []


def test_settings_file_may_hold_data_only():
    import pickle
    assert face_server.DataOnly(io.BytesIO(pickle.dumps({"a": [1, 2.0, "x"]}))).load() == {"a": [1, 2.0, "x"]}

    class Evil:
        def __reduce__(self):
            return os.system, ("echo no",)
    with pytest.raises(pickle.UnpicklingError):
        face_server.DataOnly(io.BytesIO(pickle.dumps(Evil()))).load()


def test_complete_recognises_whole_lines_only():
    s = stream()
    assert face_pack.complete(s)
    assert not face_pack.complete(s[:-1]) and not face_pack.complete(s + b"x")
    assert not face_pack.complete(b"") and not face_pack.complete(b"RIFF" + s[4:])


# ---- can this PC run it ----------------------------------------------------------------
def test_needs_a_12gb_nvidia_card():
    assert face_pack.can_run(GPU12) == (True, "")
    ok, why = face_pack.can_run({"name": "x", "total_mb": 8188, "free_mb": 8000})
    assert not ok and "12 GB" in why and "8 GB" in why and "still photo" in why
    ok, why = face_pack.can_run({})
    assert not ok and "NVIDIA" in why


def test_download_is_refused_without_the_card_and_nothing_starts(monkeypatch):
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: {})
    monkeypatch.setattr(face_pack.subprocess, "Popen", lambda *a, **k: pytest.fail("started"))
    ok, why = face_pack.start_download()
    assert not ok and "NVIDIA" in why and face_pack.progress()["state"] == ""


def test_download_runs_in_its_own_process_without_offline_mode(monkeypatch):
    seen = {}

    class P:
        def __init__(self, args, **kw):
            seen.update(args=args, **kw)

        def wait(self):
            return 0
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setattr(face_pack.subprocess, "Popen", P)
    assert face_pack.start_download()[0]
    assert seen["args"][2].endswith("install_face.py") and "HF_HUB_OFFLINE" not in seen["env"]
    assert face_pack.progress()["state"] == "working"
    assert face_pack.start_download() == (False, "The download is already running.")


def test_interrupted_download_says_how_to_continue(monkeypatch):
    p = face_pack.progress_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"state": "working", "pid": 1, "step": "x"}))
    monkeypatch.setattr(face_pack, "_alive", lambda pid: False)
    p = face_pack.progress()
    assert p["state"] == "failed"
    assert gui_card.live_lexi_view(p, False, True)[0].endswith(
        "It was interrupted. Press Download to continue where it left off.")


# ---- the downloader ---------------------------------------------------------------------
class _Reply(io.BytesIO):
    def __init__(self, data, status=200):
        super().__init__(data)
        self.status = status


def test_fetch_resumes_and_checks_the_file(tmp_path, monkeypatch):
    data, asked = bytes(range(256)) * 2000, []

    def urlopen(req, timeout=0):
        asked.append(req.headers.get("Range"))
        if len(asked) == 1:
            return _Reply(data[:300_000])                       # connection drops part way
        start = int(req.headers["Range"][6:-1])
        return _Reply(data[start:], 206)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    dest = tmp_path / "m" / "a.bin"
    install_face.fetch("https://x/a", dest, len(data), hashlib.sha256(data).hexdigest(), pause=0)
    assert dest.read_bytes() == data and asked == [None, "bytes=300000-"]
    install_face.fetch("https://x/a", dest, len(data), hashlib.sha256(data).hexdigest(), pause=0)
    assert len(asked) == 2                                       # already there: not asked again


def test_fetch_never_keeps_a_wrong_file(tmp_path, monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Reply(b"evil"))
    with pytest.raises(RuntimeError, match="checksum"):
        install_face.fetch("https://x/a", tmp_path / "dl" / "a", 4, "0" * 64, tries=2, pause=0)
    assert list((tmp_path / "dl").iterdir()) == []


def _zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


def test_code_archive_is_checked_and_stays_in_its_folder(tmp_path):
    data = _zip({"d-1/a.py": "x", "d-1/core/b.py": "y"})
    good = install_face.content_hash(zipfile.ZipFile(io.BytesIO(data)))
    install_face.unpack_code(data, tmp_path, good)
    assert (tmp_path / "ditto-talkinghead" / "core" / "b.py").read_text() == "y"
    with pytest.raises(RuntimeError, match="expected version"):
        install_face.unpack_code(data, tmp_path, "0" * 64)
    bad = _zip({"d-1/../../out.py": "x"})
    with pytest.raises(RuntimeError, match="unsafe"):
        install_face.unpack_code(bad, tmp_path / "p", install_face.content_hash(zipfile.ZipFile(io.BytesIO(bad))))
    assert not (tmp_path / "out.py").exists()


def test_failed_install_is_reported_not_marked_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(install_face, "install", lambda *a: (_ for _ in ()).throw(RuntimeError("no space")))
    prog = tmp_path / "p.json"
    monkeypatch.setattr(sys, "argv", ["x", "--root", str(tmp_path / "r"), "--progress", str(prog)])
    assert install_face.main() == 1
    d = json.loads(prog.read_text())
    assert d["state"] == "failed" and "no space" in d["message"]


# ---- starting, switching, removing ---------------------------------------------------------
def test_not_installed_or_off_never_starts(monkeypatch):
    monkeypatch.setattr(face_pack.subprocess, "Popen", lambda *a, **k: pytest.fail("started"))
    assert face_pack.PACK.ensure_started() is False
    install()
    face_pack.PACK.set_enabled(False)
    assert face_pack.PACK.ensure_started() is False
    st = face_pack.PACK.status()
    assert st["installed"] and not st["enabled"] and not st["ready"]


class FakeProc:
    code = None
    started = []

    def __init__(self, args, **kw):
        FakeProc.started.append((args, kw))
        self.rc = None

    def poll(self):
        return self.rc

    def wait(self, *_):
        self.rc = 0
        return 0

    def kill(self):
        self.rc = 1


def test_starts_only_when_memory_is_free_and_restarts_after_switching_back(monkeypatch):
    root = install()
    FakeProc.started.clear()
    monkeypatch.setattr(face_pack.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: {**GPU12, "free_mb": 2000})
    assert face_pack.PACK.ensure_started() is False
    assert "Not enough free graphics memory" in face_pack.PACK.status()["error"]
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: dict(GPU12))
    face_pack.PACK._retry_at = 0
    assert face_pack.PACK.ensure_started() is True
    args, kw = FakeProc.started[0]
    assert args[2].endswith("face_server.py") and str(root) in args and hasattr(kw["stdout"], "write")
    assert face_pack.PACK.status()["starting"] is True
    # the Home tab is another process: it asks the program to exit (code 0) ...
    face_pack.PACK.proc.rc = 0
    assert face_pack.PACK.ensure_started() is True and len(FakeProc.started) == 2   # ... no 5-minute wait
    face_pack.PACK.proc.rc = 1                                   # a crash does wait
    assert face_pack.PACK.ensure_started() is False


def test_remove_deletes_only_what_was_downloaded():
    root = install()
    (root / "mine.txt").write_text("keep")
    ok, msg = face_pack.remove()
    assert ok and "still photo" in msg and not face_pack.installed()
    assert [p.name for p in root.iterdir()] == ["mine.txt"]


# ---- one line ---------------------------------------------------------------------------------
class FakeConn:
    asked = 0
    data = stream()

    def __init__(self, *a, **k):
        self.closed = False

    def request(self, *a):
        FakeConn.asked += 1

    def getresponse(self):
        b = io.BytesIO(FakeConn.data)
        return types.SimpleNamespace(status=200, read1=lambda n: b.read(7))

    def close(self):
        self.closed = True


def _ready(monkeypatch):
    install()
    monkeypatch.setattr(face_pack.voice_pack, "_http", lambda *a, **k: (
        200, {}, b'{"ok": true, "face": 1, "ready": true, "memory_mb": 4100}'))
    monkeypatch.setattr(face_pack.http.client, "HTTPConnection", FakeConn)
    FakeConn.asked, FakeConn.data = 0, stream()


def test_a_repeated_line_is_drawn_once(monkeypatch):
    _ready(monkeypatch)
    assert b"".join(face_pack.PACK.draw(b"RIFFone")) == stream()
    assert b"".join(face_pack.PACK.draw(b"RIFFone")) == stream()
    assert FakeConn.asked == 1
    b"".join(face_pack.PACK.draw(b"RIFFtwo"))
    assert FakeConn.asked == 2


def test_a_broken_line_is_never_saved(monkeypatch):
    _ready(monkeypatch)
    FakeConn.data = stream()[:-3]
    list(face_pack.PACK.draw(b"RIFFone"))
    assert not list(face_pack.cache_dir().glob("*")) if face_pack.cache_dir().exists() else True


def test_someone_elses_program_on_the_port_is_not_ours(monkeypatch):
    install()
    monkeypatch.setattr(face_pack.voice_pack, "_http", lambda *a, **k: (200, {}, b'{"ok": true, "ready": true}'))
    assert face_pack.PACK.health(fresh=True) == {}


def test_saved_faces_are_kept_under_the_limit(tmp_path):
    for i in range(5):
        p = tmp_path / f"{i}.lxf"
        p.write_bytes(b"x" * 400_000)
        os.utime(p, (i + 1000, i + 1000))
    face_pack.trim_cache(tmp_path, max_mb=1)
    assert sorted(p.name for p in tmp_path.glob("*.lxf")) == ["3.lxf", "4.lxf"]


# ---- the app's endpoint --------------------------------------------------------------------------
def _ask(body, settings=None, identity={"id": "owner"}, draw=None, monkeypatch=None):
    s = {"enabled": True, "mode": "both", "lexi_voice": True, "avatar_on": True, "reduced_motion": False,
         "speech_pitch": 1.0, **(settings or {})}
    monkeypatch.setattr(panel.lexi_session, "get_or_create_session",
                        lambda *a, **k: types.SimpleNamespace(settings=lambda d: s))
    monkeypatch.setattr(voice_pack.PACK, "synthesize", lambda t, to, st: (b"RIFF" + t.encode(), 1.0, []))
    if draw:
        monkeypatch.setattr(face_pack.PACK, "draw", draw)
    return asyncio.run(panel.face_response(json.dumps(body).encode(), identity))


def test_endpoint_returns_the_moving_face(monkeypatch):
    st, frames = _ask({"text": "Hello."}, draw=lambda wav: iter([wav]), monkeypatch=monkeypatch)
    assert st == 200 and list(frames) == [b"RIFFHello."]


@pytest.mark.parametrize("body,settings,identity,status", [
    ({"text": "Hello."}, {}, None, 401),
    ({"text": ""}, {}, {"id": "o"}, 400),
    ({"text": "Hello.", "device_class": "phone"}, {}, {"id": "o"}, 403),      # mobile data
    ({"text": "Hello."}, {"avatar_on": False}, {"id": "o"}, 403),
    ({"text": "Hello."}, {"reduced_motion": True}, {"id": "o"}, 403),
    ({"text": "Hello."}, {"mode": "printed"}, {"id": "o"}, 403),
    ({"text": "Hello."}, {}, {"id": "o"}, 503)])                              # not installed
def test_endpoint_refusals_mean_still_photo(monkeypatch, body, settings, identity, status):
    st, obj = _ask(body, settings, identity, monkeypatch=monkeypatch)
    assert st == status and obj["ok"] is False


def _run_send(frames, disconnect_after=None):
    sent, closed = [], []

    def gen():
        try:
            yield from frames
        finally:
            closed.append(1)

    async def go():
        async def receive():
            if disconnect_after is None:
                await asyncio.sleep(3600)
            while len(sent) < disconnect_after:
                await asyncio.sleep(0.005)
            return {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)
        await panel.send_face(receive, send, gen())
    asyncio.run(go())
    return sent, closed


def test_frames_are_sent_as_they_come():
    sent, closed = _run_send([b"a", b"b"])
    assert [m.get("body") for m in sent[1:]] == [b"a", b"b", b""] and closed
    assert sent[1]["more_body"] and not sent[-1]["more_body"]


def test_stop_pressed_stops_the_drawing():
    def slow():
        for _ in range(500):
            time.sleep(0.01)
            yield b"x"
    sent, closed = _run_send(slow(), disconnect_after=4)
    assert len(sent) < 60 and closed


def test_status_carries_live_lexi_and_phones_never_load_it(monkeypatch):
    assert panel.pack_status()["face"]["installed"] is False
    install()
    monkeypatch.setattr(voice_pack.PACK, "status", lambda: {"installed": True, "ready": True})
    ran = []
    monkeypatch.setattr(panel, "_warm_face_job", lambda **k: ran.append(1))
    s = {"enabled": True, "mode": "both"}
    panel.warm_face(s, "phone")
    panel.warm_face({**s, "mode": "printed"}, "browser")
    time.sleep(0.1)
    assert ran == []
    panel.warm_face(s, "browser")
    time.sleep(0.2)
    assert ran == [1]


def test_her_voice_is_loaded_before_her_face(monkeypatch):
    order = []
    monkeypatch.setattr(panel.time, "sleep", lambda s: None)
    monkeypatch.setattr(voice_pack.PACK, "status", lambda: (order.append("voice"), {"ready": len(order) > 3})[1])
    monkeypatch.setattr(face_pack.PACK, "ensure_started", lambda: order.append("face"))
    panel._warm_face_job(5)
    assert order[-1] == "face" and order.count("face") == 1
    order.clear()
    monkeypatch.setattr(voice_pack.PACK, "status", lambda: {"ready": False})
    panel._warm_face_job(0)
    assert order == []                                          # no voice: no face


# ---- Home tab ---------------------------------------------------------------------------------------
def test_home_tab_texts():
    v = gui_card.live_lexi_view
    assert v({"state": ""}, False, True)[1:] == (gui_card.LIVE_DOWNLOAD, False)
    t, b, on = v({"state": "working", "step": "Downloading the face models", "percent": 71,
                  "message": "1.0 of 2.4 GB"}, False, True)
    assert "71%" in t and "1.0 of 2.4 GB" in t and b == gui_card.LIVE_BUSY and not on
    assert v({"state": "done"}, True, True)[1:] == (gui_card.LIVE_REMOVE, True)
    assert "still photo" in v({"state": "done"}, True, False)[0]
    t, b, _ = v({"state": "failed", "step": "Download stopped", "message": "no space."}, False, True)
    assert "no space" in t and b == gui_card.LIVE_DOWNLOAD


class _Var:
    def __init__(self, value=None):
        self.v = value

    def get(self):
        return self.v

    def set(self, v):
        self.v = v


def _row(monkeypatch, yes=True):
    made, said = [], []

    class W:
        def __init__(self, parent=None, **kw):
            self.kw = kw
            made.append(self)

        def pack(self, **k):
            pass
    ttk = types.SimpleNamespace(Frame=W, Label=W, Button=W, Checkbutton=W)
    mb = types.SimpleNamespace(askyesno=lambda *a: (said.append(a), yes)[1],
                               showinfo=lambda *a: said.append(a), showwarning=lambda *a: said.append(a))
    tk = types.SimpleNamespace(StringVar=_Var, BooleanVar=_Var, messagebox=mb)
    monkeypatch.setitem(sys.modules, "tkinter", tk)
    todo = []
    root = types.SimpleNamespace(after=lambda ms, fn: todo.append(fn))

    def settle():
        for _ in range(200):
            if not todo:
                return
            time.sleep(0.005)
            todo.pop(0)()
    gui_card._live_lexi_row(tk, ttk, object(), types.SimpleNamespace(root=root))
    check = next(w for w in made if w.kw.get("text") == "Live Lexi")
    button = next(w for w in made if w.kw.get("command") and w is not check)
    return check, button, said, settle


def test_download_button_asks_first(monkeypatch):
    started = []
    monkeypatch.setattr(face_pack, "start_download", lambda: (started.append(1), (True, ""))[1])
    _c, button, said, settle = _row(monkeypatch, yes=False)
    button.kw["command"]()
    settle()
    assert started == [] and len(said) == 1 and "Recommended: this PC can run" in said[0][1]
    assert all(x in said[0][1] for x in ("6 GB", "8 GB", "12 GB", "16 GB", "Graphics memory", "Memory (RAM)")) and said[0][1].endswith("Download it now?")
    _c, button, said, settle = _row(monkeypatch, yes=True)
    button.kw["command"]()
    settle()
    assert started == [1]


def test_too_small_a_card_is_explained(monkeypatch):
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: {"name": "x", "total_mb": 6144, "free_mb": 6000})
    _c, button, said, settle = _row(monkeypatch)
    button.kw["command"]()
    settle()
    assert "This PC has 6 GB" in said[-1][1]


def test_switch_turns_it_off_and_on_and_needs_the_download(monkeypatch):
    check, _b, said, settle = _row(monkeypatch)
    check.kw["variable"].set(True)
    check.kw["command"]()
    assert check.kw["variable"].get() is False and "Download Live Lexi first" in said[-1][1]
    install()
    check, button, said, settle = _row(monkeypatch)
    assert check.kw["variable"].get() is True and button.kw["textvariable"].get() == gui_card.LIVE_REMOVE
    for want in (False, True):
        check.kw["variable"].set(want)
        check.kw["command"]()
        settle()
        assert face_pack.enabled() is want and check.kw["variable"].get() is want


def test_page_and_widget_use_live_lexi_the_same_way():
    for rel in ("lexi/web/index.html", "lexi/web/widget.js"):
        t = (ROOT / rel).read_text(encoding="utf-8")
        for need in ("/lexi-api/face", "openLiveFace(text", "whenFaceReady(v, idx === 0", "startFace(v.face",
                     "dropLiveFaces();", 'deviceClass() !== "phone"', "stage.js?v=grow1"):
            assert need in t, (rel, need)


def test_stream_header_matches_the_page_reader():
    js = (ROOT / "lexi" / "web" / "stage.js").read_text(encoding="utf-8")
    assert face_server.HEADER.size == 18 and "buf.length < 18" in js and '"LXF1"' in js
    magic, fps, n, x, y, w, h, ch = struct.unpack("<4s7H", stream()[:18])
    assert (magic, fps, n, x, y, w, h, ch) == (b"LXF1", 25, 3, 0, 10, 540, 600, 960)


# ---- what it takes, and is this PC good enough (2026-12-27) ----------------------------------------
@pytest.mark.parametrize("gpu, ram, disk, voice, have, verdict, says", [
    (12227, 31.4, 500, True, False, "good", ["RTX with 12 GB of graphics memory", "32 GB of memory", "500 GB of free disk", "Close games"]),
    (24564, 63.7, 500, True, False, "good", ["24 GB of graphics memory", "64 GB of memory"]),
    (12227, 15.7, 500, True, False, "ok", ["memory is tight", "16 GB of memory", "32 GB of RAM is better"]),
    (12227, 7.8, 500, True, False, "not_recommended", ["8 GB of memory", "at least 16 GB"]),
    (12227, 31.4, 500, False, False, "not_recommended", ["Lexi's own voice", "isn't installed"]),
    (12227, 31.4, 9, True, False, "cannot", ["15 GB of free disk space", "9 GB free"]),
    (12227, 31.4, 9, True, True, "good", ["Recommended"]),                                  # installed already: its space is taken
    (6144, 31.4, 500, True, False, "cannot", ["This PC has 6 GB"]),
    (0, 31.4, 500, True, False, "cannot", ["no NVIDIA graphics card"]),
    (12227, 0, -1, True, False, "good", ["Recommended"])])                                    # couldn't be read: not held against it
def test_the_recommendation_for_this_pc(gpu, ram, disk, voice, have, verdict, says):
    got = face_pack.judge({"name": "RTX", "total_mb": gpu, "free_mb": gpu} if gpu else {}, ram, disk, voice, have)
    assert got["verdict"] == verdict and all(s in got["text"] for s in says), got


def test_this_pc_is_checked_once_and_the_answer_is_kept(monkeypatch):
    looked = []
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: (looked.append(1), dict(GPU12))[1])
    assert face_pack.pc_check() == {}
    for _ in range(3):
        _c, _b, said, settle = _row(monkeypatch)
        settle()
    assert looked == [1] and said == [] and face_pack.pc_check()["verdict"] == "good"
    face_pack.PACK.set_enabled(False)
    assert face_pack.pc_check()["verdict"] == "good"                                           # the switch doesn't lose it
    _c, button, said, settle = _row(monkeypatch, yes=False)
    button.kw["command"]()
    settle()
    assert looked == [1, 1]                                                                    # again before a download


def test_not_recommended_can_still_be_chosen_but_cannot_is_never_offered(monkeypatch):
    started = []
    monkeypatch.setattr(face_pack, "start_download", lambda: (started.append(1), (True, ""))[1])
    monkeypatch.setattr(face_pack, "ram_gb", lambda: 7.8)
    _c, button, said, settle = _row(monkeypatch)
    button.kw["command"]()
    settle()
    assert "Download it anyway?" in said[0][1] and started == [1]
    monkeypatch.setattr(face_pack, "free_disk_gb", lambda: 3.0)
    _c, button, said, settle = _row(monkeypatch)
    button.kw["command"]()
    settle()
    assert "can't run on this PC" in said[-1][1] and started == [1]


def test_what_it_takes_and_the_advice_are_in_the_section(monkeypatch):
    made = []
    real = gui_card.advice_line
    monkeypatch.setattr(gui_card, "advice_line", lambda got: (made.append(real(got)), made[-1])[1])
    _c, _b, _s, settle = _row(monkeypatch)
    settle()
    assert made[0] == "This PC: checking…" and made[-1].startswith("This PC: ✅ Recommended")
    assert "8 GB of graphics memory" in gui_card.LIVE_TAKES and "RAM" in gui_card.LIVE_TAKES
    assert face_pack.DISK_FREE_GB == install_face.DISK_NEEDED_GB


def test_a_damaged_answer_is_checked_again():
    for bad in ("x", 3, {}, {"text": "a"}, {"verdict": "good"}, None):
        face_pack.save_config(pc_check=bad)
        assert face_pack.pc_check() == {}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_this_pcs_memory_is_read():
    import importlib.util
    spec = importlib.util.spec_from_file_location("lexi.face_pack_real", face_pack.__file__)
    real = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(real)
    assert 2 < real.ram_gb() < 4096 and real.free_disk_gb() > 0


def test_saving_at_the_same_moment_loses_nothing():
    import threading
    ts = [threading.Thread(target=face_pack.save_config, kwargs={f"k{n}": n}) for n in range(20)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert {k: v for k, v in face_pack.load_config().items() if k.startswith("k")} == {f"k{n}": n for n in range(20)}
