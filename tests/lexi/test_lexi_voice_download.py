"""Lexi's own voice as a download on the Home tab (2026-12-30). A new user had no way to get it: only a folder set up by hand
on the owner's PC had it, and Live Lexi moves only with it. Nothing is downloaded here."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lexi import face_pack, gui_card, voice_pack  # noqa: E402
from lexi.voice import install_voice as iv  # noqa: E402

CARD = {"name": "NVIDIA GeForce RTX 5070 Ti", "total_mb": 12227, "free_mb": 11000}


@pytest.fixture(autouse=True)
def alone(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_VOICE_PACK_CONFIG", str(tmp_path / "lexi_voice_pack.json"))
    monkeypatch.setenv("LEXI_FACE_PACK_CONFIG", str(tmp_path / "lexi_face_pack.json"))
    monkeypatch.setattr(face_pack, "gpu_info", lambda fresh=False: dict(CARD))
    monkeypatch.setattr(voice_pack.PACK, "stop", lambda: None)
    return tmp_path


def _python(root):
    py = voice_pack._pack_python(root)
    py.parent.mkdir(parents=True, exist_ok=True)
    py.write_bytes(b"x")
    return py


def _done(root, device="cuda"):
    py = _python(root)
    (root / "installed.json").write_text(json.dumps({"version": 1, "device": device}))
    return py


def test_half_a_download_is_not_installed(alone):
    root = voice_pack.root_dir()
    assert root == alone / "lexi_voice_pack" and not voice_pack.downloaded()
    _python(root)                                         # its Python is there minutes before the rest
    assert not voice_pack.downloaded() and voice_pack.python_path() is None and not voice_pack.installed()


def test_finished_download_is_used_before_a_folder_set_up_by_hand(alone):
    hand = alone / "hand.exe"
    hand.write_bytes(b"x")
    (alone / "lexi_voice_pack.json").write_text(json.dumps({"python": str(hand)}))
    assert voice_pack.python_path() == hand and voice_pack._server_args() == []
    py = _done(voice_pack.root_dir(), "cpu")
    assert voice_pack.python_path() == py
    assert voice_pack._server_args() == ["--models", str(voice_pack.root_dir() / "models"), "--device", "cpu"]


def test_voice_program_starts_with_the_downloaded_models(alone, monkeypatch):
    _done(voice_pack.root_dir())
    seen = {}

    class P:
        def __init__(self, args, **k):
            seen["args"] = args

        def poll(self):
            return None
    pack = voice_pack.VoicePack()
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(voice_pack, "log_path", lambda: alone / "logs" / "v.log")
    monkeypatch.setattr(pack, "health", lambda fresh=False: {})
    monkeypatch.setattr(voice_pack.subprocess, "Popen", P)
    monkeypatch.setattr(voice_pack.atexit, "register", lambda f: None)
    assert pack.ensure_started() is True
    a = seen["args"]
    assert a[a.index("--models") + 1] == str(voice_pack.root_dir() / "models") and a[a.index("--device") + 1] == "cuda"
    src = (ROOT / "lexi/voice/voice_server.py").read_text(encoding="utf-8")
    assert 'from_local(Path(models) / "chatterbox"' in src and 'Path(models) / "whisper"' in src and "Voice(a.device, a.models)" in src


@pytest.mark.parametrize("gpu, ram, disk, verdict, words", [
    (CARD, 31.4, 500, "good", "recommended"),
    ({}, 15.3, 200, "ok", "slowly"),
    ({"name": "x", "total_mb": 4096, "free_mb": 4000}, 31.4, 200, "ok", "no NVIDIA card with 6 GB"),
    (CARD, 31.4, 12, "cannot", "15 GB"),
    ({}, 31.4, 12, "ok", "slowly"),
    ({}, 6.0, 200, "not_recommended", "needs 8 GB RAM"),
])
def test_is_this_pc_good_enough(gpu, ram, disk, verdict, words):
    got = voice_pack.judge(gpu, ram, disk)
    assert got["verdict"] == verdict and words in got["short"], got


def test_download_runs_on_its_own_and_only_once(alone, monkeypatch):
    seen = []

    class P:
        def __init__(self, args, **k):
            seen.append((args, k))

        def wait(self):
            return 0
    monkeypatch.setattr(voice_pack.subprocess, "Popen", P)
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setattr(voice_pack, "VOICE_DIR", alone)
    ok, why = voice_pack.start_download()
    assert not ok and "voice sample is missing" in why and not seen
    (alone / "lexi_ref.wav").write_bytes(b"RIFF")
    assert voice_pack.start_download()[0]
    args, k = seen[0]
    assert args[2].endswith("install_voice.py") and args[-2:] == ["--device", "cuda"] and "HF_HUB_OFFLINE" not in k["env"]
    assert voice_pack.start_download() == (False, "The download is already running.")
    monkeypatch.setattr(face_pack, "_alive", lambda pid: False)            # it was killed
    assert voice_pack.progress()["state"] == "failed"
    _done(voice_pack.root_dir())
    assert "already installed" in voice_pack.start_download()[1] and len(seen) == 1


def test_remove_takes_only_what_the_download_made(alone):
    root = voice_pack.root_dir()
    _done(root)
    (root / "models").mkdir()
    (root / "mine.txt").write_text("keep")
    ok, _ = voice_pack.remove()
    assert ok and [p.name for p in root.iterdir()] == ["mine.txt"] and not voice_pack.downloaded()


class _Prog:
    def __init__(self):
        self.said = []

    def say(self, **k):
        self.said.append(k)


@pytest.fixture()
def fake_steps(monkeypatch):
    calls = {"pip": [], "fetch": [], "start": []}
    monkeypatch.setattr(iv.base, "pip", lambda py, args: calls["pip"].append(args))
    monkeypatch.setattr(iv.base, "fetch", lambda url, dest, size, sha, on: (calls["fetch"].append((url, dest, size, sha)), on(size)))
    monkeypatch.setattr(iv.subprocess, "run", lambda args, **k: (_python(Path(args[-1]).parent), subprocess.CompletedProcess(args, 0))[1])
    monkeypatch.setattr(iv, "_starts", lambda py, code: (calls["start"].append(code), "")[1])
    monkeypatch.setattr(iv.shutil, "disk_usage", lambda p: type("U", (), {"free": 500e9})())
    return calls


@pytest.mark.parametrize("device, address", [("cuda", "cu128"), ("cpu", "/cpu")])
def test_install_gets_everything_then_says_it_is_done(alone, fake_steps, device, address):
    root, prog = alone / "pack", _Prog()
    iv.install(root, prog, device)
    torch, rest = fake_steps["pip"]
    assert torch[0].startswith("torch==") and torch[-1].endswith(address) and rest == ["--no-deps", "-r", str(iv.REQUIREMENTS)]
    assert {str(d.relative_to(root / "models")).replace(os.sep, "/") for _u, d, _s, _h in fake_steps["fetch"]} == set(iv.MODELS)
    assert all(re.search(r"/resolve/[0-9a-f]{40}/", u) for u, *_ in fake_steps["fetch"])        # one fixed version, never "main"
    assert json.loads((root / "installed.json").read_text())["device"] == device
    pcts = [s["percent"] for s in prog.said]
    assert pcts == sorted(pcts) and pcts[-1] < 100


def test_a_card_its_software_cannot_use_falls_back_to_the_processor(alone, fake_steps, monkeypatch):
    monkeypatch.setattr(iv, "_starts", lambda py, code: "no kernel image" if code == iv.CHECK_CUDA else "")
    iv.install(alone / "pack", _Prog(), "cuda")
    assert json.loads((alone / "pack" / "installed.json").read_text())["device"] == "cpu"


def test_it_is_not_installed_when_it_does_not_start_or_the_disk_is_full(alone, fake_steps, monkeypatch):
    monkeypatch.setattr(iv, "_starts", lambda py, code: "ImportError: x")
    with pytest.raises(RuntimeError, match="does not start"):
        iv.install(alone / "pack", _Prog())
    assert not (alone / "pack" / "installed.json").exists()
    monkeypatch.setattr(iv.shutil, "disk_usage", lambda p: type("U", (), {"free": 9e9})())
    with pytest.raises(RuntimeError, match="15 GB"):
        iv.install(alone / "pack2", _Prog())


def test_failure_is_told_on_the_home_tab(alone, monkeypatch):
    p = alone / "p.json"
    monkeypatch.setattr(iv, "install", lambda *a: (_ for _ in ()).throw(RuntimeError("no internet")))
    monkeypatch.setattr(sys, "argv", ["x", "--root", str(alone), "--progress", str(p)])
    assert iv.main() == 1
    d = json.loads(p.read_text())
    assert d["state"] == "failed" and d["message"] == "no internet"
    text, button = gui_card.voice_view(d, False, False)
    assert "no internet" in text and "continue where it left off" in text and button == gui_card.VOICE_DOWNLOAD


def test_every_version_is_fixed():
    lines = [ln for ln in iv.REQUIREMENTS.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
    assert len(lines) > 100 and all(re.fullmatch(r"[A-Za-z0-9._-]+==[A-Za-z0-9.+]+", ln) for ln in lines)
    names = {ln.split("==")[0].lower().replace("_", "-") for ln in lines}
    assert {"chatterbox-tts", "faster-whisper", "praat-parselmouth", "librosa", "soundfile"} <= names
    assert not {"torch", "torchaudio", "edge-tts"} & names
    assert all(len(sha) == 64 and size > 0 for _u, size, sha in iv.MODELS.values())


def test_words_on_the_home_tab():
    assert gui_card.voice_view({"state": ""}, False, False)[1] == gui_card.VOICE_DOWNLOAD
    assert gui_card.voice_view({"state": ""}, True, True)[1] == gui_card.LIVE_REMOVE
    assert "set up by hand" in gui_card.voice_view({"state": ""}, False, True)[0]
    t, b = gui_card.voice_view({"state": "working", "step": "Downloading her voice", "message": "1.0 of 3.3 GB", "percent": 62}, False, False)
    assert "1.0 of 3.3 GB" in t and "62%" in t and b == gui_card.LIVE_BUSY
    assert "MIT" in gui_card.voice_ask() and "About 4 GB" in gui_card.voice_ask(4)


# ---- the real Home card -----------------------------------------------------------
class _Box:
    """messagebox: answers yes, keeps what was said."""
    def __init__(self):
        self.said = []

    def __getattr__(self, kind):
        def f(title, text="", **k):
            self.said.append((kind, title, text))
            return True
        return f


@pytest.fixture()
def card(alone, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"no window here: {e}")
    root.withdraw()
    monkeypatch.setattr(tk, "_default_root", root)       # also when another test file's window is still open
    box = _Box()
    import tkinter.messagebox as mb
    for k in ("askyesno", "showinfo", "showwarning"):
        monkeypatch.setattr(mb, k, getattr(box, k))
    monkeypatch.setattr(face_pack, "check_pc", lambda: {"verdict": "good", "short": "recommended", "text": "", "pc": "A FINE PC"})
    monkeypatch.setattr(face_pack, "installed", lambda cfg=None: False)
    monkeypatch.setattr(voice_pack, "check_pc", lambda: {"verdict": "ok", "short": "works, but slowly", "text": "", "gb": 4})
    f = ttk.Frame(root)
    f.pack()
    live = gui_card._live_lexi_row
    gui_card._voice_row(tk, ttk, f, None)
    live(tk, ttk, f, None)
    gui_card._pc_row(tk, ttk, f, None)
    yield root, f, box
    root.destroy()


def _button(root, f, words):
    def walk(w):
        for c in w.winfo_children():
            yield c
            yield from walk(c)
    return next(c for c in walk(f) if c.winfo_class() == "TButton" and words in root.getvar(str(c.cget("textvariable"))))


def _until(root, what, sec=5):
    import time
    end = time.time() + sec
    while time.time() < end and not what():
        root.update()
        time.sleep(0.02)
    assert what()


def test_press_download_asks_then_starts(card, monkeypatch):
    root, f, box = card
    started = []
    monkeypatch.setattr(voice_pack, "start_download", lambda: (started.append(1), (True, ""))[1])
    _button(root, f, "Lexi's voice").invoke()
    _until(root, lambda: started)
    kind, title, text = box.said[0]
    assert len(box.said) == 1 and kind == "askyesno" and "About 4 GB" in text
    assert "slowly" not in text and "FINE PC" not in text                          # no second check: that is on the card


def test_the_check_of_this_pc_stays_on_the_card(card):
    root, f, box = card
    line = lambda: [root.getvar(str(c.cget("textvariable"))) for c in f.winfo_children() if c.winfo_class() == "TLabel" and str(c.cget("textvariable"))]  # noqa: E731
    _until(root, lambda: "This PC: A FINE PC\n🟡 Lexi's voice: works, but slowly\n✅ Live Lexi: recommended" in line())
    assert box.said == []


def test_where_it_cannot_be_installed_it_says_why(card, monkeypatch):
    root, f, box = card
    monkeypatch.setattr(voice_pack, "check_pc", lambda: voice_pack.judge({}, 16, 3))
    monkeypatch.setattr(voice_pack, "start_download", lambda: pytest.fail("no room for it"))
    _button(root, f, "Lexi's voice").invoke()
    _until(root, lambda: box.said)
    assert box.said[0][0] == "showwarning" and "This PC has 3 GB free" in box.said[0][2]


def test_live_lexi_sends_you_to_her_voice_first(card, monkeypatch):
    root, f, box = card
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: False)
    monkeypatch.setattr(face_pack, "start_download", lambda: pytest.fail("6 GB that would do nothing"))
    _button(root, f, "Live Lexi").invoke()
    root.update()
    assert box.said and box.said[0][0] == "showinfo" and "Download Lexi's voice" in box.said[0][2]
