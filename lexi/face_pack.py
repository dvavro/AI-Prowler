"""Live Lexi (2026-12-22): her face moving while she talks. Optional, separate download.

David: never shipped in AI-Prowler's installer; downloaded and switched on from the Home tab;
with no pack, too small a graphics card, or a face that isn't ready in time she is shown as
her still photo, and her recorded clips always play.

The drawing runs in a SEPARATE program (lexi/face/face_server.py) under the pack's own
Python. This module downloads it, starts/stops it on 127.0.0.1, and passes one spoken line
at a time through to the page. A drawn line is kept on disk, so a line she repeats is instant.

~/.ai-prowler/lexi_face_pack.json  {"enabled": true, "root": "...", "port": 8768}
LEXI_FACE_PACK_CONFIG / LEXI_FACE_CACHE override the paths (tests).
"""
from __future__ import annotations

import atexit
import hashlib
import http.client
import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import voice_pack

HERE = Path(__file__).resolve().parent
SERVER = HERE / "face" / "face_server.py"
INSTALLER = HERE / "face" / "install_face.py"
DEFAULT_PORT = 8768
FACE_VERSION = "ditto-home-10steps-half-2026-12-22"      # bump when the look changes (cache)
MIN_GPU_MB = 11000        # measured: face ~4 GB + her voice ~4 GB + Windows; 12 GB cards fit
MIN_FREE_MB = 4500        # needed free when the face loads
CACHE_MAX_MB = 600
HEALTH_TTL = 2.0
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


class FacePackUnavailable(RuntimeError):
    """Not installed, off, loading or failed: show the still photo."""


def config_path() -> Path:
    env = os.environ.get("LEXI_FACE_PACK_CONFIG")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_face_pack.json"


def cache_dir() -> Path:
    env = os.environ.get("LEXI_FACE_CACHE")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_face_cache"


def progress_path() -> Path:
    return config_path().with_name("lexi_face_install.json")


def log_path(name="lexi_face.log") -> Path:
    return config_path().parent / "logs" / name


def load_config() -> dict:
    try:
        cfg = json.loads(config_path().read_text(encoding="utf-8"))
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


_saving = threading.Lock()        # the check of this PC and the on/off switch can save at the same moment (2026-12-27)


def save_config(**changes) -> dict:
    with _saving:
        cfg = {**load_config(), **changes}
        p = config_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        os.replace(tmp, p)
        return cfg


def default_root() -> Path:
    if os.environ.get("LEXI_FACE_PACK_CONFIG"):            # tests: next to the config file
        return config_path().parent / "lexi_face_pack"
    return Path.home() / "AI-Prowler" / "lexi_face_pack"


def root_dir(cfg: dict | None = None) -> Path:
    cfg = load_config() if cfg is None else cfg
    return Path(str(cfg["root"])) if cfg.get("root") else default_root()


def python_path(root: Path) -> Path:
    return root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def installed(cfg: dict | None = None) -> bool:
    root = root_dir(cfg)
    try:
        return (root / "installed.json").is_file() and python_path(root).is_file() and SERVER.is_file()
    except OSError:
        return False


def enabled(cfg: dict | None = None) -> bool:
    cfg = load_config() if cfg is None else cfg
    return cfg.get("enabled", True) is not False


_gpu = {"t": 0.0, "v": None}


def gpu_info(fresh: bool = False) -> dict:
    """{"name", "total_mb", "free_mb"} of the first NVIDIA card, {} without one."""
    if not fresh and _gpu["v"] is not None and time.time() - _gpu["t"] < 30:
        return _gpu["v"]
    v = {}
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total,memory.free",
                              "--format=csv,noheader,nounits"], capture_output=True, text=True,
                             timeout=8, creationflags=_NO_WINDOW).stdout.strip().splitlines()
        if out:
            name, total, free = (x.strip() for x in out[0].rsplit(",", 2))
            v = {"name": name, "total_mb": int(float(total)), "free_mb": int(float(free))}
    except Exception:  # noqa: BLE001 - no NVIDIA card/driver
        v = {}
    _gpu.update(t=time.time(), v=v)
    return v


def can_run(gpu: dict | None = None) -> tuple:
    """(ok, why not in plain words)."""
    g = gpu_info() if gpu is None else gpu
    if not g:
        return False, "This PC has no NVIDIA graphics card, so Lexi uses her still photo while she talks."
    if g["total_mb"] < MIN_GPU_MB:
        return False, (f"Live Lexi needs a graphics card with 12 GB of memory. This PC has "
                       f"{g['total_mb'] / 1024:.0f} GB, so Lexi uses her still photo while she talks.")
    return True, ""


# ---- is this PC good enough? (2026-12-27, the owner: "warn the user what live lexi take to install and run in terms of
# memory and check system setting for recommendation ... its a one time check on install") -------
# Measured on a 12 GB laptop RTX 5070 Ti, 2026-12-27: 7.6 GB on disk; her face 3.6 GB of graphics memory and 3.0 GB of RAM at
# its highest, her voice about 4 GB and 4.9 GB.
DISK_FREE_GB = 15                         # free while it installs; it keeps 8 (face/install_face.py DISK_NEEDED_GB)
RAM_OK_GB, RAM_GOOD_GB = 15, 23           # Windows reports a little under 16 and 24
RAM_SIZES = (4, 6, 8, 12, 16, 20, 24, 32, 40, 48, 64, 96, 128, 192, 256)


def ram_gb() -> float:
    """This PC's memory in GB, 0 when it can't be told."""
    try:
        if sys.platform == "win32":
            import ctypes

            class Status(ctypes.Structure):
                _fields_ = [("size", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in (
                    "total", "free", "total_page", "free_page", "total_virtual", "free_virtual", "extended")]
            s = Status(size=ctypes.sizeof(Status))
            return s.total / 1024 ** 3 if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)) else 0.0
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1024 ** 3
    except Exception:  # noqa: BLE001
        return 0.0


def free_disk_gb() -> float:
    """Free space on the drive the download goes to, -1 when it can't be told."""
    p = root_dir()
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        return shutil.disk_usage(p).free / 1e9
    except OSError:
        return -1.0


def judge(gpu: dict, ram: float, disk: float, voice: bool, have: bool = False) -> dict:
    """{"verdict": good | ok | not_recommended | cannot, "text"}. Pure. have: already installed (its disk space is taken)."""
    size = next((n for n in RAM_SIZES if 0 <= n - ram <= max(1.0, n * 0.08)), round(ram))
    pc = ", ".join(x for x in (f"{gpu['name']} with {gpu['total_mb'] / 1024:.0f} GB of graphics memory" if gpu else "", f"{size} GB of memory (RAM)" if ram else "",
                               f"{disk:.0f} GB of free disk space" if disk >= 0 and not have else "") if x)
    fits, why = can_run(gpu)
    if fits and not have and 0 <= disk < DISK_FREE_GB:
        fits, why = False, f"Installing Live Lexi needs {DISK_FREE_GB} GB of free disk space. This PC has {disk:.0f} GB free."
    if not fits:
        return {"verdict": "cannot", "text": f"⛔ Live Lexi can't run on this PC. {why}"}
    if not voice:
        return {"verdict": "not_recommended", "text": f"⚠️ Not recommended yet: Live Lexi moves only with Lexi's own voice, and that isn't installed on this PC. ({pc}.)"}
    if 0 < ram < RAM_OK_GB:
        return {"verdict": "not_recommended", "text": f"⚠️ Not recommended: this PC has {size} GB of memory (RAM). Live Lexi needs at least 16 GB, and 32 GB is better. "
                                                      "The whole PC could get slow."}
    tip = " Close games and other AI programs while you use her: they share the graphics memory." if gpu["total_mb"] < 15000 else ""
    if 0 < ram < RAM_GOOD_GB:
        return {"verdict": "ok", "text": f"🟡 This PC can run Live Lexi, but memory is tight: {pc}. 32 GB of RAM is better. Expect it to slow down with many programs open.{tip}"}
    return {"verdict": "good", "text": f"✅ Recommended: this PC can run Live Lexi. It has {pc}.{tip}"}


def check_pc() -> dict:
    """Look at this PC now and keep the answer: it's shown in the Live Lexi section from then on. A second or two."""
    got = judge(gpu_info(fresh=True), ram_gb(), free_disk_gb(), voice_pack.installed(), installed())
    got["on"] = time.strftime("%Y-%m-%d")
    try:
        save_config(pc_check=got)
    except OSError:
        pass
    return got


def pc_check() -> dict:
    """The kept answer, {} before the first check."""
    got = load_config().get("pc_check")
    return got if isinstance(got, dict) and got.get("text") and got.get("verdict") else {}


# ---- download (Home tab) -----------------------------------------------------
def _alive(pid: int) -> bool:
    try:
        import psutil  # optional
        return psutil.pid_exists(int(pid))
    except Exception:  # noqa: BLE001
        return True


def progress() -> dict:
    """What the download is doing: {"state": "" | working | done | failed, "step", ...}."""
    try:
        d = json.loads(progress_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": ""}
    if d.get("state") == "working" and not _alive(d.get("pid") or 0):
        d.update(state="failed", step="Download stopped",
                 message="It was interrupted")
    return d


def start_download() -> tuple:
    """(started, message). Runs in its own process; AI-Prowler stays usable."""
    ok, why = can_run(gpu_info(fresh=True))
    if not ok:
        return False, why
    if progress().get("state") == "working":
        return False, "The download is already running."
    PACK.stop()
    root = root_dir()
    log_path().parent.mkdir(parents=True, exist_ok=True)
    progress_path().write_text(json.dumps({"state": "working", "step": "Starting", "percent": 0,
                                           "message": "", "pid": os.getpid(), "time": time.time()}),
                               encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HF_", "TRANSFORMERS_"))}
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe" and py.with_name("python.exe").is_file():
        py = py.with_name("python.exe")
    with open(log_path("lexi_face_install.log"), "a", encoding="utf-8") as logf:
        p = subprocess.Popen([str(py), "-u", str(INSTALLER), "--root", str(root), "--progress",
                              str(progress_path())], stdout=logf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, env=env, creationflags=_NO_WINDOW)
    threading.Thread(target=p.wait, daemon=True).start()
    return True, "Downloading Live Lexi."


def remove() -> tuple:
    """Delete the download and its saved faces (Home tab, after the user confirms)."""
    if progress().get("state") == "working":
        return False, "The download is still running."
    PACK.stop()
    root = root_dir()
    names = ("venv", "ditto-talkinghead", "models", "installed.json")
    try:
        for n in names:                      # only what the download made, never the folder's rest
            p = root / n
            if p.is_dir():
                shutil.rmtree(p)
            elif p.exists():
                p.unlink()
        if root.is_dir() and not any(root.iterdir()):
            root.rmdir()
        shutil.rmtree(cache_dir(), ignore_errors=True)
        progress_path().unlink(missing_ok=True)
    except OSError as e:
        return False, f"Couldn't remove everything: {e}"
    return True, "Live Lexi was removed. Lexi uses her still photo while she talks."


# ---- the running program -------------------------------------------------------
class FacePack:
    def __init__(self):
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self._health = {"t": 0.0, "value": {}}
        self.last_error = ""
        self._retry_at = 0.0
        self._drawing = {}            # a line being drawn -> (person, started)
        self._drawing_lock = threading.Lock()

    def _take(self, user: str):
        """The card draws one face at a time. Someone else's line is being drawn: this page keeps
        the still photo while she talks, rather than waiting (2026-12-25)."""
        now, me = time.monotonic(), object()
        with self._drawing_lock:
            self._drawing = {k: v for k, v in self._drawing.items() if now - v[1] < 120}
            if any(u != user for u, _t in self._drawing.values()):
                raise FacePackUnavailable("Live Lexi is busy with someone else")
            self._drawing[me] = (user, now)
        return me

    def _give_back(self, me):
        with self._drawing_lock:
            self._drawing.pop(me, None)

    def port(self) -> int:
        try:
            return int(load_config().get("port") or DEFAULT_PORT)
        except (TypeError, ValueError):
            return DEFAULT_PORT

    def health(self, fresh: bool = False) -> dict:
        if not fresh and time.time() - self._health["t"] < HEALTH_TTL:
            return self._health["value"]
        try:
            st, _h, body = voice_pack._http(f"http://127.0.0.1:{self.port()}/health", timeout=1.5)
            value = json.loads(body or b"{}") if st == 200 else {}
            value = value if isinstance(value, dict) and value.get("face") else {}   # someone else's port
        except Exception:  # noqa: BLE001 - not running
            value = {}
        if value.get("error"):
            self.last_error = str(value["error"])[:200]
        self._health = {"t": time.time(), "value": value}
        return value

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def ensure_started(self) -> bool:
        """Start the face program if it is installed, switched on and fits. Never blocks on
        load. After a failure it waits five minutes before trying again."""
        cfg = load_config()
        if not (enabled(cfg) and installed(cfg)):
            return False
        if self.health().get("ok") or self.running():
            return True
        if self.proc is not None and self.proc.poll() == 0:
            self._retry_at = 0.0              # it was asked to exit (Home tab switch): no failure
        if time.time() < self._retry_at:
            return False
        g = gpu_info(fresh=True)
        ok, why = can_run(g)
        if ok and g["free_mb"] < MIN_FREE_MB:
            ok, why = False, "Not enough free graphics memory right now, so Lexi uses her still photo."
        if not ok:
            self.last_error, self._retry_at = why, time.time() + 60
            return False
        with self.lock:
            if self.running():
                return True
            root = root_dir(cfg)
            log_path().parent.mkdir(parents=True, exist_ok=True)
            env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
            env.update(TQDM_DISABLE="1", TORCHDYNAMO_DISABLE="1")
            try:
                with open(log_path(), "a", encoding="utf-8") as logf:    # never a pipe
                    self.proc = subprocess.Popen(
                        [str(python_path(root)), "-u", str(SERVER), "--port", str(self.port()),
                         "--root", str(root)], stdout=logf, stderr=subprocess.STDOUT,
                        stdin=subprocess.DEVNULL, cwd=str(root), creationflags=_NO_WINDOW, env=env)
            except OSError as e:
                self.last_error, self._retry_at = f"could not start: {e}", time.time() + 300
                return False
            self.last_error, self._retry_at = "", time.time() + 300
            atexit.register(self.stop)
            return True

    def stop(self):
        """Unload her face: frees its GPU memory. Also reaches one left running earlier."""
        with self.lock:
            p, self.proc = self.proc, None
        try:
            if p is not None or self.health(fresh=True).get("ok"):
                voice_pack._http(f"http://127.0.0.1:{self.port()}/shutdown", b"{}", timeout=2.0)
        except Exception:  # noqa: BLE001 - already gone
            pass
        if p and p.poll() is None:
            try:
                p.wait(5)
            except Exception:  # noqa: BLE001
                p.kill()
        self._health, self._retry_at = {"t": 0.0, "value": {}}, 0.0

    def stop_unless(self, anyone_wants) -> bool:
        if anyone_wants():
            return False
        was = self.running() or bool(self.health(fresh=True).get("ok"))
        if was:
            self.stop()
        return was

    def set_enabled(self, on: bool):
        save_config(enabled=bool(on))
        if not on:
            self.stop()

    def status(self) -> dict:
        cfg = load_config()
        inst, on = installed(cfg), enabled(cfg)
        h = self.health() if inst and on else {}
        return {"installed": inst, "enabled": on, "ready": bool(h.get("ready")),
                "starting": bool(inst and on and not h.get("ready") and (h.get("ok") or self.running())),
                "memory_mb": int(h.get("memory_mb") or 0), "error": self.last_error if not h.get("ready") else ""}

    # ---- one spoken line -----------------------------------------------------
    def draw(self, wav: bytes):
        """Yield the frame stream for this line as bytes (see face_server.py). Closing the
        generator stops the drawing. Raises FacePackUnavailable before the first bytes."""
        cfg = load_config()
        if not enabled(cfg):
            raise FacePackUnavailable("Live Lexi is off")
        key = hashlib.sha256(FACE_VERSION.encode() + b"\n" + wav).hexdigest()
        saved = cache_dir() / f"{key}.lxf"
        try:
            data = saved.read_bytes()
            if complete(data):
                os.utime(saved, None)
                return iter([data])
        except OSError:
            pass
        if not installed(cfg):
            raise FacePackUnavailable("Live Lexi is not installed")
        if not self.health().get("ready"):
            self.ensure_started()
            raise FacePackUnavailable("Live Lexi is loading")
        me = self._take(voice_pack.FOR_USER.get())
        try:
            return _Frames(self._ask(wav, saved), lambda: self._give_back(me))
        except BaseException:
            self._give_back(me)
            raise

    def _ask(self, wav: bytes, saved: Path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port(), timeout=90)
        try:
            conn.request("POST", "/draw", wav, {"Content-Type": "audio/wav"})
            r = conn.getresponse()
            if r.status != 200:
                raise FacePackUnavailable(f"Live Lexi error {r.status}")
        except (OSError, http.client.HTTPException) as e:
            conn.close()
            self._health = {"t": 0.0, "value": {}}
            raise FacePackUnavailable(f"Live Lexi did not answer: {type(e).__name__}") from e
        except FacePackUnavailable:
            conn.close()
            raise
        return self._pass_through(conn, r, saved)

    @staticmethod
    def _pass_through(conn, r, saved: Path):
        parts = []
        try:
            while True:
                b = r.read1(65536)
                if not b:
                    break
                parts.append(b)
                yield b
        finally:
            conn.close()
        data = b"".join(parts)
        if complete(data):
            try:
                saved.parent.mkdir(parents=True, exist_ok=True)
                tmp = saved.with_suffix(".tmp")
                tmp.write_bytes(data)
                os.replace(tmp, saved)
                trim_cache(saved.parent)
            except OSError:
                pass


class _Frames:
    """The frame stream; lets go of the card when it ends or is closed, even before its first frame."""

    def __init__(self, frames, done):
        self.frames, self.done = frames, done

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self.frames)
        except BaseException:
            self.done()
            raise

    def close(self):
        try:
            self.frames.close()
        finally:
            self.done()


_HEADER = struct.Struct("<4s7H")


def complete(data: bytes) -> bool:
    """Is this a whole line (header plus every frame it promises)? Pure."""
    if len(data) < _HEADER.size:
        return False
    magic, _fps, n, *_ = _HEADER.unpack_from(data)
    if magic != b"LXF1" or not n:
        return False
    at = _HEADER.size
    for _ in range(n):
        if at + 4 > len(data):
            return False
        at += 4 + struct.unpack_from("<I", data, at)[0]
    return at == len(data)


def trim_cache(d: Path, max_mb: int | None = None):
    limit = (CACHE_MAX_MB if max_mb is None else max_mb) * 1e6
    try:
        files = sorted(((p.stat().st_mtime, p.stat().st_size, p) for p in d.glob("*.lxf")), reverse=True)
    except OSError:
        return
    total = 0
    for _t, size, p in files:
        total += size
        if total > limit:
            try:
                p.unlink()
            except OSError:
                pass


PACK = FacePack()
