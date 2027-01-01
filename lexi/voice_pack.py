"""Lexi voice pack: her cloned voice for live answers (2026-12-21).

The voice itself runs in a SEPARATE program, lexi/voice/voice_server.py, under the voice
pack's own Python (torch + chatterbox-tts, MIT). AI-Prowler never imports torch for this:
it starts that program on 127.0.0.1, asks it for one sentence of audio at a time, and keeps
a small on-disk cache. Zero credits, nothing leaves the PC.

Optional and invisible when absent: with no voice pack installed (phones, PCs without it,
any failure) the page keeps using the browser voice exactly as before.

The Home tab downloads it (2026-12-30, lexi/voice/install_voice.py). Where the pack's Python is found (first that exists):
  1. the finished download: ~/AI-Prowler/lexi_voice_pack/venv/Scripts/python.exe + installed.json
  2. ~/.ai-prowler/lexi_voice_pack.json  {"python": "...\\python.exe", "port": 8767,
                                           "enabled": true}
LEXI_VOICE_PACK_CONFIG / LEXI_VOICE_CACHE override the paths (tests).
"""
from __future__ import annotations

import atexit
import contextlib
import contextvars
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
VOICE_DIR = HERE / "voice"
SERVER = VOICE_DIR / "voice_server.py"
ASSETS = ("lexi_ref.wav", "lexi_hi.wav", "lexi_hi.json")
DEFAULT_PORT = 8767
# Bump when the voice changes (settings or assets) so cached audio is not reused.
VOICE_VERSION = "E35-greeting-minus1.5-hi-splice-tidy-words-2026-12-21b"
MAX_TEXT = 600
CACHE_MAX_FILES = 400
HEALTH_TTL = 3.0


class VoicePackUnavailable(RuntimeError):
    """The voice pack is not installed, not ready, or failed: use the browser voice."""


def config_path() -> Path:
    env = os.environ.get("LEXI_VOICE_PACK_CONFIG")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_voice_pack.json"


def cache_dir() -> Path:
    env = os.environ.get("LEXI_VOICE_CACHE")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_voice_cache"


def log_path() -> Path:
    return Path.home() / ".ai-prowler" / "logs" / "lexi_voice.log"


def load_config() -> dict:
    try:
        cfg = json.loads(config_path().read_text(encoding="utf-8"))
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def root_dir() -> Path:
    """Where the Home tab's download goes."""
    if os.environ.get("LEXI_VOICE_PACK_CONFIG"):       # tests: next to the config file
        return config_path().parent / "lexi_voice_pack"
    return Path.home() / "AI-Prowler" / "lexi_voice_pack"


def _pack_python(root: Path) -> Path:
    return root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def downloaded() -> bool:
    """The Home tab's download is complete (its Python is there long before the rest is)."""
    root = root_dir()
    try:
        return (root / "installed.json").is_file() and _pack_python(root).is_file()
    except OSError:
        return False


def python_path(cfg: dict | None = None) -> Path | None:
    if downloaded():
        return _pack_python(root_dir())
    cfg = load_config() if cfg is None else cfg
    try:
        p = Path(str(cfg["python"])) if cfg.get("python") else None
        return p if p and p.is_file() else None
    except OSError:
        return None


def _server_args() -> list:
    """What the voice program needs to know about the download: its model folder and what it runs on."""
    if not downloaded():
        return []
    root = root_dir()
    try:
        device = str(json.loads((root / "installed.json").read_text(encoding="utf-8")).get("device") or "")
    except (OSError, ValueError, AttributeError):
        device = ""
    return ["--models", str(root / "models")] + (["--device", device] if device in ("cuda", "cpu") else [])


def installed(cfg: dict | None = None) -> bool:
    cfg = load_config() if cfg is None else cfg
    if cfg.get("enabled") is False:
        return False
    return bool(python_path(cfg)) and SERVER.is_file() and all((VOICE_DIR / a).is_file() for a in ASSETS)


MAX_PITCH_SHIFT = 6.0


def pitch_semitones(pitch) -> float:
    """Lexi's pitch setting (1.0 = her normal voice, 1.1 = 10% higher...) as a semitone
    shift for her own voice, rounded to half a semitone so the cache stays small and
    limited to +/- MAX_PITCH_SHIFT (David, 2026-12-22). Pure."""
    import math
    try:
        p = float(pitch)
    except (TypeError, ValueError):
        return 0.0
    if not p > 0 or p != p or p == float("inf"):
        return 0.0
    st = round(12.0 * math.log2(p) * 2) / 2
    st = max(-MAX_PITCH_SHIFT, min(MAX_PITCH_SHIFT, st))
    return 0.0 if st == 0 else st


def cache_key(text: str, semitones: float = 0.0) -> str:
    tag = f"\npitch={semitones:+.1f}" if semitones else ""    # normal pitch keeps its old key
    return hashlib.sha256(f"{VOICE_VERSION}\n{text}{tag}".encode("utf-8")).hexdigest()


def clean_text(text: str) -> str:
    return " ".join(str(text or "").split())[:MAX_TEXT]


def clean_words(words) -> list:
    """Keep only well-formed [word, start, end] rows (bounded), so a bad reply from the
    voice program can never reach the page as anything but plain timings."""
    out = []
    for w in (words if isinstance(words, list) else [])[:400]:
        try:
            word, s, e = str(w[0])[:40], float(w[1]), float(w[2])
        except (TypeError, ValueError, IndexError):
            continue
        if 0 <= s <= e < 600:
            out.append([word, round(s, 3), round(e, 3)])
    return out


def _http(url: str, data: bytes | None = None, timeout: float = 5.0):
    """(status, headers, body). Module-level so tests can replace it."""
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET",
                                 headers={"Content-Type": "application/json"} if data is not None else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read() or b""


def is_outdated(health: dict) -> bool:
    """A voice program from an older AI-Prowler: before 2026-12-21b it reported neither
    "aligner" nor "memory"; before 2026-12-22 it could not change her pitch ("pitch")."""
    return bool(health.get("ok")) and "pitch" not in health


def has_shutdown(health: dict) -> bool:
    """Voice programs since 2026-12-21b answer /shutdown (they report "aligner"/"memory")."""
    return "aligner" in health or "memory" in health or "pitch" in health


def _port_owner_pid(port: int) -> int:
    """PID listening on 127.0.0.1:<port>, or 0."""
    try:
        import psutil  # optional
        for c in psutil.net_connections(kind="tcp"):
            if c.laddr and c.laddr.port == port and c.status == "LISTEN" and c.pid:
                return int(c.pid)
        return 0
    except Exception:  # noqa: BLE001 - no psutil / no rights: try netstat
        pass
    if sys.platform != "win32":
        return 0
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                             timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                             ).stdout
    except Exception:  # noqa: BLE001
        return 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[3].upper() == "LISTENING" and \
                parts[1].endswith(f":{port}") and parts[4].isdigit():
            return int(parts[4])
    return 0


def _command_line(pid: int) -> str:
    try:
        import psutil  # optional
        return " ".join(psutil.Process(pid).cmdline())
    except Exception:  # noqa: BLE001
        pass
    if sys.platform != "win32":
        return ""
    try:
        return subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine"],
            capture_output=True, text=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def retire_outdated_server(port: int) -> bool:
    """Stop an older Lexi voice program on <port>. Only a process whose command line runs
    voice_server.py is ever stopped; anything else on the port is left alone."""
    pid = _port_owner_pid(port)
    if not pid or pid == os.getpid() or "voice_server.py" not in _command_line(pid):
        return False
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True,
                           timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        else:
            os.kill(pid, 15)
    except Exception:  # noqa: BLE001
        return False
    for _ in range(20):                      # wait for the port to free (max ~4 s)
        if not _port_owner_pid(port):
            break
        time.sleep(0.2)
    return True


# Who a line is for (set by the panel). One voice program speaks for everybody, so lines are
# made one at a time; with several people listening they take turns (2026-12-25).
FOR_USER = contextvars.ContextVar("lexi_voice_for", default="")
MAX_WAIT_SEC = 8.0           # longer than this for the first word: the device's own voice instead


class Turns:
    """One line at a time, each person in turn. Someone alone is never refused. When the people
    ahead would take longer than MAX_WAIT_SEC the line is refused at once (no silence): that
    page uses the device voice and tries hers again a little later."""

    def __init__(self, max_wait: float = MAX_WAIT_SEC, usual_sec: float = 3.4):
        self.cond = threading.Condition()
        self.waiting = {}            # user -> their lines, oldest first
        self.order = []              # users, whose turn is next first
        self.active = None           # (user, started)
        self.max_wait, self.usual = max_wait, usual_sec

    def _ahead_sec(self, user) -> float:
        before = self.order[:self.order.index(user)] if user in self.order else self.order
        others = [u for u in before if u != user]
        wait = len(others) * self.usual
        if self.active and self.active[0] != user:
            wait += max(0.5, self.usual - (time.monotonic() - self.active[1]))
        return wait

    @contextlib.contextmanager
    def turn(self, user: str):
        me = object()
        with self.cond:
            if self._ahead_sec(user) > self.max_wait:
                raise VoicePackUnavailable("Lexi's voice is busy with other people")
            self.waiting.setdefault(user, []).append(me)
            if user not in self.order:
                self.order.append(user)
            since = time.monotonic()
            while self.active or self.order[0] != user or self.waiting[user][0] is not me:
                if self.active and self.active[0] == user:
                    since = time.monotonic()               # her own line before this one: not a wait
                left = since + self.max_wait * 2 - time.monotonic()
                if left <= 0:
                    self._leave(user, me)
                    raise VoicePackUnavailable("Lexi's voice is busy with other people")
                self.cond.wait(min(left, 0.5))
            self._leave(user, me)                          # to the back, if more of theirs wait
            self.active = (user, time.monotonic())
        try:
            yield
        finally:
            with self.cond:
                took = time.monotonic() - self.active[1]
                self.usual = 0.8 * self.usual + 0.2 * min(took, 20.0)
                self.active = None
                self.cond.notify_all()

    def _leave(self, user, me):
        mine = self.waiting[user]
        mine.remove(me)
        self.order.remove(user)
        if mine:
            self.order.append(user)
        else:
            del self.waiting[user]
        self.cond.notify_all()


CARD_FULL = 3              # the voice program's own goodbye when the card has no memory left (voice/voice_server.py)
NO_ROOM = "This PC's graphics card has no room for Lexi's own voice beside Qwen4, so she uses the device's voice."
CHOSEN = "Lexi uses the device's voice while Qwen4 is on, because Faster answers is chosen for her on the Small Business tab."


def no_room() -> bool:
    """Is Qwen4 on, on a card too small for both? (2026-12-31)"""
    if "cpu" in _server_args():
        return False
    try:
        import open_model_setup
        return open_model_setup.crowded("voice")
    except Exception:  # noqa: BLE001 - a partial update without it
        return False


def faster_chosen() -> bool:
    """The owner chose Faster answers instead of her own voice, for while Qwen4 is on."""
    try:
        import open_model_setup
        return open_model_setup.fast_lexi()
    except Exception:  # noqa: BLE001 - a partial update without it
        return False


class VoicePack:
    def __init__(self):
        self.turns = Turns()
        self._making, self._making_lock = {}, threading.Lock()     # line being made -> done
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self._health = {"t": 0.0, "value": {}}
        self.last_error = ""

    # ---- process -----------------------------------------------------
    def port(self) -> int:
        try:
            return int(load_config().get("port") or DEFAULT_PORT)
        except (TypeError, ValueError):
            return DEFAULT_PORT

    def health(self, fresh: bool = False) -> dict:
        now = time.time()
        if not fresh and now - self._health["t"] < HEALTH_TTL:
            return self._health["value"]
        try:
            st, _h, body = _http(f"http://127.0.0.1:{self.port()}/health", timeout=1.5)
            value = json.loads(body or b"{}") if st == 200 else {}
        except Exception:  # noqa: BLE001 - not running
            value = {}
        self._health = {"t": now, "value": value}
        return value

    def ensure_started(self) -> bool:
        """Start the voice server if installed and not running. Never blocks on load."""
        cfg = load_config()
        if not installed(cfg):
            return False
        from . import room
        if self.proc and self.proc.poll() == CARD_FULL:         # it left because the card was full: not again until there's room
            self.proc = None
            room.step_aside("card")
        put_aside = room.aside()
        if put_aside:
            self.last_error = room.WHY[put_aside["why"]]
            return False
        h = self.health()
        if h.get("ok") and is_outdated(h):
            # An older voice program left running by an earlier AI-Prowler (iPhone check,
            # 2026-12-21): no word timings and no /shutdown, so it could never be unloaded.
            retire_outdated_server(self.port())
            self._health = {"t": 0.0, "value": {}}
            h = self.health(fresh=True)
        if h.get("ok"):
            return True
        if no_room():
            self.last_error = NO_ROOM
            return False
        with self.lock:
            if self.proc and self.proc.poll() is None:
                return True               # starting up
            py = python_path(cfg)
            log_path().parent.mkdir(parents=True, exist_ok=True)
            logf = open(log_path(), "a", encoding="utf-8")   # never a pipe: progress output fills it
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
            try:
                # TQDM_DISABLE: Chatterbox prints a progress bar per line (megabytes of log).
                env = dict(os.environ, TQDM_DISABLE="1")
                self.proc = subprocess.Popen(
                    [str(py), "-u", str(SERVER), "--port", str(self.port()), *_server_args()],
                    stdout=logf, stderr=subprocess.STDOUT, cwd=str(VOICE_DIR),
                    creationflags=flags, env=env)
            except OSError as e:
                self.last_error = f"could not start the voice pack: {e}"
                return False
            atexit.register(self.stop)
            return True

    def stop(self):
        """Unload her voice: frees its GPU memory and RAM. Also reaches a voice program
        an earlier AI-Prowler left running (it is asked to exit over /shutdown)."""
        with self.lock:
            p, self.proc = self.proc, None
        try:
            h = self.health(fresh=True)
            if h.get("ok") and not has_shutdown(h):
                retire_outdated_server(self.port())     # oldest code has no /shutdown
            elif p is not None or h.get("ok"):
                _http(f"http://127.0.0.1:{self.port()}/shutdown", b"{}", timeout=2.0)
        except Exception:  # noqa: BLE001 - not running / already gone
            pass
        if p and p.poll() is None:
            try:
                p.wait(5)
            except Exception:  # noqa: BLE001
                p.terminate()
                try:
                    p.wait(5)
                except Exception:  # noqa: BLE001
                    p.kill()
        self._health = {"t": 0.0, "value": {}}

    def speaking(self) -> bool:
        return self.turns.active is not None

    def stop_unless(self, anyone_wants_voice) -> bool:
        """Unload when no one will hear her (all text-only / Lexi off / voice off).
        Returns True when it unloaded something."""
        if anyone_wants_voice():
            return False
        running = (self.proc is not None and self.proc.poll() is None) or \
            bool(self.health(fresh=True).get("ok"))
        if running:
            self.stop()
        return running

    def status(self) -> dict:
        """What the page needs: may it ask for her voice right now?"""
        cfg = load_config()
        inst = installed(cfg)
        h = self.health() if inst else {}
        mem = h.get("memory") if isinstance(h.get("memory"), dict) else {}
        from . import room
        return {"installed": inst, "ready": bool(h.get("ready")),
                "starting": bool(inst and not h.get("ready") and self.proc is not None
                                 and self.proc.poll() is None),
                "device": h.get("device", ""), "version": VOICE_VERSION,
                "note": room.note()[1] if inst else "",        # why she uses the device's voice now
                # what her voice costs while loaded (shown in Lexi settings)
                "memory": {"gpu_mb": int(mem.get("gpu_mb") or 0),
                           "ram_mb": int(mem.get("ram_mb") or 0),
                           "gpu_exact": bool(mem.get("gpu_exact"))} if h.get("ready") else {}}

    # ---- audio -------------------------------------------------------
    def synthesize(self, text: str, timeout: float = 60.0, semitones: float = 0.0) -> tuple:
        """(wav_bytes, duration_sec, words). words = [[word, start, end], ...] timed on the
        audio itself ([] when the pack could not time them). `semitones` shifts her pitch
        (pitch_semitones of the user's setting). Cached per text and pitch. Raises
        VoicePackUnavailable."""
        text = clean_text(text)
        if not text:
            raise VoicePackUnavailable("nothing to say")
        try:
            semitones = max(-MAX_PITCH_SHIFT, min(MAX_PITCH_SHIFT, float(semitones or 0)))
        except (TypeError, ValueError):
            semitones = 0.0
        cdir = cache_dir()
        key = cache_key(text, semitones)
        wav_p, meta_p = cdir / f"{key}.wav", cdir / f"{key}.json"
        for _ in range(3):
            saved = self._saved(wav_p, meta_p)
            if saved:
                return saved
            with self._making_lock:
                done = self._making.get(key)
                if done is None:
                    self._making[key] = done = threading.Event()
                    break
            done.wait(timeout)          # someone else is getting this very line: made once for all
        else:
            raise VoicePackUnavailable("nobody could make this line")
        try:
            return self._saved(wav_p, meta_p) or \
                self._make(text, semitones, timeout, cdir, wav_p, meta_p)
        finally:
            with self._making_lock:
                self._making.pop(key, None)
            done.set()

    @staticmethod
    def _saved(wav_p: Path, meta_p: Path):
        try:
            if wav_p.is_file() and meta_p.is_file():
                os.utime(wav_p, None)
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                return (wav_p.read_bytes(), float(meta["duration"]),
                        clean_words(meta.get("words")))
        except (OSError, ValueError, KeyError):
            pass
        return None

    def _make(self, text, semitones, timeout, cdir, wav_p, meta_p) -> tuple:
        if not installed():
            raise VoicePackUnavailable("voice pack not installed")
        h = self.health()
        if not h.get("ready"):
            self.ensure_started()
            raise VoicePackUnavailable("voice pack is starting")
        if semitones and not h.get("pitch"):
            # A voice program from an older AI-Prowler can't shift pitch and would send her
            # normal pitch: never store that under the shifted name. Replace it (the page
            # uses the device voice for these few seconds).
            self.ensure_started()
            raise VoicePackUnavailable("voice pack is restarting to change pitch")
        try:
            with self.turns.turn(FOR_USER.get()):
                began = time.monotonic()
                st, headers, body = _http(f"http://127.0.0.1:{self.port()}/speak",
                                          json.dumps({"text": text,
                                                      "pitch_semitones": semitones}).encode(),
                                          timeout=timeout)
                took = time.monotonic() - began
        except VoicePackUnavailable:
            raise
        except Exception as e:  # noqa: BLE001
            self._health = {"t": 0.0, "value": {}}
            raise VoicePackUnavailable(f"voice pack did not answer: {type(e).__name__}") from e
        if st != 200 or not body.startswith(b"RIFF"):
            raise VoicePackUnavailable(f"voice pack error {st}")
        hl = {k.lower(): v for k, v in (headers or {}).items()}
        try:
            duration = float(hl.get("x-lexi-duration") or 0)
        except ValueError:
            duration = 0.0
        from . import room
        room.ROOM.spoke(took, duration)
        try:
            words = clean_words(json.loads(hl.get("x-lexi-words") or "[]"))
        except ValueError:
            words = []
        try:
            cdir.mkdir(parents=True, exist_ok=True)
            wav_p.write_bytes(body)
            meta_p.write_text(json.dumps({"duration": duration, "text": text[:200],
                                          "words": words}), encoding="utf-8")
            self._trim_cache(cdir)
        except OSError:
            pass
        return body, duration, words

    @staticmethod
    def _trim_cache(cdir: Path):
        wavs = sorted(cdir.glob("*.wav"), key=lambda p: p.stat().st_mtime)
        for p in wavs[:-CACHE_MAX_FILES] if len(wavs) > CACHE_MAX_FILES else []:
            for q in (p, p.with_suffix(".json")):
                try:
                    q.unlink()
                except OSError:
                    pass


PACK = VoicePack()


# ---- download (Home tab, 2026-12-30) -------------------------------------------------
INSTALLER = VOICE_DIR / "install_voice.py"
MIN_GPU_MB = 5500            # her voice takes about 4 GB of graphics memory
NEEDS = {"cuda": (15, 9, 7), "cpu": (10, 6, 4)}      # GB free while it installs, GB it keeps, GB to download


def device_for(gpu: dict) -> str:
    return "cuda" if (gpu or {}).get("total_mb", 0) >= MIN_GPU_MB else "cpu"


def judge(gpu: dict, ram: float, disk: float) -> dict:
    """{"verdict": good | ok | not_recommended | cannot, "short": for the Lexi card, "text": why it can't, "gb": to download}. Pure."""
    free, _keeps, gb = NEEDS[device_for(gpu)]
    if 0 <= disk < free:
        return {"verdict": "cannot", "short": f"needs {free} GB of free disk space", "gb": gb,
                "text": f"Installing her voice needs {free} GB of free disk space. This PC has {disk:.0f} GB free."}
    if 0 < ram < 7.5:
        return {"verdict": "not_recommended", "short": "not recommended (needs 8 GB RAM)", "text": "", "gb": gb}
    if device_for(gpu) == "cuda":
        return {"verdict": "good", "short": "recommended", "text": "", "gb": gb}
    return {"verdict": "ok", "short": "works, but slowly (no NVIDIA card with 6 GB)", "text": "", "gb": gb}


def check_pc() -> dict:
    from . import face_pack
    p = root_dir()
    while not p.exists() and p != p.parent:
        p = p.parent
    try:
        disk = -1.0 if downloaded() else shutil.disk_usage(p).free / 1e9         # installed: its space is taken
    except OSError:
        disk = -1.0
    return judge(face_pack.gpu_info(), face_pack.ram_gb(), disk)


def progress_path() -> Path:
    return config_path().with_name("lexi_voice_install.json")


def progress() -> dict:
    """What the download is doing: {"state": "" | working | done | failed, "step", ...}."""
    from . import face_pack
    try:
        d = json.loads(progress_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": ""}
    if d.get("state") == "working" and not face_pack._alive(d.get("pid") or 0):
        d.update(state="failed", step="Download stopped", message="It was interrupted")
    return d


def start_download() -> tuple:
    """(started, message). Runs in its own process; AI-Prowler stays usable."""
    from . import face_pack
    if progress().get("state") == "working":
        return False, "The download is already running."
    if downloaded():
        return False, "Lexi's own voice is already installed."
    if not (VOICE_DIR / "lexi_ref.wav").is_file():
        return False, "Her voice sample is missing from this AI-Prowler. Install AI-Prowler again with the full installer, then try once more."
    log = config_path().parent / "logs" / "lexi_voice_install.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    progress_path().write_text(json.dumps({"state": "working", "step": "Starting", "percent": 0, "message": "",
                                           "pid": os.getpid(), "time": time.time()}), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HF_", "TRANSFORMERS_"))}
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe" and py.with_name("python.exe").is_file():
        py = py.with_name("python.exe")
    with open(log, "a", encoding="utf-8") as logf:
        p = subprocess.Popen([str(py), "-u", str(INSTALLER), "--root", str(root_dir()), "--progress", str(progress_path()),
                              "--device", device_for(face_pack.gpu_info(fresh=True))],
                             stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0)
    threading.Thread(target=p.wait, daemon=True).start()
    return True, "Downloading Lexi's own voice."


def remove() -> tuple:
    """Delete the download (Home tab, after the user confirms). Only what the download made."""
    if progress().get("state") == "working":
        return False, "The download is still running."
    PACK.stop()
    root = root_dir()
    try:
        (root / "installed.json").unlink(missing_ok=True)
        for n in ("venv", "models"):
            if (root / n).is_dir():
                shutil.rmtree(root / n)
        if root.is_dir() and not any(root.iterdir()):
            root.rmdir()
        progress_path().unlink(missing_ok=True)
    except OSError as e:
        return False, f"Couldn't remove everything: {e}"
    return True, "Lexi's own voice was removed. She speaks with your device's voice."
