"""
open_model_setup.py - download Qwen4 and the program that runs it, and start and stop them (2026-12-31).

The owner: "where are the download buttons to download and install qwen/ollama". The program is llama.cpp's llama-server, not
Ollama: on a card smaller than the model it can choose what stays on the card, and Ollama can't.

    Download   its own process (python open_model_setup.py --install), so AI-Prowler stays usable. It can be paused, and it goes
               on where it stopped. Every file has a fixed address, size and fingerprint; anything else is thrown away.
    Start      open_model.ready() starts it when the switch is on. It answers on this PC only. After 30 idle minutes it gives
               its memory back and loads again with the next question.
    Stop       switching off, or closing the AI-Prowler that started it.

Nothing is downloaded until the button is pressed and the question is answered with yes. Nothing here ships the model or the program.
Files: ~/AI-Prowler/open_model (AIPROWLER_OPEN_MODEL_DIR moves it, for tests).
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

NAME = "Qwen4-35B-A3B"
BUILD = "b13815"
_LLAMA = f"https://github.com/ggml-org/llama.cpp/releases/download/{BUILD}/"
_MODEL = "https://huggingface.co/unsloth/Qwen4-35B-A3B-GGUF/resolve/e1bd2361e113c6445bcacb4f1f9c8b99e46a2dda/UD-IQ4_XS/"
# name: (address, bytes, sha256). 13.5 needs NVIDIA driver 580 or newer; 12.4 also runs on older ones, and on the newest cards.
PROGRAMS = {
    "13.5": {
        f"llama-{BUILD}-bin-win-cuda-13.5-x64.zip": (_LLAMA, 230791746, "06ba1d488afbf7b06ad5acafeb1ece01482efd52c90d6c7c1f94951f7bd08ed4"),
        "cudart-llama-bin-win-cuda-13.5-x64.zip": (_LLAMA, 426314199, "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba")},
    "12.4": {
        f"llama-{BUILD}-bin-win-cuda-12.4-x64.zip": (_LLAMA, 393076860, "3a9d6a7140aeea0ce1cce81fcfb1d05450fc18e7dc3de36cd1b6dee08ed34b39"),
        "cudart-llama-bin-win-cuda-12.4-x64.zip": (_LLAMA, 391443627, "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6")}}
MODEL_FILES = {
    "Qwen4-35B-A3B-UD-IQ4_XS-00001-of-00002.gguf": (_MODEL, 20516282464, "9ac1d6d207656af457571f7acd06896f0af1a71c40cd14ea1c99d2c1d2bd1832"),
    "Qwen4-35B-A3B-UD-IQ4_XS-00002-of-00002.gguf": (_MODEL, 11520258240, "419b93856e79a6f2338160d98d3b6b75042c57786af92c3010405b7b808dc4b4")}
DOWNLOAD_GB, FREE_GB = 33, 38
# 2027-01-01, the owner: "raise the PC requirements check so that the user does not experience loss of performance and slowness". To be fast, the
# part of Qwen4 that does the work (19.1 GB) has to be on the card whole, with its working memory (1.5 GB), room for Windows (1 GB) and Lexi's
# voice and face (7.4 GB): 29 GB, so a 32 GB card. The other 10.7 GB is a table it looks things up in, in the PC's memory, beside Lexi's 8 GB.
MIN_CARD_MB, MIN_RAM_GB = 31000, 60          # a 32 GB card and 64 GB: Windows reports a little under the size on the box
TRY_CARD_MB, TRY_RAM_GB = 7500, 23           # where it runs at all, slowly: only with open_model.any_pc()
NEW_DRIVER = 580
MIN_DRIVER = 551                             # the one CUDA 12.4 came with
PORTS = range(8080, 8091)
CONTEXT = 32768
IDLE_SEC = 1800
OLD_QUESTIONS_MB = 1024                      # it would keep up to 8 GB of old questions, on a PC that needs the memory for the model
# What Lexi's own voice and her moving face take on the card, at their highest, measured on 2026-12-31 on a 12 GB card. The program that runs
# Qwen4 can't see them: it always counted on the whole card, her voice ran out of memory, and with all three on it a question took minutes.
MARGIN_MB, VOICE_MB, FACE_MB = 1024, 3700, 3700
VOICE_FROM_MB, FACE_FROM_MB = 11000, 15500   # the smallest cards where they fit beside Qwen4
STEP = 256                                   # tokens between the places it can go back to; the usual 8192 is longer than Lexi's questions, so it read all again
LOAD_SEC = 600                               # the first load reads 20 GB, and an older driver prepares the card first
RETRY_SEC = 300                              # after a start that failed
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
_proc = None
_lock = threading.Lock()


# ---------------------------------------------------------------- where things are

def root() -> Path:
    env = os.environ.get("AIPROWLER_OPEN_MODEL_DIR")
    return Path(env) if env else Path.home() / "AI-Prowler" / "open_model"


def _json(p: Path) -> dict:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(p: Path, d: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(d), encoding="utf-8")
    for _ in range(10):                      # Windows refuses while someone reads it
        try:
            os.replace(tmp, p)
            return
        except PermissionError:
            time.sleep(0.05)
    tmp.unlink(missing_ok=True)


def exe() -> Path:
    return root() / "llama.cpp" / "llama-server.exe"


def model_file() -> Path:
    return root() / "models" / next(iter(MODEL_FILES))


def installed() -> bool:
    try:
        return (root() / "installed.json").is_file() and exe().is_file() and all(
            (root() / "models" / n).stat().st_size == size for n, (_u, size, _s) in MODEL_FILES.items())
    except OSError:
        return False


# ---------------------------------------------------------------- is this PC good enough?

def card() -> dict:
    """{"name", "mb", "driver"} of the first NVIDIA card, {} without one."""
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=10, creationflags=_NO_WINDOW).stdout.strip().splitlines()
        name, mb, driver = (x.strip() for x in out[0].rsplit(",", 2))
        return {"name": name, "mb": int(mb), "driver": int(driver.split(".")[0])}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return {}


def program_for(gpu: dict) -> str:
    return "13.5" if (gpu or {}).get("driver", 0) >= NEW_DRIVER else "12.4"


def judge(gpu: dict, ram: float, free_gb: float, any_pc: bool = False) -> tuple:
    """(True, what this PC has) or (False, why it can't). free_gb -1: not asked. any_pc: also where it's slow. Pure."""
    need_mb, need_ram = (TRY_CARD_MB, TRY_RAM_GB) if any_pc else (MIN_CARD_MB, MIN_RAM_GB)
    if sys.platform != "win32":
        return False, "This download is for Windows."
    if not gpu:
        return False, f"Qwen4 needs {'' if any_pc else 'a very powerful PC: '}an NVIDIA graphics card with {8 if any_pc else 32} GB, and none was found. " + INSTEAD
    no = "Qwen4 can't run on this PC, not even to try it." if any_pc else "Qwen4 would be too slow on this PC."
    if gpu["mb"] < need_mb:
        return False, (f"{no} It needs an NVIDIA graphics card with {8 if any_pc else 32} GB of its own memory, and this "
                       f"one has {gpu['mb'] / 1024:.0f} GB. " + INSTEAD)
    if gpu["driver"] < MIN_DRIVER:
        return False, (f"This PC's NVIDIA driver ({gpu['driver']}) is too old. Get the newest one from the NVIDIA app or nvidia.com/drivers, "
                       "then try again.")
    if 0 < ram < need_ram:
        return False, f"{no} It needs {24 if any_pc else 64} GB of memory, and this PC has {ram:.0f} GB. " + INSTEAD
    if 0 <= free_gb < FREE_GB:
        return False, f"This download needs {FREE_GB} GB of free disk space. This PC has {free_gb:.0f} GB free."
    size = next((n for n in (24, 32, 40, 48, 64, 96, 128, 192, 256) if n >= ram), round(ram))      # Windows reports a little less
    slow = gpu["mb"] < MIN_CARD_MB or 0 < ram < MIN_RAM_GB                                         # only with any_pc
    return True, (("You can try Qwen4 on this PC, but it will be slow: " if slow else "This PC can run Qwen4: ") + f"{gpu['mb'] / 1024:.0f} GB graphics card" + (f", {size} GB memory" if ram > 0 else "") +
                  (f", {free_gb:,.0f} GB free." if free_gb >= 0 else "."))


INSTEAD = "Use a Claude, Grok or Muse API key instead."


def _ram() -> float:
    try:
        from lexi.face_pack import ram_gb
        return ram_gb()
    except Exception:  # noqa: BLE001
        return 0.0


def strong_enough() -> tuple:
    """check_pc() for a Qwen4 that is on this PC already: its room on the disk is taken."""
    import open_model
    return judge(card(), _ram(), -1, open_model.any_pc())


def check_pc() -> tuple:
    import open_model
    p = root()
    while not p.exists() and p != p.parent:
        p = p.parent
    have = sum(f.stat().st_size for f in root().rglob("*") if f.is_file()) if root().is_dir() else 0      # a paused download counts
    return judge(card(), _ram(), (shutil.disk_usage(p).free + have) / 1e9, open_model.any_pc())


# ---------------------------------------------------------------- the download

def _progress_path() -> Path:
    return root() / "progress.json"


def _exe_of(pid: int) -> str:
    """The program a process runs, '' when it's gone."""
    if sys.platform != "win32":
        return ""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.OpenProcess(0x1000, False, int(pid or 0))              # only to look
    if not h:
        return ""
    try:
        code, n, buf = wintypes.DWORD(), wintypes.DWORD(32768), ctypes.create_unicode_buffer(32768)
        if not k.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != 259:       # 259: still running
            return ""
        return buf.value if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""
    finally:
        k.CloseHandle(h)


def progress() -> dict:
    """{"state": "" | working | paused | failed | done, "step", "percent", "message"}"""
    d = _json(_progress_path())
    if not d:
        return {"state": ""}
    if d.get("state") == "working" and time.time() - float(d.get("time") or 0) > 20 and "python" not in Path(_exe_of(d.get("pid"))).name.lower():
        d.update(state="paused", message="It was interrupted.")
    return d


def start_download() -> tuple:
    """(started, message)"""
    if installed():
        return False, f"{NAME} is already installed."
    if progress().get("state") == "working":
        return False, "The download is already running."
    ok, why = check_pc()
    if not ok:
        return False, why
    root().mkdir(parents=True, exist_ok=True)
    (root() / "pause").unlink(missing_ok=True)
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe" and py.with_name("python.exe").is_file():
        py = py.with_name("python.exe")
    with open(root() / "download.log", "a", encoding="utf-8") as log:
        p = subprocess.Popen([str(py), "-u", str(Path(__file__).resolve()), "--install"], stdout=log, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW, cwd=str(root()))
    _write(_progress_path(), {"state": "working", "step": "Starting", "percent": 0, "message": "", "pid": p.pid, "time": time.time()})
    threading.Thread(target=p.wait, daemon=True).start()
    return True, "Downloading."


def pause_download() -> None:
    root().mkdir(parents=True, exist_ok=True)
    (root() / "pause").write_text("", encoding="utf-8")


class Paused(Exception):
    pass


def _check_pause():
    if (root() / "pause").exists():
        raise Paused


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 22):
            _check_pause()
            h.update(b)
    return h.hexdigest()


def fetch(url: str, dest: Path, size: int, sha: str, on_bytes=lambda n: None, on_check=lambda: None, tries: int = 12, wait: float = 3.0) -> None:
    """Download one file, going on where it stopped. It's kept only when its size and fingerprint are right."""
    if dest.is_file() and dest.stat().st_size == size:          # it only gets this name after the check
        on_bytes(size)
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    part, last, left = dest.with_name(dest.name + ".part"), None, tries
    while left > 0:
        have = start = part.stat().st_size if part.is_file() else 0
        if have > size:
            part.unlink()
            have = start = 0
        try:
            if have < size:
                req = urllib.request.Request(url, headers={"User-Agent": "AI-Prowler", **({"Range": f"bytes={have}-"} if have else {})})
                with urllib.request.urlopen(req, timeout=60) as r:
                    if have and r.status != 206:                # it sends the whole file again
                        have = start = 0
                    with open(part, "ab" if have else "wb") as f:
                        while b := r.read(1 << 20):
                            _check_pause()
                            have += len(b)
                            if have > size:
                                raise ValueError("the file is larger than it should be")
                            f.write(b)
                            on_bytes(have)
            if have < size:
                raise OSError("the connection ended early")
            on_check()
            if _sha(part) != sha:
                part.unlink()
                raise ValueError("the file isn't the expected one")
            os.replace(part, dest)
            return
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 416:
                part.unlink(missing_ok=True)
        except (OSError, ValueError) as e:
            last = e
        if shutil.disk_usage(dest.parent).free < 1 << 28:
            raise RuntimeError("The disk is full.")
        left = tries if part.is_file() and part.stat().st_size - start > 1 << 24 else left - 1       # it got on: a slow line may take many tries
        print(f"{dest.name}: {type(last).__name__}: {last}", flush=True)
        for _ in range(int(wait * 10)):
            _check_pause()
            time.sleep(0.1)
    raise RuntimeError(f"Couldn't download {dest.name}: {last}")


def unpack(zips: list, dest: Path) -> None:
    """The program and its NVIDIA files into one folder, and nowhere else."""
    tmp = dest.with_name(dest.name + ".new")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    for z in zips:
        with zipfile.ZipFile(z) as f:
            for i in f.infolist():
                name = re.split(r"[\\/]", i.filename)[-1]        # flat: a name can't leave the folder
                if i.is_dir() or not name or name in (".", "..") or ":" in name:
                    continue
                with f.open(i) as a, open(tmp / name, "wb") as b:
                    shutil.copyfileobj(a, b, 1 << 20)
    if not (tmp / "llama-server.exe").is_file():
        raise RuntimeError("The download has no llama-server.exe in it.")
    shutil.rmtree(dest, ignore_errors=True)
    os.replace(tmp, dest)


def install(gpu: dict | None = None) -> str:
    """The download's own process. Returns how it ended."""
    r = root()
    version = program_for(card() if gpu is None else gpu)
    files = [(n, r / "zips" / n, *v) for n, v in PROGRAMS[version].items()] + [(n, r / "models" / n, *v) for n, v in MODEL_FILES.items()]
    total, done, said = sum(f[3] for f in files), 0, [0.0]

    def say(state, step, n=0, message="", force=True):
        if force or time.time() - said[0] > 0.7:
            said[0] = time.time()
            _write(_progress_path(), {"state": state, "step": step, "percent": round(100 * n / total, 1), "gb": round(n / 1e9, 1),
                                      "total_gb": round(total / 1e9, 1), "message": message, "pid": os.getpid(), "time": time.time()})
    stop = threading.Event()

    def beat():                                                  # a long check is not an interruption
        while not stop.wait(5):
            d = _json(_progress_path())
            if d.get("state") == "working":
                _write(_progress_path(), {**d, "time": time.time()})
    beater = threading.Thread(target=beat, daemon=True)
    beater.start()
    try:
        for n, dest, base, size, sha in files:
            what = "Downloading " + (NAME if n.endswith(".gguf") else "the program that runs it")
            fetch(base + n, dest, size, sha, lambda b, d=done, w=what: say("working", w, d + b, force=False),
                  lambda d=done, s=size: say("working", "Checking the file", d + s))
            done += size
        say("working", "Unpacking", total)
        unpack([f[1] for f in files if f[0].endswith(".zip")], exe().parent)
        _write(r / "installed.json", {"build": BUILD, "cuda": version, "model": NAME, "time": time.time()})
        shutil.rmtree(r / "zips", ignore_errors=True)
        end, message = "done", ""
    except Paused:
        end, message = "paused", ""
    except Exception as e:  # noqa: BLE001 - said on the screen
        end, message = "failed", str(e)[:300]
        print(f"{type(e).__name__}: {e}", flush=True)
    stop.set()
    beater.join(5)
    was = _json(_progress_path())
    (r / "pause").unlink(missing_ok=True)
    _write(_progress_path(), {**was, "state": end, "message": message, "pid": 0, "time": time.time()})
    return end


def remove() -> tuple:
    """Delete the download. Only what it made."""
    if progress().get("state") == "working":
        return False, "The download is still running. Pause it first."
    stop()
    r = root()
    try:
        for n in ("installed.json", "progress.json", "download.log", "server.log", "server.json", "pause", "starting"):
            (r / n).unlink(missing_ok=True)
        for n in ("llama.cpp", "llama.cpp.new", "models", "zips"):
            if (r / n).is_dir():
                shutil.rmtree(r / n)
        if r.is_dir() and not any(r.iterdir()):
            r.rmdir()
    except OSError as e:
        return False, f"Couldn't remove everything: {e}"
    return True, f"{NAME} was removed from this PC."


# ---------------------------------------------------------------- the program that runs it

def in_charge() -> bool:
    """Is Qwen4 switched on, and run by AI-Prowler on this PC?"""
    try:
        import open_model
        return bool(open_model.on() and open_model.settings()["managed"])
    except Exception:  # noqa: BLE001
        return False


def fast_lexi() -> bool:
    """The owner chose faster answers from Lexi instead of her own voice, for while Qwen4 is on (2026-12-31)."""
    try:
        import open_model
        return in_charge() and bool(open_model.settings()["fast_lexi"])
    except Exception:  # noqa: BLE001
        return False


_seen = {"mb": 0}


def _mb() -> int:
    """The card's memory. Once seen it is remembered: a moment without an answer must not look like another card."""
    _seen["mb"] = card().get("mb", 0) or _seen["mb"]
    return _seen["mb"]


def crowded(what: str) -> bool:
    """Is there no room on the card for Lexi's "voice" or moving "face" while Qwen4 is switched on? (the owner, 2026-12-31: still photo with Qwen4)
    With "Faster answers" neither is loaded, on any card: Qwen4 has that room."""
    return fast_lexi() or in_charge() and 0 < _mb() < (VOICE_FROM_MB if what == "voice" else FACE_FROM_MB)


def leave_free() -> int:
    """The memory Qwen4 leaves on the card, for what Lexi has on this PC. It goes by what is installed and switched on, not by what runs now."""
    mb, free = _mb(), MARGIN_MB
    if fast_lexi():
        return free
    try:
        from lexi import face_pack, voice_pack
        if mb >= VOICE_FROM_MB and voice_pack.installed() and "cpu" not in voice_pack._server_args():
            free += VOICE_MB
            if mb >= FACE_FROM_MB and face_pack.installed() and face_pack.enabled():
                free += FACE_MB
    except Exception:  # noqa: BLE001 - no Lexi here
        pass
    return free


def command(port: int, plain: bool = False) -> list:
    """plain: without the extras for speed, after a start with them failed. Thinking is off unless a question asks for it (open_model.chat)."""
    fast = ["--n-cpu-moe", "40"] if plain else ["--moe-cache-fit", "--fit-target", str(leave_free()), "--spec-type", "draft-mtp", "--spec-draft-n-max", "2",
                                                "--checkpoint-min-step", str(STEP)]
    return [str(exe()), "-m", str(model_file()), "--alias", NAME, "--host", "127.0.0.1", "--port", str(port), "-c", str(CONTEXT), "-np", "1",
            "--jinja", "--offline", "--no-ui", "--cors-origins", "localhost", "--sleep-idle-seconds", str(IDLE_SEC), "--cache-ram", str(OLD_QUESTIONS_MB),
            "--reasoning", "off", "--temp", "0.7", "--top-p", "0.8", "--top-k", "20",
            *fast]


def _ours(pid) -> bool:
    try:
        return bool(pid) and os.path.normcase(_exe_of(int(pid))) == os.path.normcase(str(exe().resolve()))
    except (TypeError, ValueError, OSError):
        return False


def running() -> dict:
    """What our program is doing: {"pid", "port", "plain"} while it runs, {} when it doesn't."""
    d = _json(root() / "server.json")
    return d if _ours(d.get("pid")) else {}


def _answers(port: int) -> bool:
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/health", timeout=2) as r:
            return r.status == 200
    except (OSError, ValueError):
        return False


def _busy(port: int) -> bool:
    """Is it answering a question right now?"""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/slots", timeout=2) as r:
            return any(s.get("is_processing") for s in json.loads(r.read().decode("utf-8")))
    except (OSError, ValueError, AttributeError, TypeError):
        return False


def _outdated(d: dict) -> bool:
    """Was it started with other settings than it would get now? An update, or her voice that was downloaded since. (2026-12-31: it went on with
    the morning's settings after an update.) While the card doesn't answer, the settings can't be compared: no restart then."""
    return _mb() > 0 and d.get("args") != command(d["port"], bool(d.get("plain")))[1:]


def _free_port() -> int:
    for port in PORTS:
        with socket.socket() as s:
            if sys.platform == "win32":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("There is no free address for it on this PC.")


def _launch(plain: bool) -> None:
    global _proc
    if crowded("face"):
        try:
            from lexi import face_pack
            face_pack.PACK.stop()                                 # her face would take the room her voice and Qwen4 need
        except Exception:  # noqa: BLE001
            pass
    port = _free_port()
    log = root() / "server.log"
    if log.is_file() and log.stat().st_size > 5_000_000:
        log.unlink(missing_ok=True)
    with open(log, "a", encoding="utf-8") as f:
        f.write(f"\n==== start {time.strftime('%Y-%m-%d %H:%M:%S')} port {port} plain {plain}\n")
        f.flush()
        cmd = command(port, plain)
        _proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 cwd=str(exe().parent), creationflags=_NO_WINDOW)
    _write(root() / "server.json", {"pid": _proc.pid, "port": port, "plain": plain, "time": time.time(), "args": cmd[1:]})
    atexit.unregister(_at_exit)
    atexit.register(_at_exit)


def _at_exit():
    if _proc and _proc.poll() is None:
        stop()


def ensure() -> tuple:
    """(state, message, port): ready | starting | failed. Starts it when it isn't running; never waits for it."""
    with _lock:
        d, again = running(), False
        if d and _answers(d["port"]) and _outdated(d) and not _busy(d["port"]):
            again = True
        elif d:
            if _answers(d["port"]):
                if not d.get("worked"):
                    _write(root() / "server.json", {**d, "worked": True})
                return "ready", "", d["port"]
            if d.get("worked") or time.time() - d["time"] < LOAD_SEC:
                return "starting", f"{NAME} is starting. The first time can take several minutes", d["port"]
            stop()                                               # it never finished loading
            _write(root() / "server.json", {**d, "time": time.time()})
        was = _json(root() / "server.json")                      # there when it ended by itself
        failed_plain = was.get("plain") and not was.get("worked")
        if was.get("pid") and failed_plain and time.time() - was["time"] < RETRY_SEC:
            return "failed", f"{NAME} couldn't start: {why_not()}", 0
        lock = root() / "starting"
        try:
            if lock.exists() and time.time() - lock.stat().st_mtime > 60:
                lock.unlink(missing_ok=True)
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL))
        except FileExistsError:                                  # another part of AI-Prowler is starting it
            return "starting", f"{NAME} is starting", 0
        except OSError as e:
            return "failed", str(e), 0
        try:
            if again:
                stop()
                was = {}
            if running():
                return "starting", f"{NAME} is starting", 0
            _launch(bool(was.get("pid") and (was.get("plain") or not was.get("worked"))))
        except (OSError, RuntimeError) as e:
            return "failed", f"{NAME} couldn't start: {e}", 0
        finally:
            lock.unlink(missing_ok=True)
        return "starting", f"{NAME} is starting. The first time can take several minutes", _json(root() / "server.json").get("port") or 0


def why_not() -> str:
    """The last thing the program said that explains why it ended."""
    try:
        lines = (root() / "server.log").read_text(encoding="utf-8", errors="replace").split("==== start")[-1].splitlines()[1:]
    except OSError:
        return "it closed by itself"
    bad = [x.strip() for x in lines if re.search(r"error|fail|out of memory|invalid|unknown", x, re.I)]
    return (bad or [x.strip() for x in lines if x.strip()] or ["it closed by itself"])[-1][:240]


def stop() -> bool:
    """Stop our program and nothing else. It gives back the memory at once."""
    d = running()
    if d:
        subprocess.run(["taskkill", "/PID", str(int(d["pid"])), "/T", "/F"], capture_output=True, creationflags=_NO_WINDOW, timeout=20)
        for _ in range(50):
            if not _ours(d["pid"]):
                break
            time.sleep(0.1)
    (root() / "server.json").unlink(missing_ok=True)
    return bool(d)


if __name__ == "__main__":
    if sys.argv[1:] == ["--install"]:
        sys.exit(0 if install() in ("done", "paused") else 1)
