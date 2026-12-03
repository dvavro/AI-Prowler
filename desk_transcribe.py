"""
desk_transcribe.py — local speech-to-text for voicemail (2026-11-27, David: "I want to use
AI-Prowler where I can leave a message, transcribe it ..."). Whisper runs on this server
through the faster-whisper package; nothing is sent to Twilio or anyone else.

transcribe(path) -> text. Raises Unavailable (package missing, model can't load) or
Failed (the file couldn't be read); desk_voicemail then files the message "not transcribed"
and sends it to the unrouted-messages handler.

The model loads once and is reused. Size comes from the voice_whisper_model setting:
tiny.en (fastest) · base.en (default) · small.en · medium.en (most accurate, slowest).
"""
from __future__ import annotations

import logging
import threading

log = logging.getLogger("desk_transcribe")

MODELS = ("tiny.en", "base.en", "small.en", "medium.en")
DEFAULT_MODEL = "base.en"


class Unavailable(RuntimeError):
    """Whisper isn't installed or its model can't load."""


class Failed(RuntimeError):
    """The recording couldn't be transcribed."""


_lock = threading.Lock()
_models: dict = {}

# Tests replace this: fn(path, model_name) -> text
engine = None


def available() -> tuple:
    """(True, "") when transcription can run, else (False, the reason in plain words)."""
    if engine is not None:
        return True, ""
    try:
        import faster_whisper  # noqa: F401
    except Exception as e:  # noqa: BLE001
        import importlib
        importlib.invalidate_caches()          # just installed by the button? look again
        try:
            import faster_whisper  # noqa: F401,F811
        except Exception:  # noqa: BLE001
            return False, f"Whisper isn't installed on this server ({type(e).__name__})"
    return True, ""


# ── Install from the AI Phone tab (2026-11-28, David) ───────────────────────────
# The in-app updater replaces files but never runs pip, so a 9.7.1 install that updates in
# place gets the phone files without faster-whisper. The tab's "Install Whisper" button runs
# this instead of a full reinstall — the same pattern as rag_gui's "Install watchdog now?".
# Keep PIP_SPEC the same as requirements.txt (a test checks).
PIP_SPEC = "faster-whisper==1.2.1"

# Tests replace this: fn(cmd: list, env: dict, timeout: int) -> (returncode, output)
runner = None


def _python() -> str:
    """AI-Prowler's own Python, as python.exe — pythonw.exe has no console for pip's output."""
    import sys
    from pathlib import Path
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and (exe.parent / "python.exe").exists():
        return str(exe.parent / "python.exe")
    return str(exe)


def _run_pip(cmd: list, env: dict, timeout: int) -> tuple:
    import subprocess
    import sys
    kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=env, timeout=timeout, **kw)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def install(timeout: int = 1800) -> tuple:
    """pip-install Whisper into AI-Prowler's own Python. Returns (ok, message in plain words).
    Never raises. Same settings as the installer: PYTHONNOUSERSITE=1 so it lands in AI-Prowler's
    Python, not a per-user folder another Python might see."""
    import os
    if available()[0]:
        return True, "Whisper is already installed."
    cmd = [_python(), "-m", "pip", "install", PIP_SPEC]
    env = dict(os.environ, PYTHONNOUSERSITE="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
    log.info("installing %s with %s", PIP_SPEC, cmd[0])
    try:
        rc, out = (runner or _run_pip)(cmd, env, timeout)
    except Exception as e:  # noqa: BLE001 (timeout, no python.exe, ...)
        return False, f"The install couldn't run: {e}"
    if rc != 0:
        tail = "\n".join([l for l in (out or "").splitlines() if l.strip()][-12:])
        return False, "pip couldn't install Whisper:\n\n" + (tail or f"exit code {rc}")
    if not available()[0]:
        return False, ("pip finished, but AI-Prowler still can't load Whisper. "
                       "Restart AI-Prowler and look again.")
    return True, ("Whisper is installed. Voicemails will be transcribed from now on "
                  "(the first one also downloads the speech model, about 150 MB).")


class _online:
    """Let Hugging Face reach the internet for this block only. ai_prowler_mcp.py sets
    HF_HUB_OFFLINE=1 at start-up (no update checks for the search model), which stopped Whisper
    from ever downloading its model — every voicemail was "not transcribed" (2026-11-27, the
    server's first voicemail). huggingface_hub reads the flag when imported, so both the
    environment variable and its constant are switched for the download and then put back."""

    def __enter__(self):
        import os
        self._env = os.environ.get("HF_HUB_OFFLINE")
        os.environ["HF_HUB_OFFLINE"] = "0"
        try:
            from huggingface_hub import constants
            self._const = constants.HF_HUB_OFFLINE
            constants.HF_HUB_OFFLINE = False
        except Exception:  # noqa: BLE001
            self._const = None
        return self

    def __exit__(self, *exc):
        import os
        if self._env is None:
            os.environ.pop("HF_HUB_OFFLINE", None)
        else:
            os.environ["HF_HUB_OFFLINE"] = self._env
        if self._const is not None:
            from huggingface_hub import constants
            constants.HF_HUB_OFFLINE = self._const
        return False


def model_path(name: str) -> str:
    """The model's folder: from the local cache when it's there (no network), else downloaded
    once (about 150 MB for base.en) into the Hugging Face cache."""
    try:
        from faster_whisper.utils import download_model
    except Exception as e:  # noqa: BLE001
        raise Unavailable(f"Whisper isn't installed on this server: {e}") from e
    try:
        return download_model(name, local_files_only=True)
    except Exception:  # noqa: BLE001 — not cached yet
        pass
    try:
        with _online():
            return download_model(name)
    except Exception as e:  # noqa: BLE001
        raise Unavailable(f"the Whisper model {name} couldn't be downloaded: {e}") from e


def _model(name: str, device: str = "auto"):
    """device "auto" uses a graphics card when one is found; "cpu" always works. A PC with an
    NVIDIA card but without its CUDA/cuDNN libraries loads on "auto" and then fails mid-way
    (2026-11-27, the server's first voicemail) — transcribe() then retries on the CPU."""
    key = (name, device)
    with _lock:
        if key in _models:
            return _models[key]
        try:
            from faster_whisper import WhisperModel
        except Exception as e:  # noqa: BLE001
            raise Unavailable(f"Whisper isn't installed on this server: {e}") from e
        try:
            m = WhisperModel(model_path(name), device=device, compute_type="int8")
        except Unavailable:
            raise
        except Exception as e:  # noqa: BLE001
            if device != "cpu":
                log.warning("Whisper couldn't load on %s (%s) — using the CPU", device, e)
                _models[key] = None
            else:
                raise Unavailable(f"the Whisper model {name} couldn't load: {e}") from e
            m = None
        _models[key] = m
    return m if m is not None else _model(name, "cpu")


def _run(m, path: str, hint: str = "") -> str:
    kw = {"initial_prompt": hint} if hint else {}       # names to expect: spelled right (2026-11-29)
    segments, _info = m.transcribe(str(path), language="en", vad_filter=True, beam_size=5, **kw)
    return " ".join(s.text.strip() for s in segments).strip()     # (segments is lazy: the work is here)


def transcribe(path: str, model_name: str = DEFAULT_MODEL, hint: str = "") -> str:
    """hint: words the message is likely to contain (team names), passed to Whisper as its prompt."""
    if model_name not in MODELS:
        model_name = DEFAULT_MODEL
    if engine is not None:
        return (engine(path, model_name) or "").strip()
    m = _model(model_name)
    try:
        return _run(m, path, hint)
    except Exception as e:  # noqa: BLE001
        cpu = _model(model_name, "cpu")
        if cpu is m:
            raise Failed(f"the recording couldn't be transcribed: {e}") from e
        log.warning("Whisper failed on the graphics card (%s) — retrying on the CPU", e)
        with _lock:
            _models[(model_name, "auto")] = cpu              # don't try the card again this run
        try:
            return _run(cpu, path, hint)
        except Exception as e2:  # noqa: BLE001
            raise Failed(f"the recording couldn't be transcribed: {e2}") from e2
