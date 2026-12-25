"""Local speech hooks (Sprint 1).

STT: push-to-talk audio is transcribed locally with faster-whisper via
the existing desk_transcribe module (same engine as voicemail). English
only (2026-12-20): Lexi pins the English Whisper model below; the
shared desk_transcribe module itself is unchanged. No cloud
STT. If unavailable, Lexi says so and printed input keeps working.
TTS: browser/OS speechSynthesis in the panel (local, zero credits);
fixed lines use pre-rendered clips. Printed mode never opens the mic
or speaks — enforced in the panel and tested there.
"""
from __future__ import annotations

import os
import tempfile

MAX_AUDIO_BYTES = 8 * 1024 * 1024
AUDIO_SUFFIXES = {".webm": ".webm", ".ogg": ".ogg", ".wav": ".wav",
                  ".mp3": ".mp3", ".m4a": ".m4a", ".mp4": ".mp4"}


def stt_status() -> dict:
    try:
        import desk_transcribe
        ok, detail = desk_transcribe.available()
        return {"available": bool(ok), "engine": "faster-whisper (local)",
                "detail": str(detail or "")}
    except Exception as e:  # module or package missing
        return {"available": False, "engine": "faster-whisper (local)",
                "detail": f"not available: {e}"}


PREFERRED_MODEL = "small.en"
FALLBACK_MODEL = "base.en"
# Words Lexi is often asked; Whisper's initial prompt biases toward them.
STT_HINT = ("Lexi, AI-Prowler. Read the transcript. Repeat that. "
            "Jobs, CRM, Service Desk, Estimator, HR, invoice, estimate, "
            "ticket, customer, schedule.")
_download_started = False


def _model_cached(name: str) -> bool:
    try:
        from faster_whisper.utils import download_model
        download_model(name, local_files_only=True)
        return True
    except Exception:  # noqa: BLE001
        return False


def _download_in_background(name: str) -> None:
    global _download_started
    if _download_started:
        return
    _download_started = True

    def _work():
        try:
            from faster_whisper.utils import download_model
            download_model(name)
        except Exception:  # noqa: BLE001 - next start tries again
            pass
    import threading
    threading.Thread(target=_work, name="lexi-stt-download",
                     daemon=True).start()


def pick_model() -> str:
    """small.en if it's already on this PC; otherwise base.en now and
    fetch small.en in the background (never block a push-to-talk on a
    ~480 MB download). Tests stub desk_transcribe.engine: preferred."""
    try:
        import desk_transcribe
        if getattr(desk_transcribe, "engine", None) is not None:
            return PREFERRED_MODEL
    except Exception:  # noqa: BLE001
        return FALLBACK_MODEL
    if _model_cached(PREFERRED_MODEL):
        return PREFERRED_MODEL
    _download_in_background(PREFERRED_MODEL)
    return FALLBACK_MODEL


def _log_heard(text: str, model: str) -> None:
    """What Whisper heard goes in the Lexi debug log (redacted), so a
    'she misunderstood me' report can be checked against it."""
    try:
        from . import debug_log
        from .contracts import redact
        debug_log.log_event("stt", "", model=model,
                            heard=redact(str(text or ""))[:300])
    except Exception:  # noqa: BLE001 - logging is best-effort
        pass


def transcribe_audio(data: bytes, content_type: str = "") -> dict:
    """{ok, text} or {ok: False, error}. Raw audio is not retained."""
    if not data:
        return {"ok": False, "error": "No audio was recorded."}
    if len(data) > MAX_AUDIO_BYTES:
        return {"ok": False, "error": "That recording is too long — "
                                      "please keep it under a minute."}
    suffix = ".webm"
    for ext in AUDIO_SUFFIXES:
        if ext.strip(".") in (content_type or ""):
            suffix = ext
            break
    try:
        import desk_transcribe
    except Exception:
        return {"ok": False, "error": "Voice transcription isn't installed "
                                      "on this PC yet — printed text still works."}
    path = None
    try:
        fd, path = tempfile.mkstemp(suffix=suffix, prefix="lexi_ptt_")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        # English only (desk_transcribe passes language="en"). Hearing
        # fix 2026-12-20: small.en when it's on this PC (base.en
        # misheard "read the transcript"), else base.en while small.en
        # downloads in the background; Lexi's own words as the prompt.
        model = pick_model()
        try:
            text = (desk_transcribe.transcribe(
                path, model_name=model, hint=STT_HINT) or "").strip()
        except Exception:
            if model == FALLBACK_MODEL:
                raise
            text = (desk_transcribe.transcribe(
                path, model_name=FALLBACK_MODEL, hint=STT_HINT)
                or "").strip()
            model = FALLBACK_MODEL
        _log_heard(text, model)
        if not text:
            return {"ok": True, "text": "", "empty": True,
                    "message": "I didn't catch that -- please "
                               "try again or type it."}
        return {"ok": True, "text": text}
    except Exception as e:
        return {"ok": False, "error": f"I couldn't transcribe that ({e}). "
                                      "Please try again or type it."}
    finally:
        if path:
            try:
                os.unlink(path)   # retention off by default
            except OSError:
                pass


def tts_status() -> dict:
    return {"engine": "browser/OS voice (local, curated selection)",
            "cloud": False,
            "note": "Canned lines use pre-rendered Lexi-voice clips with "
                    "true lip-sync; dynamic lines use a speaking loop + "
                    "captions + the chosen local voice (not true lip-sync)."}
