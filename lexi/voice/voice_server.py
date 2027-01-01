"""Lexi voice pack server (2026-12-21).

Runs in the voice pack's OWN Python (torch + chatterbox-tts + parselmouth), never in
AI-Prowler's. AI-Prowler (lexi/voice_pack.py) starts it on 127.0.0.1 and asks it for one
sentence at a time. Local only: no credits, nothing leaves the PC.

David's chosen voice (2026-12-21, "E35"):
  - voice sample: lexi_ref.wav = her greeting clip, 1.5 semitones lower
  - exaggeration 0.35, cfg_weight 0.2, other settings at Chatterbox defaults, fixed seed
  - output slowed 10% (PSOLA, pitch kept) to her pace
  - a line starting with "Hi" gets her REAL "Hi" (lexi_hi.wav, same 1.5-semitone drop)
    spliced in front, at her relative softness, then the clone says the rest

David's live listen (2026-12-21 12:12): long pauses and a mouth that drifted. So every
clip is tidied (lead/tail silence trimmed, long pauses inside a line shortened) and then
listened to by a small local speech recognizer (faster-whisper) to time each word; the
avatar's mouth follows those real word times instead of a guess.

GET  /health -> {"ok", "ready", "device", "aligner", "pitch", "settings",
                 "memory": {"gpu_mb", "ram_mb", "gpu_exact"}}
POST /speak  {"text": "...", "pitch_semitones": 0.0} -> audio/wav (16-bit mono)
     pitch_semitones (David, 2026-12-22: the Lexi pitch setting must change HER voice):
     shifts the finished line up/down (PSOLA, timing kept), limited to +/- MAX_SHIFT.
     headers X-Lexi-Duration (s), X-Lexi-Gen-Seconds, X-Lexi-Words (JSON [[word, start, end]])
POST /shutdown -> {"ok": true}, then the program exits and frees its GPU memory. AI-Prowler
     sends it when no one has Lexi's voice on (David, 2026-12-21) -- it also reaches a voice
     program left running by an earlier AI-Prowler.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETTINGS = {"exaggeration": 0.35, "cfg_weight": 0.2, "temperature": 0.8,
            "slow": 1.10, "seed": 77, "pitch_drop_semitones": 1.5}
MAX_CHARS = 600
# "Hi" as its own word only ("Hi David", "Hi!", "Hi."), never "hi-res" or "Hiking".
HI_RE = re.compile(r"^\s*hi(?=[\s,!.\u2014\u2013]|$)[\s,!.\u2014\u2013-]*", re.I)
XFADE_SEC = 0.02
LEAD_SEC, TAIL_SEC, MAX_GAP_SEC = 0.06, 0.15, 0.38
ALIGN_MODEL = "base.en"
MAX_SHIFT = 6.0          # semitones either way for the user's pitch setting


def clamp_semitones(v) -> float:
    """Pure: a requested pitch shift as a float in [-MAX_SHIFT, MAX_SHIFT] (bad -> 0)."""
    try:
        f = float(v)
    except (TypeError, ValueError):
        return 0.0
    if f != f:                                   # NaN
        return 0.0
    return max(-MAX_SHIFT, min(MAX_SHIFT, f))


def hi_split(text: str):
    """(starts_with_hi, rest). Pure; unit-tested in tests/lexi/test_lexi_voice_pack.py."""
    m = HI_RE.match(text or "")
    if not m:
        return False, (text or "").strip()
    return True, text[m.end():].strip()


def split_sentences(text: str, limit: int = 300) -> list:
    parts = re.split(r"(?<=[.!?])\s+", (text or "").strip())
    out, cur = [], ""
    for p in parts:
        if cur and len(cur) + len(p) + 1 > limit:
            out.append(cur)
            cur = p
        else:
            cur = (cur + " " + p).strip()
    if cur:
        out.append(cur)
    return out


def speakable(text: str) -> str:
    """How a line should be SAID (captions keep the original). Pure.
    Quote marks made the clone pause oddly; "a/b/c" was read as "slash"."""
    t = str(text or "")
    t = re.sub(r"(?<=\w)/(?=\w)", ", ", t)                      # next/skip/back -> list
    t = re.sub(r"\s/\s", " or ", t)
    t = re.sub(r"[\u201c\u201d\"]", "", t)                       # double quotes
    t = re.sub(r"(^|[\s(\[])[\u2018']|[\u2019'](?=[\s)\].,;:!?]|$)", r"\1", t)  # quote marks, not apostrophes
    t = re.sub(r"[()\[\]]", ", ", t)
    t = t.replace("&", " and ").replace("\u2014", ", ").replace("\u2013", ", ")
    t = re.sub(r"\s*,\s*(,\s*)+", ", ", t)
    t = re.sub(r"\s+([,.;:!?])", r"\1", t)
    t = re.sub(r",+([.;:!?])", r"\1", t)
    t = re.sub(r"([.;:!?]),", r"\1", t)
    return re.sub(r"\s+", " ", t).strip(" ,")


def tidy_silence(y, sr, lead=LEAD_SEC, tail=TAIL_SEC, max_gap=MAX_GAP_SEC, frame=0.02):
    """Trim leading/trailing silence to `lead`/`tail` and shorten any silent gap inside the
    line to `max_gap`. Pure numpy; unit-tested."""
    import numpy as np
    y = np.asarray(y, dtype="float32")
    hop = max(1, int(sr * frame))
    n = len(y) // hop
    if n < 3:
        return y
    rms = np.sqrt(np.mean(np.square(y[:n * hop].reshape(n, hop)), axis=1))
    thr = max(float(rms.max()) * 0.04, 1e-4)
    voiced = rms > thr
    if not voiced.any():
        return y[:0]
    first, last = int(np.argmax(voiced)), int(n - 1 - np.argmax(voiced[::-1]))
    i = first
    out = [y[max(0, first * hop - int(lead * sr)):first * hop]]
    while i <= last:
        j = i
        while j <= last and voiced[j] == voiced[i]:
            j += 1
        seg = y[i * hop:j * hop]
        if not voiced[i] and len(seg) > int(max_gap * sr):
            h = int(max_gap * sr) // 2                              # keep both edges
            seg = np.concatenate([seg[:h], seg[-h:]])
        out.append(seg)
        i = j
    out.append(y[(last + 1) * hop:(last + 1) * hop + int(tail * sr)])
    return np.concatenate(out).astype("float32")


def process_ram_mb() -> float:
    """This program's RAM (working set), MB. Standard library only."""
    try:
        import psutil  # optional
        return psutil.Process().memory_info().rss / 1e6
    except Exception:  # noqa: BLE001
        pass
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes as wt

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD)] + [
                    (n, ctypes.c_size_t) for n in (
                        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                        "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
            c = PMC()
            c.cb = ctypes.sizeof(c)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = wt.HANDLE
            ps = ctypes.windll.psapi
            ps.GetProcessMemoryInfo.argtypes = [wt.HANDLE, ctypes.POINTER(PMC), wt.DWORD]
            if ps.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb):
                return c.WorkingSetSize / 1e6
        except Exception:  # noqa: BLE001
            pass
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1e6
    except Exception:  # noqa: BLE001
        return 0.0


def give_back_ram():
    """Loading leaves about 5 GB of this program in the PC's memory that speaking doesn't need. Give it back: an AI on this PC reads its
    model from there, and from the disk when it doesn't fit (2026-12-31). Windows brings back what is used after all."""
    import gc
    gc.collect()
    if sys.platform == "win32":
        try:
            import ctypes
            k32, ps = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            ps.EmptyWorkingSet.argtypes = [ctypes.c_void_p]
            ps.EmptyWorkingSet(k32.GetCurrentProcess())
        except Exception:  # noqa: BLE001
            pass


CARD_FULL = 3          # the way out when the card has no memory left; lexi/voice_pack.py knows it


def card_trouble(e: BaseException) -> bool:
    """The card refused. After that this program can't use it any more, not even when there is room again (seen 2026-12-31: every line
    failed for an hour), so it ends and AI-Prowler starts a new one."""
    return "cuda" in f"{type(e).__name__} {e}".lower() or type(e).__name__ in ("AcceleratorError", "OutOfMemoryError")


def nvidia_smi_mb(pid: int):
    """GPU memory nvidia-smi reports for `pid` (MB), or None (Windows laptops often
    report N/A per process)."""
    try:
        out = subprocess.run(["nvidia-smi", "--query-compute-apps=pid,used_memory",
                              "--format=csv,noheader,nounits"], capture_output=True,
                             text=True, timeout=5,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 2 and parts[0] == str(pid):
            try:
                return float(parts[1])
            except ValueError:
                return None
    return None


class Voice:
    def __init__(self, device: str = "", models: str = ""):
        import numpy as np
        import soundfile as sf
        import torch
        from chatterbox.tts import ChatterboxTTS
        self.np, self.sf, self.torch = np, sf, torch
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self._free0 = self._gpu_free()          # GPU memory free before loading anything
        self._mem = (0.0, {})
        # `models`: the folder the Home tab's download made (install_voice.py); nothing is looked up online then.
        self.model = ChatterboxTTS.from_local(Path(models) / "chatterbox", self.device) if models else \
            ChatterboxTTS.from_pretrained(device=self.device)
        self.sr = self.model.sr
        self.model.prepare_conditionals(str(HERE / "lexi_ref.wav"),
                                        exaggeration=SETTINGS["exaggeration"])
        hi, hsr = sf.read(str(HERE / "lexi_hi.wav"), dtype="float32")
        self.hi = self._resample(hi, hsr)
        meta = json.loads((HERE / "lexi_hi.json").read_text(encoding="utf-8"))
        self.soft = float(meta.get("soft", 0.85))
        self.aligner = None
        try:
            from faster_whisper import WhisperModel
            self.aligner = WhisperModel(str(Path(models) / "whisper") if models else ALIGN_MODEL, device=self.device,
                                        compute_type="float16" if self.device == "cuda" else "int8")
        except Exception as e:  # noqa: BLE001 -- no word times: page falls back to a guess
            print(f"word timing off: {type(e).__name__}: {e}", flush=True)
        self.lock = threading.Lock()
        self.ready = False
        self.speak("Ready.")       # warm-up: first real line is fast
        free1 = self._gpu_free()
        self._load_mb = (self._free0 - free1) if (self._free0 and free1) else 0.0
        self._reserved0 = self._reserved()
        give_back_ram()
        self.ready = True

    def _gpu_free(self):
        if self.device != "cuda":
            return 0.0
        try:
            return self.torch.cuda.mem_get_info()[0] / 1e6
        except Exception:  # noqa: BLE001
            return 0.0

    def _reserved(self):
        if self.device != "cuda":
            return 0.0
        try:
            return self.torch.cuda.memory_reserved() / 1e6
        except Exception:  # noqa: BLE001
            return 0.0

    def memory(self) -> dict:
        """What her voice costs while loaded: GPU memory (exact from nvidia-smi when it
        reports per program, else measured: what loading took plus what speaking has
        grown since) and this program's RAM. Cached 10 s (nvidia-smi is slow)."""
        t, cached = self._mem
        if cached and time.time() - t < 10:
            return cached
        gpu, exact = 0.0, False
        if self.device == "cuda":
            smi = nvidia_smi_mb(os.getpid())
            if smi:
                gpu, exact = smi, True
            else:
                gpu = max(0.0, self._load_mb + self._reserved() - self._reserved0)
        value = {"gpu_mb": round(gpu), "ram_mb": round(process_ram_mb()), "gpu_exact": exact}
        self._mem = (time.time(), value)
        return value

    def _resample(self, y, sr, to=None):
        to = to or self.sr
        if sr == to:
            return y
        import librosa
        return librosa.resample(y, orig_sr=sr, target_sr=to).astype("float32")

    def _slow(self, y):
        import parselmouth
        from parselmouth.praat import call
        snd = parselmouth.Sound(y.astype("float64"), sampling_frequency=self.sr)
        man = call(snd, "To Manipulation", 0.01, 75, 400)
        dur = call(man, "Extract duration tier")
        call(dur, "Add point", snd.xmin, SETTINGS["slow"])
        call(dur, "Add point", snd.xmax, SETTINGS["slow"])
        call([man, dur], "Replace duration tier")
        return call(man, "Get resynthesis (overlap-add)").values[0].astype("float32")

    def _shift(self, y, semitones):
        """Raise/lower the pitch by `semitones`, same timing (PSOLA)."""
        import parselmouth
        from parselmouth.praat import call
        snd = parselmouth.Sound(y.astype("float64"), sampling_frequency=self.sr)
        man = call(snd, "To Manipulation", 0.01, 75, 600)
        tier = call(man, "Extract pitch tier")
        call(tier, "Multiply frequencies", snd.xmin, snd.xmax, 2.0 ** (semitones / 12.0))
        call([tier, man], "Replace pitch tier")
        return call(man, "Get resynthesis (overlap-add)").values[0].astype("float32")

    def _clone(self, text):
        self.torch.manual_seed(SETTINGS["seed"])
        wav = self.model.generate(text, exaggeration=SETTINGS["exaggeration"],
                                  cfg_weight=SETTINGS["cfg_weight"],
                                  temperature=SETTINGS["temperature"])
        return self._slow(wav.squeeze(0).cpu().numpy().astype("float32"))

    def words(self, y, text):
        """[[word, start, end], ...] from the audio itself, or [] when unavailable."""
        if self.aligner is None or not len(y):
            return []
        try:
            a16 = self._resample(y, self.sr, 16000)
            segs, _ = self.aligner.transcribe(a16, language="en", word_timestamps=True,
                                              beam_size=1, condition_on_previous_text=False,
                                              initial_prompt=text[:200], vad_filter=False)
            out = []
            for s in segs:
                for w in (s.words or []):
                    out.append([w.word.strip(), round(float(w.start), 3), round(float(w.end), 3)])
            return out
        except Exception as e:  # noqa: BLE001
            print(f"word timing failed: {type(e).__name__}: {e}", flush=True)
            return []

    def speak(self, text: str, semitones: float = 0.0):
        """(audio, words). Audio is tidied (and pitch-shifted when asked); words are timed
        on the final audio."""
        np = self.np
        semitones = clamp_semitones(semitones)
        text = re.sub(r"\s+", " ", str(text or "")).strip()[:MAX_CHARS]
        has_hi, rest = hi_split(text)
        rest = speakable(rest)
        with self.lock:
            pieces = [tidy_silence(self._clone(s), self.sr) for s in split_sentences(rest)] \
                if rest else []
            gap = np.zeros(int(0.22 * self.sr), "float32")            # between sentences
            body = np.zeros(0, "float32")
            for k, p in enumerate(pieces):
                body = np.concatenate([body, gap, p]) if k else p
            if has_hi:
                rms = lambda x: float(np.sqrt(np.mean(np.square(x)) + 1e-12))
                hi = self.hi.copy()
                if len(body):
                    hi *= (rms(body) * self.soft) / max(rms(hi), 1e-9)
                    x = min(int(XFADE_SEC * self.sr), len(hi), len(body))
                    body = np.concatenate([hi[:-x], hi[-x:] * np.linspace(1, 0, x) +
                                           body[:x] * np.linspace(0, 1, x), body[x:]])
                else:
                    body = hi
                body = tidy_silence(body, self.sr, max_gap=0.6)       # keep her "Hi" pause
            body = body.astype("float32")
            if semitones and len(body):
                try:
                    body = self._shift(body, semitones)
                except Exception as e:  # noqa: BLE001 -- her normal pitch beats no answer
                    print(f"pitch shift failed: {type(e).__name__}: {e}", flush=True)
            return body, self.words(body, text)

    def wav_bytes(self, y) -> bytes:
        buf = io.BytesIO()
        self.sf.write(buf, y, self.sr, format="WAV", subtype="PCM_16")
        return buf.getvalue()


VOICE: Voice | None = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):          # quiet
        pass

    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/health"):
            v = VOICE
            ready = bool(v and v.ready)
            return self._json(200, {"ok": True, "ready": ready,
                                    "device": v.device if v else "",
                                    "aligner": bool(v and v.aligner), "pitch": True,
                                    "settings": SETTINGS,
                                    "memory": v.memory() if ready else {}})
        self._json(404, {"ok": False})

    def do_POST(self):
        if self.path.startswith("/shutdown"):
            self._json(200, {"ok": True})
            print("shutdown requested: unloading Lexi's voice", flush=True)
            threading.Timer(0.3, lambda: os._exit(0)).start()   # frees GPU memory
            return
        if not self.path.startswith("/speak"):
            return self._json(404, {"ok": False})
        if not (VOICE and VOICE.ready):
            return self._json(503, {"ok": False, "error": "loading"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(min(n, 64 * 1024)) or b"{}")
            text = str(req.get("text") or "")
            if not text.strip():
                return self._json(400, {"ok": False, "error": "empty"})
            t0 = time.time()
            y, words = VOICE.speak(text, clamp_semitones(req.get("pitch_semitones", 0)))
            body = VOICE.wav_bytes(y)
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Lexi-Duration", f"{len(y) / VOICE.sr:.3f}")
            self.send_header("X-Lexi-Gen-Seconds", f"{time.time() - t0:.2f}")
            self.send_header("X-Lexi-Words", json.dumps(words, ensure_ascii=True,
                                                        separators=(",", ":")))
            self.end_headers()
            self.wfile.write(body)
            print(f"spoke {len(y) / VOICE.sr:.2f}s in {time.time() - t0:.2f}s, "
                  f"{len(words)} words", flush=True)
        except Exception as e:  # noqa: BLE001
            self._json(500, {"ok": False, "error": type(e).__name__, "message": str(e)[:200]})
            if card_trouble(e):
                print(f"the graphics card refused ({type(e).__name__}): ending, so a fresh one can start", flush=True)
                threading.Timer(0.3, lambda: os._exit(CARD_FULL)).start()


def main():
    global VOICE
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--device", default="")
    ap.add_argument("--models", default="")
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)   # local only
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"lexi voice server on 127.0.0.1:{a.port}, loading...", flush=True)
    VOICE = Voice(a.device, a.models)
    print(f"lexi voice ready on {VOICE.device}, word timing "
          f"{'on' if VOICE.aligner else 'off'}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
