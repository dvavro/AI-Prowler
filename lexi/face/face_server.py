"""Live Lexi face program (2026-12-22): draws Lexi talking, from her still photo and her voice.

Runs in the Live Lexi pack's OWN Python (torch + onnxruntime), never in AI-Prowler's.
AI-Prowler (lexi/face_pack.py) starts it on 127.0.0.1 and sends it one spoken line (a WAV)
at a time. Local only: no credits, nothing leaves the PC.

The drawing is done by Ditto (antgroup/ditto-talkinghead, Apache-2.0), downloaded by
install_face.py; it is not part of AI-Prowler. David's choices (2026-12-22):
  - source = her home-pose photo, whole face drawn as one picture (no mouth patches)
  - 10 motion steps; Ditto draws every second frame and the one between is filled in from
    the motion ("home_live": he could not tell it from every frame drawn)
  - behind her voice, every third frame (2026-12-28: a 12 GB laptop card needs 0.84 s per
    second of talk, 1.2-1.5 s while her voice is being made too, so on longer answers her lips
    stood still for whole sentences; every third takes a quarter less. Every fourth: double teeth)
  - every line starts and ends exactly on the photo, so it joins the still photo and the
    idle video without a jump
InsightFace (non-commercial licence) is NOT used: her 68 face points on the shipped photo
are stored in home_points.json.

GET  /health -> {"ok", "ready", "stage", "error", "memory_mb"}
POST /draw   (body: audio/wav) -> a stream, closed at the end:
       header  <4s H H H H H H H>  magic "LXF1", fps, frames, x, y, w, h, canvas height
       frames  <I> length + JPEG of the x,y,w,h part of the 540x960 stage picture
     The caller may close the connection at any time; drawing stops at once.
POST /shutdown -> {"ok": true}, then the program exits and frees its GPU memory.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import pickle
import queue
import struct
import sys
import threading
import time
import types
import wave
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
PHOTO = HERE.parent / "web" / "media" / "lexi-home-pose.jpg"
POINTS = HERE / "home_points.json"
MAGIC = b"LXF1"
HEADER = struct.Struct("<4s7H")
FPS = 25
STEPS = 10                       # motion steps (50 looked the same, 4x slower)
MAX_SECONDS = 60
JPEG_QUALITY = 85
EASE_IN, EASE_OUT = 6, 8         # frames


def next_step(k: int, elapsed: float, waiting: bool) -> int:
    """How many frames on the next one is drawn: 2, or 3 when the pictures (k so far) fall behind the time since the line was asked for,
    or another line waits and there isn't plenty of time. Pure."""
    done = k / FPS
    return 3 if done < 1.1 * elapsed - 0.5 or waiting and done < 1.5 * elapsed else 2


def pack_header(frames: int, x: int, y: int, w: int, h: int, canvas_h: int) -> bytes:
    return HEADER.pack(MAGIC, FPS, frames, x, y, w, h, canvas_h)


def pack_frame(jpeg: bytes) -> bytes:
    return struct.pack("<I", len(jpeg)) + jpeg


def quiet_wav(seconds: float, rate: int = 24000) -> bytes:
    """Silence as a WAV at her voice's sample rate, for warming up. Pure."""
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(2 * int(seconds * rate)))
    return b.getvalue()


def ease(i: int, n: int) -> float:
    """How much of the motion to use at frame i of n: 0 on the first and last frame (exactly
    her photo), 1 in between, smooth. Pure."""
    a = min(1.0, i / EASE_IN) if EASE_IN else 1.0
    b = min(1.0, (n - 1 - i) / EASE_OUT) if EASE_OUT else 1.0
    t = max(0.0, min(a, b))
    return t * t * (3 - 2 * t)


class DataOnly(pickle.Unpickler):
    """Ditto's settings file is a pickle; allow plain data and numpy arrays, never code."""
    ALLOWED = {"_reconstruct", "ndarray", "dtype", "scalar", "_frombuffer"}

    def find_class(self, module, name):
        if module.split(".")[0] == "numpy" and name in self.ALLOWED:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"not allowed: {module}.{name}")


def load_points(photo_bytes: bytes) -> list:
    d = json.loads(POINTS.read_text(encoding="utf-8"))
    if hashlib.sha256(photo_bytes).hexdigest() != d["photo_sha256"] or len(d["points"]) != 68:
        raise RuntimeError("her photo and home_points.json do not belong together")
    return d["points"]


class Gone(Exception):
    """The listener closed the connection: stop drawing this line."""


class Face:
    def __init__(self, root: Path, say=lambda s: None):
        os.environ["TORCH_FORCE_WEIGHTS_ONLY_LOAD"] = "1"     # model files: data, never code
        sys.path.insert(0, str(root / "ditto-talkinghead"))
        say("loading")
        import cv2
        import numpy as np
        import torch                                          # before onnxruntime (CUDA files)
        import onnxruntime
        if hasattr(onnxruntime, "preload_dlls"):
            onnxruntime.preload_dlls()
        self.cv2, self.np, self.torch = cv2, np, torch
        if not torch.cuda.is_available():
            raise RuntimeError("no NVIDIA graphics card available")
        torch.backends.cudnn.benchmark = True
        free0 = torch.cuda.mem_get_info()[0]
        points = np.array(load_points(PHOTO.read_bytes()), np.float32)
        self._stand_ins(points)
        import core.atomic_components.cfg as cfg

        def load(p):
            with open(p, "rb") as f:
                return DataOnly(f).load()
        cfg.load_pkl = load
        import stream_pipeline_offline as spo

        class NoWriter:                                       # we stream; it must not write files
            def __init__(self, *a, **k):
                pass

            def __call__(self, *a, **k):
                pass

            def close(self):
                pass
        spo.VideoWriterByImageIO = NoWriter
        m = root / "models"
        sdk = self.sdk = spo.StreamSDK(str(m / "ditto_cfg" / "v0.4_hubert_cfg_pytorch.pkl"),
                                       str(m / "ditto_pytorch"))
        self.warp, self.dec = self._net(sdk.warp_f3d).half(), self._net(sdk.decode_f3d).half()
        sdk.setup(str(PHOTO), "unused", max_size=1920, sampling_timesteps=STEPS)
        sdk.close()                                # its worker threads are not used; state stays
        si = sdk.source_info
        self.fs = torch.from_numpy(si["f_s_lst"][0]).to("cuda").half()
        base, M = si["img_rgb_lst"][0], si["M_c2o_lst"][0][:2]
        H, W = base.shape[:2]
        mask = cv2.warpAffine(sdk.putback.mask_ori_float, M, (W, H)).clip(0, 1).astype(np.float32)
        ys, xs = np.where(mask > 0.002)
        x1, y1, x2, y2 = int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1
        self.box, self.canvas_h = (x1, y1, x2 - x1, y2 - y1), H
        M = np.array(M, np.float64)
        M[:, 2] -= (x1, y1)                                   # work on that part only
        self.M, self.mask = M, mask[y1:y2, x1:x2].copy()
        self.base = base[y1:y2, x1:x2].copy()
        h, w = self.base.shape[:2]
        self.gy, self.gx = np.mgrid[0:h, 0:w].astype(np.float32)
        self.dis = cv2.DISOpticalFlow_create(cv2.DISOPTICAL_FLOW_PRESET_FAST)
        self.jobs = queue.Queue()
        threading.Thread(target=self._draw_loop, daemon=True, name="draw").start()
        say("warming up")
        # Through stream(), exactly like a real line: the first line also loads the sound
        # library, which took 12 s on David's first greeting (2026-12-22).
        for _ in range(2):
            self.stream(quiet_wav(2.0), lambda b: None)
        # both PyTorch's and onnxruntime's share (torch alone can't see the other's)
        self._mb = max(0, round((free0 - torch.cuda.mem_get_info()[0]) / 1e6))

    @staticmethod
    def _net(obj):
        import torch
        for v in vars(obj).values():
            if isinstance(v, torch.nn.Module):
                return v
            if isinstance(getattr(v, "model", None), torch.nn.Module):
                return v.model
        raise RuntimeError(f"no model in {type(obj).__name__}")

    def _stand_ins(self, points):
        """Replace the two InsightFace parts (stored points) and the compiled blend helper."""
        np = self.np

        class Box:
            def __init__(self, **_):
                pass

            def __call__(self, img):
                return np.array([[*points.min(0), *points.max(0), 1.0]], np.float32), None

        class Points:
            def __init__(self, **_):
                pass

            def __call__(self, img, box):
                return points.copy()
        for name, attrs in (("core.aux_models.insightface_det", {"InsightFaceDet": Box}),
                            ("core.aux_models.insightface_landmark106", {"Landmark106": Points}),
                            ("core.utils.blend", {"blend_images_cy": None})):
            mod = types.ModuleType(name)
            mod.__dict__.update(attrs)
            sys.modules[name] = mod

    def memory_mb(self) -> int:
        return self._mb

    # ---- drawing -----------------------------------------------------
    def _draw(self, xs, xd):
        t = self.torch
        with t.no_grad():
            f = self.warp(self.fs, t.from_numpy(xs).to("cuda").half(), t.from_numpy(xd).to("cuda").half())
            o = self.dec(f)
            return (o[0].float().clamp(0, 1) * 255).round().byte().permute(1, 2, 0).cpu().numpy()

    def _paste(self, img, a):
        cv2, (h, w) = self.cv2, self.base.shape[:2]
        if a <= 0:
            return self.base
        m = self.mask * min(1.0, a * 2) if a < 0.5 else self.mask   # melt into the photo itself
        return cv2.blendLinear(cv2.warpAffine(img, self.M, (w, h)), self.base, m, 1 - m)

    def _between(self, a, b, gap):
        """The frames between two drawn ones that are `gap` apart, from the motion both ways."""
        cv2 = self.cv2
        ga, gb = cv2.cvtColor(a, cv2.COLOR_RGB2GRAY), cv2.cvtColor(b, cv2.COLOR_RGB2GRAY)
        ab, ba = self.dis.calc(ga, gb, None), self.dis.calc(gb, ga, None)
        for i in range(1, gap):
            t = i / gap
            wa = cv2.remap(a, self.gx + t * ba[..., 0], self.gy + t * ba[..., 1],
                           cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
            wb = cv2.remap(b, self.gx + (1 - t) * ab[..., 0], self.gy + (1 - t) * ab[..., 1],
                           cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
            yield cv2.addWeighted(wa, 1 - t, wb, t, 0)

    def _reset(self, n):
        s = self.sdk
        s.audio2motion.clip_idx = 0
        s.audio2motion.kp_cond = s.audio2motion.s_kp_cond.copy()
        ms = s.motion_stitch
        ms.d0, ms.fade_dst, ms.idx, ms.N_d = None, None, 0, -2      # -2: blinks are drawn anew
        s.setup_Nd(N_d=n, ctrl_info={})

    def _drawn(self, audio, n, stop):
        """(frame index, picture, ease) for every second or third frame (next_step), as soon as each is drawn."""
        np, s = self.np, self.sdk
        a2m = s.audio2motion
        self._reset(n)
        pad = np.concatenate([np.zeros(2000, np.float32), audio, np.zeros(6480 * 2, np.float32)])
        x_info = s.source_info["x_s_info_lst"][0]
        feat, seq, res, i, k = np.zeros((0, 1024), np.float32), a2m.seq_frames, None, 0, 0
        due, asked = 0, self.asked
        while i < n:
            want = min(n, i + seq)
            while len(feat) < want:                  # listen only as far as this step needs
                j = len(feat) * 640
                feat = np.concatenate([feat, s.wav2feat(pad[j:j + 6480])], 0)
            c = s.condition_handler(feat[i:want], i)[None]
            if c.shape[1] < seq:
                c = np.concatenate([c, np.repeat(c[:, -1:], seq - c.shape[1], 1)], 1)
            res = a2m(c, res)
            i += a2m.valid_clip_len
            upto = n if i >= n else res.shape[1] - a2m.overlap_v2
            for d in a2m.cvt_fmt(res[:, k:upto]):
                if stop.is_set():
                    return
                if k == due or k == n - 1:
                    due = k + next_step(k, time.time() - asked, not self.jobs.empty())
                    xs, xd = s.motion_stitch(x_info, d)
                    xs, xd = xs.astype(np.float32), xd.astype(np.float32)
                    a = ease(k, n)
                    yield k, (self._draw(xs, xs + a * (xd - xs)) if a > 0 else None), a
                else:
                    s.motion_stitch.idx += 1         # keep blinks on time
                k += 1

    def draw_audio(self, audio):
        """Yield the JPEG of every frame, in order. One line at a time (one GPU)."""
        n = max(2, -(-len(audio) * FPS // 16000))
        stop, q = threading.Event(), queue.Queue()
        self.jobs.put((audio, n, stop, q, time.time()))
        try:
            last_i, last, sent = -1, None, 0
            while True:
                item = q.get()
                if item is None:
                    break
                if isinstance(item, Exception):
                    raise item
                i, img, a = item
                cur = self._paste(img, a)
                if last is not None and i - last_i > 1:
                    for pic in self._between(last, cur, i - last_i):
                        yield self._jpeg(pic)
                        sent += 1
                yield self._jpeg(cur)
                sent, last_i, last = sent + 1, i, cur
            if sent != n and not stop.is_set():
                raise RuntimeError(f"drew {sent} of {n} frames")
        finally:
            stop.set()

    def _draw_loop(self):
        """The ONE thread that uses the graphics card, for every line. PyTorch keeps the
        card's tuning per thread: a new thread per line cost 11 s of tuning each time."""
        while True:
            audio, n, stop, q, self.asked = self.jobs.get()
            try:
                if not stop.is_set():
                    for item in self._drawn(audio, n, stop):
                        q.put(item)
                q.put(None)
            except Exception as e:  # noqa: BLE001 - handed to the listener's thread
                q.put(e)

    def _jpeg(self, rgb) -> bytes:
        cv2 = self.cv2
        ok, b = cv2.imencode(".jpg", cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR),
                             [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY])
        return b.tobytes()

    def stream(self, wav: bytes, write):
        import librosa
        import soundfile as sf
        np = self.np
        y, sr = sf.read(io.BytesIO(wav), dtype="float32")
        if y.ndim > 1:
            y = y.mean(1)
        if not len(y) or len(y) > MAX_SECONDS * sr:
            raise ValueError("bad length")
        if sr != 16000:
            y = librosa.resample(y, orig_sr=sr, target_sr=16000)
        y = np.asarray(y, np.float32)
        n = max(2, -(-len(y) * FPS // 16000))
        t0, first = time.time(), 0.0
        write(pack_header(n, *self.box, self.canvas_h))
        for jpg in self.draw_audio(y):
            write(pack_frame(jpg))
            first = first or time.time() - t0
        print(f"drew {n / FPS:.1f}s in {time.time() - t0:.1f}s, first picture {first:.2f}s", flush=True)


STATE = {"face": None, "stage": "starting", "error": ""}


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
        if not self.path.startswith("/health"):
            return self._json(404, {"ok": False})
        f = STATE["face"]
        self._json(200, {"ok": True, "face": 1, "ready": f is not None, "stage": STATE["stage"],
                         "error": STATE["error"], "memory_mb": f.memory_mb() if f else 0})

    def do_POST(self):
        if self.path.startswith("/shutdown"):
            self._json(200, {"ok": True})
            threading.Timer(0.3, lambda: os._exit(0)).start()      # frees GPU memory
            return
        if not self.path.startswith("/draw"):
            return self._json(404, {"ok": False})
        face = STATE["face"]
        if face is None:
            return self._json(503, {"ok": False, "error": STATE["error"] or "loading"})
        n = int(self.headers.get("Content-Length") or 0)
        if not 44 < n <= 12 * 1024 * 1024:
            return self._json(400, {"ok": False, "error": "bad_audio"})
        wav, started = self.rfile.read(n), []

        def write(b):
            if not started:
                started.append(1)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Connection", "close")
                self.end_headers()
            try:
                self.wfile.write(b)
                self.wfile.flush()
            except OSError as e:
                raise Gone() from e
        self.close_connection = True
        try:
            face.stream(wav, write)
        except Gone:
            print("listener left; stopped drawing", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"draw failed: {type(e).__name__}: {e}", flush=True)
            if not started:
                self._json(500, {"ok": False, "error": type(e).__name__})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8768)
    ap.add_argument("--root", required=True, help="folder with ditto-talkinghead and models")
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)      # local only
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t = time.time()
    try:
        STATE["face"] = Face(Path(a.root), lambda s: STATE.update(stage=s))
        STATE["stage"] = "ready"
        print(f"Live Lexi ready in {time.time() - t:.0f}s", flush=True)
    except Exception as e:  # noqa: BLE001 - reported on /health; the still photo is used
        import traceback
        traceback.print_exc()
        STATE.update(stage="failed", error=f"{type(e).__name__}: {e}"[:200])
        time.sleep(30)                                             # long enough to be read
        os._exit(1)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
