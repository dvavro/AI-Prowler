"""Download Live Lexi (2026-12-22): started from the Home tab, never by AI-Prowler's installer.

Standard library only; runs as its own process under AI-Prowler's Python so the app stays
usable. Everything goes in ONE folder (default ~/AI-Prowler/lexi_face_pack):
  venv\\               its own Python packages (torch, onnxruntime...)
  ditto-talkinghead\\  Ditto's code, one fixed version (Apache-2.0)
  models\\             the model files
Every model file and the code are checked against a fixed SHA-256. A stopped download
continues where it left off. The two InsightFace files (non-commercial licence) are never
downloaded. Progress is written to a small JSON file that the Home tab shows.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

CODE_COMMIT = "c3e47eee2e626500017a0556b470d6d4182f85e8"
CODE_URL = f"https://github.com/antgroup/ditto-talkinghead/archive/{CODE_COMMIT}.zip"
CODE_HASH = "61f06a09d16c8b00a09aefb7e39817104d4a555d635b2ada6b3237ae42a58cb8"
MODEL_REV = "e4a2f60328ee7c32af585ac4b3cce299e4c8e254"
MODEL_URL = f"https://huggingface.co/digital-avatar/ditto-talkinghead/resolve/{MODEL_REV}/"
MODELS = {   # path: (bytes, sha256)
    "LICENSE": (11356, "43070e2d4e532684de521b885f385d0841030efa2b1a20bafb76133a5e1379c1"),
    "ditto_cfg/v0.4_hubert_cfg_pytorch.pkl": (31002, "8e4c9ecb8dbb5aa4d22cb3f9b2c6ceabc62499b04af5fe074826d5b1044c4146"),
    "ditto_pytorch/aux_models/face_landmarker.task": (3758596, "64184e229b263107bc2b804c6625db1341ff2bb731874b0bcc2fe6544e0bc9ff"),
    "ditto_pytorch/models/stitch_network.pth": (2393098, "3652d5a3f95099141a56986aaddec92fadf0a73c87a20fac9a2c07c32b28b611"),
    "ditto_pytorch/models/appearance_extractor.pth": (3387959, "5279bb8654293dbdf327030b397f107237dd9212fb11dd75b83dfb635211ceb5"),
    "ditto_pytorch/models/motion_extractor.pth": (112545506, "251e6a94ad667a1d0c69526d292677165110ef7f0cf0f6d199f0e414e8aa0ca5"),
    "ditto_pytorch/aux_models/landmark203.onnx": (114666491, "31d22a5041326c31f19b78886939a634a5aedcaa5ab8b9b951a1167595d147db"),
    "ditto_pytorch/models/warp_network.pth": (182180086, "2f61a6f265fe344f14132364859a78bdbbc2068577170693da57fb96d636e282"),
    "ditto_pytorch/models/lmdm_v0.4_hubert.pth": (191247715, "40ef5aa80b76e9fc45a0f606cdd507bbeb09d3d078b016ac61fc47e369be8c94"),
    "ditto_pytorch/models/decoder.pth": (221813590, "4780afc7909a9f84e24c01d73b31a555ef651521a1fe3b2429bd04534d992aee"),
    "ditto_pytorch/aux_models/hubert_streaming_fix_kv.onnx": (1460740880, "04cd6c7c388aaf99cdea8d4599cefede9930e60d6051abd5a33c791aeb931697"),
}
TORCH = ["torch==2.11.0", "--index-url", "https://download.pytorch.org/whl/cu128"]
PACKAGES = ["onnxruntime-gpu==1.23.2", "mediapipe==1.5.0", "librosa==0.11.0", "soundfile==0.14.0",
            "scikit-image==0.26.0", "scipy==1.17.1", "einops==0.8.2", "tqdm==4.70.2", "filetype==1.2.0",
            "imageio==2.39.0", "imageio-ffmpeg==0.8.2", "opencv-python==5.1.0.95", "numpy==2.4.6"]
DISK_NEEDED_GB = 15
DONE_FILE = "installed.json"
PACK_VERSION = 1


class Progress:
    def __init__(self, path: Path):
        self.path, self.t, self.d = path, 0.0, {}

    def say(self, state="working", step="", percent=0, message="", force=True):
        if not force and time.time() - self.t < 0.7:
            return
        self.t = time.time()
        self.d = {"state": state, "step": step, "percent": int(percent), "message": message,
                  "pid": os.getpid(), "time": self.t}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.d), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass
        if force:
            print(f"[{percent:3.0f}%] {state} {step} {message}", flush=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fetch(url: str, dest: Path, size: int, sha: str, on_bytes=lambda n: None, tries: int = 12,
          pause: float = 3.0):
    """Download with resume and retries; keep the file only if size and SHA-256 match."""
    if dest.is_file() and dest.stat().st_size == size and sha256_file(dest) == sha:
        on_bytes(size)
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    part, last = dest.with_name(dest.name + ".part"), None
    for attempt in range(tries):
        have = part.stat().st_size if part.is_file() else 0
        if have > size:
            part.unlink()
            have = 0
        try:
            if have < size:
                req = urllib.request.Request(url, headers={"User-Agent": "AI-Prowler",
                                                           **({"Range": f"bytes={have}-"} if have else {})})
                with urllib.request.urlopen(req, timeout=60) as r:
                    if have and r.status != 206:              # server ignored the range: start over
                        have = 0
                    with open(part, "ab" if have else "wb") as f:
                        while True:
                            b = r.read(1 << 18)
                            if not b:
                                break
                            f.write(b)
                            have += len(b)
                            if have > size:
                                raise ValueError("file is larger than expected")
                            on_bytes(have)
            if have == size:
                if sha256_file(part) != sha:
                    part.unlink()
                    raise ValueError("checksum does not match")
                os.replace(part, dest)
                return
            raise OSError("connection ended early")
        except (OSError, ValueError, urllib.error.URLError) as e:
            last = e
            print(f"  {dest.name} try {attempt + 1}: {type(e).__name__}: {str(e)[:100]}", flush=True)
            time.sleep(min(30.0, pause * (attempt + 1)))
    raise RuntimeError(f"could not download {dest.name}: {last}")


def content_hash(z: zipfile.ZipFile) -> str:
    h = hashlib.sha256()
    for n in sorted(i.filename for i in z.infolist() if not i.is_dir()):
        h.update(n.split("/", 1)[1].encode() + b"\0" + hashlib.sha256(z.read(n)).digest())
    return h.hexdigest()


def unpack_code(data: bytes, root: Path, expect: str = CODE_HASH):
    """Check the archive's contents, then unpack it (never outside `root`)."""
    z = zipfile.ZipFile(io.BytesIO(data))
    if content_hash(z) != expect:
        raise RuntimeError("Ditto's code is not the expected version")
    dest = root / "ditto-talkinghead"
    if dest.exists():
        shutil.rmtree(dest)
    for i in z.infolist():
        rel = i.filename.split("/", 1)[1] if "/" in i.filename else ""
        if i.is_dir() or not rel:
            continue
        p = (dest / rel).resolve()
        if dest.resolve() not in p.parents:
            raise RuntimeError("unsafe path in archive")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(z.read(i))


def get_code(root: Path):
    last = None
    for k in range(8):
        try:
            with urllib.request.urlopen(CODE_URL, timeout=60) as r:
                data = r.read(20 * 1024 * 1024)
            break
        except OSError as e:
            last = e
            time.sleep(3 * (k + 1))
    else:
        raise RuntimeError(f"could not download Ditto's code: {last}")
    unpack_code(data, root)


def pip(py: Path, args: list):
    # HF/pip settings inherited from AI-Prowler must not steer this separate Python.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "PIP_"))}
    r = subprocess.run([str(py), "-m", "pip", "install", "--no-input", "--disable-pip-version-check",
                        "--retries", "10", *args], env=env, stdin=subprocess.DEVNULL)
    if r.returncode:
        raise RuntimeError("installing its Python packages failed (see the log)")


def base_python() -> str:
    """python.exe next to whatever is running us (pythonw has no console output)."""
    p = Path(sys.executable)
    c = p.with_name("python.exe")
    return str(c if p.name.lower() == "pythonw.exe" and c.is_file() else p)


def install(root: Path, prog: Progress):
    root.mkdir(parents=True, exist_ok=True)
    (root / DONE_FILE).unlink(missing_ok=True)
    free = shutil.disk_usage(root).free / 1e9
    if free < DISK_NEEDED_GB and not (root / "models").exists():
        raise RuntimeError(f"needs about {DISK_NEEDED_GB} GB of free disk space; {free:.0f} GB is free")
    prog.say(step="Preparing its own Python", percent=1)
    py = root / "venv" / "Scripts" / "python.exe"
    if os.name != "nt":
        py = root / "venv" / "bin" / "python"
    if not py.is_file():
        subprocess.run([base_python(), "-m", "venv", str(root / "venv")], check=True,
                       stdin=subprocess.DEVNULL)
    prog.say(step="Downloading the graphics software (largest part, several minutes)", percent=3)
    pip(py, TORCH)
    prog.say(step="Downloading helper packages", percent=45)
    pip(py, PACKAGES)
    prog.say(step="Downloading Ditto", percent=55)
    get_code(root)
    total, done = sum(s for s, _ in MODELS.values()), 0
    for rel, (size, sha) in MODELS.items():
        def on(n, base=done):
            prog.say(step="Downloading the face models", force=False, percent=56 + 38 * (base + n) / total,
                     message=f"{(base + n) / 1e9:.1f} of {total / 1e9:.1f} GB")
        fetch(MODEL_URL + rel, root / "models" / rel, size, sha, on)
        done += size
    prog.say(step="Checking that it can use the graphics card", percent=95)
    r = subprocess.run([str(py), "-c", "import torch, onnxruntime, mediapipe, cv2, librosa, skimage, imageio, filetype;"
                                       "assert torch.cuda.is_available(), 'no NVIDIA graphics card'"],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode:
        raise RuntimeError("its software does not start here: " + (r.stderr.strip().splitlines() or ["?"])[-1][:160])
    (root / DONE_FILE).write_text(json.dumps({"version": PACK_VERSION, "commit": CODE_COMMIT,
                                              "models": MODEL_REV}), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--progress", required=True)
    a = ap.parse_args()
    prog = Progress(Path(a.progress))
    try:
        install(Path(a.root), prog)
    except Exception as e:  # noqa: BLE001 - shown on the Home tab
        prog.say(state="failed", step="Download stopped", message=str(e)[:300])
        return 1
    prog.say(state="done", step="Live Lexi is installed", percent=100)
    return 0


if __name__ == "__main__":
    sys.exit(main())
