"""Download Lexi's own voice (2026-12-30): started from the Home tab, never by AI-Prowler's installer.

Standard library only; runs as its own process under AI-Prowler's Python so the app stays usable.
Everything goes in ONE folder (default ~/AI-Prowler/lexi_voice_pack):
  venv\\      its own Python packages (torch, chatterbox-tts...), fixed versions: voice_requirements.txt
  models\\    the voice model (Resemble AI's Chatterbox, MIT) and the small one that times each word (MIT)
Every model file is checked against a fixed SHA-256. A stopped download continues where it left off.
Her sample (lexi_ref.wav) comes with AI-Prowler. Progress goes to a small JSON file that the Home tab shows.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE.parents[1]) not in sys.path:
    sys.path.insert(0, str(HERE.parents[1]))
from lexi.face import install_face as base  # noqa: E402  - the same download, checksum and pip steps

REQUIREMENTS = HERE / "voice_requirements.txt"
CHATTERBOX_URL = "https://huggingface.co/ResembleAI/chatterbox/resolve/5bb1f6ee58e50c3b8d408bc82a6d3740c2db6e18/"
WHISPER_URL = "https://huggingface.co/Systran/faster-whisper-base.en/resolve/3d3d5dee26484f91867d81cb899cfcf72b96be6c/"
MODELS = {   # path under models: (address, bytes, sha256)
    "chatterbox/ve.safetensors": (CHATTERBOX_URL, 5695784, "f0921cab452fa278bc25cd23ffd59d36f816d7dc5181dd1bef9751a7fb61f63c"),
    "chatterbox/tokenizer.json": (CHATTERBOX_URL, 25470, "d71e3a44eabb1784df9a68e9f95b251ecbf1a7af6a9f50835856b2ca9d8c14a5"),
    "chatterbox/conds.pt": (CHATTERBOX_URL, 107374, "6552d70568833628ba019c6b03459e77fe71ca197d5c560cef9411bee9d87f4e"),
    "chatterbox/s3gen.safetensors": (CHATTERBOX_URL, 1056484620, "2b78103c654207393955e4900aac14a12de8ef25f4b09424f1ef91941f161d4e"),
    "chatterbox/t3_cfg.safetensors": (CHATTERBOX_URL, 2129653744, "914cb1696f47527fe8852ca8f1fe1fa63cb34f76f9c715e84e067b744dd0da81"),
    "whisper/config.json": (WHISPER_URL, 2227, "f3bc3821e9fc76a27bae538e11ae5b677dcdd352b4600429ce7951d398569aeb"),
    "whisper/tokenizer.json": (WHISPER_URL, 2128466, "929c5252409436dce1b38a75d1abbcb5e132d170d8e324e4e04ed915fa2d22df"),
    "whisper/vocabulary.txt": (WHISPER_URL, 422309, "ff77588746d3a2595d32ab5b69ffd7b95ce2441ac57533cb66fc3eb575a115cf"),
    "whisper/model.bin": (WHISPER_URL, 145216508, "2a166925539a16005f14ff328359f9b9adb9dc4fb631bb3b227526862e93e2ef"),
}
TORCH = ["torch==2.11.0", "torchaudio==2.11.0", "--no-deps", "--index-url"]
TORCH_FROM = {"cuda": "https://download.pytorch.org/whl/cu128", "cpu": "https://download.pytorch.org/whl/cpu"}
DISK_NEEDED_GB = {"cuda": 15, "cpu": 10}
DONE_FILE = "installed.json"
PACK_VERSION = 1
CHECK = "import torch, soundfile, librosa, parselmouth, faster_whisper; from chatterbox.tts import ChatterboxTTS"
CHECK_CUDA = "import torch; assert float((torch.ones(8, device='cuda') * 2).sum()) == 16.0"


def _starts(py: Path, code: str) -> str:
    """'' when the pack's Python runs `code`, else the last line of what went wrong."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "HF_", "TRANSFORMERS_"))}
    r = subprocess.run([str(py), "-c", code], capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, env=env)
    return "" if r.returncode == 0 else ((r.stderr or "").strip().splitlines() or ["?"])[-1][:160]


def install(root: Path, prog, device: str = "cuda"):
    root.mkdir(parents=True, exist_ok=True)
    (root / DONE_FILE).unlink(missing_ok=True)
    free, need = shutil.disk_usage(root).free / 1e9, DISK_NEEDED_GB[device]
    if free < need and not (root / "models").exists():
        raise RuntimeError(f"needs about {need} GB of free disk space; {free:.0f} GB is free")
    prog.say(step="Preparing its own Python", percent=1)
    py = root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not py.is_file():
        subprocess.run([base.base_python(), "-m", "venv", str(root / "venv")], check=True, stdin=subprocess.DEVNULL)
    prog.say(step="Downloading the speech software (several minutes)", percent=3)
    base.pip(py, [*TORCH, TORCH_FROM[device]])
    prog.say(step="Downloading helper packages", percent=35)
    base.pip(py, ["--no-deps", "-r", str(REQUIREMENTS)])
    total, done = sum(s for _u, s, _h in MODELS.values()), 0
    for rel, (url, size, sha) in MODELS.items():
        def on(n, start=done):
            prog.say(step="Downloading her voice", force=False, percent=50 + 44 * (start + n) / total,
                     message=f"{(start + n) / 1e9:.1f} of {total / 1e9:.1f} GB")
        base.fetch(url + rel.split("/", 1)[1], root / "models" / rel, size, sha, on)
        done += size
    prog.say(step="Checking that it starts", percent=95)
    wrong = _starts(py, CHECK)
    if wrong:
        raise RuntimeError("its software does not start here: " + wrong)
    if device == "cuda" and _starts(py, CHECK_CUDA):
        device = "cpu"                     # a card this software can't use: slower, but it works
    (root / DONE_FILE).write_text(json.dumps({"version": PACK_VERSION, "device": device}), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--progress", required=True)
    ap.add_argument("--device", choices=("cuda", "cpu"), default="cuda")
    a = ap.parse_args()
    prog = base.Progress(Path(a.progress))
    try:
        install(Path(a.root), prog, a.device)
    except Exception as e:  # noqa: BLE001 - shown on the Home tab
        prog.say(state="failed", step="Download stopped", message=str(e)[:300])
        return 1
    prog.say(state="done", step="Lexi's own voice is installed", percent=100)
    return 0


if __name__ == "__main__":
    sys.exit(main())
