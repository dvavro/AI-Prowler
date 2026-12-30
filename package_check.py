"""Python packages this version needs that aren't installed (2026-12-30).

The in-app update replaces files but doesn't run pip, so someone updating from an older version lacks the packages a new
version added (ezdxf and shapely for the Estimator, for example). The window looks once at the start and offers to install
them. Only missing packages are installed, in the version requirements.txt names; nothing installed is changed.
"""
from __future__ import annotations

import importlib.metadata
import re
import subprocess
import sys
import threading
from pathlib import Path

REQUIREMENTS = Path(__file__).resolve().parent / "requirements.txt"
FOR = {"ezdxf": "DXF drawings in the Estimator", "shapely": "finding rooms and areas on plans in the Estimator",
       "faster-whisper": "speech to text", "segno": "QR codes"}


def required(path: Path | None = None) -> dict:
    """{package: its line} of requirements.txt. {} when the file can't be read."""
    out = {}
    try:
        lines = Path(path or REQUIREMENTS).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        line = line.split("#", 1)[0].strip()
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m and ";" not in line:
            out[m[1]] = line
    return out


def missing(path: Path | None = None) -> dict:
    out = {}
    for name, line in required(path).items():
        try:
            importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = line
    return out


def question(names) -> str:
    rows = "\n".join(f"• {n}" + (f" – {FOR[n.lower()]}" if n.lower() in FOR else "") for n in names)
    return (f"This version of AI-Prowler uses {'a package that isn' if len(names) == 1 else 'packages that aren'}'t installed on this PC yet:\n\n{rows}\n\n"
            "Install now? It takes a few minutes and needs the internet. AI-Prowler works without, but these parts don't.")


def install(lines, path: Path | None = None) -> tuple:
    """(ok, message)."""
    py = Path(sys.executable)
    if py.name.lower() == "pythonw.exe" and py.with_name("python.exe").is_file():
        py = py.with_name("python.exe")
    r = subprocess.run([str(py), "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "-c", str(path or REQUIREMENTS), *lines],
                       capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0)
    if r.returncode:
        why = ((r.stderr or r.stdout or "").strip().splitlines() or ["unknown error"])[-1][:300]
        return False, f"The packages couldn't be installed:\n\n{why}\n\nAI-Prowler asks again the next time it starts."
    return True, "Installed. Close AI-Prowler and open it again to use them."


def _off_thread(root, work, then):
    """work() away from the window's thread, then then(result) on it."""
    box = {}

    def job():
        try:
            box["r"] = work()
        except Exception as e:  # noqa: BLE001
            box["e"] = e
    th = threading.Thread(target=job, daemon=True)
    th.start()

    def wait():
        if th.is_alive():
            root.after(200, wait)
        elif "r" in box:
            then(box["r"])
        else:
            print(f"package check: {box.get('e')}")
    root.after(200, wait)


def offer(root, say=lambda text: None):
    """Called once by the window's main(). Never raises into it."""
    from tkinter import messagebox

    def found(gone):
        if gone and messagebox.askyesno("New parts for AI-Prowler", question(list(gone)), parent=root):
            say("Installing new packages…")
            _off_thread(root, lambda: install(list(gone.values())), done)

    def done(result):
        ok, msg = result
        say("Ready")
        (messagebox.showinfo if ok else messagebox.showwarning)("New parts for AI-Prowler", msg, parent=root)
    _off_thread(root, missing, found)
