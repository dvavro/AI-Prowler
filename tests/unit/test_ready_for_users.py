"""Found while getting 10.0.0 ready (2026-12-30): what works on the owner's PC must work on a customer's.
- the packages an in-app update doesn't install are offered at the next start (package_check.py)
- every file of the update list is in git, or nobody could update
- the program is this folder alone: nothing that ships uses files above it or this PC's folders"""
import importlib.metadata
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import package_check as pc  # noqa: E402
import release  # noqa: E402


# ---- missing packages ---------------------------------------------------------------
def test_missing_packages_are_found(tmp_path, monkeypatch):
    f = tmp_path / "r.txt"
    f.write_text("# note\nezdxf==1.4.5   # drawings\nshapely==2.2.0\n\nwinonly==1; sys_platform == 'x'\n", encoding="utf-8")

    def version(name):
        if name == "ezdxf":
            raise importlib.metadata.PackageNotFoundError(name)
        return "0.1"                                     # another version is fine: never changed behind their back
    monkeypatch.setattr(pc.importlib.metadata, "version", version)
    assert pc.missing(f) == {"ezdxf": "ezdxf==1.4.5"}
    assert "DXF drawings" in pc.question(["ezdxf"]) and pc.missing(tmp_path / "gone.txt") == {}


def test_only_the_missing_ones_are_installed(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(pc.subprocess, "run", lambda a, **k: (seen.append(a), subprocess.CompletedProcess(a, 0, "", ""))[1])
    ok, msg = pc.install(["ezdxf==1.4.5"], tmp_path / "r.txt")
    assert ok and "open it again" in msg
    a = seen[0]
    assert a[-1] == "ezdxf==1.4.5" and a[a.index("-c") + 1].endswith("r.txt") and "-r" not in a and "--upgrade" not in a
    monkeypatch.setattr(pc.subprocess, "run", lambda a, **k: subprocess.CompletedProcess(a, 1, "", "x\nno internet"))
    ok, msg = pc.install(["ezdxf==1.4.5"])
    assert not ok and "no internet" in msg


class _Root:
    """after() runs at once, as soon as the thread behind it is done."""
    def after(self, ms, f):
        import time
        time.sleep(0.01)
        f()


@pytest.mark.parametrize("answer", [True, False])
def test_the_window_asks_first(monkeypatch, answer):
    import tkinter.messagebox as mb
    said, done = [], []
    monkeypatch.setattr(mb, "askyesno", lambda t, q, **k: (said.append(q), answer)[1])
    monkeypatch.setattr(mb, "showinfo", lambda t, m, **k: said.append(m))
    monkeypatch.setattr(pc, "missing", lambda: {"shapely": "shapely==2.2.0"})
    monkeypatch.setattr(pc, "install", lambda lines: (done.append(lines), (True, "Installed."))[1])
    pc.offer(_Root())
    assert "shapely" in said[0] and done == ([["shapely==2.2.0"]] if answer else [])


def test_nothing_missing_says_nothing(monkeypatch):
    import tkinter.messagebox as mb
    monkeypatch.setattr(mb, "askyesno", lambda *a, **k: pytest.fail("asked"))
    monkeypatch.setattr(pc, "missing", lambda: {})
    pc.offer(_Root())


# ---- the release ----------------------------------------------------------------------
def test_a_listed_file_that_is_not_in_git_stops_the_release(monkeypatch, tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for n in ("a.py", "b.wav"):
        (tmp_path / n).write_text("x")
    subprocess.run(["git", "add", "a.py"], cwd=tmp_path, check=True)
    monkeypatch.setattr(release, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(release, "MANIFEST_FILES", ["a.py", "b.wav"])
    assert release.not_in_git(["a.py", "b.wav"]) == ["b.wav"]
    with pytest.raises(SystemExit):
        release.write_update_manifest("10.0.0")
    assert not (tmp_path / "update_manifest.json").exists()
    subprocess.run(["git", "add", "b.wav"], cwd=tmp_path, check=True)
    release.write_update_manifest("10.0.0")
    assert (tmp_path / "update_manifest.json").exists()


def test_the_new_version_goes_into_the_readme_too():
    new = {p.name: t for p, t in release.bump_changes("99.8.7")}
    assert "**Version 99.8.7**" in new["README.md"] and new["VERSION"] == "99.8.7\n"
    assert "## Version 99.8.7" in new["COMPLETE_USER_GUIDE.md"]


def test_release_uses_the_same_admin_folder_as_the_release_gate():
    gate = (ROOT / "release_gate.bat").read_text(encoding="utf-8", errors="replace")
    assert re.search(r"AI-Prowler-ADMIN-V\d+", gate)[0] in str(release._ADMIN_ROOT_DEFAULT)


# ---- this folder is the whole program ---------------------------------------------------
def _shipped():
    iss = (ROOT / "AI-Prowler-Setup.iss").read_text(encoding="utf-8-sig")
    return sorted({m.replace("\\", "/") for m in re.findall(r'^\s*Source:\s*"([^"*{]+)"', iss, re.M)})


def test_nothing_that_ships_needs_a_folder_above_this_one():
    bad = []
    for f in _shipped():
        p = ROOT / f
        assert p.exists() or f.endswith("lexi_ref.wav"), f
        if p.suffix not in (".py", ".js", ".json", ".html", ".bat", ".ps1"):
            continue
        depth = f.count("/")
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if re.search(r"_to_V\d+_work|lexi_eval|coder2_scratch|AI-Prowler-ADMIN-V", line):
                bad.append(f"{f}:{i}: {line.strip()[:120]}")
            if "__file__" in line:
                up = re.search(r"parents\[(\d+)\]", line)
                if (up and int(up[1]) > depth) or (not up and line.count(".parent") > depth + 1):
                    bad.append(f"{f}:{i} climbs out: {line.strip()[:120]}")
    assert not bad, "\n".join(bad)


def test_no_code_here_uses_the_scratch_folders_beside_it():
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.py", "*.bat"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    if not files:
        pytest.skip("not a git checkout")
    me = Path(__file__).name
    bad = [f for f in files if not f.endswith(me) and (ROOT / f).is_file()
           and re.search(r"(?<!C:/)lexi_eval|coder2_scratch", (ROOT / f).read_text(encoding="utf-8", errors="replace"))]
    assert not bad, bad
