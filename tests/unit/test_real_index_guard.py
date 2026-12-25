"""The end-of-run guard finds a run's leaked test data in a (fake) real index
and tracked list -- and only that run's data (2026-12-20)."""
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "real_index_guard", Path(__file__).resolve().parents[1] / "real_index_guard.py")
rig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rig)


def _fake_home(tmp_path, tracked, filepaths):
    home = tmp_path / "home"
    (home / "AI-Prowler" / "rag_database").mkdir(parents=True)
    (home / ".rag_auto_update_dirs.json").write_text(
        json.dumps({"directories": tracked}), encoding="utf-8")
    con = sqlite3.connect(home / "AI-Prowler" / "rag_database" / "chroma.sqlite3")
    con.execute("CREATE TABLE embedding_metadata (id INTEGER, key TEXT, string_value TEXT)")
    con.executemany("INSERT INTO embedding_metadata VALUES (?, 'filepath', ?)",
                    list(enumerate(filepaths)))
    con.commit()
    con.close()
    return home


def test_finds_only_this_runs_leaks(tmp_path):
    base = r"C:\Users\x\AppData\Local\Temp\pytest-of-x\pytest-4979"
    other = r"C:\Users\x\AppData\Local\Temp\pytest-of-x\pytest-49790"
    home = _fake_home(
        tmp_path,
        tracked=[r"C:\Users\x\Documents\bids", base + r"\t0\COMPLETE_USER_GUIDE.md"],
        filepaths=[base + r"\t0\COMPLETE_USER_GUIDE.md", r"C:\Users\x\Documents\bids\a.pdf",
                   other + r"\t0\x.md", base.upper() + r"\t1\test.mbox"])
    leaks = rig.find_leaks(base, home=home)
    assert leaks["tracked"] == [base + r"\t0\COMPLETE_USER_GUIDE.md"]
    assert leaks["indexed"] == sorted([base + r"\t0\COMPLETE_USER_GUIDE.md",
                                       base.upper() + r"\t1\test.mbox"])


def test_clean_index_reports_nothing(tmp_path):
    home = _fake_home(tmp_path, [r"C:\Docs"], [r"C:\Docs\a.md"])
    assert rig.find_leaks(r"C:\Temp\pytest-of-x\pytest-1", home=home) == {
        "tracked": [], "indexed": []}


def test_no_token_means_no_cleanup_attempt(tmp_path):
    home = tmp_path / "home"
    (home / ".ai-prowler").mkdir(parents=True)
    (home / ".ai-prowler" / "config.json").write_text("{}", encoding="utf-8")
    notes = rig.remove_through_running_app([r"C:\Temp\pytest-of-x\pytest-1"], home=home)
    assert len(notes) == 1 and "no local connection token" in notes[0]
